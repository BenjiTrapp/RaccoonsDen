package bloodhound

// Offline conversion: a raw Collection -> BloodHound CE per-type JSON files and a
// bundling zip. This is the Go-native equivalent of `bofhound -i <logs> -o <dir>`
// and runs anywhere (peer or operator), with no LDAP dependency.

import (
	"sort"
	"strings"
)

// Output is the result of a conversion: one JSON blob per CE DataType plus a zip
// bundling them all.
type Output struct {
	Files map[string][]byte // dataType -> CE JSON file bytes
	Zip   []byte
}

// index holds the cross-reference maps needed to resolve DN/SID references.
type index struct {
	domain    string
	domainSID string
	byDN      map[string]typedPrincipal // lowercased DN -> principal
	bySID     map[string]string         // UPPER raw SID -> kind
	children  map[string][]typedPrincipal
}

// Convert turns a Collection into BloodHound CE output. stamp is a timestamp
// token used only in the zip's file names (callers pass one; time.Now is avoided
// here so the function is deterministic and workflow/test-safe).
func Convert(c *Collection, stamp string) (*Output, error) {
	idx := buildIndex(c)

	byType := map[string][]interface{}{}
	var trusts []ceTrust

	for _, o := range c.Objects {
		t := classify(o)
		switch t {
		case typeDomainTrust:
			trusts = append(trusts, buildTrust(o))
			continue
		case typeUnknown:
			continue
		}

		oid := objectID(o, t, idx)
		props := buildProperties(o, t, idx.domain, idx.domainSID)
		edges, aclProtected := deriveEdges(parseSD(o.bin("ntsecuritydescriptor")), strings.ToLower(string(t)))
		aces := idx.toACEs(edges)
		base := nodeBase{
			ObjectIdentifier: oid,
			Properties:       props,
			Aces:             aces,
			IsACLProtected:   aclProtected,
			ContainedBy:      idx.containedBy(o.DN),
		}

		switch t {
		case typeUser:
			byType[dtUsers] = append(byType[dtUsers], userNode{
				nodeBase:                base,
				AllowedToDelegate:       []typedPrincipal{},
				SPNTargets:              []interface{}{},
				HasSIDHistory:           idx.sidHistory(o),
				PrimaryGroupSID:         idx.primaryGroup(o),
				DomainSID:               idx.domainSID,
				UnconstrainedDelegation: props["unconstraineddelegation"] == true,
			})
		case typeComputer:
			byType[dtComputers] = append(byType[dtComputers], computerNode{
				nodeBase:                base,
				PrimaryGroupSID:         idx.primaryGroup(o),
				AllowedToDelegate:       []typedPrincipal{},
				AllowedToAct:            idx.allowedToAct(o),
				HasSIDHistory:           idx.sidHistory(o),
				DumpSMSAPassword:        []typedPrincipal{},
				Sessions:                emptyAPIResult(),
				PrivilegedSessions:      emptyAPIResult(),
				RegistrySessions:        emptyAPIResult(),
				LocalGroups:             []interface{}{},
				UserRights:              []interface{}{},
				IsDC:                    isDomainController(o),
				DomainSID:               idx.domainSID,
				UnconstrainedDelegation: props["unconstraineddelegation"] == true,
			})
		case typeGroup:
			byType[dtGroups] = append(byType[dtGroups], groupNode{
				nodeBase:      base,
				Members:       idx.members(o),
				HasSIDHistory: idx.sidHistory(o),
			})
		case typeDomain:
			byType[dtDomains] = append(byType[dtDomains], domainNode{
				nodeBase:     base,
				ChildObjects: idx.childrenOf(o.DN),
				Trusts:       nil, // filled after the loop
				Links:        parseGPLink(o.first("gplink")),
			})
		case typeOU:
			byType[dtOUs] = append(byType[dtOUs], ouNode{
				nodeBase:     base,
				ChildObjects: idx.childrenOf(o.DN),
				Links:        parseGPLink(o.first("gplink")),
			})
		case typeContainer:
			byType[dtContainers] = append(byType[dtContainers], containerNode{
				nodeBase:     base,
				ChildObjects: idx.childrenOf(o.DN),
			})
		case typeGPO:
			byType[dtGPOs] = append(byType[dtGPOs], gpoNode{nodeBase: base})
		case typeEnterpriseCA:
			byType[dtEnterpriseCAs] = append(byType[dtEnterpriseCAs], caNode{nodeBase: base})
		case typeCertTemplate:
			byType[dtCertTemplates] = append(byType[dtCertTemplates], certTemplateNode{nodeBase: base})
		}
	}

	// Attach collected trusts to the (single) domain node.
	if len(trusts) > 0 {
		for i, n := range byType[dtDomains] {
			if dn, ok := n.(domainNode); ok {
				dn.Trusts = trusts
				byType[dtDomains][i] = dn
				break
			}
		}
	}

	out := &Output{Files: map[string][]byte{}}
	// Deterministic file order for stable zips/tests.
	types := make([]string, 0, len(byType))
	for dt := range byType {
		types = append(types, dt)
	}
	sort.Strings(types)
	for _, dt := range types {
		b, err := marshalFile(dt, byType[dt])
		if err != nil {
			return nil, err
		}
		out.Files[dt] = b
	}
	zipBytes, err := zipFiles(out.Files, stamp)
	if err != nil {
		return nil, err
	}
	out.Zip = zipBytes
	return out, nil
}

// buildIndex does the first pass: resolve every object's identity + kind and the
// parent→children map.
func buildIndex(c *Collection) *index {
	idx := &index{
		domain:   strings.ToUpper(c.Domain),
		byDN:     map[string]typedPrincipal{},
		bySID:    map[string]string{},
		children: map[string][]typedPrincipal{},
	}
	if idx.domain == "" && len(c.Objects) > 0 {
		idx.domain = ldap2domain(c.Objects[0].DN)
	}
	idx.domainSID = strings.ToUpper(c.DomainSID)

	// Locate the domain SID from the domain object if not supplied.
	for _, o := range c.Objects {
		if classify(o) == typeDomain {
			if sid := o.first("objectsid"); sid != "" {
				idx.domainSID = strings.ToUpper(sid)
			}
		}
	}

	for _, o := range c.Objects {
		t := classify(o)
		if t == typeDomainTrust || t == typeUnknown {
			continue
		}
		tp := typedPrincipal{ObjectIdentifier: objectID(o, t, idx), ObjectType: principalKind(t)}
		idx.byDN[strings.ToLower(o.DN)] = tp
		if sid := o.first("objectsid"); sid != "" {
			idx.bySID[strings.ToUpper(sid)] = principalKind(t)
		}
	}
	// Second sub-pass: parent→children (needs all byDN entries).
	for _, o := range c.Objects {
		t := classify(o)
		if t == typeDomainTrust || t == typeUnknown {
			continue
		}
		parent := parentDN(o.DN)
		if child, ok := idx.byDN[strings.ToLower(o.DN)]; ok && parent != "" {
			idx.children[strings.ToLower(parent)] = append(idx.children[strings.ToLower(parent)], child)
		}
	}
	return idx
}

// qualifySID prefixes well-known/built-in SIDs with the domain FQDN so they are
// scoped per-domain, matching SharpHound (e.g. "TESTLAB.LOCAL-S-1-5-32-544").
// Domain-relative SIDs are returned uppercased, unchanged.
func (idx *index) qualifySID(sid string) string {
	sid = strings.ToUpper(sid)
	if sid == "" || isDomainSpecificSID(sid) {
		return sid
	}
	if idx.domain == "" {
		return sid
	}
	return idx.domain + "-" + sid
}

// objectID computes the ObjectIdentifier: qualified SID for security principals,
// UPPER objectGUID for OUs/GPOs/containers/ADCS objects.
func objectID(o RawObject, t nodeType, idx *index) string {
	switch t {
	case typeUser, typeComputer, typeGroup, typeDomain:
		return idx.qualifySID(o.first("objectsid"))
	default:
		return strings.ToUpper(o.first("objectguid"))
	}
}

func (idx *index) toACEs(edges []edgeOut) []ceACE {
	out := make([]ceACE, 0, len(edges))
	for _, e := range edges {
		kind := idx.bySID[strings.ToUpper(e.PrincipalSID)]
		if kind == "" {
			kind = "Base"
		}
		out = append(out, ceACE{
			PrincipalSID:  idx.qualifySID(e.PrincipalSID),
			PrincipalType: kind,
			RightName:     e.RightName,
			IsInherited:   e.IsInherited,
		})
	}
	return out
}

func (idx *index) containedBy(dn string) *typedPrincipal {
	if p, ok := idx.byDN[strings.ToLower(parentDN(dn))]; ok {
		cp := p
		return &cp
	}
	return nil
}

func (idx *index) childrenOf(dn string) []typedPrincipal {
	kids := idx.children[strings.ToLower(dn)]
	if kids == nil {
		return []typedPrincipal{}
	}
	return kids
}

func (idx *index) members(o RawObject) []typedPrincipal {
	out := []typedPrincipal{}
	for _, dn := range o.attr("member") {
		if p, ok := idx.byDN[strings.ToLower(dn)]; ok {
			out = append(out, p)
		}
	}
	return out
}

func (idx *index) sidHistory(o RawObject) []typedPrincipal {
	out := []typedPrincipal{}
	for _, sid := range o.attr("sidhistory") {
		kind := idx.bySID[strings.ToUpper(sid)]
		if kind == "" {
			kind = "Base"
		}
		out = append(out, typedPrincipal{ObjectIdentifier: idx.qualifySID(sid), ObjectType: kind})
	}
	return out
}

// primaryGroup synthesizes the primary-group SID from domainSID + primaryGroupID.
func (idx *index) primaryGroup(o RawObject) string {
	rid := o.first("primarygroupid")
	if rid == "" || idx.domainSID == "" {
		return ""
	}
	if _, ok := atoiSafe(rid); !ok {
		return ""
	}
	return idx.domainSID + "-" + rid
}

// allowedToAct parses msDS-AllowedToActOnBehalfOfOtherIdentity (a security
// descriptor) into the RBCD principal list.
func (idx *index) allowedToAct(o RawObject) []typedPrincipal {
	out := []typedPrincipal{}
	raw := o.bin("msds-allowedtoactonbehalfofotheridentity")
	if len(raw) == 0 {
		return out
	}
	sd := parseSecurityDescriptor(raw)
	seen := map[string]bool{}
	for _, ace := range sd.DACL {
		if ace.SID == "" || ignoreSIDs[ace.SID] || seen[ace.SID] {
			continue
		}
		seen[ace.SID] = true
		kind := idx.bySID[strings.ToUpper(ace.SID)]
		if kind == "" {
			kind = "Base"
		}
		out = append(out, typedPrincipal{ObjectIdentifier: idx.qualifySID(ace.SID), ObjectType: kind})
	}
	return out
}

// parseSD is a small guard so a nil/short descriptor yields an empty SD.
func parseSD(b []byte) SecurityDescriptor {
	if len(b) == 0 {
		return SecurityDescriptor{}
	}
	return parseSecurityDescriptor(b)
}

// parentDN returns the DN with its leftmost RDN removed.
func parentDN(dn string) string {
	if i := strings.IndexByte(dn, ','); i >= 0 {
		return dn[i+1:]
	}
	return ""
}

// buildTrust maps a trustedDomain object to a CE trust record.
func buildTrust(o RawObject) ceTrust {
	dirs := map[string]string{"0": "Disabled", "1": "Inbound", "2": "Outbound", "3": "Bidirectional"}
	types := map[string]string{"1": "WindowsNonActiveDirectory", "2": "WindowsActiveDirectory", "3": "MIT"}
	attrs := 0
	if n, ok := atoiSafe(o.first("trustattributes")); ok {
		attrs = n
	}
	return ceTrust{
		TargetDomainSid:     strings.ToUpper(o.first("securityidentifier")),
		TargetDomainName:    strings.ToUpper(o.first("trustpartner")),
		IsTransitive:        attrs&0x1 == 0, // NON_TRANSITIVE bit clear
		SidFilteringEnabled: attrs&0x4 != 0, // QUARANTINED_DOMAIN
		TrustDirection:      dirs[o.first("trustdirection")],
		TrustType:           types[o.first("trusttype")],
	}
}

// parseGPLink parses the gPLink attribute into CE GPO link records, skipping
// disabled links. Format: "[LDAP://cn={GUID},...;<opts>][...]" where opts bit 1
// = disabled, bit 2 = enforced.
func parseGPLink(s string) []ceGPLink {
	out := []ceGPLink{}
	for len(s) > 0 {
		open := strings.IndexByte(s, '[')
		if open < 0 {
			break
		}
		close := strings.IndexByte(s[open:], ']')
		if close < 0 {
			break
		}
		item := s[open+1 : open+close]
		s = s[open+close+1:]

		semi := strings.LastIndexByte(item, ';')
		if semi < 0 {
			continue
		}
		path, optStr := item[:semi], item[semi+1:]
		opts, _ := atoiSafe(optStr)
		if opts&0x1 != 0 { // link disabled
			continue
		}
		lb := strings.IndexByte(path, '{')
		rb := strings.IndexByte(path, '}')
		if lb < 0 || rb < 0 || rb <= lb {
			continue
		}
		out = append(out, ceGPLink{
			GUID:       strings.ToUpper(path[lb+1 : rb]),
			IsEnforced: opts&0x2 != 0,
		})
	}
	return out
}

// RestGaps enumerates, honestly, what this Go-native BloodHound path does NOT do.
func RestGaps() []string {
	return []string{
		"LDAP-only collection: NO SharpHound-style host enumeration — no Sessions, " +
			"LocalAdmins/LocalGroups, LoggedOn, or RDP/DCOM/PSRemote edges (computer nodes " +
			"ship empty session/localgroup arrays). This matches bofhound's scope.",
		"Constrained-delegation targets (msDS-AllowedToDelegateTo) are NOT resolved to " +
			"computer SIDs, so AllowedToDelegate is empty (SPN->host mapping not built).",
		"ADCS: CA/template nodes and their ACEs are emitted, but the derived ESC1-16 " +
			"attack edges are computed by BloodHound CE post-ingest, not here.",
		"Schema-GUID map: only well-known extended-right/property-set GUIDs resolve to " +
			"specific edges; non-default schema GUIDs fall through to generic edges only.",
		"Windows-LAPS DPAPI-NG (msLAPS-EncryptedPassword) is not decrypted (same as the " +
			"ldap module); only presence drives the haslaps property.",
		"Single domain per run (one base DN); cross-forest references are not stitched and " +
			"foreign-domain SIDs are qualified with the collected domain.",
		"Only ACCESS_ALLOWED / ACCESS_ALLOWED_OBJECT ACEs are parsed; deny ACEs and SACL " +
			"(audit) entries are ignored.",
	}
}
