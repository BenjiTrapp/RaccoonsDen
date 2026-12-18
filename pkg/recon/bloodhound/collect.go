package bloodhound

// LDAP collection backend for the BloodHound path. Runs paged subtree searches
// from the peer's network position, requesting the attribute set BloodHound needs
// — crucially nTSecurityDescriptor (the DACL that yields ACL attack-path edges).
//
// It attaches the LDAP_SERVER_SD_FLAGS control (1.2.840.113556.1.4.801) with
// value OWNER|GROUP|DACL (0x07, SACL omitted) so the security descriptor is
// returned WITHOUT requiring SeSecurityPrivilege — exactly like BloodHound.py's
// SDFlags control. SID/GUID/sidHistory are decoded to strings here; the binary
// security descriptors are retained for offline parsing by Convert.
//
// This is the only lab-only edge of the package; everything else (Convert and the
// parsers) is offline-testable.

import (
	"context"
	"fmt"
	"strings"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// oidSDFlags is LDAP_SERVER_SD_FLAGS_OID.
const oidSDFlags = "1.2.840.113556.1.4.801"

// sdFlagsOwnerGroupDACL = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION
// | DACL_SECURITY_INFORMATION. SACL is intentionally omitted (needs privilege).
const sdFlagsOwnerGroupDACL = 0x07

// bhAttrs is the attribute set requested for BloodHound collection.
var bhAttrs = []string{
	"distinguishedName", "objectClass", "objectSid", "objectGUID",
	"sAMAccountName", "sAMAccountType", "name", "displayName", "description",
	"whenCreated", "userAccountControl", "adminCount",
	"member", "memberOf", "primaryGroupID",
	"servicePrincipalName", "msDS-AllowedToDelegateTo",
	"msDS-AllowedToActOnBehalfOfOtherIdentity",
	"sIDHistory", "mail", "title", "pwdLastSet", "lastLogonTimestamp",
	"operatingSystem", "dNSHostName", "gPLink",
	"ms-Mcs-AdmPwdExpirationTime", "msLAPS-PasswordExpirationTime",
	"nTSecurityDescriptor",
	// trust objects
	"trustPartner", "trustDirection", "trustType", "trustAttributes", "securityIdentifier",
	// ADCS
	"certificateTemplates", "pKIExtendedKeyUsage", "msPKI-Certificate-Name-Flag",
	"msPKI-Enrollment-Flag",
}

// binaryKeep are attributes whose raw bytes we retain (security descriptors).
var binaryKeep = map[string]bool{
	"ntsecuritydescriptor":                     true,
	"msds-allowedtoactonbehalfofotheridentity": true,
}

const bhCoreFilter = "(|(objectClass=user)(objectClass=group)(objectClass=computer)" +
	"(objectClass=organizationalUnit)(objectClass=groupPolicyContainer)" +
	"(objectClass=domain)(objectClass=trustedDomain)(objectClass=container))"

const bhADCSFilter = "(|(objectClass=pKIEnrollmentService)(objectClass=pKICertificateTemplate))"

// sdFlagsControl builds the SD_FLAGS request control (SEQUENCE { INTEGER flags }).
func sdFlagsControl(flags int) ldap.Control {
	seq := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "SDFlags")
	seq.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, flags, "Flags"))
	return ldap.NewControlString(oidSDFlags, false, string(seq.Bytes()))
}

// Collect runs the BloodHound-style enumeration and returns a raw Collection.
// domain may be "" (derived from baseDN). ADCS objects in the Configuration NC
// are collected best-effort; failure there is non-fatal (documented rest-gap).
func Collect(ctx context.Context, conn *ldap.Conn, baseDN, domain string) (*Collection, error) {
	if domain == "" {
		domain = ldap2domain(baseDN)
	}
	c := &Collection{Domain: strings.ToUpper(domain), BaseDN: baseDN}

	core, err := runSearch(ctx, conn, baseDN, bhCoreFilter)
	if err != nil {
		return nil, fmt.Errorf("bloodhound core search: %w", err)
	}
	c.Objects = append(c.Objects, core...)

	// Best-effort ADCS from the Configuration NC (forest-level). Non-fatal.
	if adcs, err := runSearch(ctx, conn, "CN=Configuration,"+baseDN, bhADCSFilter); err == nil {
		c.Objects = append(c.Objects, adcs...)
	}

	// Record the domain SID from the domain object (Convert also derives it).
	for _, o := range c.Objects {
		if classify(o) == typeDomain {
			if sid := o.first("objectsid"); sid != "" {
				c.DomainSID = sid
			}
		}
	}
	return c, nil
}

// runSearch performs one paged subtree search with the SD_FLAGS control and
// normalizes the entries into RawObjects.
func runSearch(ctx context.Context, conn *ldap.Conn, base, filter string) ([]RawObject, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	req := ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		0, 0, false, filter, bhAttrs, []ldap.Control{sdFlagsControl(sdFlagsOwnerGroupDACL)})
	res, err := conn.SearchWithPaging(req, 1000)
	if err != nil {
		return nil, err
	}
	out := make([]RawObject, 0, len(res.Entries))
	for _, e := range res.Entries {
		out = append(out, normalizeEntry(e))
	}
	return out, nil
}

// normalizeEntry converts a go-ldap entry into a RawObject: binary security
// descriptors are kept as bytes; objectSid/objectGUID/sIDHistory/securityIdentifier
// are decoded to strings; everything else keeps its string values.
func normalizeEntry(e *ldap.Entry) RawObject {
	o := RawObject{DN: e.DN, Attributes: map[string][]string{}}
	for _, a := range e.Attributes {
		ln := strings.ToLower(a.Name)
		switch {
		case binaryKeep[ln]:
			if len(a.ByteValues) > 0 {
				if o.Binary == nil {
					o.Binary = map[string][]byte{}
				}
				o.Binary[ln] = a.ByteValues[0]
			}
		case ln == "objectsid":
			if len(a.ByteValues) > 0 {
				o.Attributes[ln] = []string{decodeSID(a.ByteValues[0])}
			}
		case ln == "securityidentifier":
			if len(a.ByteValues) > 0 {
				o.Attributes[ln] = []string{decodeSID(a.ByteValues[0])}
			}
		case ln == "objectguid":
			if len(a.ByteValues) > 0 {
				o.Attributes[ln] = []string{decodeGUID(a.ByteValues[0])}
			}
		case ln == "sidhistory":
			var sids []string
			for _, bv := range a.ByteValues {
				if s := decodeSID(bv); s != "" {
					sids = append(sids, s)
				}
			}
			if len(sids) > 0 {
				o.Attributes[ln] = sids
			}
		default:
			o.Attributes[ln] = a.Values
		}
	}
	return o
}
