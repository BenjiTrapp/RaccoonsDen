package bloodhound

// End-to-end integration test for the Go-native BloodHound path. It exercises the
// full offline `bloodhound convert` data flow the operator command runs
// (controller/main.go runBloodHoundConvert): a realistic AD Collection with
// hand-crafted *binary* security descriptors is serialized to a JSON file on disk
// (as `bloodhound ... --raw` produces), read back, Converted, and the resulting
// CE ingest .zip is reopened from disk and validated member-by-member — asserting
// the ACL attack-path edges land on the right nodes with the exact BloodHound
// RightName spelling.
//
// Unlike parser_test.go (which unit-tests deriveEdges in isolation), this drives
// the whole classify -> props -> parse_acl -> emit -> zip pipeline through the
// public Convert entry point, plus the JSON + file round-trips of the CLI.

import (
	"archive/zip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// mkIntegrationCollection builds the fixture domain used by the integration test:
// a small but attack-path-rich CORP.EXAMPLE.COM with binary SDs covering DCSync,
// ForceChangePassword, AddKeyCredentialLink, WriteDacl, RBCD, ownership, an
// inherited well-known-SID ACE, group membership, OU containment, a GPO link and
// a domain trust.
func mkIntegrationCollection() *Collection {
	const dsid = "S-1-5-21-1-2-3"
	base := "DC=corp,DC=example,DC=com"
	sid := func(rid uint32) []byte { return mkSID(5, 21, 1, 2, 3, rid) }

	// Domain SD: owner = Domain Admins (-> Owns); DCSync pair granted to helpdesk
	// (1105); GenericAll to built-in Administrators (well-known SID -> must be
	// domain-qualified) via an INHERITED ACE (-> IsInherited surfaces); the SD is
	// SE_DACL_PROTECTED (-> IsACLProtected).
	domainSD := mkSD(seDACLProtected, sid(512), mkACL(
		mkObjectACE(0, rightDSControlAccess, guidGetChanges, sid(1105)),
		mkObjectACE(0, rightDSControlAccess, guidGetChangesAll, sid(1105)),
		mkAllowedACE(aceInherited, rightGenericAll, mkSID(5, 32, 544)),
	))
	// Alice: Bob (1106) holds ForceChangePassword over her (object ACE).
	aliceSD := mkSD(0, nil, mkACL(
		mkObjectACE(0, rightDSControlAccess, guidForceChangePassword, sid(1106)),
	))
	// DC01: Bob can AddKeyCredentialLink (shadow creds); WEB01$ (1001) has WriteDacl.
	dcSD := mkSD(0, nil, mkACL(
		mkObjectACE(0, rightDSWriteProp, guidKeyCredentialLink, sid(1106)),
		mkAllowedACE(0, rightWriteDACL, sid(1001)),
	))
	// RBCD: DC01 trusts WEB01$ to act on behalf of others.
	rbcdSD := mkSD(0, nil, mkACL(mkAllowedACE(0, rightGenericAll, sid(1001))))

	return &Collection{
		Domain:    "CORP.EXAMPLE.COM",
		DomainSID: dsid,
		BaseDN:    base,
		Collected: "2026-09-10T00:00:00Z",
		Objects: []RawObject{
			{
				DN: base,
				Attributes: map[string][]string{
					"objectclass": {"top", "domain", "domainDNS"},
					"objectsid":   {dsid},
					"name":        {"CORP.EXAMPLE.COM"},
					"gplink":      {"[LDAP://cn={11111111-1111-1111-1111-111111111111},cn=policies,cn=system," + base + ";0]"},
				},
				Binary: map[string][]byte{"ntsecuritydescriptor": domainSD},
			},
			{
				DN: "OU=Staff," + base,
				Attributes: map[string][]string{
					"objectclass": {"organizationalUnit"},
					"objectguid":  {"aaaaaaaa-1111-2222-3333-444444444444"},
					"name":        {"STAFF"},
				},
			},
			{
				DN: "CN=Alice,OU=Staff," + base,
				Attributes: map[string][]string{
					"samaccounttype":     {samUser},
					"samaccountname":     {"alice"},
					"objectsid":          {dsid + "-1104"},
					"useraccountcontrol": {"512"},
					"primarygroupid":     {"513"},
				},
				Binary: map[string][]byte{"ntsecuritydescriptor": aliceSD},
			},
			{
				DN: "CN=Bob,OU=Staff," + base,
				Attributes: map[string][]string{
					"samaccounttype":     {samUser},
					"samaccountname":     {"bob"},
					"objectsid":          {dsid + "-1106"},
					"useraccountcontrol": {"66048"},
				},
			},
			{
				DN: "CN=Helpdesk,OU=Staff," + base,
				Attributes: map[string][]string{
					"samaccounttype":     {samUser},
					"samaccountname":     {"helpdesk"},
					"objectsid":          {dsid + "-1105"},
					"useraccountcontrol": {"512"},
				},
			},
			{
				DN: "CN=Domain Admins,CN=Users," + base,
				Attributes: map[string][]string{
					"samaccounttype": {samGroupAlias},
					"samaccountname": {"Domain Admins"},
					"objectsid":      {dsid + "-512"},
					"member":         {"CN=Alice,OU=Staff," + base, "CN=Helpdesk,OU=Staff," + base},
				},
			},
			{
				DN: "CN=DC01,OU=Domain Controllers," + base,
				Attributes: map[string][]string{
					"samaccounttype":     {samComputer},
					"samaccountname":     {"DC01$"},
					"objectsid":          {dsid + "-1000"},
					"useraccountcontrol": {"532480"}, // SERVER_TRUST_ACCOUNT (0x2000) -> IsDC
				},
				Binary: map[string][]byte{
					"ntsecuritydescriptor":                     dcSD,
					"msds-allowedtoactonbehalfofotheridentity": rbcdSD,
				},
			},
			{
				DN: "CN=WEB01,CN=Computers," + base,
				Attributes: map[string][]string{
					"samaccounttype":     {samComputer},
					"samaccountname":     {"WEB01$"},
					"objectsid":          {dsid + "-1001"},
					"useraccountcontrol": {"4096"},
				},
			},
			{
				DN: "CN={11111111-1111-1111-1111-111111111111},CN=Policies,CN=System," + base,
				Attributes: map[string][]string{
					"objectclass": {"groupPolicyContainer"},
					"objectguid":  {"11111111-1111-1111-1111-111111111111"},
					"name":        {"Default Domain Policy"},
				},
			},
			{
				DN: "CN=child.corp.local,CN=System," + base,
				Attributes: map[string][]string{
					"objectclass":        {"trustedDomain"},
					"trustpartner":       {"child.corp.local"},
					"trustdirection":     {"3"},
					"trusttype":          {"2"},
					"trustattributes":    {"0"},
					"securityidentifier": {"S-1-5-21-9-9-9"},
				},
			},
		},
	}
}

func TestConvertEndToEnd(t *testing.T) {
	tmp := t.TempDir()

	// 1. Serialize the collection to JSON on disk, mirroring `bloodhound ... --raw`.
	rawJSON, err := json.MarshalIndent(mkIntegrationCollection(), "", "  ")
	if err != nil {
		t.Fatalf("marshal collection: %v", err)
	}
	inPath := filepath.Join(tmp, "collection.json")
	if err := os.WriteFile(inPath, rawJSON, 0o600); err != nil {
		t.Fatalf("write collection: %v", err)
	}

	// 2. Read it back and Convert — the exact steps of runBloodHoundConvert.
	data, err := os.ReadFile(inPath)
	if err != nil {
		t.Fatalf("read collection: %v", err)
	}
	var c Collection
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatalf("unmarshal collection: %v", err)
	}
	out, err := Convert(&c, "TESTSTAMP")
	if err != nil {
		t.Fatalf("Convert: %v", err)
	}

	// 3. Write the zip to disk and reopen it (full file round-trip).
	zipPath := filepath.Join(tmp, "bloodhound.zip")
	if err := os.WriteFile(zipPath, out.Zip, 0o600); err != nil {
		t.Fatalf("write zip: %v", err)
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	defer zr.Close()

	// Read every member back into a per-DataType document keyed by stem.
	docs := map[string]ceDoc{}
	for _, zf := range zr.File {
		rc, err := zf.Open()
		if err != nil {
			t.Fatalf("open %s: %v", zf.Name, err)
		}
		b, _ := io.ReadAll(rc)
		rc.Close()
		if !json.Valid(b) {
			t.Fatalf("zip member %s is not valid JSON", zf.Name)
		}
		var d ceDoc
		if err := json.Unmarshal(b, &d); err != nil {
			t.Fatalf("decode %s: %v", zf.Name, err)
		}
		stem := zf.Name
		if i := len(stem) - len("_TESTSTAMP.json"); i > 0 {
			stem = stem[:i]
		}
		docs[stem] = d
	}

	t.Run("files_and_meta", func(t *testing.T) {
		for _, dt := range []string{dtUsers, dtGroups, dtComputers, dtDomains, dtOUs, dtGPOs} {
			d, ok := docs[dt]
			if !ok {
				t.Errorf("missing data-type file %q", dt)
				continue
			}
			if d.Meta.Version != 6 {
				t.Errorf("%s: meta.version = %d, want 6", dt, d.Meta.Version)
			}
			if d.Meta.Methods == 0 {
				t.Errorf("%s: meta.methods must be non-zero", dt)
			}
			if d.Meta.Type != dt {
				t.Errorf("%s: meta.type = %q", dt, d.Meta.Type)
			}
			if d.Meta.Count != len(d.Data) {
				t.Errorf("%s: meta.count %d != len(data) %d", dt, d.Meta.Count, len(d.Data))
			}
		}
		if n := len(docs[dtUsers].Data); n != 3 {
			t.Errorf("users count = %d, want 3", n)
		}
		if n := len(docs[dtComputers].Data); n != 2 {
			t.Errorf("computers count = %d, want 2", n)
		}
	})

	t.Run("acl_attack_edges", func(t *testing.T) {
		dom := docs[dtDomains].node(t, "S-1-5-21-1-2-3")
		wantACE(t, dom, "S-1-5-21-1-2-3-1105", "GetChanges", "User", false)
		wantACE(t, dom, "S-1-5-21-1-2-3-1105", "GetChangesAll", "User", false) // DCSync pair
		wantACE(t, dom, "S-1-5-21-1-2-3-512", "Owns", "Group", false)
		// Well-known SID must be domain-qualified, and the inherited flag surfaces.
		wantACE(t, dom, "CORP.EXAMPLE.COM-S-1-5-32-544", "GenericAll", "Base", true)
		if !dom.IsACLProtected {
			t.Error("domain: IsACLProtected should be true (SE_DACL_PROTECTED)")
		}

		alice := docs[dtUsers].node(t, "S-1-5-21-1-2-3-1104")
		wantACE(t, alice, "S-1-5-21-1-2-3-1106", "ForceChangePassword", "User", false)

		dc := docs[dtComputers].node(t, "S-1-5-21-1-2-3-1000")
		wantACE(t, dc, "S-1-5-21-1-2-3-1106", "AddKeyCredentialLink", "User", false)
		wantACE(t, dc, "S-1-5-21-1-2-3-1001", "WriteDacl", "Computer", false)
	})

	t.Run("computer_specifics", func(t *testing.T) {
		dc := docs[dtComputers].node(t, "S-1-5-21-1-2-3-1000")
		if !dc.IsDC {
			t.Error("DC01: IsDC should be true (uac & 0x2000)")
		}
		if !containsPrincipal(dc.AllowedToAct, "S-1-5-21-1-2-3-1001") {
			t.Errorf("DC01: AllowedToAct should include WEB01$ (RBCD), got %+v", dc.AllowedToAct)
		}
		// LDAP-only rest-gap: session/localgroup arrays are present but empty (not null).
		if dc.Sessions.Results == nil || len(dc.Sessions.Results) != 0 {
			t.Errorf("DC01: Sessions.Results should be empty non-nil, got %+v", dc.Sessions.Results)
		}
		if dc.LocalGroups == nil || len(dc.LocalGroups) != 0 {
			t.Errorf("DC01: LocalGroups should be empty non-nil, got %+v", dc.LocalGroups)
		}
	})

	t.Run("membership_containment_gpo_trust", func(t *testing.T) {
		alice := docs[dtUsers].node(t, "S-1-5-21-1-2-3-1104")
		if alice.PrimaryGroupSID != "S-1-5-21-1-2-3-513" {
			t.Errorf("alice PrimaryGroupSID = %q, want synthesized -513", alice.PrimaryGroupSID)
		}
		if alice.ContainedBy == nil || alice.ContainedBy.ObjectType != "OU" {
			t.Errorf("alice ContainedBy should be the OU, got %+v", alice.ContainedBy)
		}

		grp := docs[dtGroups].node(t, "S-1-5-21-1-2-3-512")
		if !containsPrincipal(grp.Members, "S-1-5-21-1-2-3-1104") ||
			!containsPrincipal(grp.Members, "S-1-5-21-1-2-3-1105") {
			t.Errorf("Domain Admins Members = %+v, want alice+helpdesk", grp.Members)
		}

		ou := docs[dtOUs].node(t, "AAAAAAAA-1111-2222-3333-444444444444") // UPPER objectGUID
		if !containsPrincipal(ou.ChildObjects, "S-1-5-21-1-2-3-1104") {
			t.Errorf("OU ChildObjects should contain alice, got %+v", ou.ChildObjects)
		}

		dom := docs[dtDomains].node(t, "S-1-5-21-1-2-3")
		if len(dom.Links) != 1 || dom.Links[0].GUID != "11111111-1111-1111-1111-111111111111" {
			t.Errorf("domain Links = %+v, want the one GPO link", dom.Links)
		}
		if len(dom.Trusts) != 1 || dom.Trusts[0].TargetDomainName != "CHILD.CORP.LOCAL" ||
			dom.Trusts[0].TrustDirection != "Bidirectional" {
			t.Errorf("domain Trusts = %+v, want CHILD.CORP.LOCAL Bidirectional", dom.Trusts)
		}

		gpo := docs[dtGPOs].node(t, "11111111-1111-1111-1111-111111111111")
		if gpo.ObjectIdentifier != "11111111-1111-1111-1111-111111111111" {
			t.Errorf("gpo ObjectIdentifier = %q", gpo.ObjectIdentifier)
		}
	})

	t.Run("no_ntsecuritydescriptor_leak", func(t *testing.T) {
		for _, n := range docs[dtUsers].Data {
			if _, bad := n.Properties["ntsecuritydescriptor"]; bad {
				t.Errorf("node %s leaks nTSecurityDescriptor into Properties", n.ObjectIdentifier)
			}
		}
	})
}

// --- decode helpers: a schema-faithful, read-side view of the CE output --------

type ceDoc struct {
	Data []ceNode `json:"data"`
	Meta struct {
		Methods int    `json:"methods"`
		Type    string `json:"type"`
		Count   int    `json:"count"`
		Version int    `json:"version"`
	} `json:"meta"`
}

type ceNode struct {
	ObjectIdentifier string                 `json:"ObjectIdentifier"`
	Properties       map[string]interface{} `json:"Properties"`
	Aces             []ceACE                `json:"Aces"`
	IsACLProtected   bool                   `json:"IsACLProtected"`
	ContainedBy      *typedPrincipal        `json:"ContainedBy"`
	// principal/group/computer/domain/ou fields (present per type, zero otherwise)
	PrimaryGroupSID string           `json:"PrimaryGroupSID"`
	Members         []typedPrincipal `json:"Members"`
	ChildObjects    []typedPrincipal `json:"ChildObjects"`
	AllowedToAct    []typedPrincipal `json:"AllowedToAct"`
	IsDC            bool             `json:"IsDC"`
	Links           []ceGPLink       `json:"Links"`
	Trusts          []ceTrust        `json:"Trusts"`
	Sessions        apiResult        `json:"Sessions"`
	LocalGroups     []interface{}    `json:"LocalGroups"`
}

// node finds the (single) node with the given ObjectIdentifier, failing the test
// if absent.
func (d ceDoc) node(t *testing.T, oid string) ceNode {
	t.Helper()
	for _, n := range d.Data {
		if n.ObjectIdentifier == oid {
			return n
		}
	}
	t.Fatalf("node %q not found in %q file", oid, d.Meta.Type)
	return ceNode{}
}

func wantACE(t *testing.T, n ceNode, sid, right, kind string, inherited bool) {
	t.Helper()
	for _, a := range n.Aces {
		if a.PrincipalSID == sid && a.RightName == right {
			if a.PrincipalType != kind {
				t.Errorf("%s ACE %s:%s PrincipalType = %q, want %q", n.ObjectIdentifier, sid, right, a.PrincipalType, kind)
			}
			if a.IsInherited != inherited {
				t.Errorf("%s ACE %s:%s IsInherited = %v, want %v", n.ObjectIdentifier, sid, right, a.IsInherited, inherited)
			}
			return
		}
	}
	t.Errorf("%s: missing ACE %s:%s; have %+v", n.ObjectIdentifier, sid, right, n.Aces)
}

func containsPrincipal(ps []typedPrincipal, oid string) bool {
	for _, p := range ps {
		if p.ObjectIdentifier == oid {
			return true
		}
	}
	return false
}
