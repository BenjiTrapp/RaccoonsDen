package bloodhound

// Offline conversion tests: classification, the DN->domain helper, well-known-SID
// per-domain qualification, and a synthetic Collection -> BloodHound CE files with
// the authoritative schema shape (meta.version=6, PascalCase node keys, valid zip).

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"testing"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		o    RawObject
		want nodeType
	}{
		{RawObject{Attributes: map[string][]string{"samaccounttype": {samUser}}}, typeUser},
		{RawObject{Attributes: map[string][]string{"samaccounttype": {samComputer}}}, typeComputer},
		{RawObject{Attributes: map[string][]string{"samaccounttype": {samGroupAlias}}}, typeGroup},
		{RawObject{Attributes: map[string][]string{"samaccounttype": {samAlias}}}, typeGroup},
		{RawObject{Attributes: map[string][]string{
			"objectclass": {"top", "domain", "domainDNS"}, "objectsid": {"S-1-5-21-1-2-3"}}}, typeDomain},
		{RawObject{Attributes: map[string][]string{"objectclass": {"organizationalUnit"}}}, typeOU},
		{RawObject{Attributes: map[string][]string{"objectclass": {"groupPolicyContainer"}}}, typeGPO},
		{RawObject{Attributes: map[string][]string{"objectclass": {"trustedDomain"}}}, typeDomainTrust},
		{RawObject{Attributes: map[string][]string{"objectclass": {"container"}}}, typeContainer},
		{RawObject{Attributes: map[string][]string{"objectclass": {"foobar"}}}, typeUnknown},
	}
	for i, c := range cases {
		if got := classify(c.o); got != c.want {
			t.Errorf("case %d: classify = %q, want %q", i, got, c.want)
		}
	}
}

func TestLdap2Domain(t *testing.T) {
	got := ldap2domain("CN=Alice,OU=Staff,DC=corp,DC=example,DC=com")
	if got != "CORP.EXAMPLE.COM" {
		t.Errorf("ldap2domain = %q, want CORP.EXAMPLE.COM", got)
	}
}

func TestQualifySID(t *testing.T) {
	idx := &index{domain: "CORP.EXAMPLE.COM"}
	if got := idx.qualifySID("S-1-5-32-544"); got != "CORP.EXAMPLE.COM-S-1-5-32-544" {
		t.Errorf("well-known SID = %q, want prefixed", got)
	}
	if got := idx.qualifySID("S-1-5-21-1-2-3-1104"); got != "S-1-5-21-1-2-3-1104" {
		t.Errorf("domain SID = %q, want unchanged", got)
	}
}

func TestParseGPLink(t *testing.T) {
	s := "[LDAP://cn={11111111-1111-1111-1111-111111111111},cn=policies,cn=system,DC=x;0]" +
		"[LDAP://cn={22222222-2222-2222-2222-222222222222},cn=policies;1]" + // disabled -> skipped
		"[LDAP://cn={33333333-3333-3333-3333-333333333333},cn=policies;2]" // enforced
	links := parseGPLink(s)
	if len(links) != 2 {
		t.Fatalf("expected 2 links (disabled dropped), got %d: %+v", len(links), links)
	}
	if links[0].GUID != "11111111-1111-1111-1111-111111111111" || links[0].IsEnforced {
		t.Errorf("link0 = %+v", links[0])
	}
	if links[1].GUID != "33333333-3333-3333-3333-333333333333" || !links[1].IsEnforced {
		t.Errorf("link1 = %+v", links[1])
	}
}

func TestBuildTrust(t *testing.T) {
	o := RawObject{Attributes: map[string][]string{
		"trustpartner":       {"child.corp.local"},
		"trustdirection":     {"3"},
		"trusttype":          {"2"},
		"trustattributes":    {"0"},
		"securityidentifier": {"S-1-5-21-9-9-9"},
	}}
	tr := buildTrust(o)
	if tr.TargetDomainName != "CHILD.CORP.LOCAL" || tr.TrustDirection != "Bidirectional" ||
		tr.TrustType != "WindowsActiveDirectory" || !tr.IsTransitive || tr.SidFilteringEnabled {
		t.Fatalf("unexpected trust: %+v", tr)
	}
}

func TestConvertSchemaShape(t *testing.T) {
	domainSID := "S-1-5-21-1-2-3"
	c := &Collection{
		Domain:    "CORP.EXAMPLE.COM",
		DomainSID: domainSID,
		BaseDN:    "DC=corp,DC=example,DC=com",
		Objects: []RawObject{
			{
				DN: "DC=corp,DC=example,DC=com",
				Attributes: map[string][]string{
					"objectclass": {"top", "domain", "domainDNS"},
					"objectsid":   {domainSID},
					"name":        {"CORP.EXAMPLE.COM"},
				},
			},
			{
				DN: "CN=Alice,CN=Users,DC=corp,DC=example,DC=com",
				Attributes: map[string][]string{
					"samaccounttype":     {samUser},
					"samaccountname":     {"alice"},
					"objectsid":          {domainSID + "-1104"},
					"useraccountcontrol": {"512"},
					"primarygroupid":     {"513"},
				},
			},
			{
				DN: "CN=Domain Admins,CN=Users,DC=corp,DC=example,DC=com",
				Attributes: map[string][]string{
					"samaccounttype": {samGroupAlias},
					"samaccountname": {"Domain Admins"},
					"objectsid":      {domainSID + "-512"},
					"member":         {"CN=Alice,CN=Users,DC=corp,DC=example,DC=com"},
				},
			},
			{
				DN: "CN=DC01,OU=Domain Controllers,DC=corp,DC=example,DC=com",
				Attributes: map[string][]string{
					"samaccounttype":     {samComputer},
					"samaccountname":     {"DC01$"},
					"objectsid":          {domainSID + "-1000"},
					"useraccountcontrol": {"532480"}, // includes SERVER_TRUST_ACCOUNT (0x2000)
				},
			},
		},
	}

	out, err := Convert(c, "TESTSTAMP")
	if err != nil {
		t.Fatalf("Convert: %v", err)
	}

	for _, dt := range []string{dtUsers, dtGroups, dtComputers, dtDomains} {
		if _, ok := out.Files[dt]; !ok {
			t.Errorf("missing data type file %q", dt)
		}
	}

	// Users file: meta shape + PascalCase node keys.
	var f struct {
		Data []map[string]json.RawMessage `json:"data"`
		Meta ceMeta                       `json:"meta"`
	}
	if err := json.Unmarshal(out.Files[dtUsers], &f); err != nil {
		t.Fatalf("unmarshal users file: %v", err)
	}
	if f.Meta.Version != 6 {
		t.Errorf("meta.version = %d, want 6", f.Meta.Version)
	}
	if f.Meta.Type != dtUsers || f.Meta.Count != 1 || f.Meta.Methods != ceMethods {
		t.Errorf("unexpected meta: %+v", f.Meta)
	}
	if len(f.Data) != 1 {
		t.Fatalf("expected 1 user, got %d", len(f.Data))
	}
	for _, key := range []string{"ObjectIdentifier", "Properties", "Aces", "PrimaryGroupSID"} {
		if _, ok := f.Data[0][key]; !ok {
			t.Errorf("user node missing PascalCase key %q", key)
		}
	}

	// The DC computer must be flagged IsDC.
	var comps struct {
		Data []struct {
			IsDC bool `json:"IsDC"`
		} `json:"data"`
	}
	if err := json.Unmarshal(out.Files[dtComputers], &comps); err != nil {
		t.Fatalf("unmarshal computers: %v", err)
	}
	if len(comps.Data) != 1 || !comps.Data[0].IsDC {
		t.Errorf("expected the single computer to be IsDC, got %+v", comps.Data)
	}

	// Zip must be valid and contain the stamped per-type files.
	zr, err := zip.NewReader(bytes.NewReader(out.Zip), int64(len(out.Zip)))
	if err != nil {
		t.Fatalf("zip open: %v", err)
	}
	names := map[string]bool{}
	for _, zf := range zr.File {
		rc, err := zf.Open()
		if err != nil {
			t.Fatalf("open %s: %v", zf.Name, err)
		}
		b, _ := io.ReadAll(rc)
		rc.Close()
		if !json.Valid(b) {
			t.Errorf("zip member %s is not valid JSON", zf.Name)
		}
		names[zf.Name] = true
	}
	if !names["users_TESTSTAMP.json"] {
		t.Errorf("zip missing users_TESTSTAMP.json; has %v", names)
	}
}
