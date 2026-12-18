package recon

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// fakeSearch routes by a substring of the filter so tests can assert both that
// the right filter was built and that parsing is correct. It also records every
// filter it saw.
type fakeSearch struct {
	byFilter map[string][]LDAPEntry
	fail     map[string]error
	seen     []string
}

func (f *fakeSearch) fn() LDAPSearchFunc {
	return func(_ context.Context, _ string, filter string, _ []string) ([]LDAPEntry, error) {
		f.seen = append(f.seen, filter)
		for key, err := range f.fail {
			if strings.Contains(filter, key) {
				return nil, err
			}
		}
		for key, entries := range f.byFilter {
			if strings.Contains(filter, key) {
				return entries, nil
			}
		}
		return nil, nil
	}
}

func entry(dn string, kv map[string][]string) LDAPEntry { return LDAPEntry{DN: dn, Attributes: kv} }

func TestEnumKerberoastable(t *testing.T) {
	fs := &fakeSearch{byFilter: map[string][]LDAPEntry{
		"servicePrincipalName=*": {
			entry("CN=svc_sql,DC=corp", map[string][]string{
				"sAMAccountName":       {"svc_sql"},
				"servicePrincipalName": {"MSSQLSvc/db01:1433", "MSSQLSvc/db01"},
				"userAccountControl":   {"66048"}, // NORMAL_ACCOUNT|DONT_EXPIRE_PASSWD, enabled
			}),
			entry("CN=svc_old,DC=corp", map[string][]string{
				"sAMAccountName":       {"svc_old"},
				"servicePrincipalName": {"HTTP/web01"},
				"userAccountControl":   {"66050"}, // + ACCOUNTDISABLE(0x2)
			}),
		},
	}}
	got, err := enumKerberoastable(context.Background(), fs.fn(), "DC=corp")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 accounts, got %d", len(got))
	}
	// Sorted by sAMAccountName: svc_old before svc_sql.
	if got[0].SAMAccountName != "svc_old" || got[0].Enabled {
		t.Errorf("svc_old should be first and disabled: %+v", got[0])
	}
	if got[1].SAMAccountName != "svc_sql" || !got[1].Enabled {
		t.Errorf("svc_sql should be enabled: %+v", got[1])
	}
	if len(got[1].SPNs) != 2 || got[1].SPNs[0] != "MSSQLSvc/db01" {
		t.Errorf("SPNs not sorted/collected: %+v", got[1].SPNs)
	}
	// krbtgt must be excluded by the filter.
	if !strings.Contains(fs.seen[0], "(!(sAMAccountName=krbtgt))") {
		t.Errorf("filter must exclude krbtgt: %q", fs.seen[0])
	}
}

func TestEnumASREPRoastable(t *testing.T) {
	fs := &fakeSearch{byFilter: map[string][]LDAPEntry{
		"1.2.840.113556.1.4.803:=4194304": {
			entry("CN=alice,DC=corp", map[string][]string{
				"sAMAccountName":     {"alice"},
				"userAccountControl": {"4260352"}, // NORMAL + DONT_REQ_PREAUTH, enabled
			}),
		},
	}}
	got, err := enumASREPRoastable(context.Background(), fs.fn(), "DC=corp")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].SAMAccountName != "alice" || !got[0].Enabled {
		t.Fatalf("unexpected AS-REP result: %+v", got)
	}
}

func TestEnumDelegation(t *testing.T) {
	fs := &fakeSearch{byFilter: map[string][]LDAPEntry{
		":=524288": { // unconstrained
			entry("CN=WEB01,DC=corp", map[string][]string{
				"sAMAccountName":     {"WEB01$"},
				"userAccountControl": {"593920"}, // WORKSTATION_TRUST + TRUSTED_FOR_DELEGATION, not a DC
			}),
			entry("CN=DC01,DC=corp", map[string][]string{
				"sAMAccountName":     {"DC01$"},
				"userAccountControl": {"532480"}, // SERVER_TRUST_ACCOUNT(0x2000)+TRUSTED_FOR_DELEGATION
			}),
		},
		"msDS-AllowedToDelegateTo=*": {
			entry("CN=svc_web,DC=corp", map[string][]string{
				"sAMAccountName":           {"svc_web"},
				"msDS-AllowedToDelegateTo": {"HOST/db01", "CIFS/db01"},
				"userAccountControl":       {"16843264"}, // + TRUSTED_TO_AUTH_FOR_DELEGATION(0x1000000)
			}),
		},
		"msDS-AllowedToActOnBehalfOfOtherIdentity=*": {
			entry("CN=FILE01,DC=corp", map[string][]string{"sAMAccountName": {"FILE01$"}}),
		},
	}}
	got, err := enumDelegation(context.Background(), fs.fn(), "DC=corp")
	if err != nil {
		t.Fatal(err)
	}
	byType := map[string]DelegationFinding{}
	var dc DelegationFinding
	for _, d := range got {
		if d.Principal == "DC01$" {
			dc = d
			continue
		}
		byType[d.Type] = d
	}
	if _, ok := byType["unconstrained"]; !ok {
		t.Error("missing unconstrained finding for WEB01$")
	}
	if !strings.Contains(dc.Note, "domain controller") {
		t.Errorf("DC unconstrained delegation should be noted as expected: %q", dc.Note)
	}
	pt, ok := byType["constrained-protocol-transition"]
	if !ok {
		t.Fatalf("expected protocol-transition; got %+v", byType)
	}
	if len(pt.Targets) != 2 || pt.Targets[0] != "CIFS/db01" {
		t.Errorf("constrained targets not collected/sorted: %+v", pt.Targets)
	}
	if _, ok := byType["rbcd"]; !ok {
		t.Error("missing rbcd finding")
	}
}

func TestEnumTrusts(t *testing.T) {
	fs := &fakeSearch{byFilter: map[string][]LDAPEntry{
		"objectClass=trustedDomain": {
			entry("CN=child.corp,DC=corp", map[string][]string{
				"trustPartner":    {"child.corp"},
				"trustDirection":  {"3"},  // bidirectional
				"trustType":       {"2"},  // uplevel AD
				"trustAttributes": {"32"}, // within-forest (0x20), transitive
			}),
			entry("CN=partner.ext,DC=corp", map[string][]string{
				"trustPartner":    {"partner.ext"},
				"trustDirection":  {"1"}, // inbound
				"trustType":       {"2"},
				"trustAttributes": {"9"}, // non-transitive(0x1)+forest-transitive(0x8)
			}),
		},
	}}
	got, err := enumTrusts(context.Background(), fs.fn(), "DC=corp")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 trusts, got %d", len(got))
	}
	if got[0].Direction != "bidirectional" || got[0].Type != "uplevel(AD)" || !got[0].Transitive {
		t.Errorf("first trust decoded wrong: %+v", got[0])
	}
	if got[1].Transitive {
		t.Errorf("partner.ext has NON_TRANSITIVE bit set, should be non-transitive: %+v", got[1])
	}
}

func TestEnumLAPS(t *testing.T) {
	fs := &fakeSearch{byFilter: map[string][]LDAPEntry{
		"ms-Mcs-AdmPwd=*": {
			entry("CN=WS01,DC=corp", map[string][]string{
				"dNSHostName":                 {"ws01.corp.local"},
				"ms-Mcs-AdmPwd":               {"S3cr3t!Pass"},
				"ms-Mcs-AdmPwdExpirationTime": {"133000000000000000"},
			}),
		},
		"msLAPS-Password=*": {
			entry("CN=WS02,DC=corp", map[string][]string{
				"cn":              {"WS02"},
				"msLAPS-Password": {`{"n":"Administrator","t":"1d9...","p":"W1nL@ps"}`},
			}),
		},
	}}
	got, err := enumLAPS(context.Background(), fs.fn(), "DC=corp")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 LAPS findings, got %d", len(got))
	}
	var legacy, winlaps LAPSFinding
	for _, l := range got {
		switch l.Source {
		case "ms-Mcs-AdmPwd":
			legacy = l
		case "msLAPS-Password":
			winlaps = l
		}
	}
	if legacy.Computer != "ws01.corp.local" || legacy.Password != "S3cr3t!Pass" {
		t.Errorf("legacy LAPS wrong: %+v", legacy)
	}
	if legacy.Expiration == "" || !strings.HasPrefix(legacy.Expiration, "2") {
		t.Errorf("FILETIME expiration should render as RFC3339, got %q", legacy.Expiration)
	}
	if winlaps.Computer != "WS02" || winlaps.Account != "Administrator" || winlaps.Password != "W1nL@ps" {
		t.Errorf("Windows-LAPS JSON not parsed: %+v", winlaps)
	}
}

func TestParseWinLAPSFallback(t *testing.T) {
	// Non-JSON value must be returned verbatim as the password, never dropped.
	acct, pwd := parseWinLAPS("not-json-blob")
	if acct != "" || pwd != "not-json-blob" {
		t.Errorf("fallback failed: acct=%q pwd=%q", acct, pwd)
	}
}

func TestEnumDomainDefaultsToAll(t *testing.T) {
	fs := &fakeSearch{byFilter: map[string][]LDAPEntry{}} // everything returns empty
	rep := EnumDomain(context.Background(), LDAPConfig{BaseDN: "DC=corp"}, fs.fn())
	// With no selector set, every section should have run — assert by the set of
	// distinct filters issued (5 sections: kerberoast, asrep, delegation×3, trusts, laps×2).
	if len(fs.seen) < 7 {
		t.Fatalf("expected all sections to run, only %d searches issued: %v", len(fs.seen), fs.seen)
	}
	if len(rep.RestGaps) == 0 {
		t.Error("report must always carry rest-gaps")
	}
	if rep.Note == "" || !strings.Contains(rep.Note, "CANDIDATES") {
		t.Errorf("note must clarify candidates vs extracted: %q", rep.Note)
	}
}

func TestEnumDomainSelectorAndErrorIsolation(t *testing.T) {
	fs := &fakeSearch{
		byFilter: map[string][]LDAPEntry{
			"servicePrincipalName=*": {entry("CN=svc,DC=corp", map[string][]string{"sAMAccountName": {"svc"}, "servicePrincipalName": {"HTTP/x"}, "userAccountControl": {"512"}})},
		},
		fail: map[string]error{"objectClass=trustedDomain": errors.New("boom")},
	}
	// Only kerberoast + trusts selected; trusts fails but must not abort kerberoast.
	rep := EnumDomain(context.Background(), LDAPConfig{BaseDN: "DC=corp", Kerberoast: true, Trusts: true}, fs.fn())
	if rep.Counts["kerberoastable"] != 1 {
		t.Errorf("kerberoast should have succeeded: %+v", rep.Counts)
	}
	if len(rep.ASREPRoastable) != 0 || rep.Counts["asrep_roastable"] != 0 {
		t.Error("AS-REP was not selected and must not run")
	}
	found := false
	for _, e := range rep.Errors {
		if strings.HasPrefix(e, "trusts:") {
			found = true
		}
	}
	if !found {
		t.Errorf("trusts error should be recorded, not fatal: %v", rep.Errors)
	}
}

func TestLDAPEntryCaseInsensitive(t *testing.T) {
	e := entry("CN=x", map[string][]string{"SAMAccountName": {"bob"}})
	if e.value("samaccountname") != "bob" {
		t.Errorf("attribute lookup must be case-insensitive")
	}
}
