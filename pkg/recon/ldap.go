package recon

// LDAP domain enumeration.
//
// Read-only Active-Directory reconnaissance over LDAP: it IDENTIFIES the
// high-value objects an operator wants to see early in an engagement —
// Kerberoastable and AS-REP-roastable accounts, the three delegation flavours
// (unconstrained / constrained / RBCD), domain trusts, and readable LAPS
// passwords. Like the orchestrated recon engine this is a transport-agnostic engine driven by an
// injected LDAPSearchFunc so the filter construction and attribute parsing are
// unit-tested offline; the live go-ldap bind/search backend (ldap_conn.go) is
// the lab-only edge.
//
// HONESTY CONTRACT — what this deliberately does NOT do (surfaced verbatim in
// LDAPReport.RestGaps so the operator is never misled):
//   - It does NOT request or extract Kerberos tickets, nor crack them. Marking
//     an account "kerberoastable" means it carries an SPN (a candidate) — the
//     actual roasting/cracking is out of scope for the rascal and is better
//     served over the operator's SOCKS route + offline cracking.
//   - It does NOT perform DCSync / directory replication.
//   - It reads only CLEARTEXT LAPS (legacy ms-Mcs-AdmPwd and the cleartext
//     Windows-LAPS msLAPS-Password JSON). The DPAPI-NG-encrypted Windows-LAPS
//     variant (msLAPS-EncryptedPassword) is a documented rest-gap.
//   - LDAP bind + these queries are ACTIVE and generate directory-access IOCs;
//     they are paired with detection/sigma/ldap_recon.yml.

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// userAccountControl bit flags (MS-ADTS 2.2.16).
const (
	uacAccountDisable             = 0x00000002
	uacTrustedForDelegation       = 0x00080000 // unconstrained delegation
	uacServerTrustAccount         = 0x00002000 // domain controller
	uacDontRequirePreauth         = 0x00400000 // AS-REP roastable
	uacTrustedToAuthForDelegation = 0x01000000 // constrained w/ protocol transition
)

// LDAP query building blocks.
const (
	samAccountTypeUser = "805306368" // SAM_USER_OBJECT (normal user accounts)
	ruleBitAnd         = "1.2.840.113556.1.4.803"
)

// LDAPEntry is one directory object returned by a search. Attribute lookups are
// case-insensitive (LDAP attribute names are).
type LDAPEntry struct {
	DN         string
	Attributes map[string][]string
	// Binary holds base64 of the values that ARE NOT TEXT, keyed by attribute
	// name. They are here and not in Attributes because this result is carried
	// to the controller as JSON, and json.Marshal replaces every byte that is
	// not valid UTF-8 with U+FFFD — measured: an nTSecurityDescriptor starting
	// 01 00 04 9c comes back 01 00 04 ef bf bd, two bytes longer, which means
	// the control flags are destroyed and every offset after them is wrong.
	//
	// A corrupted security descriptor still PARSES into plausible-looking
	// ACEs. So a value that cannot survive as text must never be offered as
	// text: it goes here, base64-encoded, or it does not travel at all.
	Binary map[string][]string `json:",omitempty"`
}

func (e LDAPEntry) values(attr string) []string {
	la := strings.ToLower(attr)
	for k, v := range e.Attributes {
		if strings.ToLower(k) == la {
			return v
		}
	}
	return nil
}

func (e LDAPEntry) value(attr string) string {
	if v := e.values(attr); len(v) > 0 {
		return v[0]
	}
	return ""
}

// LDAPSearchFunc performs a subtree search and returns the matching entries.
// It is the single injection point that keeps this package offline-testable.
type LDAPSearchFunc func(ctx context.Context, baseDN, filter string, attrs []string) ([]LDAPEntry, error)

// LDAPConfig selects which enumerations to run. When no selector is set the
// orchestrator runs them all.
type LDAPConfig struct {
	Domain     string
	BaseDN     string
	Kerberoast bool
	ASREP      bool
	Delegation bool
	Trusts     bool
	LAPS       bool
}

func (c LDAPConfig) anySelected() bool {
	return c.Kerberoast || c.ASREP || c.Delegation || c.Trusts || c.LAPS
}

// SPNAccount is a Kerberoastable candidate (a user account carrying an SPN).
type SPNAccount struct {
	SAMAccountName string   `json:"sam_account_name"`
	DN             string   `json:"dn"`
	SPNs           []string `json:"spns"`
	Enabled        bool     `json:"enabled"`
}

// ASREPAccount is an AS-REP-roastable candidate (Kerberos pre-auth not required).
type ASREPAccount struct {
	SAMAccountName string `json:"sam_account_name"`
	DN             string `json:"dn"`
	Enabled        bool   `json:"enabled"`
}

// DelegationFinding is one delegation relationship.
type DelegationFinding struct {
	Type      string   `json:"type"` // unconstrained | constrained | constrained-protocol-transition | rbcd
	Principal string   `json:"principal"`
	DN        string   `json:"dn"`
	Targets   []string `json:"targets,omitempty"` // msDS-AllowedToDelegateTo SPNs
	Note      string   `json:"note,omitempty"`
}

// TrustFinding is one domain/forest trust.
type TrustFinding struct {
	Partner    string   `json:"partner"`
	Direction  string   `json:"direction"`
	Type       string   `json:"type"`
	Transitive bool     `json:"transitive"`
	Attributes []string `json:"attributes,omitempty"`
}

// LAPSFinding is a readable local-admin password recovered from the directory.
type LAPSFinding struct {
	Computer   string `json:"computer"`
	Account    string `json:"account,omitempty"` // managed account name (Windows LAPS)
	Password   string `json:"password"`
	Expiration string `json:"expiration,omitempty"`
	Source     string `json:"source"` // ms-Mcs-AdmPwd | msLAPS-Password
}

// LDAPReport is the operator-facing result. The bind credential never appears
// here; recovered LAPS passwords do (they are the deliverable) — the controller
// keeps them out of the audit log.
type LDAPReport struct {
	Domain         string              `json:"domain,omitempty"`
	BaseDN         string              `json:"base_dn"`
	Kerberoastable []SPNAccount        `json:"kerberoastable,omitempty"`
	ASREPRoastable []ASREPAccount      `json:"asrep_roastable,omitempty"`
	Delegation     []DelegationFinding `json:"delegation,omitempty"`
	Trusts         []TrustFinding      `json:"trusts,omitempty"`
	LAPS           []LAPSFinding       `json:"laps,omitempty"`
	Counts         map[string]int      `json:"counts"`
	Errors         []string            `json:"errors,omitempty"`
	RestGaps       []string            `json:"rest_gaps"`
	Note           string              `json:"note,omitempty"`
}

var ldapRestGaps = []string{
	"Kerberoasting/AS-REP: accounts are IDENTIFIED via LDAP attributes only — no tickets are requested/extracted or cracked (out of scope for the rascal; use the operator SOCKS route + offline cracking)",
	"DCSync / directory replication: out of scope for the rascal",
	"Windows-LAPS encrypted variant (msLAPS-EncryptedPassword): DPAPI-NG decryption not implemented — only cleartext ms-Mcs-AdmPwd and msLAPS-Password are read",
	"ACL/DACL abuse paths (GenericAll/WriteDACL/…) and BloodHound-style graphing: NOT part of this read-only report — " +
		"collected separately by the `bloodhound` command (Go-native bofhound: nTSecurityDescriptor via SD_FLAGS → BloodHound CE " +
		"ingest .zip with ACL edges). That path is itself LDAP-only (no SharpHound host enumeration — no Sessions/LocalAdmins/" +
		"LoggedOn), and does not resolve constrained-delegation targets; ADCS ESC1-16 edges are computed by BloodHound CE post-ingest",
}

// EnumDomain runs the selected read-only enumerations against the injected
// search backend, collecting per-section errors without aborting the whole run.
func EnumDomain(ctx context.Context, cfg LDAPConfig, search LDAPSearchFunc) LDAPReport {
	rep := LDAPReport{
		Domain:   cfg.Domain,
		BaseDN:   cfg.BaseDN,
		Counts:   map[string]int{},
		RestGaps: append([]string(nil), ldapRestGaps...),
		Note: "Read-only enumeration; no objects are modified. LDAP bind + these queries are ACTIVE " +
			"and generate directory-access IOCs (see detection/sigma/ldap_recon.yml). " +
			"'kerberoastable'/'asrep_roastable' are CANDIDATES (SPN present / no-preauth) — not extracted tickets.",
	}
	if !cfg.anySelected() {
		cfg.Kerberoast, cfg.ASREP, cfg.Delegation, cfg.Trusts, cfg.LAPS = true, true, true, true, true
	}

	fail := func(section string, err error) {
		rep.Errors = append(rep.Errors, section+": "+err.Error())
	}

	if cfg.Kerberoast {
		if v, err := enumKerberoastable(ctx, search, cfg.BaseDN); err != nil {
			fail("kerberoastable", err)
		} else {
			rep.Kerberoastable = v
			rep.Counts["kerberoastable"] = len(v)
		}
	}
	if cfg.ASREP {
		if v, err := enumASREPRoastable(ctx, search, cfg.BaseDN); err != nil {
			fail("asrep_roastable", err)
		} else {
			rep.ASREPRoastable = v
			rep.Counts["asrep_roastable"] = len(v)
		}
	}
	if cfg.Delegation {
		if v, err := enumDelegation(ctx, search, cfg.BaseDN); err != nil {
			fail("delegation", err)
		} else {
			rep.Delegation = v
			rep.Counts["delegation"] = len(v)
		}
	}
	if cfg.Trusts {
		if v, err := enumTrusts(ctx, search, cfg.BaseDN); err != nil {
			fail("trusts", err)
		} else {
			rep.Trusts = v
			rep.Counts["trusts"] = len(v)
		}
	}
	if cfg.LAPS {
		if v, err := enumLAPS(ctx, search, cfg.BaseDN); err != nil {
			fail("laps", err)
		} else {
			rep.LAPS = v
			rep.Counts["laps"] = len(v)
		}
	}
	return rep
}

func parseUAC(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

func accountEnabled(uac int) bool { return uac&uacAccountDisable == 0 }

func enumKerberoastable(ctx context.Context, search LDAPSearchFunc, baseDN string) ([]SPNAccount, error) {
	filter := fmt.Sprintf("(&(samAccountType=%s)(servicePrincipalName=*)(!(sAMAccountName=krbtgt)))", samAccountTypeUser)
	entries, err := search(ctx, baseDN, filter, []string{"sAMAccountName", "servicePrincipalName", "userAccountControl"})
	if err != nil {
		return nil, err
	}
	var out []SPNAccount
	for _, e := range entries {
		spns := append([]string(nil), e.values("servicePrincipalName")...)
		sort.Strings(spns)
		out = append(out, SPNAccount{
			SAMAccountName: e.value("sAMAccountName"),
			DN:             e.DN,
			SPNs:           spns,
			Enabled:        accountEnabled(parseUAC(e.value("userAccountControl"))),
		})
	}
	sortBySAM(out, func(i int) string { return out[i].SAMAccountName })
	return out, nil
}

func enumASREPRoastable(ctx context.Context, search LDAPSearchFunc, baseDN string) ([]ASREPAccount, error) {
	filter := fmt.Sprintf("(&(samAccountType=%s)(userAccountControl:%s:=%d))", samAccountTypeUser, ruleBitAnd, uacDontRequirePreauth)
	entries, err := search(ctx, baseDN, filter, []string{"sAMAccountName", "userAccountControl"})
	if err != nil {
		return nil, err
	}
	var out []ASREPAccount
	for _, e := range entries {
		out = append(out, ASREPAccount{
			SAMAccountName: e.value("sAMAccountName"),
			DN:             e.DN,
			Enabled:        accountEnabled(parseUAC(e.value("userAccountControl"))),
		})
	}
	sortBySAM(out, func(i int) string { return out[i].SAMAccountName })
	return out, nil
}

func enumDelegation(ctx context.Context, search LDAPSearchFunc, baseDN string) ([]DelegationFinding, error) {
	var out []DelegationFinding

	// Unconstrained: TRUSTED_FOR_DELEGATION on any principal (user or computer).
	unconstrained := fmt.Sprintf("(userAccountControl:%s:=%d)", ruleBitAnd, uacTrustedForDelegation)
	entries, err := search(ctx, baseDN, unconstrained, []string{"sAMAccountName", "userAccountControl"})
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		note := "can impersonate any authenticating user (captured TGT can be reused)"
		if parseUAC(e.value("userAccountControl"))&uacServerTrustAccount != 0 {
			note = "domain controller — unconstrained delegation is expected here"
		}
		out = append(out, DelegationFinding{
			Type: "unconstrained", Principal: e.value("sAMAccountName"), DN: e.DN, Note: note,
		})
	}

	// Constrained (incl. protocol-transition): msDS-AllowedToDelegateTo populated.
	constrained := "(msDS-AllowedToDelegateTo=*)"
	entries, err = search(ctx, baseDN, constrained, []string{"sAMAccountName", "msDS-AllowedToDelegateTo", "userAccountControl"})
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		typ := "constrained"
		note := "can delegate to the listed services (S4U2Proxy)"
		if parseUAC(e.value("userAccountControl"))&uacTrustedToAuthForDelegation != 0 {
			typ = "constrained-protocol-transition"
			note = "protocol transition (S4U2Self): can impersonate ANY user to the listed services"
		}
		targets := append([]string(nil), e.values("msDS-AllowedToDelegateTo")...)
		sort.Strings(targets)
		out = append(out, DelegationFinding{
			Type: typ, Principal: e.value("sAMAccountName"), DN: e.DN, Targets: targets, Note: note,
		})
	}

	// Resource-based constrained delegation: msDS-AllowedToActOnBehalfOfOtherIdentity
	// present (a binary security descriptor — we flag presence, not its contents).
	rbcd := "(msDS-AllowedToActOnBehalfOfOtherIdentity=*)"
	entries, err = search(ctx, baseDN, rbcd, []string{"sAMAccountName"})
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		out = append(out, DelegationFinding{
			Type: "rbcd", Principal: e.value("sAMAccountName"), DN: e.DN,
			Note: "resource-based constrained delegation configured on this object (msDS-AllowedToActOnBehalfOfOtherIdentity present; SD not decoded)",
		})
	}
	return out, nil
}

func enumTrusts(ctx context.Context, search LDAPSearchFunc, baseDN string) ([]TrustFinding, error) {
	filter := "(objectClass=trustedDomain)"
	entries, err := search(ctx, baseDN, filter, []string{"trustPartner", "trustDirection", "trustType", "trustAttributes"})
	if err != nil {
		return nil, err
	}
	var out []TrustFinding
	for _, e := range entries {
		attr := parseUAC(e.value("trustAttributes"))
		out = append(out, TrustFinding{
			Partner:    e.value("trustPartner"),
			Direction:  trustDirectionString(parseUAC(e.value("trustDirection"))),
			Type:       trustTypeString(parseUAC(e.value("trustType"))),
			Transitive: attr&0x1 == 0, // NON_TRANSITIVE bit clear => transitive
			Attributes: trustAttributeStrings(attr),
		})
	}
	return out, nil
}

func enumLAPS(ctx context.Context, search LDAPSearchFunc, baseDN string) ([]LAPSFinding, error) {
	var out []LAPSFinding

	// Legacy Microsoft LAPS — cleartext password attribute.
	legacy := "(&(objectCategory=computer)(ms-Mcs-AdmPwd=*))"
	entries, err := search(ctx, baseDN, legacy, []string{"dNSHostName", "cn", "ms-Mcs-AdmPwd", "ms-Mcs-AdmPwdExpirationTime"})
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		out = append(out, LAPSFinding{
			Computer:   computerName(e),
			Password:   e.value("ms-Mcs-AdmPwd"),
			Expiration: filetimeString(e.value("ms-Mcs-AdmPwdExpirationTime")),
			Source:     "ms-Mcs-AdmPwd",
		})
	}

	// Windows LAPS — cleartext JSON blob {"n":<account>,"t":<ts>,"p":<password>}.
	winlaps := "(&(objectCategory=computer)(msLAPS-Password=*))"
	entries, err = search(ctx, baseDN, winlaps, []string{"dNSHostName", "cn", "msLAPS-Password", "msLAPS-PasswordExpirationTime"})
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		acct, pwd := parseWinLAPS(e.value("msLAPS-Password"))
		out = append(out, LAPSFinding{
			Computer:   computerName(e),
			Account:    acct,
			Password:   pwd,
			Expiration: filetimeString(e.value("msLAPS-PasswordExpirationTime")),
			Source:     "msLAPS-Password",
		})
	}
	return out, nil
}

func computerName(e LDAPEntry) string {
	if n := e.value("dNSHostName"); n != "" {
		return n
	}
	if n := e.value("cn"); n != "" {
		return n
	}
	return e.DN
}

// parseWinLAPS extracts the account name and password from a Windows-LAPS
// msLAPS-Password JSON blob. On any parse failure it returns the raw value as
// the password so nothing is silently dropped.
func parseWinLAPS(raw string) (account, password string) {
	if raw == "" {
		return "", ""
	}
	var blob struct {
		N string `json:"n"`
		P string `json:"p"`
	}
	if err := json.Unmarshal([]byte(raw), &blob); err != nil || blob.P == "" {
		return "", raw
	}
	return blob.N, blob.P
}

// filetimeString converts a Windows FILETIME (100 ns ticks since 1601-01-01,
// as a decimal string) to an RFC3339 UTC timestamp. "0" / "never expires"
// sentinels and unparseable values are returned as-is.
func filetimeString(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || s == "0" {
		return s
	}
	ticks, err := strconv.ParseInt(s, 10, 64)
	if err != nil || ticks <= 0 {
		return s
	}
	const ticksPerSec = 10_000_000
	const epochDiff = 11_644_473_600 // seconds between 1601-01-01 and 1970-01-01
	unix := ticks/ticksPerSec - epochDiff
	if unix < 0 {
		return s
	}
	return time.Unix(unix, 0).UTC().Format(time.RFC3339)
}

func trustDirectionString(d int) string {
	switch d {
	case 0:
		return "disabled"
	case 1:
		return "inbound"
	case 2:
		return "outbound"
	case 3:
		return "bidirectional"
	default:
		return "unknown(" + strconv.Itoa(d) + ")"
	}
}

func trustTypeString(t int) string {
	switch t {
	case 1:
		return "downlevel(NT4)"
	case 2:
		return "uplevel(AD)"
	case 3:
		return "MIT"
	case 4:
		return "DCE"
	default:
		return "unknown(" + strconv.Itoa(t) + ")"
	}
}

// trustAttributeStrings decodes the well-known trustAttributes bits (MS-ADTS
// 6.1.6.7.9) that matter for attack-path reasoning.
func trustAttributeStrings(a int) []string {
	var out []string
	bits := []struct {
		mask int
		name string
	}{
		{0x1, "non-transitive"},
		{0x2, "uplevel-only"},
		{0x4, "quarantined-domain(SID-filtering)"},
		{0x8, "forest-transitive"},
		{0x10, "cross-organization"},
		{0x20, "within-forest"},
		{0x40, "treat-as-external"},
		{0x200, "tgt-delegation"},
	}
	for _, b := range bits {
		if a&b.mask != 0 {
			out = append(out, b.name)
		}
	}
	return out
}

// sortBySAM sorts a slice of accounts by their sAMAccountName via the supplied
// accessor, using a stable ordering for deterministic output.
func sortBySAM[T any](s []T, key func(i int) string) {
	sort.SliceStable(s, func(i, j int) bool { return key(i) < key(j) })
}
