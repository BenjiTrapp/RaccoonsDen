package logmark

import (
	"encoding/json"
	"strings"
	"testing"
)

// findKind reports the first match of a given category+kind, if any.
func findKind(ms []Match, cat Category, kind string) (Match, bool) {
	for _, m := range ms {
		if m.Category == cat && m.Kind == kind {
			return m, true
		}
	}
	return Match{}, false
}

func hasCategory(ms []Match, cat Category) bool {
	for _, m := range ms {
		if m.Category == cat {
			return true
		}
	}
	return false
}

// The span a match reports must actually bracket the raw value it claims.
func assertSpan(t *testing.T, text string, m Match) {
	t.Helper()
	if m.Start < 0 || m.End > len(text) || m.Start >= m.End {
		t.Fatalf("%s/%s: bad span [%d:%d] in %q", m.Category, m.Kind, m.Start, m.End, text)
	}
	if got := text[m.Start:m.End]; got != m.Value {
		t.Fatalf("%s/%s: span %q != Value %q", m.Category, m.Kind, got, m.Value)
	}
}

func TestCredentialShapes(t *testing.T) {
	cases := []struct {
		name string
		text string
		kind string
		val  string
	}{
		{"aws", "using key AKIAIOSFODNN7EXAMPLE now", "aws_access_key", "AKIAIOSFODNN7EXAMPLE"},
		{"github", "token=ghp_abcdefghijklmnopqrstuvwxyz0123456789", "github_token", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"},
		{"slack", "hook xoxb-123456789012-abcdefghijkl set", "slack_token", "xoxb-123456789012-abcdefghijkl"},
		{"google", "AIzaabcdefghijklmnopqrstuvwxyz012345678 here", "google_api_key", "AIzaabcdefghijklmnopqrstuvwxyz012345678"},
		{"jwt", "auth eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.dBjftJeZ4CVPmB92K", "jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.dBjftJeZ4CVPmB92K"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ms := Scan(tc.text)
			m, ok := findKind(ms, CategoryCredential, tc.kind)
			if !ok {
				t.Fatalf("no %s match in %q; got %+v", tc.kind, tc.text, ms)
			}
			if m.Value != tc.val {
				t.Errorf("value = %q, want %q", m.Value, tc.val)
			}
			assertSpan(t, tc.text, m)
		})
	}
}

func TestAssignmentMarksOnlyValue(t *testing.T) {
	text := `password=Sup3rS3cret!`
	ms := Scan(text)
	m, ok := findKind(ms, CategoryCredential, "assignment")
	if !ok {
		t.Fatalf("no assignment match; got %+v", ms)
	}
	if m.Value != "Sup3rS3cret!" {
		t.Errorf("marked %q, want just the value Sup3rS3cret!", m.Value)
	}
	assertSpan(t, text, m)
}

func TestAuthorizationHeader(t *testing.T) {
	text := "Authorization: Bearer abcDEF123456ghijkl"
	ms := Scan(text)
	if _, ok := findKind(ms, CategoryCredential, "auth_header"); !ok {
		// The JWT/other detectors may also fire, but the header token must be caught.
		if _, ok2 := findKind(ms, CategoryCredential, "jwt"); !ok2 {
			t.Fatalf("Authorization token not marked; got %+v", ms)
		}
	}
}

func TestBenignAssignmentsAreNotFlagged(t *testing.T) {
	benign := []string{
		"SSH_AUTH_SOCK=/run/user/1000/keyring/ssh",
		"token_type=Bearer",
		"session_id=abcdef123456",
		"password_required=true",
		"api_key=$MY_ENV_VAR",
		"secret_url=https://vault.example/secret",
	}
	for _, line := range benign {
		if hasCategory(Scan(line), CategoryCredential) {
			t.Errorf("false credential positive on %q: %+v", line, Scan(line))
		}
	}
}

func TestHashShapes(t *testing.T) {
	pwdump := "Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::"
	if _, ok := findKind(Scan(pwdump), CategoryHash, "ntlm_pwdump"); !ok {
		t.Errorf("pwdump line not marked: %+v", Scan(pwdump))
	}

	bcrypt := "hash: $2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
	if _, ok := findKind(Scan(bcrypt), CategoryHash, "bcrypt"); !ok {
		t.Errorf("bcrypt not marked: %+v", Scan(bcrypt))
	}

	krb := "$krb5tgs$23$*user$DOMAIN$http/host*$abcdef0123456789abcdef0123456789abcdef01"
	if _, ok := findKind(Scan(krb), CategoryHash, "kerberos"); !ok {
		t.Errorf("kerberos not marked: %+v", Scan(krb))
	}
}

// A bare 32-hex string is a hash only near a hash keyword; otherwise it is noise.
func TestBareHexIsContextGated(t *testing.T) {
	bare := "request id 9b74c9897bac770ffc029102a200c5de"
	if hasCategory(Scan(bare), CategoryHash) {
		t.Errorf("bare hex wrongly marked as a hash: %+v", Scan(bare))
	}

	withCtx := "NTLM hash 9b74c9897bac770ffc029102a200c5de"
	if _, ok := findKind(Scan(withCtx), CategoryHash, "ntlm_md5"); !ok {
		t.Errorf("hex near a hash keyword not marked: %+v", Scan(withCtx))
	}
}

func TestIOCShapes(t *testing.T) {
	if m, ok := findKind(Scan("connect to 203.0.113.42:443"), CategoryIOC, "ipv4"); !ok {
		t.Error("ipv4 not marked")
	} else if m.Value != "203.0.113.42" {
		t.Errorf("ipv4 value = %q", m.Value)
	}

	if hasCategoryKind(Scan("version 999.1.1.1 released"), "ipv4") {
		t.Error("out-of-range octets wrongly accepted as ipv4")
	}

	if _, ok := findKind(Scan("beacon to http://evil.example/gate.php"), CategoryIOC, "url"); !ok {
		t.Error("url not marked")
	}
	if _, ok := findKind(Scan("phish from spoof@evil.example inbox"), CategoryIOC, "email"); !ok {
		t.Error("email not marked")
	}
	if _, ok := findKind(Scan("callback host: cdn.evil.example seen"), CategoryIOC, "domain"); !ok {
		t.Error("domain not marked")
	}
}

func TestClockTimesAreNotIPv6(t *testing.T) {
	// Regression: HH:MM:SS timestamps (3 colon-separated groups, no "::") are not
	// valid IPv6 and must not be marked. Surfaced by feeding real Sysmon telemetry
	// (every event carries a UtcTime) through the Log Explorer.
	for _, line := range []string{
		"UtcTime: 2026-10-02 10:30:58.152 ProcessId: 1640",
		"logged at 08:00:07 and 23:59:59 today",
	} {
		if hasCategoryKind(Scan(line), "ipv6") {
			t.Errorf("clock time wrongly marked as IPv6: %q -> %+v", line, Scan(line))
		}
	}
	// Real IPv6 must still fire: a full 8-group address and a ::-compressed one.
	if _, ok := findKind(Scan("src 2001:0db8:85a3:0000:0000:8a2e:0370:7334 seen"), CategoryIOC, "ipv6"); !ok {
		t.Error("full 8-group IPv6 not marked")
	}
	if _, ok := findKind(Scan("link-local fe80::1ff:fe23:4567:890a up"), CategoryIOC, "ipv6"); !ok {
		t.Error("compressed IPv6 not marked")
	}
}

func TestFilenamesAreNotDomains(t *testing.T) {
	for _, line := range []string{"opened config.json", "GET /index.html", "wrote report.pdf"} {
		if hasCategoryKind(Scan(line), "domain") {
			t.Errorf("filename wrongly marked as a domain: %q -> %+v", line, Scan(line))
		}
	}
}

func TestDefangedIndicators(t *testing.T) {
	if _, ok := findKind(Scan("c2 at 185[.]220[.]101[.]45"), CategoryIOC, "ipv4"); !ok {
		t.Error("defanged ipv4 not marked")
	}
	if _, ok := findKind(Scan("visit hxxp://bad[.]example/x"), CategoryIOC, "url"); !ok {
		t.Error("defanged url not marked")
	}
}

func TestCVEIsThreatIntel(t *testing.T) {
	m, ok := findKind(Scan("exploited CVE-2021-44228 (log4shell)"), CategoryTI, "cve")
	if !ok {
		t.Fatalf("CVE not marked: %+v", Scan("exploited CVE-2021-44228"))
	}
	if m.Value != "CVE-2021-44228" {
		t.Errorf("cve value = %q", m.Value)
	}
}

func TestMask(t *testing.T) {
	cases := map[string]string{
		"":                     "",
		"short":                "*****",
		"AKIAIOSFODNN7EXAMPLE": "AKIA…MPLE (20)",
	}
	for in, want := range cases {
		if got := Mask(in); got != want {
			t.Errorf("Mask(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRedactHidesTheSecret(t *testing.T) {
	text := "line password=Sup3rS3cret! end"
	red := Redact(text)
	if strings.Contains(red, "Sup3rS3cret!") {
		t.Errorf("Redact leaked the secret: %q", red)
	}
	if !strings.Contains(red, "password=") {
		t.Errorf("Redact dropped surrounding context: %q", red)
	}
}

// The raw Value must never cross the wire in default JSON; only the mask does.
func TestMatchJSONOmitsRawValue(t *testing.T) {
	ms := Scan("AKIAIOSFODNN7EXAMPLE")
	if len(ms) == 0 {
		t.Fatal("no match to serialise")
	}
	b, err := json.Marshal(ms[0])
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Contains(s, "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("serialised match leaked the raw value: %s", s)
	}
	if !strings.Contains(s, `"masked"`) {
		t.Errorf("serialised match has no masked preview: %s", s)
	}
}

func TestTIMatcher(t *testing.T) {
	m := NewTIMatcher([]Entity{
		{Name: "Mimikatz", Kind: "tool", RefID: "S0002"},
		{Name: "Cozy Bear", Kind: "actor", RefID: "G0016"},
		{Name: "x", Kind: "tool"}, // too short, dropped
	})
	if m == nil {
		t.Fatal("matcher is nil despite valid entities")
	}

	got := m.Scan("host ran Mimikatz.exe attributed to Cozy Bear group")
	if len(got) != 2 {
		t.Fatalf("want 2 TI marks, got %d: %+v", len(got), got)
	}
	for _, mm := range got {
		if mm.Category != CategoryTI {
			t.Errorf("mark %q not TI", mm.Value)
		}
	}

	// Substrings inside a larger word must not match.
	if hits := m.Scan("mimikatzery is not a word"); len(hits) != 0 {
		t.Errorf("matched inside a larger word: %+v", hits)
	}
}

func TestCombineDedupes(t *testing.T) {
	a := Scan("AKIAIOSFODNN7EXAMPLE and CVE-2021-44228")
	// Feeding the same set twice must not double the marks.
	combined := Combine(a, a)
	if len(combined) != len(a) {
		t.Errorf("Combine did not dedupe: %d vs %d", len(combined), len(a))
	}
}

// hasCategoryKind reports whether any match has the given kind (any category).
func hasCategoryKind(ms []Match, kind string) bool {
	for _, m := range ms {
		if m.Kind == kind {
			return true
		}
	}
	return false
}
