package evasion

// The cover profiles' HTTP headers, and the rule that governs them.
//
// The gap these tests close was real: all nine built-in profiles shipped with no
// headers at all, while the struct supported them, the Builder form offered them
// and `reident --header` could push them. But filling them with plausible-looking
// values would have made the profiles WORSE, and that is the property under test
// here:
//
//	a FIXED unique-looking header value is a stronger IOC than the missing
//	header. Every beacon in the estate would send the same GUID or token
//	forever, correlating them across hosts and across time.
//
// So: only headers whose value is legitimately constant for that product, the
// one documented per-request header expressed as a placeholder, nothing invented
// where the product's traffic is undocumented — and a linter that refuses the
// trap.

import (
	"os"
	"strings"
	"testing"
)

func TestOnlyDocumentedHeadersAreShippedAndTheRestAreDeliberate(t *testing.T) {
	// What each profile is ALLOWED to claim. A profile not listed here must
	// carry no headers at all, and the source must say that is a decision.
	want := map[string]map[string]string{
		"slack-stealth": {
			// Slack's Web API returns JSON; a client asking for anything else is
			// the anomaly.
			"Accept": "application/json",
		},
		"onedrive-stealth": {
			// Microsoft Graph documents both of these as optional request
			// headers, and the id must be fresh per call.
			"Accept":                   "application/json",
			"client-request-id":        "{{uuid}}",
			"return-client-request-id": "true",
		},
	}

	for _, name := range Names() {
		p, err := Get(name)
		if err != nil {
			t.Fatalf("Get(%q): %v", name, err)
		}
		got := p.Network.Headers
		exp, listed := want[name]
		if !listed {
			if len(got) != 0 {
				t.Errorf("%s carries headers %v that this test does not vouch for. Either "+
					"document the source for each one here, or drop them: an invented header "+
					"is a signature, not a disguise", name, got)
			}
			continue
		}
		if len(got) != len(exp) {
			t.Errorf("%s headers = %v, want %v", name, got, exp)
			continue
		}
		for k, v := range exp {
			if got[k] != v {
				t.Errorf("%s header %q = %q, want %q", name, k, got[k], v)
			}
		}
	}
}

// Leaving a profile's headers empty must be visibly a DECISION in the source,
// not an oversight — otherwise the next person fills them in with guesses.
func TestEmptyHeaderSetsAreExplainedInTheSource(t *testing.T) {
	src := profilesSource(t)
	for _, name := range []string{"zoom-stealth", "edge-stealth", "stealth"} {
		i := strings.Index(src, `"`+name+`": {`)
		if i < 0 {
			t.Fatalf("%s is gone from the profile table", name)
		}
		// The profile's own literal, up to the start of the next one.
		block := src[i:]
		if j := strings.Index(block[len(name)+6:], "\n\t\""); j > 0 {
			block = block[:len(name)+6+j]
		}
		if !strings.Contains(block, "NO custom headers") {
			t.Errorf("%s ships no headers and the source does not say why. An unexplained "+
				"empty set reads as a to-do and invites guesses", name)
		}
	}
	// And the two that DO carry headers must justify each one plus name what
	// they left out.
	for _, name := range []string{"slack-stealth", "onedrive-stealth"} {
		i := strings.Index(src, `"`+name+`": {`)
		block := src[i:]
		if j := strings.Index(block[len(name)+6:], "\n\t\""); j > 0 {
			block = block[:len(name)+6+j]
		}
		if !strings.Contains(block, "DELIBERATELY ABSENT") {
			t.Errorf("%s does not name the headers it deliberately omits (the bearer token, "+
				"the response-only header) — those omissions are the interesting part", name)
		}
	}
}

// THE rule. A constant unique-looking value must be refused by the linter,
// because it is worse than the header being absent.
func TestLintRefusesAFixedUniqueLookingHeader(t *testing.T) {
	for _, tc := range []struct {
		name   string
		value  string
		expect bool
	}{
		{"a hard-coded GUID", "a1b2c3d4-e5f6-7890-abcd-ef0123456789", true},
		{"a bearer token", "Bearer xoxb-1234567890-abcdefghij", true},
		{"a basic credential", "Basic ZGVtbzpQYXNzdzByZCE=", true},
		{"an API key", "AKIAJUSTADEMOKEY12345", true},
		// These must NOT trip: ordinary constant header values.
		{"a content type", "application/json", false},
		{"a quality list", "en-US,en;q=0.9", false},
		{"a boolean", "true", false},
		{"an SDK version", "SDK-Version=Graph-go-2.0", false},
		// A placeholder is fine BY DEFINITION: it is regenerated per request.
		{"a uuid placeholder", "{{uuid}}", false},
		{"a hex placeholder", "{{hex:32}}", false},
		{"a placeholder in context", "req-{{uuid}}", false},
	} {
		n := NetworkConfig{TLSHello: "chrome", Headers: map[string]string{"X-Test": tc.value}}
		var tripped bool
		for _, f := range n.Lint() {
			if f.Field == "headers" && strings.Contains(f.Message, "fixed unique-looking") {
				tripped = true
			}
		}
		if tripped != tc.expect {
			t.Errorf("%s (%q): lint tripped = %v, want %v", tc.name, tc.value, tripped, tc.expect)
		}
	}

	// An Authorization header without a placeholder gets its own warning: it is
	// both a static signature and, against the real service, a 401 pattern.
	n := NetworkConfig{TLSHello: "chrome", Headers: map[string]string{"Authorization": "Bearer abc123def456"}}
	var sawAuth bool
	for _, f := range n.Lint() {
		if strings.Contains(f.Message, "401 pattern") {
			sawAuth = true
		}
	}
	if !sawAuth {
		t.Error("a baked Authorization value is not called out")
	}
}

// Every shipped profile must lint without a single WARNING or ERROR. The header
// work above would be self-defeating if it introduced one.
func TestEveryShippedProfileStillLintsClean(t *testing.T) {
	for _, name := range Names() {
		p, err := Get(name)
		if err != nil {
			t.Fatalf("Get(%q): %v", name, err)
		}
		for _, f := range p.Network.Lint() {
			if f.Severity == LintWarn || f.Severity == LintError {
				t.Errorf("%s: [%s] %s: %s", name, f.Severity, f.Field, f.Message)
			}
		}
	}
}

// The placeholder is only useful if the profile that uses it reaches the code
// that expands it. The expansion lives in pkg/polling (per request); this test
// pins the contract from THIS side: the value must stay a placeholder in the
// profile and must not be pre-expanded here.
func TestThePerRequestHeaderStaysAPlaceholderInTheProfile(t *testing.T) {
	p, err := Get("onedrive-stealth")
	if err != nil {
		t.Fatal(err)
	}
	v := p.Network.Headers["client-request-id"]
	if v != "{{uuid}}" {
		t.Fatalf("client-request-id = %q; it must remain a placeholder so pkg/polling "+
			"regenerates it on every request", v)
	}
	// A profile is serialised to YAML/JSON and shipped into a build, so a value
	// expanded here would be baked — exactly the constant this design avoids.
	if strings.Contains(v, "-") && !strings.Contains(v, "{{") {
		t.Error("the value looks pre-expanded")
	}
}

// profilesSource reads the profile table's own source so the tests above can
// assert that an empty header set is explained there. Reading the source is
// unusual and deliberate: the claim being tested is about the SOURCE being
// self-explanatory, which no runtime value can express.
func profilesSource(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("profiles.go")
	if err != nil {
		t.Fatalf("reading profiles.go: %v", err)
	}
	return string(b)
}

// A real Burp capture is the MOST likely route to a fixed unique-looking header:
// the operator pastes a genuine request, so its bearer token, its Cookie and its
// per-request GUID are all real — and all constant from that moment on. The
// import must say so, because this is the one path where the linter would
// otherwise be silent (the operator never opens the linter panel; they paste and
// build).
func TestBurpImportWarnsAboutCapturedSecretsAndSessionState(t *testing.T) {
	raw := "GET /api/v1/x HTTP/1.1\r\n" +
		"Host: cdn.example.com\r\n" +
		"User-Agent: curl/8\r\n" +
		"Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.demo\r\n" +
		"client-request-id: a1b2c3d4-e5f6-7890-abcd-ef0123456789\r\n" +
		"Cookie: s=1\r\n\r\n"

	nc, notes, err := NetworkFromBurp(raw)
	if err != nil {
		t.Fatalf("NetworkFromBurp: %v", err)
	}
	joined := strings.Join(notes, "\n")

	// The headers are still IMPORTED — silently dropping something the operator
	// can see in their own capture would be its own kind of lie.
	for _, k := range []string{"Authorization", "client-request-id", "Cookie"} {
		if _, ok := caseInsensitiveKey(nc.Headers, k); !ok {
			t.Errorf("%s was dropped instead of imported-and-flagged", k)
		}
	}

	for _, want := range []struct{ label, substr string }{
		{"the hard-coded GUID", "fixed unique-looking"},
		{"the captured bearer token", "401 pattern"},
		{"the captured session cookie", "session state"},
	} {
		if !strings.Contains(joined, want.substr) {
			t.Errorf("the import does not warn about %s.\nnotes:\n%s", want.label, joined)
		}
	}

	// A clean capture must NOT be peppered with warnings, or operators learn to
	// ignore them.
	clean := "GET /api/v1/x HTTP/1.1\r\nHost: cdn.example.com\r\n" +
		"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
		"(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36\r\n" +
		"Accept: application/json\r\nAccept-Language: en-US,en;q=0.9\r\n\r\n"
	_, cleanNotes, err := NetworkFromBurp(clean)
	if err != nil {
		t.Fatalf("NetworkFromBurp(clean): %v", err)
	}
	for _, n := range cleanNotes {
		if strings.HasPrefix(n, "WARNING") {
			t.Errorf("an ordinary browser capture produced a warning, which trains operators to "+
				"ignore them: %q", n)
		}
	}
}

// Session state must be flagged by the LINTER, not only by the importer that
// happened to bring it in. Found in a screenshot of the Builder: importing a
// dirty capture warned correctly, then importing a CLEAN one cleared the warning
// block while the stale Authorization/Cookie/GUID were still sitting in the
// form — the import notes describe the import, the lint panel describes the
// profile, and only the second one survives.
func TestLintFlagsSessionStateTheShapeTestCannotCatch(t *testing.T) {
	// Short enough to defeat the opaque-key heuristic (<20 chars, and the test
	// is the point: this is exactly the value that slipped through).
	n := NetworkConfig{TLSHello: "chrome", Headers: map[string]string{"Cookie": "session=ab12cd34"}}
	if looksLikeFixedToken("session=ab12cd34") {
		t.Fatal("the premise of this test is gone: the shape test now catches it, so the " +
			"dedicated rule may be redundant — check before deleting it")
	}
	var saw bool
	for _, f := range n.Lint() {
		if f.Field == "headers" && strings.Contains(f.Message, "session state") {
			saw = true
			if f.Severity != LintWarn {
				t.Errorf("session state is reported at %s, not warn", f.Severity)
			}
		}
	}
	if !saw {
		t.Error("a captured Cookie is not flagged by Lint(), so it is only ever mentioned " +
			"once at import time and then silently persists in the profile")
	}

	// And it reaches the Burp import through the normal lint surfacing, with no
	// special case there.
	raw := "GET /x HTTP/1.1\r\nHost: h.example.com\r\nUser-Agent: curl/8\r\nCookie: session=ab12cd34\r\n\r\n"
	_, notes, err := NetworkFromBurp(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(notes, "\n"), "session state") {
		t.Error("the Burp import no longer mentions the captured cookie")
	}
}
