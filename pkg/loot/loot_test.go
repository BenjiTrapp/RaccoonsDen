package loot

// THREE THINGS IN THIS PACKAGE LOOK RIGHT WHEN THEY ARE WRONG, and the tests
// below exist for exactly those.
//
//  1. THE COOKIE EXPORT. Its failure mode is not an error. The extension
//     imports the JSON, the browser accepts it, and the session does not work —
//     with nothing anywhere saying why. The rules are three lines of evilginx2's
//     source, and the one most likely to be silently wrong is the expiry unit:
//     Chrome's cookie API takes Unix SECONDS, and a millisecond value lands
//     around the year 56000 and is discarded without a message.
//
//  2. THE CLASSIFICATION. A Kerberos ticket shown as a password sends an
//     operator to type it into a login form. A net-NTLMv2 response shown as an
//     NT hash sends them to pass something that can only be cracked. Both are
//     readable, plausible, and wrong.
//
//  3. THE REDACTION. It is the difference between a console that can be
//     screenshotted and one that cannot, and the mistake is to show "the first
//     few characters" of a password — which is precisely the part a human
//     remembers and the part that makes a wordlist guess land.

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func cookieItem(name, domain, value string, mod func(*Item)) Item {
	it := Item{
		Kind: KindCookie, User: name, Domain: domain, Secret: value,
		Source: Provenance{Collector: "loginclone", Peer: "12D3KooWabcdef"},
	}
	if mod != nil {
		mod(&it)
	}
	return it
}

// THE EXPIRY IS IN SECONDS. A millisecond value is accepted by the JSON and
// discarded by the browser, which is the worst possible combination.
func TestTheCookieExpiryIsUnixSecondsAndNotMilliseconds(t *testing.T) {
	now := time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)
	ex, err := ExportCookies([]Item{
		cookieItem("ESTSAUTH", ".login.microsoftonline.com", "abc", nil),
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	var got []map[string]any
	if err := json.Unmarshal([]byte(ex.JSON), &got); err != nil {
		t.Fatalf("the export is not valid JSON: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("%d cookies exported", len(got))
	}
	exp, ok := got[0]["expirationDate"].(float64)
	if !ok {
		t.Fatalf("expirationDate is %T, not a number", got[0]["expirationDate"])
	}
	want := float64(now.Add(365 * 24 * time.Hour).Unix())
	if exp != want {
		t.Errorf("expirationDate is %.0f, want %.0f (now + 365 days, in SECONDS)", exp, want)
	}
	// The decisive check: a seconds value for a date one year out is ~1.8e9.
	// A millisecond value would be ~1.8e12 and Chrome discards it silently.
	if exp > 1e11 {
		t.Errorf("expirationDate %.0f looks like MILLISECONDS; Chrome takes seconds "+
			"and silently discards a value this large", exp)
	}
	// And a recorded expiry is used as-is rather than overwritten.
	ex, _ = ExportCookies([]Item{
		cookieItem("c", ".x.test", "v", func(i *Item) { i.Expires = 1700000000 }),
	}, now)
	json.Unmarshal([]byte(ex.JSON), &got)
	if got[0]["expirationDate"].(float64) != 1700000000 {
		t.Errorf("a recorded expiry was overwritten: %v", got[0]["expirationDate"])
	}
}

// hostOnly IS THE INVERSE OF THE LEADING DOT. Getting it backwards produces a
// cookie scoped to the wrong set of hosts: a host-only cookie on a parent
// domain is not sent to the subdomain the session needs.
func TestHostOnlyIsTheInverseOfTheLeadingDot(t *testing.T) {
	now := time.Now()
	cases := []struct {
		domain string
		want   bool
	}{
		{".login.microsoftonline.com", false}, // a dot means it applies to subdomains
		{"login.microsoftonline.com", true},   // no dot means this host only
		{".corp.test", false},
		{"dc01.corp.test", true},
	}
	for _, c := range cases {
		ex, err := ExportCookies([]Item{cookieItem("n", c.domain, "v", nil)}, now)
		if err != nil {
			t.Fatalf("%s: %v", c.domain, err)
		}
		var got []map[string]any
		json.Unmarshal([]byte(ex.JSON), &got)
		if got[0]["hostOnly"].(bool) != c.want {
			t.Errorf("%s: hostOnly=%v, want %v — a cookie scoped to the wrong set of "+
				"hosts is simply not sent where the session needs it",
				c.domain, got[0]["hostOnly"], c.want)
		}
	}
}

// THE `secure` FLAG IS A GUESS WHERE THE CAPTURE DID NOT RECORD IT, and the
// export says which cookies were guessed at. evilginx derives it from the
// __Host-/__Secure- name prefix because its capture has no flag; we use the
// real one where we have it, and the difference has to be visible.
func TestTheSecureFlagIsDerivedFromTheNameAndSaysSo(t *testing.T) {
	now := time.Now()

	// Derived from the prefix.
	ex, err := ExportCookies([]Item{
		cookieItem("__Secure-3PSID", ".google.com", "v", nil),
		cookieItem("__Host-session", "app.test", "v", nil),
		cookieItem("plain", ".x.test", "v", nil),
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	var got []map[string]any
	json.Unmarshal([]byte(ex.JSON), &got)
	byName := map[string]map[string]any{}
	for _, c := range got {
		byName[c["name"].(string)] = c
	}
	if byName["__Secure-3PSID"]["secure"] != true {
		t.Error("__Secure- prefix did not set secure")
	}
	if byName["__Host-session"]["secure"] != true {
		t.Error("__Host- prefix did not set secure")
	}
	if byName["plain"]["secure"] != false {
		t.Error("a cookie with no prefix and no recorded flag was marked secure")
	}
	h := strings.Join(ex.Honesty, " ")
	if !strings.Contains(h, "GUESSED") {
		t.Errorf("the export does not say the flag was guessed: %v", ex.Honesty)
	}
	if !strings.Contains(h, "over http") {
		t.Error("the export does not say what a wrong secure:false costs — the browser " +
			"will then send the cookie over http too")
	}

	// A recorded flag is used, and that is reported differently.
	ex, _ = ExportCookies([]Item{
		cookieItem("plain", ".x.test", "v", func(i *Item) { i.Secure = true }),
	}, now)
	json.Unmarshal([]byte(ex.JSON), &got)
	if got[0]["secure"] != true {
		t.Error("a recorded secure flag was dropped")
	}
	if !strings.Contains(strings.Join(ex.Honesty, " "), "real `secure` flag") {
		t.Error("the export does not distinguish a real flag from a guessed one")
	}
}

// Everything else about the export: the field names are the ones the importer
// looks for, the path defaults to /, and httpOnly travels.
func TestTheExportUsesTheFieldNamesTheImporterLooksFor(t *testing.T) {
	ex, err := ExportCookies([]Item{
		cookieItem("ESTSAUTHPERSISTENT", ".login.microsoftonline.com", "secretvalue",
			func(i *Item) { i.HTTPOnly = true }),
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// The exact keys from evilginx2's cookieTokensToJSON.
	for _, k := range []string{
		"path", "domain", "expirationDate", "value", "name",
		"httpOnly", "hostOnly", "secure", "session",
	} {
		if !strings.Contains(ex.JSON, `"`+k+`"`) {
			t.Errorf("the export has no %q field; the importer looks for it by name and "+
				"silently ignores what it does not recognise", k)
		}
	}
	var got []map[string]any
	json.Unmarshal([]byte(ex.JSON), &got)
	if got[0]["path"] != "/" {
		t.Errorf("an empty path became %q, want \"/\"", got[0]["path"])
	}
	if got[0]["httpOnly"] != true {
		t.Error("httpOnly did not travel")
	}
	if got[0]["session"] != false {
		t.Error("session should be false: a session cookie imported as a session cookie " +
			"dies with the browser")
	}
	// And the honesty block explains the one thing an operator will otherwise
	// get wrong: an httpOnly cookie cannot be set from a page.
	if !strings.Contains(strings.Join(ex.Honesty, " "), "CANNOT be set by page") {
		t.Error("the export does not say that httpOnly needs an extension")
	}
}

// NOTHING TO EXPORT IS AN ERROR WITH A COUNT, not an empty file. An empty
// export that looks successful is pasted into a browser and does nothing.
func TestAnEmptyExportIsRefusedWithACount(t *testing.T) {
	_, err := ExportCookies(nil, time.Now())
	if err == nil {
		t.Error("an empty export succeeded")
	}
	// Items that are not cookies, and cookies that cannot be set.
	_, err = ExportCookies([]Item{
		{Kind: KindPassword, Secret: "x", Source: Provenance{Collector: "c"}},
		cookieItem("", ".x.test", "v", nil), // no name
		cookieItem("n", "", "v", nil),       // no domain
	}, time.Now())
	if err == nil {
		t.Fatal("three unusable items produced a successful export")
	}
	if !strings.Contains(err.Error(), "3 item(s) were considered") {
		t.Errorf("the refusal does not say how many were looked at: %v", err)
	}
}

// ---------------------------------------------------------------- classify

func TestClassifyReturnsUnknownRatherThanGuessingPassword(t *testing.T) {
	cases := []struct {
		name, value string
		want        Kind
	}{
		// A JWT begins with base64 '{"' — it is a token, not a password.
		{"bearer", "eyJhbGciOiJIUzI1NiJ9.e30.sig", KindToken},
		{"x-ms-RefreshTokenCredential", "AAAA", KindToken},
		// A .kirbi's ASN.1 header base64s to doIF…
		{"", "doIFxjCCBcKgAwIBBaE", KindTicket},
		{"", "$krb5tgs$23$*svc*$HASH", KindTicket},
		{"ticket", "whatever", KindTicket},
		{"session cookie", "abc", KindCookie},
		{"", "-----BEGIN OPENSSH PRIVATE KEY-----", KindKey},
		{"id_rsa", "junk", KindKey},
		{"", "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0", KindHash},
		{"", "31d6cfe0d16ae931b73c59d7e0c089c0", KindHash},
		{"password", "Winter2026!", KindPassword},
		{"pwd", "x", KindPassword},
		// AND THE DEFAULT. Not password.
		{"", "some opaque blob", KindUnknown},
		{"note", "a sentence", KindUnknown},
	}
	for _, c := range cases {
		if got := Classify(c.name, c.value); got != c.want {
			t.Errorf("Classify(%q, %q) = %q, want %q", c.name, prefix(c.value, 20), got, c.want)
		}
	}
}

// THE HASH FORMAT DECIDES WHAT THE HASH IS GOOD FOR. An NT hash can be PASSED;
// a net-NTLMv2 response can only be CRACKED. Showing one as the other wastes
// an engagement on an attack that cannot work.
func TestAHashSaysWhetherItCanBePassedOrOnlyCracked(t *testing.T) {
	cases := map[string]string{
		"31d6cfe0d16ae931b73c59d7e0c089c0":                                  "passable",
		"aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0": "passable",
		"user::CORP:1122334455667788:ABCD:0101000000000000":                 "NOT passable",
		"$krb5tgs$23$*svc$CORP$http/svc*$abc$def":                           "crackable",
		"not a hash at all": "unrecognised",
	}
	for in, want := range cases {
		if got := hashFormat(in); !strings.Contains(got, want) {
			t.Errorf("hashFormat(%q) = %q, want it to contain %q",
				prefix(in, 24), got, want)
		}
	}
	// And the redaction carries it, because that is where an operator reads it.
	r := Redact(Item{
		Kind: KindHash, Secret: "user::CORP:1122334455667788:ABCD:0101000000000000",
		Source: Provenance{Collector: "logtap"},
	})
	if !strings.Contains(r.Hint, "NOT passable") {
		t.Errorf("the redacted hint does not say what the hash is good for: %q", r.Hint)
	}
}

// ---------------------------------------------------------------- redaction

// THE LIST VIEW MUST NOT CONTAIN THE SECRET. A console that shows secrets in a
// list cannot be screenshotted, shared in a standup, or left on a second
// monitor — and operators do all three.
func TestARedactedItemDoesNotContainThePassword(t *testing.T) {
	const pw = "Sup3rS3cret!Winter2026"
	r := Redact(Item{
		Kind: KindPassword, User: "tywin.lannister", Realm: "sevenkingdoms.local",
		Secret: pw, Source: Provenance{Collector: "loginclone", Peer: "12D3KooWabc"},
	})
	blob, _ := json.Marshal(r)
	if strings.Contains(string(blob), pw) {
		t.Fatalf("the redacted form contains the whole password: %s", blob)
	}
	// NOT EVEN A PREFIX. The first characters are the part a human remembers
	// and the part that makes a wordlist guess land.
	for n := 3; n <= 8 && n <= len(pw); n++ {
		if strings.Contains(string(blob), pw[:n]) {
			t.Errorf("the redacted form leaks the first %d characters (%q); for a "+
				"password that is the memorable part", n, pw[:n])
		}
	}
	// What it DOES say is enough to recognise a pattern across an estate.
	if !strings.Contains(r.Hint, "22 chars") {
		t.Errorf("the hint does not give the length: %q", r.Hint)
	}
	for _, class := range []string{"upper", "lower", "digits", "symbol"} {
		if !strings.Contains(r.Hint, class) {
			t.Errorf("the hint does not mention %s: %q", class, r.Hint)
		}
	}
	// The user and realm are NOT secrets and must stay: loot you cannot
	// attribute to an account is not actionable.
	if r.User != "tywin.lannister" || r.Realm != "sevenkingdoms.local" {
		t.Errorf("the principal was redacted away: %+v", r)
	}
	if r.Source.Collector != "loginclone" {
		t.Error("the provenance was dropped from the list view")
	}
}

// A COOKIE'S PREFIX IS A FORMAT MARKER, NOT A SECRET — and showing it is how an
// operator tells two sessions apart. The distinction from a password is
// deliberate.
func TestACookieHintShowsAPrefixAndAPasswordDoesNot(t *testing.T) {
	c := Redact(Item{
		Kind: KindCookie, User: "ESTSAUTH", Domain: ".login.microsoftonline.com",
		Secret: "0.ARoAv4j5cvGGr0GRqy180BHbR...", Source: Provenance{Collector: "x"},
	})
	if !strings.HasPrefix(c.Hint, "0.ARoAv4j5cvGG") && !strings.Contains(c.Hint, "0.ARoAv4j5") {
		t.Errorf("a cookie hint shows no prefix, so two sessions cannot be told "+
			"apart: %q", c.Hint)
	}
	p := Redact(Item{Kind: KindPassword, Secret: "0.ARoAv4j5cvGG", Source: Provenance{Collector: "x"}})
	if strings.Contains(p.Hint, "0.ARoA") {
		t.Errorf("a password hint shows a prefix: %q", p.Hint)
	}
}

// ---------------------------------------------------------------- provenance

// LOOT WITHOUT PROVENANCE IS REFUSED. It cannot go in a report, because nobody
// can say how it was obtained, and it cannot be handed over for revocation,
// because nobody can say which host leaked it.
func TestLootWithoutProvenanceIsRefused(t *testing.T) {
	err := Item{Kind: KindPassword, Secret: "x"}.Validate()
	if err == nil {
		t.Fatal("an item with no collector was accepted")
	}
	if !strings.Contains(err.Error(), "report") || !strings.Contains(err.Error(), "revocation") {
		t.Errorf("the refusal does not say why provenance matters: %v", err)
	}
	// With a collector it is fine, even without a peer: a credential from a
	// phishing page has no implant behind it.
	if err := (Item{
		Kind: KindPassword, Secret: "x", Source: Provenance{Collector: "loginclone"},
	}).Validate(); err != nil {
		t.Errorf("a phished credential with no peer was refused: %v", err)
	}
	// An empty value is not loot.
	if err := (Item{Kind: KindPassword, Source: Provenance{Collector: "c"}}).Validate(); err == nil {
		t.Error("a password with no value was accepted")
	}
	// A cookie with no domain cannot be injected anywhere.
	if err := (Item{
		Kind: KindCookie, Secret: "v", User: "n", Source: Provenance{Collector: "c"},
	}).Validate(); err == nil {
		t.Error("a cookie with no domain was accepted")
	}
}

// DEDUP KEEPS EVERY SOURCE. Two hosts leaking one password is a different
// finding from one host leaking it twice, and collapsing them would erase the
// difference — which is exactly the thing a client needs to know.
func TestDedupKeepsEverySourceBecauseTwoHostsIsNotOneHostTwice(t *testing.T) {
	a := Provenance{Collector: "dpapi", Peer: "12D3KooWAAAAAAAAAAA"}
	b := Provenance{Collector: "dpapi", Peer: "12D3KooWBBBBBBBBBBB"}
	items := []Item{
		{Kind: KindPassword, User: "svc", Secret: "P@ss", Source: a},
		{Kind: KindPassword, User: "svc", Secret: "P@ss", Source: b},
		{Kind: KindPassword, User: "svc", Secret: "P@ss", Source: a}, // a true duplicate
		{Kind: KindPassword, User: "other", Secret: "P@ss", Source: a},
	}
	got := Dedup(items)
	if len(got) != 2 {
		t.Fatalf("%d items after dedup, want 2 (one per principal)", len(got))
	}
	var svc Item
	for _, it := range got {
		if it.User == "svc" {
			svc = it
		}
	}
	if !strings.Contains(svc.Note, "seen 2 times") {
		t.Errorf("the merged item does not say it came from two places: %q", svc.Note)
	}
	if !strings.Contains(svc.Note, "12D3KooWAAAA") || !strings.Contains(svc.Note, "12D3KooWBBBB") {
		t.Errorf("the merged item does not name both peers: %q", svc.Note)
	}
	// The exact same source twice is one source, not two.
	if strings.Contains(svc.Note, "seen 3 times") {
		t.Errorf("an identical source was counted twice: %q", svc.Note)
	}
	// Order is preserved: the list does not reshuffle between refreshes.
	if got[0].User != "svc" {
		t.Errorf("dedup reordered the list: first is %q", got[0].User)
	}
}
