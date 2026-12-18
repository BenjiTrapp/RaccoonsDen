package loot

// AUTOMATIC COLLECTION IS THE DANGEROUS KIND.
//
// A credential store that fills itself from command output is a store full of
// whatever a regular expression thought looked like a secret. The failure is
// not visible at the time: the list grows, the numbers look impressive, and the
// report contains findings nobody can reproduce.
//
// So these tests pin three things:
//
//  1. STRUCTURE IS BELIEVED AND PATTERNS ARE MARKED. An item a tool reported in
//     JSON and an item a regex found in prose must be distinguishable in the
//     report, because one is an assertion and the other is a guess.
//  2. THE FILTER IS NARROW AND SAYS WHAT IT DROPPED. "3 found" and "3 found out
//     of 40 looked at" are different answers, and only the second can be
//     questioned.
//  3. NOTHING IS FILED AGAINST A GUESSED DOMAIN. A cookie exported against the
//     wrong domain is not sent where the session needs it, and nothing says so.

import (
	"encoding/json"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/harvest"
)

// THE MIRROR STRUCT MUST STILL READ harvest's OUTPUT.
//
// harvestFinding is a copy of pkg/harvest.Finding's JSON shape, kept separate
// so the controller can read loot without compiling the harvest collectors.
// A copy drifts: harvest renames a field, this keeps reading the old name, and
// every harvested credential silently stops being filed — with no error
// anywhere, because absent JSON fields are not an error.
func TestTheHarvestMirrorStillReadsHarvestsOwnOutput(t *testing.T) {
	real := harvest.Finding{
		Collector: "dpapi",
		Type:      "credential_manager_blob",
		Path:      `C:\Users\tywin\AppData\Roaming\Microsoft\Credentials\ABCD`,
		Encrypted: true,
		Preview:   "tywin.lannister",
		Detail:    "RDP credential",
		Value:     "0100000001000000abcdef",
	}
	blob, err := json.Marshal(harvest.Result{Findings: []harvest.Finding{real}})
	if err != nil {
		t.Fatal(err)
	}

	var rep harvestReport
	if err := json.Unmarshal(blob, &rep); err != nil {
		t.Fatalf("the mirror cannot read harvest's own report: %v", err)
	}
	if len(rep.Findings) != 1 {
		t.Fatalf("the mirror read %d findings from a report with 1", len(rep.Findings))
	}
	got := rep.Findings[0]
	for name, pair := range map[string][2]string{
		"Collector": {got.Collector, real.Collector},
		"Type":      {got.Type, real.Type},
		"Path":      {got.Path, real.Path},
		"Preview":   {got.Preview, real.Preview},
		"Detail":    {got.Detail, real.Detail},
		"Value":     {got.Value, real.Value},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s did not survive the mirror: got %q, want %q — a renamed field "+
				"makes every harvested credential silently stop being filed, because an "+
				"absent JSON field is not an error", name, pair[0], pair[1])
		}
	}
	if !got.Encrypted {
		t.Error("Encrypted did not survive the mirror")
	}
}

// A TOOL'S JSON IS BELIEVED, and the pattern path does not then scrape the JSON
// itself for base64 that looks like a token.
func TestAToolsJSONReportIsBelievedAndNotAlsoScraped(t *testing.T) {
	blob, _ := json.Marshal(harvest.Result{Findings: []harvest.Finding{
		{Collector: "ssh", Type: "ssh_private_key", Path: "/home/u/.ssh/id_ed25519",
			Preview: "u@host", Value: "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA"},
		{Collector: "browser", Type: "chrome_login_data", Preview: "tywin@corp.test",
			Value: "Winter2026!"},
		// Located but not extracted: there is nothing to use, so it is not loot.
		{Collector: "dpapi", Type: "vault_store", Path: `C:\...\Vault`, Value: ""},
	}})

	rec := Recognise("harvest --json", string(blob),
		Provenance{Peer: "12D3KooWabc", Collector: "auto"})

	if len(rec.Items) != 2 {
		t.Fatalf("%d items from a report with 2 usable findings: %+v",
			len(rec.Items), rec.Items)
	}
	// The collector from the finding wins over the generic "auto".
	var sawSSH, sawBrowser bool
	for _, it := range rec.Items {
		switch it.Source.Collector {
		case "ssh":
			sawSSH = true
			if it.Kind != KindKey {
				t.Errorf("an OpenSSH private key was classified %q", it.Kind)
			}
			if it.Source.Path == "" {
				t.Error("the path from the finding was lost")
			}
		case "browser":
			sawBrowser = true
			if it.Kind != KindPassword {
				t.Errorf("a browser credential was classified %q", it.Kind)
			}
		}
		// NOT PATTERN-MATCHED. A tool reported it.
		if strings.Contains(it.Note, PatternNote) {
			t.Errorf("an item from a JSON report is marked as pattern-matched: %q", it.Note)
		}
		if it.Source.Peer != "12D3KooWabc" {
			t.Errorf("the peer was lost: %q", it.Source.Peer)
		}
	}
	if !sawSSH || !sawBrowser {
		t.Errorf("the per-finding collector was not used: %+v", rec.Items)
	}
	if !strings.Contains(strings.Join(rec.Honesty, " "), "believed as reported") {
		t.Errorf("the recognition does not say the tool decided: %v", rec.Honesty)
	}

	// A report with NO findings is still a structured answer, and the pattern
	// path must not then scrape the JSON text.
	empty, _ := json.Marshal(harvest.Result{})
	rec = Recognise("harvest --json", string(empty), Provenance{Collector: "auto"})
	if len(rec.Items) != 0 {
		t.Errorf("an empty report produced %d items", len(rec.Items))
	}
}

// EVERYTHING SCRAPED CARRIES THE NOTE. A report has to be able to tell an
// assertion from a guess.
func TestEveryPatternMatchedItemSaysSo(t *testing.T) {
	out := `
GET /oauth2/token HTTP/1.1
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.abc
HTTP/1.1 200 OK
Set-Cookie: ESTSAUTHPERSISTENT=0.ARoAv4j5; Domain=.login.microsoftonline.com; Path=/; Secure; HttpOnly
`
	rec := Recognise("intercept --follow", out,
		Provenance{Peer: "12D3KooWxyz", Collector: "auto"})
	if len(rec.Items) < 2 {
		t.Fatalf("%d items: %+v", len(rec.Items), rec.Items)
	}
	for _, it := range rec.Items {
		if !strings.Contains(it.Note, PatternNote) {
			t.Errorf("a scraped %s does not carry the pattern note: %q", it.Kind, it.Note)
		}
		// The note names the command, so a report can say which run guessed.
		if !strings.Contains(it.Note, "intercept") {
			t.Errorf("the note does not name the command: %q", it.Note)
		}
		if it.Source.Command == "" {
			t.Error("the command was not recorded on the item")
		}
	}
	if !strings.Contains(strings.Join(rec.Honesty, " "), "PATTERN-MATCHED") {
		t.Errorf("the recognition does not flag the pattern path: %v", rec.Honesty)
	}
}

// A Set-Cookie's ATTRIBUTES COME FROM ITS OWN HEADER LINE, not from anywhere in
// the output. Reading Secure from a different cookie's line produces a cookie
// that is exported wrong and silently not sent.
func TestACookiesAttributesComeFromItsOwnLine(t *testing.T) {
	out := strings.Join([]string{
		"Set-Cookie: ESTSAUTH=aaa; Domain=.login.microsoftonline.com; Path=/x; HttpOnly",
		"Set-Cookie: FedAuth=bbb; Domain=.sharepoint.test; Path=/; Secure",
	}, "\n")
	rec := Recognise("weblogs", out, Provenance{Collector: "auto"})
	byName := map[string]Item{}
	for _, it := range rec.Items {
		byName[it.User] = it
	}
	a, ok := byName["ESTSAUTH"]
	if !ok {
		t.Fatalf("ESTSAUTH was not taken: %+v", rec.Items)
	}
	if a.Domain != ".login.microsoftonline.com" || a.Path != "/x" {
		t.Errorf("ESTSAUTH got domain=%q path=%q from the wrong line", a.Domain, a.Path)
	}
	if !a.HTTPOnly {
		t.Error("ESTSAUTH lost its HttpOnly")
	}
	if a.Secure {
		t.Error("ESTSAUTH was marked Secure, which only the OTHER cookie's line said")
	}
	b := byName["FedAuth"]
	if !b.Secure || b.HTTPOnly {
		t.Errorf("FedAuth got secure=%v httpOnly=%v", b.Secure, b.HTTPOnly)
	}
}

// A COOKIE WITH NO DOMAIN IS COUNTED, NEVER GUESSED AT.
//
// A Set-Cookie without Domain applies to the host that sent it — which the
// output does not necessarily name. Filing it against the nearest hostname in
// the text would produce a cookie exported to the wrong place, and nothing
// would say so.
func TestACookieWithNoDomainIsCountedAndNotGuessed(t *testing.T) {
	rec := Recognise("intercept", "Set-Cookie: JSESSIONID=abc; Path=/; HttpOnly\n"+
		"Host: app.internal.test\n", Provenance{Collector: "auto"})
	for _, it := range rec.Items {
		if it.Kind == KindCookie {
			t.Errorf("a cookie with no Domain was filed against %q", it.Domain)
		}
	}
	if rec.Skipped == 0 {
		t.Error("the domainless cookie was dropped without being counted")
	}
	if !strings.Contains(strings.Join(rec.Honesty, " "), "NOT taken") {
		t.Errorf("the recognition does not say something was skipped: %v", rec.Honesty)
	}
	// A browser's own Cookie: header names no domain at all and must never be
	// filed — it is what the client sent, not what a server set.
	rec = Recognise("intercept", "Cookie: ESTSAUTH=aaa; other=bbb\n",
		Provenance{Collector: "auto"})
	if len(rec.Items) != 0 {
		t.Errorf("a request Cookie: header was filed: %+v", rec.Items)
	}
	if rec.Skipped < 2 {
		t.Errorf("the request cookies were not counted: skipped=%d", rec.Skipped)
	}
}

// THE COOKIE FILTER IS NARROW ON PURPOSE. A MITM session carries dozens of
// analytics and consent cookies, and filing them all turns the loot list into a
// browser's cookie jar — in which the one session cookie that matters is
// invisible.
func TestOnlySessionCookiesAreTakenAndTheRestAreCounted(t *testing.T) {
	out := strings.Join([]string{
		"Set-Cookie: _ga=GA1.2.123; Domain=.x.test; Path=/",
		"Set-Cookie: cookieconsent=yes; Domain=.x.test; Path=/",
		"Set-Cookie: JSESSIONID=real; Domain=.x.test; Path=/",
		"Set-Cookie: __Secure-Auth=real2; Domain=.x.test; Path=/",
	}, "\n")
	rec := Recognise("intercept", out, Provenance{Collector: "auto"})
	names := map[string]bool{}
	for _, it := range rec.Items {
		names[it.User] = true
	}
	if !names["JSESSIONID"] || !names["__Secure-Auth"] {
		t.Errorf("a session cookie was not taken: %+v", names)
	}
	if names["_ga"] || names["cookieconsent"] {
		t.Errorf("an analytics or consent cookie was filed: %+v", names)
	}
	if rec.Skipped != 2 {
		t.Errorf("skipped=%d, want 2 — the ones not taken have to be counted so a "+
			"session held together by an application's own cookie name is visibly "+
			"absent rather than silently discarded", rec.Skipped)
	}
}

// THE HASH SHAPES EVERY RELAY AND ROASTING TOOL PRINTS.
func TestTheHashShapesToolsActuallyPrintAreRecognised(t *testing.T) {
	out := strings.Join([]string{
		"[SMB] NTLMv2-SSP Hash     : jon.snow::NORTH:1122334455667788:" +
			"A1B2C3D4E5F607182930313233343536:0101000000000000AABBCCDD",
		"$krb5tgs$23$*sql_svc$NORTH.SEVENKINGDOMS.LOCAL$MSSQLSvc/x*$aabbcc$ddeeff001122334455",
		"Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::",
	}, "\n")
	rec := Recognise("relay", out, Provenance{Collector: "auto"})
	kinds := map[Kind]int{}
	for _, it := range rec.Items {
		kinds[it.Kind]++
	}
	if kinds[KindHash] < 3 {
		t.Fatalf("%d hashes recognised out of 3 shapes: %+v", kinds[KindHash], rec.Items)
	}
	// And each says what it is good for, which is the point of having the kind.
	for _, it := range rec.Items {
		r := Redact(it)
		if it.Kind == KindHash && strings.Contains(r.Hint, "unrecognised format") {
			t.Errorf("a recognised hash has an unrecognised format in its hint: %q", r.Hint)
		}
	}
	// The net-NTLMv2 one must carry its account and domain, because a hash
	// without them cannot be cracked against the right user.
	var sawPrincipal bool
	for _, it := range rec.Items {
		if it.User == "jon.snow" && it.Realm == "NORTH" {
			sawPrincipal = true
		}
	}
	if !sawPrincipal {
		t.Errorf("the net-NTLMv2 hash lost its account and domain: %+v", rec.Items)
	}
}

// A SHORT OR PLACEHOLDER VALUE IS NOT A CREDENTIAL. Documentation and help text
// are full of `Authorization: Bearer <token>`, and a store that files those is a
// store nobody trusts.
func TestPlaceholdersAndShortValuesAreNotFiled(t *testing.T) {
	for _, out := range []string{
		"Authorization: Bearer <token>",
		"Authorization: Bearer TOKEN",
		"usage: curl -H 'Authorization: Bearer abc'",
		"Authorization: Basic xxx",
	} {
		rec := Recognise("help", out, Provenance{Collector: "auto"})
		for _, it := range rec.Items {
			t.Errorf("%q produced the item %s/%q", out, it.Kind, it.Secret)
		}
	}
	// A real-length token IS filed.
	rec := Recognise("intercept",
		"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.sig-long-enough",
		Provenance{Collector: "auto"})
	if len(rec.Items) != 1 || rec.Items[0].Kind != KindToken {
		t.Errorf("a real bearer token was not filed: %+v", rec.Items)
	}
}

// PROVENANCE IS FREE HERE AND MUST BE USED. At the point a command result
// arrives, the peer and the command line are both known — so automatic
// collection satisfies the provenance rule without asking anybody.
func TestAutomaticCollectionAlwaysHasProvenance(t *testing.T) {
	rec := Recognise("intercept --follow",
		"Set-Cookie: JSESSIONID=x; Domain=.a.test; Path=/",
		Provenance{Peer: "12D3KooWpeer", Collector: "auto"})
	if len(rec.Items) == 0 {
		t.Fatal("nothing recognised")
	}
	for _, it := range rec.Items {
		if err := it.Validate(); err != nil {
			t.Errorf("an automatically collected item does not validate: %v", err)
		}
		if it.Source.Peer == "" || it.Source.Collector == "" || it.Source.Command == "" {
			t.Errorf("provenance is incomplete although it was free: %+v", it.Source)
		}
	}
	// With no collector named, it still has one rather than being refused.
	rec = Recognise("x", "Set-Cookie: JSESSIONID=x; Domain=.a.test", Provenance{})
	for _, it := range rec.Items {
		if it.Source.Collector == "" {
			t.Error("an item was produced with no collector at all")
		}
	}
}
