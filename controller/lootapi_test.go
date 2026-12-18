package main

// THE TWO BUGS THIS FILE EXISTS FOR, both found by using the thing rather than
// reading it.
//
//  1. handleLootAdd reported "ok" while the store SILENTLY DROPPED the value.
//     pkg/store refuses to write cleartext unless SetPersistFull is on — which
//     is the right default, because a disk full of plaintext domain credentials
//     is a liability that outlives the engagement. But the handler told the
//     caller the opposite of what happened: five credentials were added, all
//     five reported ok, and all five landed with an empty value. The loot list
//     then showed nothing and a reveal would have shown nothing.
//
//  2. A cookie submitted through the add path was ALWAYS refused for "no
//     domain", because the read path derives a cookie's domain from the Host
//     field and the add path did not.
//
// Both are the same shape: a code path that was never exercised end to end
// telling the caller something that was not true.

import (
	"os"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/store"
)

// A COOKIE'S DOMAIN IS ITS HOST, on both paths.
func TestACookieSubmittedWithAHostGetsADomain(t *testing.T) {
	cases := map[string]string{
		".login.microsoftonline.com":         ".login.microsoftonline.com",
		"login.microsoftonline.com":          "login.microsoftonline.com",
		"https://portal.example.test/signin": "portal.example.test",
		"vpn.corp.test:8443":                 "vpn.corp.test",
	}
	for in, want := range cases {
		got := cookieDomainOf(store.Finding{Source: in})
		if got != want {
			t.Errorf("cookieDomainOf(Source=%q) = %q, want %q", in, got, want)
		}
	}
	// NOT DOMAIN-SHAPED MEANS NO DOMAIN, rather than the first non-empty field.
	// A cookie exported against the wrong domain is not sent where the session
	// needs it, and nothing says so.
	for _, in := range []string{"", "a note about the capture", "localhost", "/"} {
		if got := cookieDomainOf(store.Finding{Source: in}); got != "" {
			t.Errorf("cookieDomainOf(Source=%q) invented the domain %q", in, got)
		}
	}
	// It looks past an empty field to the next one rather than giving up.
	if got := cookieDomainOf(store.Finding{Source: "", Path: "app.test"}); got != "app.test" {
		t.Errorf("a domain in Path was not found: %q", got)
	}
}

// THE REFUSAL WHEN THE STORE WILL NOT KEEP THE VALUE has to say what would have
// happened, not just that something failed.
func TestTheRefusalExplainsThatTheValueWouldBeDropped(t *testing.T) {
	// The message is built in the handler; this pins its content, because the
	// whole point is that it is specific enough to act on.
	// ANCHORED INSIDE THE HANDLER. The read path checks the same gate to build
	// its own explanation, and it comes first in the file — the first version of
	// this test matched that one and reported five missing phrases that were
	// present forty lines further down.
	src := lootAPISource(t)
	h := strings.Index(src, "func handleLootAdd")
	if h < 0 {
		t.Fatal("handleLootAdd is gone")
	}
	i := strings.Index(src[h:], "if !s.PersistFull()")
	if i < 0 {
		t.Fatal("the add handler does not check whether the store will keep the value; " +
			"it would report success while the value was dropped")
	}
	end := h + i + 1400
	if end > len(src) {
		end = len(src)
	}
	body := src[h+i : end]
	for what, want := range map[string]string{
		"which gate":          "SetPersistFull",
		"what would happen":   "would be dropped",
		"what the list shows": "nothing behind it",
		"that it refused":     "Refused rather than reported as",
		"how to proceed":      "Open the gate",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the refusal does not say %s (no %q)", what, want)
		}
	}
	// And it reports stored:false, so a caller that only looks at a field
	// rather than the text is not misled either.
	if !strings.Contains(body, `"stored": false`) {
		t.Error("the refusal does not set stored:false for a caller that checks a field")
	}
}

// THE READ PATH EXPLAINS AN EMPTY LIST. Without this an operator sees findings
// in one view and nothing in this one, with no connection between the two.
func TestAnEmptyLootListPointsAtTheGate(t *testing.T) {
	src := lootAPISource(t)
	i := strings.Index(src, "skippedNoValue > 0")
	if i < 0 {
		t.Fatal("findings with no value are not counted")
	}
	body := src[i : i+900]
	if !strings.Contains(body, "SetPersistFull") {
		t.Error("an empty loot list does not mention the gate, so the operator cannot " +
			"connect it to the findings they can see elsewhere")
	}
	if !strings.Contains(body, "likeliest reason") {
		t.Error("the explanation does not say it is the likely cause rather than the " +
			"certain one — a collector can also record a finding that is genuinely " +
			"not a secret")
	}
}

// THE REQUEST IS VALIDATED BEFORE THE STORE IS CHECKED. Measured: a request
// with no collector against a console with no engagement reported "no active
// engagement", so the caller fixed that and only then learned about the
// collector. Two round trips for two things that were both knowable at once.
func TestTheRequestIsValidatedBeforeTheStore(t *testing.T) {
	src := lootAPISource(t)
	i := strings.Index(src, "func handleLootAdd")
	if i < 0 {
		t.Fatal("handleLootAdd is gone")
	}
	body := src[i:]
	collectorAt := strings.Index(body, `req.Collector == ""`)
	storeAt := strings.Index(body, "storeOr409(w)")
	if collectorAt < 0 || storeAt < 0 {
		t.Fatalf("checks missing: collector at %d, store at %d", collectorAt, storeAt)
	}
	if collectorAt > storeAt {
		t.Error("the store is checked before the request body, so a caller with two " +
			"problems learns about them one round trip at a time")
	}
}

// lootAPISource reads this handler's own source so the tests can assert on
// messages that are built inline.
//
// READING THE SOURCE IS A WEAKER TEST THAN CALLING THE HANDLER, and it is used
// here because the handler needs an open engagement store and a live mux. What
// it does catch is the thing that actually regressed: a message losing the
// specifics that make it actionable.
func lootAPISource(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("lootapi.go")
	if err != nil {
		t.Fatalf("cannot read lootapi.go: %v", err)
	}
	return string(b)
}
