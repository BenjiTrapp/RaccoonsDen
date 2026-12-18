package main

// The pretext library prefills an operator's words and names the tools that
// deliver them. Both travel: the words into a customer's report, the tool names
// into an operator's hands under time pressure. So the two things that could be
// fabricated are checked against the real catalogues — the same guard
// flowplaybooks_test.go puts on the Attack Flow library, for the same reason.

import (
	"os"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/pretext"
	"internal/sync-mesh/static"
)

// readPretextAPISource reads this feature's handler file. Source-reading guards
// are the house pattern for "the shape of this code is the contract" (see
// hook_test.go and raccroute_test.go) — the alternative is spinning a server to
// prove a handler does NOT do something.
func readPretextAPISource(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("pretextapi.go")
	if err != nil {
		t.Fatalf("read pretextapi.go: %v", err)
	}
	return string(b)
}

func TestPretextLibraryNeverInventsATool(t *testing.T) {
	toks := pretext.ToolTokens()
	if len(toks) == 0 {
		t.Fatal("no entry names a tool, so the library never connects a story to this toolkit")
	}
	registry := string(static.GraphHTML)
	for _, tok := range toks {
		_, help := cmdHelpRegistry[tok]
		registered := strings.Contains(registry, "name: '"+tok+"'")
		if !help && !registered && len(attackIDsFor(tok)) == 0 {
			t.Errorf("pretext tooling %q is not a tool this toolkit has. A named delivery tool "+
				"that does not exist is worse than naming none, because it is believed", tok)
		}
	}
}

// Every library technique must resolve in pkg/attack's catalogue — pkg/pretext
// asserts this too, but the card resolves names through THIS binary's
// attack.Lookup, so assert it on the path the console actually takes.
func TestPretextLibraryTechniquesResolveForTheCard(t *testing.T) {
	for _, id := range pretext.TechniqueIDs() {
		if !knownTechnique(id) {
			t.Errorf("pretext technique %q does not resolve here, so the card would render a "+
				"bare id it cannot explain", id)
		}
	}
}

// The library is the only part of the card that works without a STORE, and that
// is deliberate: an engagement can be active with nowhere to save to (no
// $MESH_PSK, or a nosqlite build), and in that case the whole library must
// still read. Gating /state on the store would turn the whole card into an error
// banner for a build that is otherwise fine.
func TestPretextStateServesTheLibraryWithoutAnEngagement(t *testing.T) {
	if len(pretext.Library()) == 0 {
		t.Fatal("empty library")
	}
	src := readPretextAPISource(t)
	if strings.Contains(src, "storeOr409") && !strings.Contains(src, "func handlePretextDesigns") {
		t.Fatal("unexpected source shape; this guard needs updating")
	}
	// handlePretextState must not gate on the store.
	state := src[strings.Index(src, "func handlePretextState"):]
	if i := strings.Index(state, "\nfunc "); i > 0 {
		state = state[:i]
	}
	if strings.Contains(state, "storeOr409") {
		t.Error("handlePretextState refuses without a store. An engagement with no $MESH_PSK, " +
			"or a nosqlite build, would then show an error banner instead of the library")
	}
	if !strings.Contains(state, "store_note") {
		t.Error("handlePretextState does not tell the card WHY nothing can be saved — a card " +
			"that silently drops drafts is the worst version of this feature")
	}
}

// Authoring only. A card that could also deliver would put the quiet part
// (writing a story) and the loud part (contacting a human) one click apart.
func TestPretextAPIHasNoDeliveryVerb(t *testing.T) {
	src := readPretextAPISource(t)
	for _, forbidden := range []string{"/api/pretext/send", "/api/pretext/deliver", "/api/pretext/call"} {
		if strings.Contains(src, forbidden) {
			t.Errorf("the pretext API registered %q. Delivery belongs to spearphish / teamsphish "+
				"/ clickfix / bitb / icalweapon, each with its own audit trail", forbidden)
		}
	}
	if !strings.Contains(src, "http.Client") && strings.Contains(src, "net/http\"") {
		return // expected: it imports net/http for handlers only, never as a client
	}
	if strings.Contains(src, "http.Get(") || strings.Contains(src, "http.Post(") {
		t.Error("the pretext API makes an outbound request. The library is baked in precisely " +
			"so that opening the card is not an attributable event")
	}
}
