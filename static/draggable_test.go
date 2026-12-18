package static

// Guard against a recurring Web-UI regression: a floating card (vc-card / embed-card
// / sticky card) ships WITHOUT drag wiring, so the operator cannot move it. It has
// bitten the Teams Phishing card (no handler at all) and the Log Explorer offline
// "Analyze…" modal (head id broke the `<card>-head` convention its wiring assumed).
//
// These checks are dependency-free (no node/jsdom): they assert the structural
// convention that every correctly-wired card in graph.gohtml already follows —
//   1. every card HEAD element (id="…-head") is referenced as a single-quoted JS
//      literal, i.e. something attaches a drag handler to it, and
//   2. every vc-card's header id follows the `<card-id>-head` naming convention,
//      which the drag code relies on.
// A new card that forgets either trips the test with an actionable message.

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

var (
	// Any element head: id="something-head".
	reCardHead = regexp.MustCompile(`id="([a-zA-Z0-9_-]+-head)"`)
	// A vc-card declaration: class="vc-card…" id="…".
	reVcCard = regexp.MustCompile(`class="vc-card[^"]*"\s+id="([a-zA-Z0-9_-]+)"`)
)

// TestFloatingCardHeadsAreWiredForDrag asserts every card head element in the UI is
// referenced by JS (single-quoted literal) — the signal that a mousedown/drag handler
// is attached to it. HTML declares ids with double quotes (id="x-head"); every drag
// wiring in this file uses single quotes (getElementById('x-head') or head:'x-head'),
// so a single-quoted occurrence means the head is actually wired, not just declared.
func TestFloatingCardHeadsAreWiredForDrag(t *testing.T) {
	src := string(GraphHTML)
	seen := map[string]bool{}
	for _, m := range reCardHead.FindAllStringSubmatch(src, -1) {
		head := m[1]
		if seen[head] {
			continue
		}
		seen[head] = true
		if !strings.Contains(src, "'"+head+"'") && !strings.Contains(src, "`"+head+"`") {
			t.Errorf("card head %q is declared in the HTML but never referenced as a JS "+
				"literal — it has no drag handler and the card cannot be moved. Wire it like "+
				"the other cards (a make*Draggable IIFE or wireLogxCardDrag that does "+
				"getElementById('%s').addEventListener('mousedown', …) + makeResizable). "+
				"Do NOT compute the head id as cardId+'-head' — pass it explicitly so this "+
				"guard can see it.", head, head)
		}
	}
	if len(seen) == 0 {
		t.Fatal("found no card head elements — the id=\"…-head\" convention or this test is broken")
	}
}

// TestVcCardHeadNamingConvention asserts every vc-card <div class="vc-card" id="X">
// has a header element id="X-head". The drag code keys off this exact convention; the
// Log Explorer "Analyze…" modal regressed precisely because its head was id=
// "logx-analyze-head" instead of "logx-analyze-card-head".
func TestVcCardHeadNamingConvention(t *testing.T) {
	src := string(GraphHTML)
	cards := reVcCard.FindAllStringSubmatch(src, -1)
	if len(cards) == 0 {
		t.Fatal("found no vc-card declarations — class/regex drifted")
	}
	for _, m := range cards {
		id := m[1]
		head := fmt.Sprintf(`id="%s-head"`, id)
		if !strings.Contains(src, head) {
			t.Errorf("vc-card %q has no header element %s — the drag wiring expects the "+
				"`<card-id>-head` convention. Rename the card's .vc-head to id=\"%s-head\".",
				id, head, id)
		}
	}
}
