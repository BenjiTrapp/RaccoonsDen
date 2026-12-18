package static

// Two layout faults that CSS reports in no way at all.
//
// Both were found by LOOKING at a screenshot, and both are the same class of
// problem: a rule that is correct in isolation and wrong in the context the
// element is actually used in. Neither produces a console warning, a failing
// test or anything to grep for — the page simply renders wrongly.
//
//  1. A SQUASHED FLEX ITEM PAINTS OUTSIDE ITS BOX. `.cf-note` sits in `.cf-ctl`,
//     a scrolling flex COLUMN, where a flex item shrinks below its content size
//     by default. With `overflow: visible` the text is not clipped — it is drawn
//     over whatever is below. Measured in the BITB card with the Microsoft brand
//     skin selected: the note needed 139 px, its box was 15, and 124 px of prose
//     was painted across the accent picker, the "Reset page" button and two
//     dropdowns. Eight notes in that one card were affected.
//
//  2. A TEXT-FIELD CLASS ON A COLOUR SWATCH IGNORES ITS WIDTH. `.vc-input` is
//     `flex:1 1 200px; min-width:150px`, and in a flex row the basis beats
//     `width` while `min-width` clamps the result regardless. The BITB accent
//     picker carried `style="width:42px"` and rendered as a 150 px bar.

import (
	"regexp"
	"strings"
	"testing"
)

// cssRule returns the declaration block of the rule whose selector is EXACTLY
// the one asked for, at the start of a line.
//
// Anchoring matters: a plain substring search for ".vc-input" finds
// "#rr-card .rr-insp .vc-input { width:100% }" first — a scoped override forty
// thousand characters earlier — and the guard then asserts against the wrong
// rule and silently skips. Comments are stripped before the search, because a
// rule's explanation routinely contains the property names being looked for and
// matching inside one would let documentation alone satisfy the test.
func cssRule(t *testing.T, selector string) string {
	t.Helper()
	page := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(string(GraphHTML), "")
	re := regexp.MustCompile(`(?m)^[ \t]*` + regexp.QuoteMeta(selector) + `[ \t]*\{([^}]*)\}`)
	m := re.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no CSS rule whose selector is exactly %q at the start of a line", selector)
	}
	return m[1]
}

// A note is TEXT. It must never be shrunk below its content, because the
// container it lives in scrolls and the note does not clip.
func TestNotesCannotBeShrunkBelowTheirContent(t *testing.T) {
	decl := cssRule(t, ".cf-note")

	// flex-shrink must be 0, written either way round.
	shrinkZero := strings.Contains(decl, "flex:0 0 auto") ||
		strings.Contains(decl, "flex: 0 0 auto") ||
		strings.Contains(decl, "flex-shrink:0") ||
		strings.Contains(decl, "flex-shrink: 0") ||
		strings.Contains(decl, "flex:none") ||
		strings.Contains(decl, "flex: none")
	if !shrinkZero {
		t.Errorf(".cf-note may be shrunk by its flex parent. In .cf-ctl — a scrolling "+
			"flex column — that squashes the box while overflow:visible keeps painting "+
			"the text, so a long note is drawn over the controls below it. Declaration:\n  %s",
			strings.TrimSpace(decl))
	}

	// And it must not have grown a clip instead, which would HIDE the honesty
	// notes rather than show them — the opposite failure and a worse one.
	for _, bad := range []string{"overflow:hidden", "overflow: hidden", "max-height"} {
		if strings.Contains(decl, bad) {
			t.Errorf(".cf-note declares %q — the overflow was fixed by hiding the text, "+
				"and these notes are where this project states what it does not do", bad)
		}
	}
}

// The blanket fix is the WRONG fix, and this records why so it is not tried.
func TestTheFlexFixIsNotAppliedToEveryChildOfTheControlColumn(t *testing.T) {
	page := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(string(GraphHTML), "")
	for _, bad := range []string{".cf-ctl > *", ".cf-ctl>*"} {
		if strings.Contains(page, bad) {
			t.Errorf("a blanket rule on %q exists. Some children carry flex:1 1 200px from "+
				"a ROW context, and in a column that basis is a 200 px HEIGHT — forbidding "+
				"them to shrink turns every text input into a 200 px block", bad)
		}
	}
}

// A colour input must keep the size it is given.
func TestColourInputsAreNotSizedLikeTextFields(t *testing.T) {
	page := string(GraphHTML)

	// The text-field class is what overrode the inline width.
	vc := cssRule(t, ".vc-input")
	if !strings.Contains(vc, "min-width:150px") {
		t.Skip(".vc-input no longer sets min-width:150px; this guard is about that clamp")
	}

	// So a colour swatch using that class needs its own override.
	decl := cssRule(t, "input[type=color].vc-input")
	for _, want := range []string{"min-width:0", "flex:0 0"} {
		if !strings.Contains(decl, want) {
			t.Errorf("input[type=color].vc-input has no %q, so .vc-input's "+
				"flex:1 1 200px and min-width:150px still decide the size and an inline "+
				"width is dead. Declaration:\n  %s", want, strings.TrimSpace(decl))
		}
	}

	// And the markup that depends on it is still there.
	if !strings.Contains(page, `type="color" id="ia-bb-pageaccent" class="vc-input"`) {
		t.Skip("the accent picker's markup changed; re-check which class sizes it")
	}
}

// THE SAME FAULT, FOUND A THIRD TIME — and this one had been on screen for as
// long as the Recon card existed.
//
// `.rx-results` is the container every Recon pane renders its results into, and
// it declared `flex:1 1 auto; min-height:0` with visible overflow inside
// `.rx-pane`, a scrolling flex COLUMN. Measured against a real crawl: the box
// was 0 px tall while its content was 1192 px. Nothing looked wrong, because
// the pane scrolls and the text is not clipped — the content is simply painted
// outside its own box. What it broke was everything that MEASURES the element:
// scroll-into-view had nothing to scroll to, and a screenshot clipped to it
// came back empty, which is how it was finally noticed.
//
// The three cards that want a scrolling results box (#intel-card, #pretext-card,
// .cve-card) say so in their own scoped rules, with flex:1 1 auto AND
// overflow-y:auto. The base rule must not pretend to do that without the
// overflow, which is the combination that paints outside the box.
func TestResultContainersCannotBeShrunkBelowTheirContent(t *testing.T) {
	decl := cssRule(t, ".rx-results")

	shrinkZero := strings.Contains(decl, "flex:0 0 auto") ||
		strings.Contains(decl, "flex: 0 0 auto") ||
		strings.Contains(decl, "flex-shrink:0") ||
		strings.Contains(decl, "flex-shrink: 0") ||
		strings.Contains(decl, "flex:none") ||
		strings.Contains(decl, "flex: none")
	scrollsItself := strings.Contains(decl, "overflow-y:auto") ||
		strings.Contains(decl, "overflow-y: auto") ||
		strings.Contains(decl, "overflow:auto") ||
		strings.Contains(decl, "overflow: auto")

	if !shrinkZero && !scrollsItself {
		t.Errorf(".rx-results is %q — a growable flex item in a scrolling column with no "+
			"overflow of its own. Measured at 0px tall around 1192px of crawl results: the "+
			"content is painted outside the box, so anything measuring the element gets "+
			"nothing. Use flex:0 0 auto (the pane scrolls), or add overflow-y:auto if the "+
			"box itself should scroll.", strings.TrimSpace(decl))
	}
}
