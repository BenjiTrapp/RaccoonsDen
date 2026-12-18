package static

// THE WELCOME BANNER IS ASCII ART, AND ASCII ART LOSES CHARACTERS SILENTLY.
//
// It is figlet's `slant` font rendering "Raccoon'sDen", HAND-ADJUSTED in one
// place: a faithful render puts a `|` in the apostrophe's smush
// (`/ __ \|// ___/`) and the shipped banner removes it along with one space,
// which reads better and is deliberate. That edit is why this cannot simply be
// regenerated and compared — but it is also how a second character went missing
// without anyone noticing: the last row's `D` read `/____/` instead of
// `/_____/`, so everything after it sat one column to the left and the bottom
// of the word did not line up with the row above it.
//
// A monospaced drawing is checkable, so it is checked. Not against a
// regenerated render — the hand edit would fail that — but against the two
// properties the drawing has to have.

import (
	"regexp"
	"strings"
	"testing"
)

func bannerLines(t *testing.T) []string {
	t.Helper()
	page := string(GraphHTML)
	i := strings.Index(page, "function showWelcome()")
	if i < 0 {
		t.Fatal("showWelcome is gone")
	}
	m := regexp.MustCompile("(?s)const banner =\n`(.*?)`;").FindStringSubmatch(page[i : i+1200])
	if m == nil {
		t.Fatal("the banner literal is not where it was")
	}
	// The page holds a JS template literal: the backslashes are escaped there
	// and the browser sees one of each.
	raw := strings.ReplaceAll(m[1], `\\`, `\`)
	raw = strings.ReplaceAll(raw, "\\`", "`")
	return strings.Split(raw, "\n")
}

func TestTheWelcomeBannerIsFiveRowsOfConsistentWidth(t *testing.T) {
	lines := bannerLines(t)
	if len(lines) != 5 {
		t.Fatalf("the banner has %d rows, want 5 (slant is five rows tall)", len(lines))
	}
	// slant slopes one column left per row, so the widest rows are the middle
	// ones and the last row must reach within a column or two of them. The bug
	// this pins made the last row THREE columns short.
	widest := 0
	for _, l := range lines {
		if len(l) > widest {
			widest = len(l)
		}
	}
	last := len(lines[4])
	if widest-last > 2 {
		t.Errorf("the last banner row is %d columns wide against the widest row's %d. "+
			"A slant rendering loses at most two to the slope, so this is a lost "+
			"character and the bottom of the word no longer lines up", last, widest)
	}
}

// The glyph the correction restored. Spelled out because the whole point is
// that a missing underscore in a row of underscores is invisible to a reader
// and obvious to a comparison.
func TestTheBannersFinalWordKeepsItsGlyphs(t *testing.T) {
	lines := bannerLines(t)
	bottom := lines[4]

	// "Den" in slant, bottom row: D `/_____/`, e `\___/`, n `/_/ /_/`, with the
	// `/`s of neighbouring glyphs smushed into one.
	if !strings.Contains(bottom, "____/_____/\\___/_/ /_/") {
		t.Errorf("the bottom row's `Den` is malformed:\n%s\n"+
			"want it to end `____/_____/\\___/_/ /_/` — D is /_____/ (five "+
			"underscores), and it shipped with four", bottom)
	}
	// And the hand edit stays: a faithful render puts a `|` in the apostrophe
	// smush, which was deliberately removed. A regenerated banner would bring
	// it back, and this says so rather than letting someone "fix" it.
	if strings.Contains(lines[2], "\\|//") {
		t.Error("the apostrophe's `|` smushing artefact is back in row 3; it was " +
			"removed on purpose, so this banner is not a raw figlet render")
	}
}
