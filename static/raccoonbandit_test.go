package static

// THE BANDIT MARK IS THE PROJECT LOGO, WEARING A BANDANA.
//
// Bandit is the only one of the builder's four tabs that is a thing of ours
// rather than a mode of the build: a prebuilt position-independent blob with a
// name. It gets a face, and the face has to be the project's own animal — a
// second, unrelated drawing beside the raccoon would read as a different
// product.
//
// So raccoon-bandit.svg is DERIVED from the logo instead of drawn fresh. The
// bandana is an added group that paints behind every logo path, which is what
// makes it read as tucked in rather than stuck on, and it means no logo path
// was edited: deleting the #halstuch group restores the logo exactly. These
// tests hold that property, the flatness the 26px mark needs, and the fact
// that the page points at the routed copy.
//
// Note on what is NOT asserted here. ad.svg must carry no vendor mark and no
// gradient because it is a static IOC in a binary that goes to targets. This
// asset is operator-side chrome: it never leaves the console, so the IOC
// argument does not apply. What does apply is legibility at 26px, and that is
// what the forbidden list below is about.

import (
	"strings"
	"testing"
)

func TestTheBanditMarkIsTheLogoWithABandanaAddedBehindIt(t *testing.T) {
	s := string(RaccoonBandit)
	if s == "" {
		t.Fatal("raccoon-bandit.svg is not embedded")
	}

	if !strings.Contains(s, "<svg ") {
		t.Fatal("raccoon-bandit.svg carries no <svg> element")
	}
	// The viewBox runs past the logo's 1650 so the point of the bandana has
	// room. If this ever matches the logo again the point has been cropped.
	if !strings.Contains(s, `viewBox="0 0 2117.066 2200"`) {
		t.Error(`the viewBox must be "0 0 2117.066 2200": the width matches the logo so the ` +
			`head renders at the same size, the extra height is the bandana's point`)
	}

	// The bandana must be the FIRST group, or the logo paints under it and the
	// cloth sits on top of the muzzle like a sticker.
	cloth := strings.Index(s, `id="halstuch"`)
	logo := strings.Index(s, `class="st0"`)
	if cloth < 0 {
		t.Fatal("there is no #halstuch group, so the bandana cannot be removed again")
	}
	if logo < 0 {
		t.Fatal("the logo's own paths are gone — this is supposed to be the logo plus a bandana")
	}
	if cloth > logo {
		t.Error("the bandana is painted after the logo paths; it has to come FIRST so the mask, " +
			"the muzzle and the cheek fur paint over it")
	}

	// The logo's four classes must all survive. A missing one means a path was
	// dropped rather than painted over.
	for _, class := range []string{"st0", "st1", "st2", "st3"} {
		if !strings.Contains(s, "."+class+"{") {
			t.Errorf("the logo's .%s style is gone", class)
		}
		if !strings.Contains(s, `class="`+class+`"`) {
			t.Errorf("no path uses .%s any more", class)
		}
	}

	// The bandana is the console's red, so it reads as cloth and not as a
	// status colour. Green is reserved for "healthy" everywhere else in the
	// console and must not be worn by an animal.
	if !strings.Contains(s, "#ff4466") {
		t.Error("the bandana is not the console's red #ff4466")
	}
	if strings.Contains(s, "#00ff88") {
		t.Error("the mark uses the console's status green, which means 'healthy' elsewhere")
	}

	// Legibility at 26px: nothing that blurs or needs a second request.
	forbidden := map[string]string{
		"<image":         "an embedded raster does not scale with the mark",
		"<filter":        "filters blur at 26px",
		"linearGradient": "gradients muddy a flat mark at 26px",
		"radialGradient": "gradients muddy a flat mark at 26px",
		"<script":        "a mark runs nothing",
		"href=":          "self-contained: the mark references nothing",
		"url(":           "self-contained: the mark references nothing",
		"data:":          "no raster smuggled in as a data URI",
	}
	for needle, why := range forbidden {
		if strings.Contains(s, needle) {
			t.Errorf("raccoon-bandit.svg contains %q: %s", needle, why)
		}
	}
}

func TestTheBuilderShowsTheBanditMarkOnTheBanditTab(t *testing.T) {
	page := string(EvasionHTML)

	if !strings.Contains(page, `src="/static/raccoon-bandit.svg"`) {
		t.Fatal("the builder never shows the mark")
	}
	if strings.Count(page, "/static/raccoon-bandit.svg") != 1 {
		t.Errorf("the mark appears %d times; one tab carries it",
			strings.Count(page, "/static/raccoon-bandit.svg"))
	}

	// It belongs to the Bandit button. Pulled out by locating the button and
	// reading to its close, so a mark that drifted onto another tab fails here.
	i := strings.Index(page, `<button data-tab="bandit"`)
	if i < 0 {
		t.Fatal("the Bandit tab button is gone")
	}
	btn := page[i:]
	btn = btn[:strings.Index(btn, "</button>")]
	if !strings.Contains(btn, "/static/raccoon-bandit.svg") {
		t.Error("the mark is not inside the Bandit button")
	}
	// The sub-line has to stay WITH the label, not get pushed under the mark:
	// the button is a two-column flex, so label and sub-line share one column.
	if !strings.Contains(btn, `<span>Bandit <span class="btab-sub">`) {
		t.Error("the label and its sub-line are not wrapped together, so the flex row would " +
			"put the sub-line beside the mark instead of under the label")
	}
	// Decoration, not content: a screen reader announcing "raccoon" before
	// "Bandit" adds nothing a sighted user gets.
	if !strings.Contains(btn, `alt=""`) || !strings.Contains(btn, `aria-hidden="true"`) {
		t.Error("the mark is not marked as decorative")
	}

	// And the chrome it needs. The flex rule is selected with :has(.btab-mark)
	// rather than per-tab: it named one tab when Bandit was the only marked
	// one, and the next tab to gain a mark would then have stacked its picture
	// above the sub-line instead of beside the label — silently, because a
	// missing display:flex produces no error.
	for _, want := range []string{
		".btab-bar .btab-mark",
		".btab-bar button:has(.btab-mark)",
		"display: inline-flex",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("missing style %q", want)
		}
	}
	if strings.Contains(page, `.btab-bar button[data-tab="bandit"] {`) {
		t.Error("the flex rule is pinned to the bandit tab again; a second marked tab " +
			"would lay out wrongly with no error")
	}

	// The rascal tab carries the plain project raccoon, and Bandit the same
	// animal in a bandana. The family resemblance is the point — so the two
	// must be DIFFERENT files, or the distinction is lost.
	rascal := page[strings.Index(page, `<button data-tab="rascal"`):]
	rascal = rascal[:strings.Index(rascal, "</button>")]
	if !strings.Contains(rascal, "/static/raccoon.svg") {
		t.Error("the rascal tab does not carry the plain project raccoon")
	}
	if strings.Contains(rascal, "raccoon-bandit") {
		t.Error("the rascal tab wears the bandana; that one marks Bandit")
	}
	// Dimmed on an inactive tab, full on hover and when active — a mark that
	// shouts from a tab you are not in competes with the one you are in.
	mark := page[strings.Index(page, ".btab-bar .btab-mark {"):]
	mark = mark[:strings.Index(mark, "}")]
	if !strings.Contains(mark, "opacity") {
		t.Error("the mark is not dimmed on an inactive tab")
	}
	if !strings.Contains(page, ".btab-bar button.active .btab-mark") {
		t.Error("the mark never comes to full opacity on the active tab")
	}
}
