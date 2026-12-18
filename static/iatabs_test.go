package static

// Every Initial Access tab must have a pane, and every pane a tab.
//
// WHY THIS IS A TEST AND NOT A CODE REVIEW. iaTab() used to toggle the panes
// from a hardcoded array of names that sat a few hundred lines away from the
// markup declaring them. Adding a tab meant editing three places — the button,
// the pane, and the array — and forgetting the third produced a button that
// highlights and a panel that never appears. Measured: the VHD and ClickOnce
// tabs were both built, both reachable, and both showed nothing.
//
// The array is gone (the panes are queried from the DOM), so the remaining
// failure mode is a button with no pane or a pane with no button — which is
// what this checks.

import (
	"regexp"
	"sort"
	"strings"
	"testing"
)

var iaTabBtnRe = regexp.MustCompile(`onclick="iaTab\('([a-z0-9-]+)'\)"`)
var iaPaneRe = regexp.MustCompile(`id="ia-pane-([a-z0-9-]+)"`)

func TestEveryInitialAccessTabHasAPaneAndViceVersa(t *testing.T) {
	page := string(GraphHTML)

	tabs := map[string]bool{}
	for _, m := range iaTabBtnRe.FindAllStringSubmatch(page, -1) {
		tabs[m[1]] = true
	}
	panes := map[string]bool{}
	for _, m := range iaPaneRe.FindAllStringSubmatch(page, -1) {
		panes[m[1]] = true
	}
	if len(tabs) < 8 {
		t.Fatalf("only %d iaTab() buttons found (%v) — the regexp is not matching the markup",
			len(tabs), keys(tabs))
	}

	for name := range tabs {
		if !panes[name] {
			t.Errorf("the tab %q has no #ia-pane-%s, so clicking it shows nothing", name, name)
		}
	}
	for name := range panes {
		if !tabs[name] {
			t.Errorf("the pane #ia-pane-%s has no button that selects it", name)
		}
	}
}

// And the toggle must not have grown a second hardcoded list.
func TestTheTabToggleIsDerivedFromTheDOM(t *testing.T) {
	page := string(GraphHTML)
	i := strings.Index(page, "function iaTab(")
	if i < 0 {
		t.Fatal("iaTab not found")
	}
	body := page[i : i+2500]
	if !strings.Contains(body, `querySelectorAll('[id^="ia-pane-"]')`) {
		t.Error("iaTab no longer derives the pane list from the DOM; a hardcoded array " +
			"drifts the moment a tab is added, which is how two finished tabs shipped invisible")
	}
	// A literal array of pane names inside iaTab is the shape that broke.
	if regexp.MustCompile(`\[\s*'excel'\s*,`).MatchString(body) {
		t.Error("a hardcoded pane-name array is back in iaTab")
	}
}

func keys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// A custom .lnk icon is a SECOND FILE, and the card has to say so.
//
// The feature reads as "set an icon" and is not: a shortcut's IconLocation is a
// PATH resolved on the victim's machine, so an image produces an .ico that must
// arrive on the target too. An operator who does not know that ships a .lnk
// that launches correctly and shows a generic icon.
func TestTheCustomIconRowSaysALnkCannotEmbedAnImage(t *testing.T) {
	page := string(GraphHTML)
	for _, id := range []string{"ia-ico-file", "ia-ico-name", "ia-ico-btn", "ia-ico-results"} {
		if !strings.Contains(page, `id="`+id+`"`) {
			t.Errorf("the custom-icon row is missing %s", id)
		}
	}
	if !strings.Contains(page, "/api/initaccess/ico") {
		t.Error("nothing calls the .ico endpoint")
	}
	// Only image types, so the converter is not handed a PE by accident.
	if !strings.Contains(page, `accept="image/png,image/jpeg,image/gif"`) {
		t.Error("the file input accepts anything, not just images")
	}

	fn := page[strings.Index(page, "async function iaMakeIco()"):]
	fn = fn[:strings.Index(fn, "\n}")]
	// It must fill the icon field with the RELATIVE path, because that is the
	// arrangement the feature exists for.
	if !strings.Contains(fn, "suggestedIconPath") || !strings.Contains(fn, "ia-lnk-icon") {
		t.Error("building an .ico does not point the shortcut at it")
	}
	// An .ico has one image per size, not an indexed resource table, so the
	// index must be reset — leaving a stale shell32 index would pick nothing.
	if !strings.Contains(fn, "ia-lnk-iconidx") {
		t.Error("the icon index is not reset, so a stale shell32 index would be kept")
	}

	low := strings.ToLower(page)
	for _, want := range []string{
		"a .lnk cannot embed an image",
		"second file",
		"untested on windows",
		// The failure mode an operator would otherwise hit in the engagement.
		"shows a generic icon",
		// And the honest trade: shell32 leaves no extra file at all.
		"leaves no extra file",
	} {
		if !strings.Contains(low, want) {
			t.Errorf("the custom-icon row does not state %q", want)
		}
	}
}
