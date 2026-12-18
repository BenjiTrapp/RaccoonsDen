package static

// Structure guards for the window dock. These run WITHOUT a browser, so they
// are what CI actually executes (-race -short skips dock_browser_test.go).
//
// They cover the class of defect that has now shipped twice in this repo and
// that no content assertion catches: markup styled with class names that are
// defined nowhere, and JS calling functions that do not exist. Both produce no
// error — the element is simply unstyled, or the handler throws only once a
// human clicks it.

import (
	"regexp"
	"strings"
	"testing"
)

// pageCSS concatenates every <style> block of a page.
func pageCSS(t *testing.T, page string) string {
	t.Helper()
	var sb strings.Builder
	rest := page
	for {
		i := strings.Index(rest, "<style")
		if i < 0 {
			break
		}
		rest = rest[i:]
		j := strings.Index(rest, ">")
		k := strings.Index(rest, "</style>")
		if j < 0 || k < 0 {
			break
		}
		sb.WriteString(rest[j+1 : k])
		rest = rest[k+len("</style>"):]
	}
	if sb.Len() < 1000 {
		t.Fatalf("could not read the page CSS (%d bytes)", sb.Len())
	}
	return sb.String()
}

func TestDockMarkupIsTheLastRowOfTheAppColumn(t *testing.T) {
	page := string(GraphHTML)

	for _, want := range []string{`id="dock"`, `id="dock-strip"`} {
		if !strings.Contains(page, want) {
			t.Fatalf("the dock markup is missing %s", want)
		}
	}
	// It has to be INSIDE #app and AFTER #cmd-bar: #app is a flex column, so
	// that is what gives the dock its own row instead of floating over the
	// console.
	cmd := strings.Index(page, `<div id="cmd-bar">`)
	dock := strings.Index(page, `<div id="dock"`)
	if cmd < 0 || dock < 0 {
		t.Fatal("cannot locate #cmd-bar / #dock in the markup")
	}
	if dock < cmd {
		t.Error("#dock comes before #cmd-bar, so it would sit above the command line")
	}
	tail := page[dock:]
	closeApp := strings.Index(tail, "\n</div>")
	if closeApp < 0 {
		t.Fatal("cannot find the end of #app after #dock")
	}
	if strings.Contains(tail[:closeApp], `id="cmd-bar"`) {
		t.Error("#cmd-bar appears after #dock inside #app")
	}
	// Accessibility: the dock is a toolbar of buttons and its contents change
	// without a page load.
	region := page[dock : dock+400]
	for _, want := range []string{`role="toolbar"`, `aria-label=`, `aria-live=`} {
		if !strings.Contains(region, want) {
			t.Errorf("the dock does not announce itself to assistive tech (missing %s)", want)
		}
	}
}

// An empty dock must cost zero pixels. Without this the console permanently
// loses a row to a bar that is usually empty.
func TestEmptyDockCollapsesToNothing(t *testing.T) {
	css := pageCSS(t, string(GraphHTML))
	if !regexp.MustCompile(`#dock-strip:empty\s*\{[^}]*display:\s*none`).MatchString(css) {
		t.Error("there is no `#dock-strip:empty { display: none }` rule, so an empty dock " +
			"still takes a row from the console")
	}
}

// The same guard that was written after the Malleable panel shipped styled with
// six non-existent classes — now for the dock's own classes, and for the JS
// that adds them at runtime (which no markup scan would see).
func TestDockUsesOnlyClassesThatExist(t *testing.T) {
	page := string(GraphHTML)
	css := pageCSS(t, page)

	// Classes the dock's JS creates. Written out rather than scraped, because
	// these are produced in code and a scraper would miss exactly the ones
	// that matter.
	for _, cl := range []string{
		"dock-chip", "dock-dot", "dock-label", "landing",
		"win-min-btn", "win-minimised", "win-flying",
	} {
		if !strings.Contains(css, "."+cl) {
			t.Errorf("the dock applies class %q at runtime but it is defined nowhere in the "+
				"page CSS. An unstyled element renders with no error at all, which is how "+
				"the Malleable panel shipped as a full-bleed block", cl)
		}
	}
	for _, id := range []string{"#dock ", "#dock-strip", "#dock-strip:empty"} {
		if !strings.Contains(css, id) {
			t.Errorf("no CSS rule for %q", id)
		}
	}
}

// Every function the registry calls must exist in the page. A missing opener
// throws only when an operator clicks the chip — i.e. in front of them.
func TestDockRegistryOnlyCallsFunctionsThatExist(t *testing.T) {
	page := string(GraphHTML)

	reg := page[strings.Index(page, "const DOCK_WINDOWS = ["):]
	reg = reg[:strings.Index(reg, "\n];")]
	if len(reg) < 500 {
		t.Fatalf("could not read the registry (%d bytes)", len(reg))
	}

	// ids: each must exist as an element id in the page.
	ids := regexp.MustCompile(`id:\s*'([^']+)'`).FindAllStringSubmatch(reg, -1)
	if len(ids) < 20 {
		t.Fatalf("the registry lists only %d windows; the console has far more", len(ids))
	}
	for _, m := range ids {
		if !strings.Contains(page, `id="`+m[1]+`"`) {
			t.Errorf("the registry names window %q, which exists nowhere in the page", m[1])
		}
	}

	// openers: every called name must be defined, as `function x(` or assigned
	// (`window.x = function`, `const x = `).
	calls := regexp.MustCompile(`open:\s*function \(\) \{ ([A-Za-z0-9_]+)\(`).FindAllStringSubmatch(reg, -1)
	if len(calls) < 20 {
		t.Fatalf("found only %d openers in the registry", len(calls))
	}
	for _, m := range calls {
		fn := m[1]
		defined := strings.Contains(page, "function "+fn+"(") ||
			strings.Contains(page, "window."+fn+" = function") ||
			regexp.MustCompile(`(const|let|var)\s+`+regexp.QuoteMeta(fn)+`\s*=`).MatchString(page)
		if !defined {
			t.Errorf("the registry calls %s() to reopen a window, but that function is defined "+
				"nowhere. It would throw only when an operator clicks the chip", fn)
		}
	}

	// The sign-in overlay must NOT be registered: it gates access to the
	// console, so being able to park it would mean hiding the one thing that
	// has to be completed.
	if strings.Contains(reg, "signin-overlay") {
		t.Error("the sign-in overlay is in the dock registry; it gates access and must not be " +
			"minimisable")
	}
}

// Persistence must validate, the way loadPrefs() validates every field. A
// hand-edited or stale key is the normal case over a project's life, not an
// exotic one.
func TestDockPersistenceIsNamespacedAndValidated(t *testing.T) {
	page := string(GraphHTML)

	if !strings.Contains(page, `const DOCK_KEY = 'raccden-dock.v1'`) {
		t.Error("the dock's storage key is not the versioned, project-prefixed one " +
			"(`raccden-dock.v1`), so it cannot be migrated or told apart from other keys")
	}
	load := page[strings.Index(page, "function dockLoad("):]
	load = load[:strings.Index(load, "\n}")]
	for _, want := range []string{
		"Array.isArray",             // the shape
		"typeof id === 'string'",    // each element
		"dockEntry(id)",             // against the registry
		"dockOrder.indexOf(id) < 0", // no duplicates
		"catch",                     // corrupt JSON must not kill startup
	} {
		if !strings.Contains(load, want) {
			t.Errorf("dockLoad() does not validate what it read (missing %q)", want)
		}
	}
	save := page[strings.Index(page, "function dockSave("):]
	save = save[:strings.Index(save, "\n}")]
	if !strings.Contains(save, "catch") {
		t.Error("dockSave() does not guard localStorage; it throws in private-mode browsers " +
			"and would take the minimise action down with it")
	}
}

// The accent is a user setting; the dock must follow it rather than pin a
// colour. This is the repo's standing UI rule.
func TestDockFollowsTheSettingsAccent(t *testing.T) {
	css := pageCSS(t, string(GraphHTML))
	start := strings.Index(css, "#dock {")
	end := strings.Index(css, "#cmd-bar .prompt-label")
	if start < 0 || end < 0 || end < start {
		t.Fatal("cannot isolate the dock's CSS block")
	}
	block := css[start:end]

	if !strings.Contains(block, "var(--accent") {
		t.Error("the dock uses no accent variable, so changing the Settings accent would " +
			"leave it behind")
	}
	// A hardcoded green is the specific mistake this guards against.
	for _, bad := range []string{"#00ff88;", "#0f8;"} {
		if strings.Contains(strings.ToLower(strings.ReplaceAll(block, " ", "")), bad) {
			t.Errorf("the dock block pins the default accent %q outside a var() fallback", bad)
		}
	}
	if !strings.Contains(block, "prefers-reduced-motion") {
		t.Error("the minimise animation has no reduced-motion escape; the motion is the " +
			"decoration, the minimise is the function")
	}
}

// Honesty: the animation must not claim to be the genie effect, which CSS
// cannot express. The comment is the contract here, and it has been wrong in
// this repo before.
func TestDockAnimationSaysWhichMacOSEffectItIs(t *testing.T) {
	page := string(GraphHTML)
	i := strings.Index(page, ".win-flying")
	if i < 0 {
		t.Fatal("the flight animation is gone")
	}
	region := page[max0(i-1200) : i+200]
	low := strings.ToLower(region)
	if !strings.Contains(low, "genie") || !strings.Contains(low, "scale") {
		t.Error("the animation does not state WHICH of the two macOS minimise effects it is. " +
			"Scale is reproducible in CSS; the genie warp is not, and claiming it would be a " +
			"promise the code does not keep")
	}
}

func max0(i int) int {
	if i < 0 {
		return 0
	}
	return i
}
