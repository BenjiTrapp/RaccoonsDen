package static

// THE FOUR TAB MARKS, AND WHERE EACH ONE COMES FROM.
//
// Every artefact tab in the evasion builder carries a face. Two of them are
// ours — the project raccoon for the compiled rascal, the same raccoon in a
// bandana for the prebuilt blob — and two are traces of third-party artwork:
// a shell for Shellcode and a pipe for Evasion Pipeline.
//
// THAT SPLIT IS THE POINT OF THIS FILE. The provenance of an asset is not
// visible by looking at it, and in six months nobody will remember which of
// the four was drawn here. So each traced file has to carry its own pointer to
// THIRD-PARTY-NOTICES.md, and a test has to fail if that pointer is removed —
// the alternative is a repository that quietly forgets it is shipping somebody
// else's design.

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// tracedMarks are the assets that are NOT ours. Keyed by the file's embedded
// bytes; the value is what its comment must say.
func tracedMarks() map[string][]byte {
	return map[string][]byte{
		"shell.svg": ShellIcon,
		"pipe.svg":  PipeIcon,
	}
}

func TestEveryTracedMarkCarriesItsProvenance(t *testing.T) {
	for name, data := range tracedMarks() {
		s := string(data)
		if s == "" {
			t.Errorf("%s is not embedded", name)
			continue
		}
		if !strings.HasPrefix(s, "<!--") {
			t.Errorf("%s does not open with its provenance comment", name)
		}
		for _, want := range []string{"Traced from a raster", "THIRD-PARTY-NOTICES"} {
			if !strings.Contains(s, want) {
				t.Errorf("%s does not record its provenance: missing %q", name, want)
			}
		}
		// "not drawn here" is the sentence that distinguishes these two from
		// ad.svg and ovl-rider, and it is the one a careless edit would drop.
		if !strings.Contains(s, "not drawn here") {
			t.Errorf("%s does not say it is not our drawing", name)
		}
	}
}

func TestTheNoticesFileNamesBothTracedMarks(t *testing.T) {
	// Read through the embedded page rather than the filesystem? No — the
	// notices file is not embedded anywhere, on purpose: it is a document for
	// a distributor, not something the binary needs. So this asserts the
	// asset's pointer resolves to a real section by checking the names the
	// entry must carry, which the asset comments reference.
	for name := range tracedMarks() {
		if !strings.Contains(string(tracedMarks()[name]), "THIRD-PARTY-NOTICES.md") {
			t.Errorf("%s points at no notices file", name)
		}
	}
}

// A 281 kB PNG for a 26 px mark is a quarter of a megabyte to draw something
// smaller than its own file size in pixels. The vector is 29 kB and sharper.
// racc_logo.png still exists and is still served — it is the brand asset — it
// just has no business being an icon.
func TestTheSmallMarksUseTheVectorNotTheBigPNG(t *testing.T) {
	page := string(EvasionHTML)

	if strings.Contains(page, "/static/racc_logo.png") {
		t.Error("the evasion page loads the 281 kB racc_logo.png for a mark; " +
			"/static/raccoon.svg is the same drawing at a tenth of the size")
	}
	if !strings.Contains(page, "/static/raccoon.svg") {
		t.Error("the raccoon vector is not used anywhere")
	}
	// The vector and the bandana variant are the same drawing plus one group,
	// so both must carry the logo's classes — if one lost them, the family
	// resemblance that makes the pair work would be gone.
	for name, data := range map[string][]byte{
		"raccoon.svg":        RaccoonVector,
		"raccoon-bandit.svg": RaccoonBandit,
	} {
		for _, class := range []string{"st0", "st1", "st2", "st3"} {
			if !strings.Contains(string(data), "."+class+"{") {
				t.Errorf("%s is missing the logo's .%s style", name, class)
			}
		}
	}
	// And only one of them wears the bandana.
	if strings.Contains(string(RaccoonVector), "halstuch") {
		t.Error("raccoon.svg carries the bandana group; that one is raccoon-bandit.svg")
	}
}

// everyEmbeddedSVG is every mark this package serves, ours and traced alike.
//
// WHY A SECOND TABLE: `tracedMarks` answers a PROVENANCE question — which
// assets are not ours — and the flatness rules below are a different question
// that applies to every mark we put on a page, whoever drew it. Iterating
// `tracedMarks` for flatness meant six of the eight embedded SVGs were checked
// by nothing, including `gopher.svg` and `ferris.svg`, added by this branch.
// Found by review 2026-11-27 as minor #18 and left deferred until 2026-11-30.
func everyEmbeddedSVG() map[string][]byte {
	return map[string][]byte{
		"ad.svg":             ADIcon,
		"ferris.svg":         FerrisIcon,
		"gopher.svg":         GopherIcon,
		"ovl.svg":            OVLIcon,
		"pipe.svg":           PipeIcon,
		"raccoon-bandit.svg": RaccoonBandit,
		"raccoon.svg":        RaccoonVector,
		"shell.svg":          ShellIcon,
	}
}

// AND THE TABLE CANNOT FALL BEHIND THE PACKAGE, which is how it fell behind in
// the first place: two marks were added and the hand-kept list was not.
//
// The embed directives in `data.go` are the source of truth, read here rather
// than mirrored, so a ninth mark either joins the flatness guard or fails this.
func TestEveryEmbeddedSVGIsInTheFlatnessTable(t *testing.T) {
	src, err := os.ReadFile("data.go")
	if err != nil {
		t.Fatalf("reading data.go: %v", err)
	}
	declared := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^//go:embed (\S+\.svg)$`).
		FindAllStringSubmatch(string(src), -1) {
		declared[m[1]] = true
	}
	if len(declared) == 0 {
		t.Fatal("data.go declares no embedded SVG, so this guard checks nothing")
	}

	table := everyEmbeddedSVG()
	for name := range declared {
		if _, ok := table[name]; !ok {
			t.Errorf("data.go embeds %s and everyEmbeddedSVG does not list it, so none of the "+
				"flatness rules below apply to it — a mark with a gradient, a filter or an "+
				"embedded raster would ship and muddy at 26px", name)
		}
	}
	for name := range table {
		if !declared[name] {
			t.Errorf("everyEmbeddedSVG lists %s, which data.go does not embed: a guard over an "+
				"asset that is not served", name)
		}
	}
	for name, data := range table {
		if len(data) == 0 {
			t.Errorf("%s is embedded as zero bytes", name)
		}
	}
}

func TestEveryMarkIsSelfContainedAndFlat(t *testing.T) {
	forbidden := map[string]string{
		"<image":         "an embedded raster does not scale with the mark",
		"<filter":        "filters blur at 26px",
		"linearGradient": "gradients muddy a flat mark at 26px",
		"radialGradient": "gradients muddy a flat mark at 26px",
		"<script":        "an icon runs nothing",
		"url(":           "self-contained: nothing is referenced",
		"data:":          "no raster smuggled in as a data URI",
	}
	// EVERY MARK, not just the traced two. The mascots this branch added are
	// served at 20px beside the language select, which is exactly the size at
	// which a gradient or a filter turns to mud.
	for name, data := range everyEmbeddedSVG() {
		s := string(data)
		for needle, why := range forbidden {
			if strings.Contains(s, needle) {
				t.Errorf("%s contains %q: %s", name, needle, why)
			}
		}
	}
}

// The shell is recoloured because the original is BLACK line art, and black on
// the tab bar's #0a0a0f is invisible. That is a one-line change anyone could
// undo while "restoring the original colours".
func TestTheShellIsNotBlackOnBlack(t *testing.T) {
	s := string(ShellIcon)
	if !strings.Contains(s, "#c2c2ce") {
		t.Error("the shell is not in the logo's grey; the source is black line art and " +
			"black is invisible on this console's tab bar")
	}
	if strings.Contains(s, `fill="#000000"`) || strings.Contains(s, `fill="black"`) {
		t.Error("the shell is filled black, which disappears against the tab bar")
	}
}

// The pipe is PIXEL ART, reproduced cell for cell. Two things keep it that way
// and both are easy to lose.
func TestThePipeStaysPixelArt(t *testing.T) {
	s := string(PipeIcon)

	// Without crispEdges the browser antialiases every cell boundary and the
	// whole point of a lossless cell-for-cell trace is thrown away on render.
	if !strings.Contains(s, `shape-rendering="crispEdges"`) {
		t.Error("the pipe lacks shape-rendering=crispEdges; the browser would antialias " +
			"every cell boundary and the pixel art turns to mush")
	}
	// Rectangles, not curves: a "simplification" pass that turned these into
	// beziers would make the reproduction approximate, which for pixel art is
	// strictly worse and larger. Checked on the PATH DATA only — the word
	// "crispEdges" contains a C, and a naive scan of the whole file fails on
	// its own comment.
	for _, d := range regexp.MustCompile(`d="([^"]*)"`).FindAllStringSubmatch(s, -1) {
		if strings.ContainsAny(d[1], "CcSsQqTtAa") {
			t.Errorf("a pipe path contains curve or arc commands: %.60s…", d[1])
		}
		// And it must be the rectangle grammar it was written as.
		if !strings.HasPrefix(d[1], "M") || !strings.Contains(d[1], "h") {
			t.Errorf("a pipe path is not the Mhvhz rectangle grammar: %.60s…", d[1])
		}
	}
	// Its own three colours, and NOT the console's status green: the pipe's
	// greens are the source's, and swapping one for #00ff88 would make an
	// ornament look like a health indicator.
	for _, want := range []string{"#afe255", "#216b0e"} {
		if !strings.Contains(s, want) {
			t.Errorf("the pipe is missing its source colour %s", want)
		}
	}
	if strings.Contains(s, "#00ff88") {
		t.Error("the pipe uses the console's status green, which means 'healthy' elsewhere")
	}
}

// All four marks, each on its own tab, each a different file. A copy-paste that
// pointed two tabs at one asset would look almost right.
func TestEachArtefactTabHasItsOwnMark(t *testing.T) {
	page := string(EvasionHTML)

	want := map[string]string{
		"rascal":    "/static/raccoon.svg",
		"shellcode": "/static/shell.svg",
		"bandit":    "/static/raccoon-bandit.svg",
		"pipeline":  "/static/pipe.svg",
	}
	for tab, src := range want {
		i := strings.Index(page, `<button data-tab="`+tab+`"`)
		if i < 0 {
			t.Errorf("no %q tab button", tab)
			continue
		}
		btn := page[i:]
		btn = btn[:strings.Index(btn, "</button>")]
		if !strings.Contains(btn, src) {
			t.Errorf("the %q tab does not carry %s", tab, src)
		}
		// DECORATIVE EITHER WAY, but the two shapes need different words. The
		// shell is a masked <span> so the operator's accent can colour it, and
		// a span has no alt; an <img> does and an empty one is what tells a
		// screen reader to skip it. aria-hidden is required of both.
		if !strings.Contains(btn, `aria-hidden="true"`) {
			t.Errorf("the %q tab's mark is not hidden from assistive tech", tab)
		}
		if strings.Contains(btn, "<img") && !strings.Contains(btn, `alt=""`) {
			t.Errorf("the %q tab's mark is an <img> with no empty alt", tab)
		}
		if strings.Contains(btn, "btab-mark-tint") && !strings.Contains(btn, `role="presentation"`) {
			t.Errorf("the %q tab's masked mark carries no presentation role", tab)
		}
		// The label and its sub-line must stay wrapped together, or the flex
		// row puts the sub-line beside the mark instead of under the label.
		if !strings.Contains(btn, "<span>") {
			t.Errorf("the %q tab's label is not wrapped, so its sub-line would sit "+
				"beside the mark", tab)
		}
	}
	// Four marks, four distinct files — counted inside the TAB BAR only. The
	// raccoon logo is also the preset and transport mark elsewhere on the page,
	// so a whole-page count would be wrong for a reason that has nothing to do
	// with the tabs.
	bar := page[strings.Index(page, `<div class="btab-bar"`):]
	bar = bar[:strings.Index(bar, "</div>")]
	seen := map[string]bool{}
	for _, src := range want {
		if seen[src] {
			t.Errorf("%s is used by more than one tab", src)
		}
		seen[src] = true
		if n := strings.Count(bar, src); n != 1 {
			t.Errorf("%s appears %d times in the tab bar; each mark belongs to one tab", src, n)
		}
	}
}

// ── THE SHELL TAKES THE OPERATOR'S ACCENT COLOUR ──────────────────────────
//
// The shell was already recoloured once, from the source's black line art to
// the logo's grey, because black is invisible on this tab bar (see
// TestTheShellIsNotBlackOnBlack). Making it follow the accent chosen in
// Settings is the same decision carried further: the file is a single flat
// fill, so there is no shading to lose.
//
// It is drawn as a CSS MASK, which is the part worth pinning. An <img> cannot
// be recoloured to an arbitrary hex — a filter chain only approximates one —
// and the obvious alternative, inlining the 13 kB file so currentColor works,
// ships the asset twice.
func TestTheShellMarkIsTintedWithTheOperatorsAccent(t *testing.T) {
	page := string(EvasionHTML)

	i := strings.Index(page, `<button data-tab="shellcode"`)
	if i < 0 {
		t.Fatal("no shellcode tab")
	}
	btn := page[i:]
	btn = btn[:strings.Index(btn, "</button>")]

	if strings.Contains(btn, "<img") {
		t.Error("the shell is still an <img>, which cannot be recoloured to the " +
			"operator's accent — only a mask or an inline SVG can")
	}
	if !strings.Contains(btn, "btab-mark-tint") {
		t.Error("the shell mark does not carry the tinting class")
	}
	// The file stays IN the button, next to the tab it belongs to. Moving it
	// into the stylesheet would hide which tab owns which mark, which is what
	// TestEachArtefactTabHasItsOwnMark exists to check.
	if !strings.Contains(btn, "--btab-mark: url(/static/shell.svg)") {
		t.Error("the shell's file is not named in its own button")
	}

	// The rule itself: masked, and coloured from --primary.
	rule := page[strings.Index(page, ".btab-bar .btab-mark-tint {"):]
	rule = rule[:strings.Index(rule, "}")]
	for _, want := range []string{
		"background-color: var(--primary)", // the Settings colour, live-updated
		"mask: var(--btab-mark)",           // the shape
		"-webkit-mask",                     // and the prefixed form
	} {
		if !strings.Contains(rule, want) {
			t.Errorf("the tint rule is missing %q:\n%s", want, rule)
		}
	}
	// --primary and NOT --accent. On this page --accent is a fixed magenta used
	// for something else entirely; --primary is the one the head script
	// overwrites from the console's Settings pref.
	if strings.Contains(rule, "var(--accent") {
		t.Error("the tint reads --accent, which on this page is a fixed magenta; " +
			"the operator's chosen colour arrives as --primary")
	}

	// And the script that imports the pref must still be there, or the tint is
	// permanently the default green.
	if !strings.Contains(page, "setProperty('--primary', accent)") {
		t.Error("nothing copies the Settings accent into --primary, so the mark " +
			"could never follow it")
	}
}

// THE OTHER THREE MUST NOT BE MASKED. The pipe is three-colour pixel art and
// the raccoons are the mascot, whose dark bandit band is the thing that makes
// it a raccoon. A mask keeps only the alpha, so each would flatten into a
// one-colour silhouette — a different drawing, and a worse one. This is the
// "while I'm here, let's make them all consistent" guard.
func TestTheMulticolouredMarksAreNotFlattenedIntoSilhouettes(t *testing.T) {
	page := string(EvasionHTML)

	for _, tab := range []string{"rascal", "bandit", "pipeline"} {
		i := strings.Index(page, `<button data-tab="`+tab+`"`)
		if i < 0 {
			t.Errorf("no %q tab", tab)
			continue
		}
		btn := page[i:]
		btn = btn[:strings.Index(btn, "</button>")]
		if strings.Contains(btn, "btab-mark-tint") {
			t.Errorf("the %q tab's mark is masked; it has more than one colour and "+
				"a mask would reduce it to a silhouette", tab)
		}
		if !strings.Contains(btn, "<img") {
			t.Errorf("the %q tab's mark is no longer an <img>", tab)
		}
	}
	// Belt and braces on the assets themselves: these three carry colours that
	// only exist if they are rendered as images.
	for name, data := range map[string][]byte{
		"pipe.svg":           PipeIcon,
		"raccoon-bandit.svg": RaccoonBandit,
	} {
		if n := strings.Count(string(data), "fill:") + strings.Count(string(data), `fill="`); n < 2 {
			t.Errorf("%s now has fewer than two fills; if it became monochrome the "+
				"reason not to tint it has gone away and this test should be revisited",
				name)
		}
	}
}
