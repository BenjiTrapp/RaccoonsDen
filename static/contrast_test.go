package static

// Text that nobody can read is not a style preference, it is a defect — so this
// computes the WCAG contrast ratio from the actual CSS variables instead of
// leaving "is that grey too dark?" to an argument.
//
// MEASURED, which is why this test exists at all. The hint prose carrying the
// honesty notes — the rest-gaps, the "this is not confidentiality", the field
// explanations — was `--text-dim`, and against the panel backgrounds that was:
//
//	evasion  --text-dim: #555   2.29 – 2.65   (AA needs 4.5)
//	graph    --text-dim: #444   1.75 – 2.03
//	graph    --text-muted: #666 2.97 – 3.44
//
// So the most important text on the page was the least readable. The palette is
// now one pair of values across every page, both clearing AA on the darkest
// background in use.
//
// The thresholds here are WCAG 2.1 AA: 4.5:1 for body text, 3:1 for large.
// Everything checked is body text.

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

// contrastPages is every template that carries a palette. It is templateSources()
// itself, not a second list of the same files: the two were restated separately
// and nothing held them level, so a template added to one was measured by its
// lints and skipped by the other's.
func contrastPages() map[string][]byte {
	return templateSources()
}

func srgbToLinear(c float64) float64 {
	c /= 255
	if c <= 0.03928 {
		return c / 12.92
	}
	return math.Pow((c+0.055)/1.055, 2.4)
}

func luminance(hex string) (float64, error) {
	h := strings.TrimPrefix(strings.TrimSpace(hex), "#")
	if len(h) == 3 {
		h = string([]byte{h[0], h[0], h[1], h[1], h[2], h[2]})
	}
	if len(h) != 6 {
		return 0, fmt.Errorf("%q is not a 3- or 6-digit hex colour", hex)
	}
	var v [3]float64
	for i := 0; i < 3; i++ {
		n, err := strconv.ParseInt(h[i*2:i*2+2], 16, 32)
		if err != nil {
			return 0, err
		}
		v[i] = srgbToLinear(float64(n))
	}
	return 0.2126*v[0] + 0.7152*v[1] + 0.0722*v[2], nil
}

func contrast(fg, bg string) (float64, error) {
	lf, err := luminance(fg)
	if err != nil {
		return 0, err
	}
	lb, err := luminance(bg)
	if err != nil {
		return 0, err
	}
	hi, lo := math.Max(lf, lb), math.Min(lf, lb)
	return (hi + 0.05) / (lo + 0.05), nil
}

var cssVarRe = regexp.MustCompile(`--([a-z-]+):\s*(#[0-9a-fA-F]{3,6})\s*;`)

// paletteOf pulls every --name: #hex pair out of a page.
func paletteOf(page []byte) map[string]string {
	out := map[string]string{}
	for _, m := range cssVarRe.FindAllStringSubmatch(string(page), -1) {
		// First definition wins: a theme override later in the file is not the
		// default an operator sees.
		if _, seen := out[m[1]]; !seen {
			out[m[1]] = m[2]
		}
	}
	return out
}

// Every text colour must clear AA against every background it can sit on.
//
// The backgrounds are taken from the page's own palette rather than guessed,
// so a new panel shade is automatically part of the check.
func TestEveryTextColourClearsAAOnEveryBackground(t *testing.T) {
	const aa = 4.5
	for name, page := range contrastPages() {
		pal := paletteOf(page)
		if len(pal) < 4 {
			t.Errorf("%s: only %d CSS colour variables found — the regexp is not matching",
				name, len(pal))
			continue
		}
		var texts, bgs []string
		for k := range pal {
			switch {
			// TWO FAMILIES, because graph.gohtml carries both: --text-* and
			// --fg-*. Checking only the first was how `--fg-dim: #888` survived
			// a palette pass whose whole point was consistency — its own comment
			// said it mirrored --text-muted while holding a different value.
			case k == "text" || strings.HasPrefix(k, "text-"),
				k == "fg" || strings.HasPrefix(k, "fg-"):
				texts = append(texts, k)
			case k == "bg" || strings.HasPrefix(k, "bg-"):
				bgs = append(bgs, k)
			}
		}
		if len(texts) == 0 || len(bgs) == 0 {
			t.Errorf("%s: found %d text and %d background variables", name, len(texts), len(bgs))
			continue
		}
		for _, fg := range texts {
			for _, bg := range bgs {
				// An input background is only ever behind --text; skip the
				// combinations that cannot occur would be guessing, so check all
				// and let the palette be honest about itself.
				r, err := contrast(pal[fg], pal[bg])
				if err != nil {
					t.Errorf("%s: %v", name, err)
					continue
				}
				if r < aa {
					t.Errorf("%s: --%s (%s) on --%s (%s) is %.2f:1 — WCAG AA needs %.1f for body "+
						"text. The honesty notes are rendered in these colours, so this is the text "+
						"an operator most needs to read.",
						name, fg, pal[fg], bg, pal[bg], r, aa)
				}
			}
		}
	}
}

// The three tiers must stay DISTINGUISHABLE, or raising the contrast flattens
// the hierarchy and everything shouts equally.
func TestTheThreeTextTiersStayDistinct(t *testing.T) {
	for name, page := range contrastPages() {
		pal := paletteOf(page)
		dim, hasDim := pal["text-dim"]
		muted, hasMuted := pal["text-muted"]
		main, hasMain := pal["text"]
		if !hasMain {
			t.Errorf("%s has no --text", name)
			continue
		}
		if !hasDim && !hasMuted {
			continue // a page with one tier is allowed
		}
		lm, _ := luminance(main)
		if hasMuted {
			lu, _ := luminance(muted)
			if lu >= lm {
				t.Errorf("%s: --text-muted (%s) is not quieter than --text (%s)", name, muted, main)
			}
		}
		if hasDim && hasMuted {
			ld, _ := luminance(dim)
			lu, _ := luminance(muted)
			if ld >= lu {
				t.Errorf("%s: --text-dim (%s) is not quieter than --text-muted (%s) — the tiers "+
					"collapsed", name, dim, muted)
			}
			// And the step has to be visible: two greys 2% apart are one grey.
			if lu-ld < 0.01 {
				t.Errorf("%s: --text-dim and --text-muted differ by %.4f luminance, which is not a "+
					"visible step", name, lu-ld)
			}
		}
	}
}

// No page may reintroduce a hardcoded grey that fails AA. The variables exist
// so the palette is one decision; a literal #555 in a rule is that decision
// made again, badly, somewhere nobody looks.
func TestNoHardcodedGreyTextSneaksBackIn(t *testing.T) {
	measured := 0
	for name, page := range contrastPages() {
		s := scanHardcodedGreys(page)
		if s.refusal != "" {
			t.Errorf("%s: %s", name, s.refusal)
			continue
		}
		measured += s.measured
		t.Logf("%s: %d neutral text literal(s) measured against %s, %d skipped as text on a bright fill",
			name, s.measured, s.panel, s.skipped)
		if len(s.findings) > 0 {
			t.Errorf("%s: %d hardcoded text colour(s) below AA — use var(--text-dim) or "+
				"var(--text-muted):\n  %s", name, len(s.findings), strings.Join(s.findings, "\n  "))
		}
	}
	// Every colour this guard looks at can be skipped — as an accent, or as dark
	// text on a bright fill — so "no findings" and "nothing measured" are
	// different results and must not read the same.
	if measured == 0 {
		t.Error("not one neutral text literal was measured on any page: this guard reported clean " +
			"having compared nothing")
	}
}

// greyPanelCeilingHex is the lightest --bg-* tone the skip branch in
// scanHardcodedGreys can be trusted on. It is anchored to --border-light
// (#3a3a50, luminance 0.045), the lightest tone in the palette that is still
// chrome rather than text: a background lighter than the hairline it is drawn
// against is not a dark-UI panel, and on such a page every neutral grey would
// fall into the "darker than the panel, so it is text on a bright fill" branch
// and be skipped. For scale, the lightest --bg-* any template declares today is
// #1a1a2e at 0.012 (graph's --bg-row-alt, topology's --bg-wash).
const greyPanelCeilingHex = "#3a3a50"

// greyScan is one page's result: the panel it was measured against, how many
// neutral text literals were compared and how many were skipped, the findings,
// and — instead of any of those — a refusal when the page is not one this guard
// can reason about.
type greyScan struct {
	panel    string
	panelLum float64
	measured int
	skipped  int
	findings []string
	refusal  string
}

// scanHardcodedGreys measures a page's literal `color:` greys against the
// page's own lightest panel tone.
//
// SCOPED TO NEUTRAL GREYS, and the scope is the honest part of this check.
// A `color:` rule alone does not say what is behind it, so two families are
// out of reach:
//
//   - NEAR-BLACK values (#000, #05140c, #1a1000) are dark text on a BRIGHT
//     fill — a badge, a filled button. Measuring them against a dark panel
//     would report the opposite of the truth.
//   - ACCENTS (#e74c3c for an error, #3b6fb0 for a link) carry meaning, and
//     several sit on their own tinted background. Raising them to clear AA
//     against a panel they never touch would change what they signal.
//
// What IS checkable is the neutral grey family: a colour with no hue is
// quiet text on the dark UI, full stop. Those are the ones that were
// unreadable, and those are the ones this guards.
//
// The threshold and the worst-case background are the page's own lightest panel
// tone, read from its palette. A literal here went stale the moment a page's
// surfaces changed, and a stale threshold skips exactly the colours that moved.
// But the same reading is what can blind it: the skip branch reads "darker than
// the panel" as "text on a bright fill", so a page that declares one LIGHT
// --bg-* token — a light theme, a print surface, a one-off --bg-light — would
// have every neutral grey skipped and report clean. That is a refusal, not a
// result.
func scanHardcodedGreys(src []byte) greyScan {
	hexRe := regexp.MustCompile(`color:\s*(#[0-9a-fA-F]{3,6})\b`)
	var s greyScan
	s.panel, s.panelLum = lightestPanel(paletteOf(src))
	if s.panel == "" {
		s.refusal = "no --bg / --bg-* colour found, so there is no panel to measure against"
		return s
	}
	ceiling, err := luminance(greyPanelCeilingHex)
	if err != nil {
		s.refusal = fmt.Sprintf("the dark-UI ceiling %s is not a colour: %v", greyPanelCeilingHex, err)
		return s
	}
	if s.panelLum > ceiling {
		s.refusal = fmt.Sprintf("its lightest --bg-* is %s (luminance %.4f), above the dark-UI ceiling "+
			"%s (%.4f). This guard skips every colour darker than that panel as text on a bright fill, "+
			"so on this page it would skip every neutral grey and report clean having measured nothing. "+
			"Either the page is no longer the dark UI this guard was written for, or a light surface "+
			"token needs a threshold of its own", s.panel, s.panelLum, greyPanelCeilingHex, ceiling)
		return s
	}
	for _, line := range strings.Split(string(src), "\n") {
		m := hexRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		hex := m[1]
		if !nearNeutral(hex) {
			continue // an accent: its background is not knowable from here
		}
		lum, err := luminance(hex)
		if err != nil {
			continue
		}
		if lum <= s.panelLum {
			s.skipped++ // darker than the page's lightest panel: it is text on a bright fill
			continue
		}
		s.measured++
		if r, _ := contrast(hex, s.panel); r >= 4.5 {
			continue
		}
		s.findings = append(s.findings, strings.TrimSpace(line))
	}
	return s
}

// A guard that cannot fail is worse than no guard, and this one has two ways to
// look at nothing: a page with no panel, and a page whose lightest panel is
// light enough to swallow every grey. So the scan is a function, and this calls
// it with pages built to trip each branch.
func TestTheHardcodedGreyGuardRefusesAPageItCannotMeasure(t *testing.T) {
	page := func(bgs, rules string) []byte {
		return []byte("<style>:root{--text:#e0e0e0;" + bgs + "}" + rules + "</style>")
	}
	const darkPanels = "--bg-dark:#0a0a0f;--bg-panel:#13131c;"

	t.Run("a grey below AA on a dark page is found", func(t *testing.T) {
		s := scanHardcodedGreys(page(darkPanels, ".x{color:#555555}"))
		if s.refusal != "" {
			t.Fatalf("refused a page it can measure: %s", s.refusal)
		}
		if s.measured != 1 || len(s.findings) != 1 {
			t.Fatalf("measured %d, found %v; want one measured and one finding", s.measured, s.findings)
		}
	})

	t.Run("a grey above AA on a dark page is measured and clean", func(t *testing.T) {
		s := scanHardcodedGreys(page(darkPanels, ".x{color:#a0a0b8}"))
		if s.refusal != "" || len(s.findings) != 0 || s.measured != 1 {
			t.Fatalf("refusal %q, findings %v, measured %d; want a clean measurement",
				s.refusal, s.findings, s.measured)
		}
	})

	t.Run("one light --bg token is a refusal, not a clean page", func(t *testing.T) {
		// The same failing grey, with a light surface added to the palette. Every
		// neutral grey is now darker than the lightest panel, which is how this
		// guard would have gone blind without being noticed.
		s := scanHardcodedGreys(page(darkPanels+"--bg-light:#f5f5f5;", ".x{color:#555555}"))
		if s.refusal == "" {
			t.Fatalf("a page whose lightest panel is #f5f5f5 was accepted: measured %d, found %v",
				s.measured, s.findings)
		}
		if !strings.Contains(s.refusal, "#f5f5f5") || !strings.Contains(s.refusal, greyPanelCeilingHex) {
			t.Errorf("the refusal names neither the panel nor the ceiling: %s", s.refusal)
		}
		if len(s.findings) != 0 || s.measured != 0 {
			t.Errorf("a refusal must carry no result: measured %d, found %v", s.measured, s.findings)
		}
	})

	t.Run("a page with no background token is a refusal", func(t *testing.T) {
		s := scanHardcodedGreys(page("", ".x{color:#555555}"))
		if s.refusal == "" {
			t.Fatalf("a page with no --bg-* was accepted: measured %d, found %v", s.measured, s.findings)
		}
	})

	t.Run("dark text on a bright fill is skipped, not measured", func(t *testing.T) {
		s := scanHardcodedGreys(page(darkPanels, ".badge{color:#050505}"))
		if s.refusal != "" || len(s.findings) != 0 {
			t.Fatalf("refusal %q, findings %v; near-black text is out of this guard's reach",
				s.refusal, s.findings)
		}
		if s.skipped != 1 || s.measured != 0 {
			t.Errorf("skipped %d, measured %d; want the near-black counted as skipped", s.skipped, s.measured)
		}
	})
}

// lightestPanel returns the brightest of a palette's background colours and its
// luminance: the surface a quiet text colour is hardest to read against.
func lightestPanel(pal map[string]string) (string, float64) {
	best, bestLum := "", -1.0
	for k, v := range pal {
		if k != "bg" && !strings.HasPrefix(k, "bg-") {
			continue
		}
		l, err := luminance(v)
		if err != nil {
			continue
		}
		if l > bestLum || (l == bestLum && v < best) {
			best, bestLum = v, l
		}
	}
	return best, bestLum
}

// nearNeutral reports whether a colour has essentially no hue, which is what
// makes it a text grey rather than an accent.
func nearNeutral(hex string) bool {
	h := strings.TrimPrefix(hex, "#")
	if len(h) == 3 {
		h = string([]byte{h[0], h[0], h[1], h[1], h[2], h[2]})
	}
	if len(h) != 6 {
		return false
	}
	var ch [3]int64
	for i := 0; i < 3; i++ {
		n, err := strconv.ParseInt(h[i*2:i*2+2], 16, 32)
		if err != nil {
			return false
		}
		ch[i] = n
	}
	hi, lo := ch[0], ch[0]
	for _, v := range ch[1:] {
		if v > hi {
			hi = v
		}
		if v < lo {
			lo = v
		}
	}
	// 24/255 of spread still reads as grey; our own --text-dim (#8a8aa0) has 22.
	return hi-lo <= 24
}

// The two foreground families must agree where they claim to.
//
// graph.gohtml defines --fg-dim with the comment "dim label text (Evasion
// --text-muted)" — a documented mirror. It held #888 while --text-muted had
// moved to #a0a0b8, so the same tier rendered in two different greys depending
// on which card you were looking at. A comment is not a constraint; this is.
func TestTheForegroundFamiliesDoNotDrift(t *testing.T) {
	for name, page := range contrastPages() {
		pal := paletteOf(page)
		fgDim, hasFg := pal["fg-dim"]
		muted, hasMuted := pal["text-muted"]
		if !hasFg || !hasMuted {
			continue
		}
		if fgDim != muted {
			t.Errorf("%s: --fg-dim is %s but --text-muted is %s. --fg-dim documents itself as a "+
				"mirror of --text-muted, so the same tier renders in two greys depending on the card.",
				name, fgDim, muted)
		}
	}
	// And --fg must match --text for the same reason.
	for name, page := range contrastPages() {
		pal := paletteOf(page)
		if fg, ok := pal["fg"]; ok {
			if main, ok2 := pal["text"]; ok2 && fg != main {
				t.Errorf("%s: --fg (%s) and --text (%s) disagree", name, fg, main)
			}
		}
	}
}

// A GENERATED colour is readable or not depending on who you are looking at,
// which is the nastiest kind of contrast defect: it is invisible during review
// because the reviewer's own avatar happens to land on a readable hue.
//
// The chat roster derives each operator's hue from their seed and then draws a
// fixed dark glyph on it. `hsl(h, 62%, 55%)` keeps LIGHTNESS constant, but
// perceived luminance does not follow lightness — a blue at 55% is far darker
// than a yellow at 55%. Measured across all 360 hues:
//
//	avatar L=55%  worst 2.86 (hue 240), below AA on 80 of 360 hues
//	avatar L=66%  worst 4.92, and the dark glyph beats white on all 360
//	name   L=66%  worst 3.99 on --bg-medium, below AA on 27 of 360
//	name   L=70%  worst 4.85
//
// This re-derives those numbers from the template rather than trusting the
// comment next to them.
func TestGeneratedOperatorColoursAreReadableAtEveryHue(t *testing.T) {
	page := string(GraphHTML)
	hslRe := regexp.MustCompile(`function (opAvatarBg|opNameColor)\(seed\) \{ return 'hsl\(' \+ ` +
		`opHue\(seed\) \+ ', (\d+)%, (\d+)%\)'; \}`)
	found := map[string][2]float64{}
	for _, m := range hslRe.FindAllStringSubmatch(page, -1) {
		s, _ := strconv.ParseFloat(m[2], 64)
		l, _ := strconv.ParseFloat(m[3], 64)
		found[m[1]] = [2]float64{s / 100, l / 100}
	}
	if len(found) != 2 {
		t.Fatalf("expected opAvatarBg and opNameColor, found %d — the generator changed shape and "+
			"this test is no longer measuring it", len(found))
	}

	// The avatar glyph is a fixed dark colour from the .avatar rule.
	glyphRe := regexp.MustCompile(`\.avatar \{[^}]*color:(#[0-9a-fA-F]{3,6})`)
	gm := glyphRe.FindStringSubmatch(page)
	if gm == nil {
		t.Fatal(".avatar has no literal text colour; the pairing below cannot be checked")
	}
	glyph := gm[1]

	const aa = 4.5
	// Avatar: dark glyph ON the generated fill.
	sl := found["opAvatarBg"]
	worst, worstHue := math.Inf(1), -1
	for h := 0; h < 360; h++ {
		bg := hslHex(float64(h), sl[0], sl[1])
		r, err := contrast(glyph, bg)
		if err != nil {
			t.Fatalf("hsl conversion produced %q: %v", bg, err)
		}
		if r < worst {
			worst, worstHue = r, h
		}
	}
	if worst < aa {
		t.Errorf("avatar: glyph %s on hsl(h, %.0f%%, %.0f%%) is %.2f:1 at hue %d — below AA. The hue "+
			"comes from the operator seed, so this card is unreadable for SOME operators and fine "+
			"for others. Raise the lightness.",
			glyph, sl[0]*100, sl[1]*100, worst, worstHue)
	}

	// Name: generated colour ON the panel backgrounds.
	pal := paletteOf(GraphHTML)
	nl := found["opNameColor"]
	for _, bgVar := range []string{"bg-panel", "bg-medium", "bg-row-alt"} {
		bg, ok := pal[bgVar]
		if !ok {
			continue
		}
		worst, worstHue = math.Inf(1), -1
		for h := 0; h < 360; h++ {
			r, err := contrast(hslHex(float64(h), nl[0], nl[1]), bg)
			if err != nil {
				t.Fatal(err)
			}
			if r < worst {
				worst, worstHue = r, h
			}
		}
		if worst < aa {
			t.Errorf("name colour: hsl(h, %.0f%%, %.0f%%) on --%s (%s) is %.2f:1 at hue %d — below AA "+
				"for some operators", nl[0]*100, nl[1]*100, bgVar, bg, worst, worstHue)
		}
	}
}

// hslHex converts an HSL triple to #rrggbb, matching what a browser renders for
// the `hsl()` strings the roster builds.
func hslHex(h, s, l float64) string {
	c := (1 - math.Abs(2*l-1)) * s
	hp := math.Mod(h/60, 6)
	x := c * (1 - math.Abs(math.Mod(hp, 2)-1))
	var r, g, b float64
	switch int(hp) {
	case 0:
		r, g, b = c, x, 0
	case 1:
		r, g, b = x, c, 0
	case 2:
		r, g, b = 0, c, x
	case 3:
		r, g, b = 0, x, c
	case 4:
		r, g, b = x, 0, c
	default:
		r, g, b = c, 0, x
	}
	m := l - c/2
	return fmt.Sprintf("#%02x%02x%02x",
		int(math.Round((r+m)*255)), int(math.Round((g+m)*255)), int(math.Round((b+m)*255)))
}

// A button with no class is not styled by this page at all — it gets the
// browser's own widget: #efefef fill, a 2px outset black border, Arial 13.3px.
// MEASURED in the live console, where three build buttons looked like OS
// controls dropped into a dark terminal UI. Their black-on-light text is
// perfectly readable, which is exactly why a contrast check alone did not
// catch them; the defect is that they belong to a different design.
//
// A first version of this test guessed at ancestry from a flat regexp and
// reported 15 where the browser saw 3, because most buttons are styled through
// `.btab-bar button` and `.steps button` rather than a class of their own. So
// this one PARSES the document and walks the real ancestor chain, which makes
// its answer the same answer the browser gives.
func TestEveryButtonIsStyledByThePage(t *testing.T) {
	// Selector prefixes that style a descendant button: the `X` in `X button`.
	descRe := regexp.MustCompile(`([.#][a-zA-Z0-9_-]+)(?:[^{,]*?)?\s+button\b[^{,]*\{`)
	// A bare `button { ... }` rule would style every button on the page.
	bareRe := regexp.MustCompile(`(?m)^\s*button\s*\{`)

	for name, page := range contrastPages() {
		src := string(page)
		if bareRe.MatchString(src) {
			continue // every button is styled by element selector
		}
		styled := map[string]bool{}
		for _, m := range descRe.FindAllStringSubmatch(src, -1) {
			styled[m[1]] = true
		}
		doc, err := html.Parse(strings.NewReader(src))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var naked []string
		var walk func(*html.Node, []*html.Node)
		walk = func(n *html.Node, anc []*html.Node) {
			if n.Type == html.ElementNode && n.Data == "button" {
				if !buttonIsStyled(n, anc, styled) {
					naked = append(naked, buttonLabel(n))
				}
			}
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				walk(c, append(anc, n))
			}
		}
		walk(doc, nil)
		if len(naked) > 0 {
			t.Errorf("%s: %d <button> that no rule in this page can reach — those render as the "+
				"browser's own #efefef widget with a 2px outset border inside a dark UI:\n  %s",
				name, len(naked), strings.Join(naked, "\n  "))
		}
	}
}

func attrOf(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	return ""
}

// buttonIsStyled reports whether any rule on the page can reach this button:
// its own class or inline style, or a `X button` rule whose X matches an
// ancestor's id or class.
func buttonIsStyled(n *html.Node, anc []*html.Node, styled map[string]bool) bool {
	if attrOf(n, "class") != "" || attrOf(n, "style") != "" {
		return true
	}
	for _, a := range anc {
		if id := attrOf(a, "id"); id != "" && styled["#"+id] {
			return true
		}
		for _, c := range strings.Fields(attrOf(a, "class")) {
			if styled["."+c] {
				return true
			}
		}
	}
	return false
}

func buttonLabel(n *html.Node) string {
	parts := []string{}
	if id := attrOf(n, "id"); id != "" {
		parts = append(parts, "#"+id)
	}
	var text strings.Builder
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if c.Type == html.TextNode {
			text.WriteString(c.Data)
		}
	}
	if s := strings.Join(strings.Fields(text.String()), " "); s != "" {
		if len(s) > 40 {
			s = s[:40]
		}
		parts = append(parts, strconv.Quote(s))
	}
	if len(parts) == 0 {
		return "(no id, no text)"
	}
	return strings.Join(parts, " ")
}
