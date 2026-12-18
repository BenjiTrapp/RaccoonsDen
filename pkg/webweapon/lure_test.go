package webweapon

import (
	"strings"
	"testing"
)

// ── presets ──────────────────────────────────────────────────────────────────

// Every preset the designer offers must produce a DISTINCT, usable page. A typo in a
// preset key silently falling back to doc-portal would give the operator a gallery of
// seven entries that are secretly all the same page.
func TestEveryPresetIsDistinctAndUsable(t *testing.T) {
	loc := LocaleFor("en")
	seen := map[string]string{}
	for _, pr := range LurePresets() {
		p := LurePresetPage(pr.Key, loc)
		if p.Preset != pr.Key {
			t.Errorf("preset %q rendered as %q — the key is not wired", pr.Key, p.Preset)
		}
		if len(p.Blocks) == 0 {
			t.Errorf("preset %q has no blocks", pr.Key)
		}
		html, err := RenderLure(p, false)
		if err != nil {
			t.Fatalf("preset %q: %v", pr.Key, err)
		}
		// Without a way to open the window, a lure page is a dead end.
		if !strings.Contains(html, `data-bitb-open="1"`) {
			t.Errorf("preset %q has no open-button", pr.Key)
		}
		if !strings.Contains(html, `id="bitb-trigger"`) {
			t.Errorf("preset %q: no block claimed the trigger id", pr.Key)
		}
		if prev, dup := seen[html]; dup {
			t.Errorf("preset %q renders identically to %q", pr.Key, prev)
		}
		seen[html] = pr.Key
		if pr.Label == "" || pr.Note == "" {
			t.Errorf("preset %q has no label or note", pr.Key)
		}
	}
	if len(LurePresets()) < 6 {
		t.Errorf("only %d presets", len(LurePresets()))
	}
}

// A German window over an English landing page is the mismatch this project keeps
// calling out, so the pretext wording has to exist in every supported language.
func TestPresetsAreLocalisedInEveryLanguage(t *testing.T) {
	for _, code := range LocaleKeys() {
		lt := LureTextFor(code)
		fields := map[string]string{
			"Footer": lt.Footer, "ShareTitle": lt.ShareTitle, "ShareNote": lt.ShareNote,
			"ShareBlocked": lt.ShareBlocked, "MeetTitle": lt.MeetTitle, "MeetNote": lt.MeetNote,
			"MeetJoin": lt.MeetJoin, "ExpiredTitle": lt.ExpiredTitle, "ExpiredNote": lt.ExpiredNote,
			"ExpiredBtn": lt.ExpiredBtn, "InvoiceTitle": lt.InvoiceTitle, "InvoiceNote": lt.InvoiceNote,
			"InvoiceBtn": lt.InvoiceBtn, "HRTitle": lt.HRTitle, "HRDeadline": lt.HRDeadline,
			"HRNote": lt.HRNote, "HRBtn": lt.HRBtn, "HRHint": lt.HRHint,
			"VPNTitle": lt.VPNTitle, "VPNNote": lt.VPNNote, "VPNBtn": lt.VPNBtn,
			"WifiTitle": lt.WifiTitle, "WifiNote": lt.WifiNote, "WifiBtn": lt.WifiBtn,
			"PortalTerms":   lt.PortalTerms,
			"SupplierTitle": lt.SupplierTitle, "SupplierSep": lt.SupplierSep,
			"SupplierNewTitle": lt.SupplierNewTitle,
		}
		for name, v := range fields {
			if strings.TrimSpace(v) == "" {
				t.Errorf("lure text %q: %s is empty", code, name)
			}
		}
		for name, list := range map[string][]string{
			"DocRows": lt.DocRows, "ShareFiles": lt.ShareFiles,
			"MeetRows": lt.MeetRows, "InvoiceRows": lt.InvoiceRows,
		} {
			if len(list) == 0 {
				t.Errorf("lure text %q: %s is empty", code, name)
			}
			for _, row := range list {
				if !strings.Contains(row, "|") {
					t.Errorf("lure text %q %s: row %q has no name|meta separator", code, name, row)
				}
			}
		}
		// Field placeholders are plain labels, not name|meta rows.
		for name, list := range map[string][]string{
			"SignupFields": lt.SignupFields, "PortalFields": lt.PortalFields,
			"SupplierForgot": lt.SupplierForgot, "SupplierNewLinks": lt.SupplierNewLinks,
		} {
			if len(list) < 2 {
				t.Errorf("lure text %q: %s has %d entries", code, name, len(list))
			}
		}
		if code == "en" {
			continue
		}
		// And the rendered page must not fall back to English behind our back.
		en := LureTextFor("en")
		html, err := RenderLure(LurePresetPage("session-expired", LocaleFor(code)), false)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(html, en.ExpiredTitle) {
			t.Errorf("%s: the English pretext %q survived", code, en.ExpiredTitle)
		}
		if !strings.Contains(html, escAttr(lt.ExpiredTitle)) {
			t.Errorf("%s: the localised pretext is missing", code)
		}
	}
}

// ── escaping ─────────────────────────────────────────────────────────────────

// THE reason the page is a block model and not a textarea: operator text is TEXT. A
// stray `<` must render, not execute — including in the operator's own preview.
func TestOperatorTextIsEscaped(t *testing.T) {
	evil := `<img src=x onerror=alert(1)>"&'`
	p := LurePage{Blocks: []LureBlock{
		{Kind: KindHeading, Text: evil},
		{Kind: KindText, Text: evil},
		{Kind: KindFooter, Text: evil},
		{Kind: KindButton, Text: evil, Sub: evil, Action: "open"},
		{Kind: KindNotice, Text: evil},
		{Kind: KindFileList, Items: []string{evil + "|" + evil}},
	}}
	html, err := RenderLure(p, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(html, "<img src=x") {
		t.Error("operator text was inlined as markup")
	}
	if strings.Count(html, "&lt;img src=x onerror=alert(1)&gt;") < 6 {
		t.Errorf("not every block escaped its text:\n%s", html)
	}
}

// The raw block is the documented exception. If it were ever escaped the escape hatch
// would be useless; if it were ever NOT documented it would be a trap.
func TestRawBlockIsVerbatim(t *testing.T) {
	raw := `<section id="cloned"><script>window.x=1</script><b>kept</b></section>`
	html, err := RenderLure(LurePage{Blocks: []LureBlock{{Kind: KindRawHTML, Text: raw}}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(html, raw) {
		t.Error("the raw block was altered; it must be verbatim")
	}
	// And the honesty surface has to say so, in those words.
	joined := strings.ToLower(strings.Join(LureRestGaps(), " "))
	for _, must := range []string{"verbatim", "unescaped", "brand-free", "byte-exact", "awareness-training"} {
		if !strings.Contains(joined, must) {
			t.Errorf("the lure honesty surface does not mention %q", must)
		}
	}
}

func TestUnknownBlockKindIsRefused(t *testing.T) {
	_, err := RenderLure(LurePage{Blocks: []LureBlock{
		{Kind: KindText, Text: "ok"},
		{Kind: "marquee"},
	}}, false)
	if err == nil {
		t.Fatal("an unknown block kind was accepted")
	}
	// The error has to name WHICH block, or the operator hunts through a long page.
	if !strings.Contains(err.Error(), "block 2") || !strings.Contains(err.Error(), "marquee") {
		t.Errorf("unhelpful error: %v", err)
	}
	// An empty kind is a no-op, not an error: the designer creates blocks before they
	// have a type.
	if _, err := RenderLure(LurePage{Blocks: []LureBlock{{}}}, false); err != nil {
		t.Errorf("an empty block should be skipped, got %v", err)
	}
}

// ── structure ────────────────────────────────────────────────────────────────

func TestLureLayoutsAndPalette(t *testing.T) {
	blocks := []LureBlock{{Kind: KindHeading, Text: "H"}, {Kind: KindButton, Text: "B", Action: "open"}}
	for layout, want := range map[string]string{
		"card": "lp-wrap", "page": "lp-page", "split": "lp-split", "": "lp-wrap",
	} {
		html, err := RenderLure(LurePage{Layout: layout, Blocks: blocks}, false)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(html, want) {
			t.Errorf("layout %q did not render %s", layout, want)
		}
	}
	light, _ := RenderLure(LurePage{Blocks: blocks}, false)
	dark, _ := RenderLure(LurePage{Dark: true, Blocks: blocks}, false)
	if light == dark {
		t.Error("the dark palette is identical to the light one")
	}
	over, _ := RenderLure(LurePage{Accent: "#ff0066", Bg: "#001122", Blocks: blocks}, false)
	for _, c := range []string{"#ff0066", "#001122"} {
		if !strings.Contains(over, c) {
			t.Errorf("the palette override %s was dropped", c)
		}
	}
}

// A page can offer several ways into the window, but only one element may own the id.
func TestMultipleOpenButtons(t *testing.T) {
	html, err := RenderLure(LurePage{Blocks: []LureBlock{
		{Kind: KindButton, Text: "Sign in", Action: "open"},
		{Kind: KindButton, Text: "Open in browser", Action: "open", Variant: "link"},
		{Kind: KindButton, Text: "Cancel"},
	}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(html, `data-bitb-open="1"`); n != 2 {
		t.Errorf("%d open-buttons marked, want 2", n)
	}
	if n := strings.Count(html, `id="bitb-trigger"`); n != 1 {
		t.Errorf("%d elements claim the trigger id, want exactly 1", n)
	}
	// And the window code must wire the data attribute, not only the id.
	page, err := BITB(bitbOpts(BITBOptions{Page: &LurePage{Blocks: []LureBlock{
		{Kind: KindButton, Text: "a", Action: "open"},
		{Kind: KindButton, Text: "b", Action: "open"},
	}}}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(page), "querySelectorAll('[data-bitb-open]')") {
		t.Error("the window code only wires the single trigger id")
	}
}

// ── designer hooks ───────────────────────────────────────────────────────────

// The selection hooks and the postMessage bridge are a PREVIEW affordance. A delivered
// lure must not carry code describing its own editor, and above all must not be able to
// message a parent frame.
func TestDesignerHooksArePreviewOnly(t *testing.T) {
	page := LurePage{Blocks: []LureBlock{
		{Kind: KindHeading, Text: "H"}, {Kind: KindText, Text: "T"},
		{Kind: KindButton, Text: "B", Action: "open"},
	}}
	plain, err := RenderLure(page, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain, "data-lp") || strings.Contains(plain, "lp-sel") {
		t.Error("a live lure page carries designer selection hooks")
	}
	designed, err := RenderLure(page, true)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if !strings.Contains(designed, `data-lp="`+string(rune('0'+i))+`"`) {
			t.Errorf("block %d has no selection hook", i)
		}
	}

	live, err := BITB(bitbOpts(BITBOptions{Page: &page}))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"postMessage", "data-lp", "nwse-resize", "t:'geom'", "lp-sel"} {
		if strings.Contains(string(live), bad) {
			t.Errorf("a live build contains the designer artifact %q", bad)
		}
	}
	prev, err := BITB(bitbOpts(BITBOptions{Page: &page, Preview: true}))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"postMessage", `data-lp="0"`, "nwse-resize", "t:'geom'"} {
		if !strings.Contains(string(prev), want) {
			t.Errorf("the preview bridge is missing %q", want)
		}
	}
}

// ── geometry ─────────────────────────────────────────────────────────────────

// What the operator positions on the canvas is what gets built — otherwise the
// direct-manipulation editor is a lie.
func TestWindowGeometryRoundTrips(t *testing.T) {
	b, err := BITB(bitbOpts(BITBOptions{WinX: 120, WinY: 64, WinW: 820, WinH: 540, AutoOpen: true}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "{x:120,y:64,w:820,h:540}") {
		t.Error("the saved geometry did not reach the build")
	}
	// An unpositioned build must carry no numbers the designer invented.
	def, err := BITB(bitbOpts(BITBOptions{AutoOpen: true}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(def), "var G=null;") {
		t.Error("a default build should emit no geometry")
	}
}

// ── images ───────────────────────────────────────────────────────────────────

func TestLureImages(t *testing.T) {
	png := pngBytes()
	html, err := RenderLure(LurePage{Blocks: []LureBlock{
		{Kind: KindLogo, Image: png, ImageName: "corp.png", Size: "lg"},
		{Kind: KindImage, Image: png, ImageName: "hero.png"},
	}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(html, "data:image/png;base64,"); n != 2 {
		t.Errorf("%d embedded images, want 2", n)
	}
	// No upload: a neutral tile, never a brand mark.
	plain, _ := RenderLure(LurePage{Blocks: []LureBlock{{Kind: KindLogo}}}, false)
	if strings.Contains(plain, "data:image") {
		t.Error("a logo block without an upload embedded an asset")
	}
	if !strings.Contains(plain, "lp-tile") {
		t.Error("no placeholder tile for an empty logo block")
	}
	// An image block with nothing in it is skipped rather than rendering a broken img.
	empty, _ := RenderLure(LurePage{Blocks: []LureBlock{{Kind: KindImage}}}, false)
	if strings.Contains(empty, "<img") {
		t.Error("an empty image block rendered an img tag")
	}
	// A bad upload must name the block.
	_, err = RenderLure(LurePage{Blocks: []LureBlock{
		{Kind: KindText, Text: "x"},
		{Kind: KindLogo, Image: []byte("MZ\x90\x00"), ImageName: "logo.png"},
	}}, false)
	if err == nil || !strings.Contains(err.Error(), "block 2") {
		t.Errorf("a bad image should be refused and located, got %v", err)
	}
}

// ── reproducibility ──────────────────────────────────────────────────────────

func TestLurePageIsReproducible(t *testing.T) {
	p := LurePresetPage("invoice", LocaleFor("de"))
	a, err := RenderLure(p, false)
	if err != nil {
		t.Fatal(err)
	}
	b, err := RenderLure(p, false)
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Error("two renders of the same page differ")
	}
	// And through the whole builder, including the frameless bundle.
	o := bitbOpts(BITBOptions{Page: &p, Lang: "de"})
	x, err := BITB(o)
	if err != nil {
		t.Fatal(err)
	}
	y, err := BITB(o)
	if err != nil {
		t.Fatal(err)
	}
	if string(x) != string(y) {
		t.Error("two builds of the same page differ")
	}
}

// ── precedence ───────────────────────────────────────────────────────────────

// The block model must win over raw HTML: it is what the designer shows, and silently
// preferring something else would be the worst possible surprise.
func TestLandingPrecedence(t *testing.T) {
	page := LurePage{Blocks: []LureBlock{{Kind: KindHeading, Text: "FROM-MODEL"},
		{Kind: KindButton, Text: "go", Action: "open"}}}
	both, err := BITB(bitbOpts(BITBOptions{Page: &page, Landing: "<div>FROM-RAW</div>"}))
	if err != nil {
		t.Fatal(err)
	}
	s := string(both)
	if !strings.Contains(s, "FROM-MODEL") || strings.Contains(s, "FROM-RAW") {
		t.Error("raw HTML won over the block model")
	}
	// Raw alone still works — it is the escape hatch.
	raw, err := BITB(bitbOpts(BITBOptions{Landing: `<div id="mine">FROM-RAW</div>`}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `<div id="mine">FROM-RAW</div>`) {
		t.Error("the raw landing page was not inlined verbatim")
	}
	// And neither: the doc-portal preset, localised.
	def, err := BITB(bitbOpts(BITBOptions{Lang: "de"}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(def), escAttr(LocaleFor("de").BITBPortalTitle)) {
		t.Error("the default landing page is not the localised preset")
	}
	if !strings.Contains(string(def), escAttr(LureTextFor("de").DocRows[0][:12])) {
		t.Error("the default page lost the preset's file rows")
	}
}

func TestLureBlockKindsCatalogue(t *testing.T) {
	kinds := LureBlockKinds()
	if len(kinds) < 10 {
		t.Errorf("%d block kinds offered", len(kinds))
	}
	seen := map[string]bool{}
	for _, k := range kinds {
		if k.Label == "" || k.Note == "" {
			t.Errorf("block kind %q has no label or note", k.Key)
		}
		if seen[k.Key] {
			t.Errorf("duplicate block kind %q", k.Key)
		}
		seen[k.Key] = true
		// Every advertised kind must actually render.
		if _, err := RenderLure(LurePage{Blocks: []LureBlock{
			{Kind: LureBlockKind(k.Key), Text: "x", Items: []string{"a|b"}},
		}}, false); err != nil {
			t.Errorf("advertised kind %q does not render: %v", k.Key, err)
		}
	}
	if !seen[string(KindRawHTML)] {
		t.Error("the raw escape hatch is not advertised, so nobody would find it")
	}
}

// ── ported styles ────────────────────────────────────────────────────────────

// Each skin must be a real, distinct look and must name its source. A style gallery
// where two entries render the same is worse than no gallery.
func TestEveryLureStyleIsDistinctAndSourced(t *testing.T) {
	blocks := []LureBlock{
		{Kind: KindNav, Text: "Acme", Items: []string{"Home", "Contact"}, Sub: "+1 555"},
		{Kind: KindHeading, Text: "H", Size: "lg"},
		{Kind: KindText, Text: "T"},
		{Kind: KindBreak},
		{Kind: KindHeading, Text: "Gate", Size: "sm"},
		{Kind: KindButton, Text: "Sign in", Action: "open"},
		{Kind: KindFooter, Text: "F", Variant: "bar"},
	}
	seen := map[string]string{}
	for _, s := range LureStyles() {
		st := LureStyleFor(s.Key)
		if st.Key != s.Key {
			t.Errorf("style %q is advertised but not registered", s.Key)
		}
		if st.Font == "" {
			t.Errorf("style %q has no font stack", s.Key)
		}
		// Provenance is the first thing an operator needs from a style gallery: is this a
		// faithful port, an approximation of someone else's brand, or neither?
		kinds := 0
		for _, phrase := range []string{"Ported from", "Not a port", "Style approximation"} {
			if strings.Contains(s.Note, phrase) {
				kinds++
			}
		}
		if kinds != 1 {
			t.Errorf("style %q does not state its provenance exactly once: %q", s.Key, s.Note)
		}
		html, err := RenderLure(LurePage{Style: s.Key, Layout: "gate", Blocks: blocks}, false)
		if err != nil {
			t.Fatalf("style %q: %v", s.Key, err)
		}
		if prev, dup := seen[html]; dup {
			t.Errorf("style %q renders identically to %q", s.Key, prev)
		}
		seen[html] = s.Key
	}
	if want := 4 + len(brandSkinOrder) + len(portalSkinOrder); len(LureStyles()) != want {
		t.Errorf("%d styles, want %d (neutral + 3 ports + %d brands + %d portals)",
			len(LureStyles()), want, len(brandSkinOrder), len(portalSkinOrder))
	}
	// Every style must be in a group, or a 28-entry flat dropdown is unreadable.
	for _, s := range LureStyles() {
		if s.Group == "" {
			t.Errorf("style %q has no group", s.Key)
		}
	}
}

// The ports must carry the source's actual values, or "ported 1:1" is a claim with
// nothing behind it. These are the ones that define each look.
func TestPortedStylesKeepTheirSourceValues(t *testing.T) {
	cases := map[string][]string{
		// frameless-bitb/pages/primary/styles.css
		"etech-gate": {"#121212", "#e0e0e0", "#f5f5f5", "rgb(0 0 0 / 70%)", "2px solid #ddd",
			"box-shadow:0 0 5px 0 #000", "pointer-events:none", "#2F2F2F", "#007BFF"},
		// frameless-bitb/pages/home/style.css
		"corp-dark": {"#212333", "#02D975", "#007840", "#277953", "border-radius:100px"},
		// BITB-framwork/style2.css
		"split-auth": {"rgb(31,137,118)", "box-shadow:0 3px 6px 0 #e9e8e8", "border-radius:10px",
			"#f0f0f0ef", "rgb(243,243,243)", "border-radius:25px"},
	}
	for style, wants := range cases {
		html, err := RenderLure(LurePage{Style: style, Layout: "gate", Blocks: []LureBlock{
			{Kind: KindNav, Text: "n"}, {Kind: KindText, Text: "t"}, {Kind: KindBreak},
			{Kind: KindButton, Text: "b", Action: "open"},
			{Kind: KindFields, Items: []string{"a"}}, {Kind: KindSocial},
		}}, false)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range wants {
			if !strings.Contains(html, w) {
				t.Errorf("style %q lost the source value %q", style, w)
			}
		}
	}
}

// A ported skin is one fixed look. "Dark Etech" is a page that does not exist upstream,
// so the dark switch must not invent one — and the catalogue has to say so.
func TestPortedStylesIgnoreTheDarkSwitch(t *testing.T) {
	blocks := []LureBlock{{Kind: KindText, Text: "x"}, {Kind: KindButton, Text: "b", Action: "open"}}
	for _, s := range LureStyles() {
		light, _ := RenderLure(LurePage{Style: s.Key, Blocks: blocks}, false)
		dark, _ := RenderLure(LurePage{Style: s.Key, Dark: true, Blocks: blocks}, false)
		if s.Key == "neutral" {
			if light == dark {
				t.Error("the neutral style ignores the dark switch, which it should honour")
			}
			continue
		}
		if light != dark {
			t.Errorf("style %q changed with the dark switch; it is one fixed look", s.Key)
		}
		if !strings.Contains(s.Note, "dark switch does not apply") {
			t.Errorf("style %q does not disclose that the dark switch is ignored", s.Key)
		}
		_ = s
	}
}

// markupOf strips the stylesheet. Every class name appears in the CSS too, so an
// index-based "is A before B" check against the whole document compares rule order, not
// document structure — which is how the first version of these tests passed and failed
// for the wrong reasons.
func markupOf(t *testing.T, html string) string {
	t.Helper()
	i := strings.Index(html, "</style>")
	if i < 0 {
		t.Fatal("no stylesheet in the rendered page")
	}
	return html[i+len("</style>"):]
}

// ── gate / split section break ───────────────────────────────────────────────

// The break marker is the only way to say "this is the backdrop, that is the modal".
func TestSectionBreakSplitsTheLayout(t *testing.T) {
	blocks := []LureBlock{
		{Kind: KindText, Text: "BACKDROP"},
		{Kind: KindBreak},
		{Kind: KindText, Text: "MODAL"},
	}
	html, err := RenderLure(LurePage{Style: "etech-gate", Layout: "gate", Blocks: blocks}, false)
	if err != nil {
		t.Fatal(err)
	}
	m := markupOf(t, html)
	gated := m[strings.Index(m, "lp-gated"):strings.Index(m, "lp-gateveil")]
	card := m[strings.Index(m, "lp-gatecard"):]
	if !strings.Contains(gated, "BACKDROP") || strings.Contains(gated, "MODAL") {
		t.Error("the backdrop section is wrong")
	}
	if !strings.Contains(card, "MODAL") || strings.Contains(card, "BACKDROP") {
		t.Error("the gate card is wrong")
	}
	// The same marker divides the split card's two panels.
	sp, err := RenderLure(LurePage{Style: "split-auth", Layout: "split", Blocks: blocks}, false)
	if err != nil {
		t.Fatal(err)
	}
	spm := markupOf(t, sp)
	aside := spm[strings.Index(spm, "lp-aside"):strings.Index(spm, "lp-main")]
	if !strings.Contains(aside, "BACKDROP") || strings.Contains(aside, "MODAL") {
		t.Error("the split's left panel is wrong")
	}
	// WITHOUT a marker everything must land in the actionable half, or a gate page
	// renders an empty modal.
	noMark, err := RenderLure(LurePage{Style: "etech-gate", Layout: "gate", Blocks: []LureBlock{
		{Kind: KindText, Text: "ONLY"}, {Kind: KindButton, Text: "b", Action: "open"},
	}}, false)
	if err != nil {
		t.Fatal(err)
	}
	nm := markupOf(t, noMark)
	if !strings.Contains(nm[strings.Index(nm, "lp-gatecard"):], "ONLY") {
		t.Error("without a break marker the content did not land in the gate card")
	}
	// The marker itself must never emit an element.
	if strings.Contains(html, `data-lp`) {
		t.Error("a live build carries selection hooks")
	}
}

// Page chrome belongs outside the content container whatever position it holds, or an
// etech nav bar ends up inside the non-interactive gated panel.
func TestChromeRendersOutsideTheContainer(t *testing.T) {
	html, err := RenderLure(LurePage{Style: "etech-gate", Layout: "gate", Blocks: []LureBlock{
		{Kind: KindText, Text: "content"},
		{Kind: KindNav, Text: "BRAND", Items: []string{"Home"}},
		{Kind: KindBreak},
		{Kind: KindButton, Text: "b", Action: "open"},
		{Kind: KindFooter, Text: "BAR", Variant: "bar"},
	}}, false)
	if err != nil {
		t.Fatal(err)
	}
	m := markupOf(t, html)
	navAt, wrapAt := strings.Index(m, "lp-nav"), strings.Index(m, "lp-gatewrap")
	barAt := strings.Index(m, "lp-foot-bar")
	if navAt < 0 || navAt > wrapAt {
		t.Errorf("the nav bar was not hoisted above the layout container (nav=%d wrap=%d)", navAt, wrapAt)
	}
	if barAt < 0 || barAt < wrapAt {
		t.Errorf("the footer bar was not placed after the layout container (bar=%d wrap=%d)", barAt, wrapAt)
	}
	// And the nav must not have ended up inside the non-interactive gated panel, which
	// would make a header bar the victim cannot click.
	gated := m[strings.Index(m, "lp-gated"):strings.Index(m, "lp-gateveil")]
	if strings.Contains(gated, "BRAND") {
		t.Error("the nav bar is inside the pointer-events:none panel")
	}
	// A plain footer stays inline where the operator put it.
	inline, _ := RenderLure(LurePage{Blocks: []LureBlock{{Kind: KindFooter, Text: "x"}}}, false)
	if strings.Contains(inline, "lp-foot-bar") {
		t.Error("a plain footer was promoted to a chrome bar")
	}
}

// ── inert fields ─────────────────────────────────────────────────────────────

// The split card's form is decoration. A form that LOOKS like it posts and silently
// drops what the victim types would mislead the operator about what they built.
func TestFormFieldsAreInert(t *testing.T) {
	html, err := RenderLure(LurePage{Style: "split-auth", Blocks: []LureBlock{
		{Kind: KindFields, Items: []string{"Full name", "Work email", "Password"}},
	}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(html, "<input "); n != 3 {
		t.Errorf("%d inputs, want 3", n)
	}
	for _, bad := range []string{"<form", "name=", "onchange", "onsubmit", "type=\"password\"", "action="} {
		if strings.Contains(html, bad) {
			t.Errorf("the decorative form carries %q — it must be inert", bad)
		}
	}
	for _, want := range []string{"readonly", `tabindex="-1"`} {
		if !strings.Contains(html, want) {
			t.Errorf("the inputs are missing %q", want)
		}
	}
	// And the catalogue has to say it out loud.
	for _, k := range LureBlockKinds() {
		if k.Key == string(KindFields) && !strings.Contains(strings.ToUpper(k.Note), "INERT") {
			t.Error("the fields block does not disclose that it captures nothing")
		}
	}
	if empty, _ := RenderLure(LurePage{Blocks: []LureBlock{{Kind: KindFields}}}, false); strings.Contains(empty, "<input") {
		t.Error("an empty fields block rendered inputs")
	}
}

// ── no third party ───────────────────────────────────────────────────────────

// Upstream's home page pulls 'Exo 2' and the split card pulls remixicon from a CDN. A
// lure that fetches fonts and an icon set before it renders is not self-contained.
func TestPortedStylesDropTheWebfontsAndIconCDN(t *testing.T) {
	for _, s := range LureStyles() {
		for _, preset := range []string{"training-gate", "corp-dark", "split-signin"} {
			p := LurePresetPage(preset, LocaleFor("de"))
			p.Style = s.Key
			html, err := RenderLure(p, false)
			if err != nil {
				t.Fatal(err)
			}
			// NAMING a font in the stack is how a lookalike is built and is allowed;
			// LOADING one is what must never happen. The first version of this check
			// conflated the two and so forbade Citrix's and Fortinet's real Open Sans.
			for _, bad := range []string{"@import", "@font-face", "remixicon", "jsdelivr",
				"fonts.googleapis", "fonts.gstatic", "googleapis"} {
				if strings.Contains(strings.ToLower(html), strings.ToLower(bad)) {
					t.Errorf("%s/%s LOADS a resource (%q); naming a font is fine, fetching one is not",
						s.Key, preset, bad)
				}
			}
			if strings.Contains(html, "src=\"http") || strings.Contains(html, "href=\"http") {
				t.Errorf("%s/%s references an external resource", s.Key, preset)
			}
		}
	}
}

// The corp-dark port specifically replaced upstream's 'Exo 2' webfont with a system stack.
// That is a claim about ONE skin, not a blanket ban on naming fonts.
func TestCorpDarkDroppedTheExo2Webfont(t *testing.T) {
	if strings.Contains(LureStyleFor("corp-dark").Font, "Exo 2") {
		t.Error("the corp-dark port still names the 'Exo 2' webfont it was supposed to replace")
	}
	// And no skin may ship a font face, which is the only way naming turns into fetching.
	for _, s := range LureStyles() {
		if strings.Contains(LureStyleFor(s.Key).Extra, "@font-face") {
			t.Errorf("style %q ships a font face", s.Key)
		}
	}
}

// The ported presets must select their own skin and layout: picking "gated training
// page" and getting the neutral card would make the gallery meaningless.
func TestPortedPresetsSelectTheirStyle(t *testing.T) {
	cases := map[string][2]string{
		"training-gate": {"etech-gate", "gate"},
		"corp-dark":     {"corp-dark", "card"},
		"split-signin":  {"split-auth", "split"},
	}
	for preset, want := range cases {
		p := LurePresetPage(preset, LocaleFor("de"))
		if p.Style != want[0] || p.Layout != want[1] {
			t.Errorf("preset %q = style %q/layout %q, want %q/%q", preset, p.Style, p.Layout, want[0], want[1])
		}
		html, err := RenderLure(p, false)
		if err != nil {
			t.Fatalf("%s: %v", preset, err)
		}
		if !strings.Contains(html, `id="bitb-trigger"`) {
			t.Errorf("preset %q has no way into the window", preset)
		}
		// Localised, like every other preset.
		if strings.Contains(html, LureTextFor("en").WelcomeTitle) && preset != "training-gate" {
			t.Errorf("preset %q fell back to English", preset)
		}
	}
	// The gate preset must actually use the gating trick, not just the colours.
	gate, _ := RenderLure(LurePresetPage("training-gate", LocaleFor("en")), false)
	for _, want := range []string{"lp-gated", "lp-gateveil", "lp-gatecard", "pointer-events:none"} {
		if !strings.Contains(gate, want) {
			t.Errorf("the gate preset is missing %q", want)
		}
	}
}

// ── brand skins ──────────────────────────────────────────────────────────────

// The brands the operator asked for must actually be there, each with a complete skin.
func TestBrandSkinsAreComplete(t *testing.T) {
	for _, want := range []string{"microsoft", "google", "github", "gitlab", "steam",
		"okta", "apple", "linkedin", "dropbox", "slack", "discord", "adobe"} {
		s, ok := brandSkins[want]
		if !ok {
			t.Errorf("brand skin %q is missing", want)
			continue
		}
		if s.Key != want {
			t.Errorf("brand %q: Key says %q", want, s.Key)
		}
		for field, v := range map[string]string{
			"Label": s.Label, "Source": s.Source, "Font": s.Font,
			"LoginURL": s.LoginURL, "Extra": s.Extra,
		} {
			if strings.TrimSpace(v) == "" {
				t.Errorf("brand %q: %s is empty", want, field)
			}
		}
		for _, k := range []string{"bg", "surface", "text", "muted", "accent", "border"} {
			if strings.TrimSpace(s.Pal[k]) == "" {
				t.Errorf("brand %q: palette %s is empty", want, k)
			}
		}
		// Every brand must be reachable through the one registry and be listed.
		if LureStyleFor(want).Key != want {
			t.Errorf("brand %q is not registered in lureStyles", want)
		}
		found := false
		for _, l := range LureStyles() {
			if l.Key == want {
				found = true
			}
		}
		if !found {
			t.Errorf("brand %q is registered but not offered in the designer", want)
		}
	}
	if len(brandSkinOrder) != len(brandSkins) {
		t.Errorf("the designer order lists %d brands but %d exist — one would be invisible",
			len(brandSkinOrder), len(brandSkins))
	}
	for _, k := range brandSkinOrder {
		if _, ok := brandSkins[k]; !ok {
			t.Errorf("the designer order names %q, which does not exist", k)
		}
	}
}

// Every brand skin must carry a mark, and the three that already exist as ClickFix brand
// layouts must REUSE those rather than carrying a second copy that can drift.
func TestBrandMarksExistAndAreReused(t *testing.T) {
	for k := range brandSkins {
		if strings.TrimSpace(LureStyleFor(k).Mark) == "" {
			t.Errorf("brand %q has no mark, so an empty logo block would fall back to a grey tile", k)
		}
	}
	for skin, brand := range map[string]Brand{
		"microsoft": BrandMicrosoft, "google": BrandGoogle, "github": BrandGitHub,
	} {
		if LureStyleFor(skin).Mark != ThemeFor(brand).Mark {
			t.Errorf("brand %q does not reuse the ClickFix %s mark; two copies will drift", skin, brand)
		}
	}
	// And a logo block with no upload must actually render the mark.
	html, err := RenderLure(LurePage{Style: "gitlab", Blocks: []LureBlock{
		{Kind: KindLogo}, {Kind: KindButton, Text: "x", Action: "open"},
	}}, false)
	if err != nil {
		t.Fatal(err)
	}
	// markupOf, because .lp-tile is also a CSS RULE and is therefore in every page.
	m := markupOf(t, html)
	if !strings.Contains(m, "<svg") || strings.Contains(m, "lp-tile") {
		t.Errorf("an empty logo block did not render the skin's mark: %q", m[:min(len(m), 200)])
	}
	// An upload still wins — the operator's asset is the operator's decision.
	up, err := RenderLure(LurePage{Style: "gitlab", Blocks: []LureBlock{
		{Kind: KindLogo, Image: pngBytes(), ImageName: "real.png"},
	}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(up, "data:image/png;base64,") {
		t.Error("an uploaded logo lost to the skin's mark")
	}
}

// THE line this file draws: own marks, no brand webfont, no outbound request. If a skin
// ever pulls a real logo or a brand font, this fails.
func TestBrandSkinsEmbedNoBrandAssets(t *testing.T) {
	for k := range brandSkins {
		p := LurePresetPage("doc-portal", LocaleFor("de"))
		p.Style = k
		html, err := RenderLure(p, false)
		if err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		low := strings.ToLower(html)
		for _, bad := range []string{"@import", "fonts.googleapis", "fonts.gstatic",
			"src=\"http", "href=\"http", "url(http", ".svg\"", ".png\"", "data:font"} {
			if strings.Contains(low, strings.ToLower(bad)) {
				t.Errorf("brand %q references %q — the page must stay self-contained and asset-free", k, bad)
			}
		}
		// A brand font is NAMED in the stack (that is how a lookalike is built) but must
		// never be LOADED.
		if strings.Contains(low, "@font-face") {
			t.Errorf("brand %q embeds a font face", k)
		}
	}
}

// The honesty surface is the whole reason these skins are allowed to exist. Every brand
// note must carry the trademark decision and the static-IOC cost.
func TestBrandNotesStateTheTradeOffs(t *testing.T) {
	for _, l := range LureStyles() {
		if brandSkins[l.Key].Key == "" {
			continue
		}
		for _, must := range []string{
			"Style approximation", "No trademarked logo path data", "brand font",
			"trademark and authorisation decision", "static IOC",
		} {
			if !strings.Contains(l.Note, must) {
				t.Errorf("brand %q's note omits %q", l.Key, must)
			}
		}
		if !strings.Contains(l.Note, brandSkins[l.Key].LoginURL) {
			t.Errorf("brand %q's note does not offer its login URL", l.Key)
		}
	}
	// And the page-level rest-gaps must say the presets are no longer only brand-free.
	joined := strings.ToLower(strings.Join(LureRestGaps(), " "))
	for _, must := range []string{"brand skin", "trademark", "static ioc"} {
		if !strings.Contains(joined, must) {
			t.Errorf("the lure honesty surface does not mention %q", must)
		}
	}
}

// A brand's displayed URL and its skin have to agree, so the login endpoint has to be
// real and usable as-is.
func TestBrandLoginURLsAreUsable(t *testing.T) {
	for k, s := range brandSkins {
		if _, err := parseTarget(s.LoginURL); err != nil {
			t.Errorf("brand %q: login URL %q is not a usable target: %v", k, s.LoginURL, err)
		}
		if !strings.HasPrefix(s.LoginURL, "https://") {
			t.Errorf("brand %q: login URL is not https", k)
		}
		if BrandSkinLoginURL(k) != s.LoginURL {
			t.Errorf("brand %q: the accessor does not return the login URL", k)
		}
	}
	if BrandSkinLoginURL("neutral") != "" {
		t.Error("a non-brand skin should offer no login URL")
	}
}

// Each brand must LOOK different. Twelve skins that render the same page would be a
// gallery of names.
func TestBrandSkinsAreVisuallyDistinct(t *testing.T) {
	blocks := []LureBlock{
		{Kind: KindLogo}, {Kind: KindHeading, Text: "H"}, {Kind: KindText, Text: "T"},
		{Kind: KindFields, Items: []string{"a", "b"}},
		{Kind: KindButton, Text: "B", Action: "open"},
	}
	seen := map[string]string{}
	for k := range brandSkins {
		html, err := RenderLure(LurePage{Style: k, Blocks: blocks}, false)
		if err != nil {
			t.Fatal(err)
		}
		if prev, dup := seen[html]; dup {
			t.Errorf("brand %q renders identically to %q", k, prev)
		}
		seen[html] = k
		// And it must actually use its own accent, not the neutral blue.
		if !strings.Contains(html, brandSkins[k].Pal["accent"]) {
			t.Errorf("brand %q did not apply its accent %q", k, brandSkins[k].Pal["accent"])
		}
	}
}

// ── composite sections ───────────────────────────────────────────────────────

// A section must expand into ordinary blocks that render and are editable. If a section
// ever produced something the editor cannot take apart, the "assemble from pieces" promise
// would be a one-way door.
func TestEverySectionExpandsIntoUsableBlocks(t *testing.T) {
	loc := LocaleFor("de")
	seen := map[string]string{}
	for _, s := range LureSections() {
		blocks := LureSectionBlocks(s.Key, loc)
		if len(blocks) == 0 {
			t.Errorf("section %q expands to nothing", s.Key)
			continue
		}
		if s.Label == "" || s.Note == "" {
			t.Errorf("section %q has no label or note", s.Key)
		}
		// Every block must be a kind the editor knows, or it would be uneditable.
		known := map[string]bool{}
		for _, k := range LureBlockKinds() {
			known[k.Key] = true
		}
		for i, b := range blocks {
			if !known[string(b.Kind)] {
				t.Errorf("section %q block %d has the unknown kind %q", s.Key, i, b.Kind)
			}
		}
		html, err := RenderLure(LurePage{Blocks: blocks}, false)
		if err != nil {
			t.Errorf("section %q does not render: %v", s.Key, err)
		}
		if prev, dup := seen[html]; dup {
			t.Errorf("section %q renders identically to %q", s.Key, prev)
		}
		seen[html] = s.Key
	}
	if len(LureSections()) < 8 {
		t.Errorf("%d sections — too few to be worth a picker", len(LureSections()))
	}
	// A renamed or mistyped key must not break a page.
	if got := LureSectionBlocks("no-such-section", loc); got != nil {
		t.Errorf("an unknown section returned %d blocks instead of nothing", len(got))
	}
}

// Sections are localised, like the presets: a German window over an English sign-in card
// is the mismatch this builder keeps warning about.
func TestSectionsAreLocalised(t *testing.T) {
	for _, s := range LureSections() {
		de := LureSectionBlocks(s.Key, LocaleFor("de"))
		en := LureSectionBlocks(s.Key, LocaleFor("en"))
		if len(de) != len(en) {
			t.Fatalf("section %q has a different shape per language", s.Key)
		}
		differs := false
		for i := range de {
			if de[i].Text != en[i].Text || strings.Join(de[i].Items, "|") != strings.Join(en[i].Items, "|") {
				differs = true
			}
		}
		// social-signin and footer-bar are the only ones whose content can legitimately
		// be language-independent (glyphs, a divider), so they are allowed to match.
		if !differs && s.Key != "social-signin" {
			t.Errorf("section %q is identical in German and English", s.Key)
		}
	}
}

// The gate-modal section has to carry the break marker, or inserting it and switching to
// the gate layout would put the modal content in the backdrop.
func TestGateModalSectionCarriesTheBreak(t *testing.T) {
	blocks := LureSectionBlocks("gate-modal", LocaleFor("en"))
	if len(blocks) == 0 || blocks[0].Kind != KindBreak {
		t.Fatalf("the gate-modal section does not start with a break: %+v", blocks)
	}
	// Used as intended it must land in the modal, not the backdrop.
	page := LurePage{Style: "etech-gate", Layout: "gate"}
	page.Blocks = append([]LureBlock{{Kind: KindText, Text: "BACKDROP"}}, blocks...)
	html, err := RenderLure(page, false)
	if err != nil {
		t.Fatal(err)
	}
	m := markupOf(t, html)
	card := m[strings.Index(m, "lp-gatecard"):]
	if strings.Contains(card, "BACKDROP") {
		t.Error("the backdrop leaked into the gate card")
	}
	if !strings.Contains(card, `id="bitb-trigger"`) {
		t.Error("the gate card has no way into the window")
	}
}

// Every section that claims to open the window must contain exactly the marker that does.
func TestSectionsWithAButtonOpenTheWindow(t *testing.T) {
	for _, s := range LureSections() {
		blocks := LureSectionBlocks(s.Key, LocaleFor("en"))
		for _, b := range blocks {
			if b.Kind != KindButton {
				continue
			}
			if b.Action != "open" {
				t.Errorf("section %q has a button that does not open the window", s.Key)
			}
		}
	}
}

// The link row is the primitive the SAP Ariba page needed and the model lacked. Faking it
// out of paragraph text would have produced unclickable prose that looks like links.
func TestLinkRowBlock(t *testing.T) {
	html, err := RenderLure(LurePage{Blocks: []LureBlock{
		{Kind: KindLinks, Items: []string{"Benutzernamen", "Passwort vergessen"}, Sub: "oder"},
	}}, false)
	if err != nil {
		t.Fatal(err)
	}
	m := markupOf(t, html)
	if n := strings.Count(m, `<a href="#">`); n != 2 {
		t.Errorf("%d links rendered, want 2", n)
	}
	if !strings.Contains(m, `>Benutzernamen</a> oder <a href="#">Passwort vergessen</a>`) {
		t.Errorf("the separator is not between the links: %q", m)
	}
	// Leading prose and the default separator.
	lead, _ := RenderLure(LurePage{Blocks: []LureBlock{
		{Kind: KindLinks, Text: "Need help?", Items: []string{"A", "B"}},
	}}, false)
	lm := markupOf(t, lead)
	if !strings.Contains(lm, "Need help? <a") || !strings.Contains(lm, `</a>, <a`) {
		t.Errorf("leading prose or the default separator is wrong: %q", lm)
	}
	// Operator text is escaped here too.
	ev, _ := RenderLure(LurePage{Blocks: []LureBlock{
		{Kind: KindLinks, Items: []string{`<img src=x onerror=alert(1)>`}, Text: `<b>x</b>`},
	}}, false)
	if strings.Contains(ev, "<img src=x") || strings.Contains(markupOf(t, ev), "<b>x</b>") {
		t.Error("the link row did not escape operator text")
	}
	// An empty row renders nothing rather than an empty div.
	if e, _ := RenderLure(LurePage{Blocks: []LureBlock{{Kind: KindLinks}}}, false); strings.Contains(markupOf(t, e), "lp-links") {
		t.Error("an empty link row rendered an element")
	}
}

// SAP Ariba is what the operator actually asked for (Ariba, not HPE Aruba — two different
// products). Its distinguishing features are the ones that make it recognisable.
func TestSAPAribaSupplierLogin(t *testing.T) {
	p := LurePresetPage("supplier-login", LocaleFor("de"))
	if p.Style != "sap-ariba" {
		t.Fatalf("the supplier-login preset uses style %q", p.Style)
	}
	html, err := RenderLure(p, false)
	if err != nil {
		t.Fatal(err)
	}
	// The shell bar, the left-aligned column, square corners, tall fields, the link rows.
	for _, want := range []string{
		"#354a5f",                        // slate shell bar
		"align-items:flex-start",         // left-aligned, not a centred card
		".lp-card{border-radius:0",       // square panel
		"height:48px",                    // tall inputs
		"font-weight:300;font-size:30px", // light grey heading
	} {
		if !strings.Contains(html, want) {
			t.Errorf("the Ariba skin lost %q", want)
		}
	}
	m := markupOf(t, html)
	if n := strings.Count(m, `<a href="#">`); n != 4 {
		t.Errorf("%d links in the markup, want 4 (2 forgot + 2 register)", n)
	}
	if !strings.Contains(m, "Lieferantenanmeldung") || !strings.Contains(m, "Neu im Business Network?") {
		t.Errorf("the German supplier wording is missing")
	}
	if n := strings.Count(m, "<input "); n != 2 {
		t.Errorf("%d fields, want 2", n)
	}
	if !strings.Contains(m, `id="bitb-trigger"`) {
		t.Error("no way into the window")
	}
	// And the two skins are not confused with each other.
	if LureStyleFor("sap-ariba").LoginURL == LureStyleFor("aruba-clearpass").LoginURL {
		t.Error("sap-ariba and aruba-clearpass share a login URL; they are different products")
	}
	if !strings.Contains(LureStyleFor("sap-ariba").LoginURL, "ariba.com") {
		t.Error("the Ariba skin does not point at an Ariba endpoint")
	}
}
