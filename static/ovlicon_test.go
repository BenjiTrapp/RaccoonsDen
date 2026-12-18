package static

// THE OVERLAY PEER IS DRAWN AS THE WORLD TREE, AND THE PAGE DOES NOT FETCH IT.
//
// A peer reached over the overlay has no IP at all — its address component
// carries a key — so on the graph it was indistinguishable from a peer whose
// address merely failed to parse: both came out as a plain rascal in an
// unlabelled hull. It now gets its own symbol, and the topology payload says
// which peers are on the overlay rather than leaving the console to guess.
//
// The symbol is the traced world tree, and it is drawn at 48px while the
// raccoon stays at 32. That size is the whole reason this works: the drawing
// has 27 contours with leaves and roots on a 728-unit canvas, and at 32px it
// collapses into an amber smudge. Compared side by side at 32, 40, 48 and 56,
// 48 is where the crown, trunk and roots all survive. A first attempt replaced
// it with a simplified conifer FOR that reason; growing the node was the better
// answer, because it keeps the mark and the large header mark as one drawing.
//
// These tests hold both halves, the way adicon_test.go does: the drawing is
// clean, and the page's inline copy is the drawing.

import (
	"regexp"
	"strings"
	"testing"
)

func TestTheOverlaySymbolIsSelfContainedAndCarriesItsProvenance(t *testing.T) {
	s := string(OVLIcon)
	if s == "" {
		t.Fatal("ovl.svg is not embedded")
	}

	if !strings.HasPrefix(s, "<svg") {
		t.Fatalf("ovl.svg must start with <svg, starts with %q", s[:min(len(s), 12)])
	}
	// The traced canvas, not a 32x32 one: the drawing is scaled by the node, and
	// re-fitting it to 32 units would quantise every curve it exists for.
	if !strings.Contains(s, `viewBox="0 0 728 724"`) {
		t.Error(`ovl.svg must keep the traced canvas "0 0 728 724"`)
	}

	// THIS ASSET IS A DERIVATIVE, AND IT HAS TO SAY SO. Every other symbol in
	// this console is drawn here; this one is a mechanical trace of somebody
	// else's raster, which is a licence question and not a style note. A future
	// reader must not have to guess which kind they are looking at.
	for _, want := range []string{"Traced from a raster", "THIRD-PARTY-NOTICES"} {
		if !strings.Contains(s, want) {
			t.Errorf("ovl.svg does not record its provenance: missing %q", want)
		}
	}

	forbidden := map[string]string{
		"<image":         "an embedded raster does not scale with the node",
		"<filter":        "filters blur at icon size and vanish on a dark canvas",
		"linearGradient": "gradients muddy a flat symbol",
		"radialGradient": "gradients muddy a flat symbol",
		"<script":        "an icon runs nothing",
		"href":           "self-contained: nothing is referenced",
		"url(":           "self-contained: nothing is referenced",
		"data:":          "no raster smuggled in as a data URI",
	}
	for needle, why := range forbidden {
		if strings.Contains(s, needle) {
			t.Errorf("ovl.svg contains %q: %s", needle, why)
		}
	}

	// One flat amber path, even-odd so the leaves and root gaps stay holes
	// rather than filling in.
	if !strings.Contains(s, `fill="#ffaa00"`) {
		t.Error("ovl.svg is not in the transport's amber #ffaa00")
	}
	if !strings.Contains(s, `fill-rule="evenodd"`) {
		t.Error("ovl.svg needs fill-rule=evenodd, or its 27 contours fill each other in")
	}
	if n := strings.Count(s, "<path"); n != 1 {
		t.Errorf("ovl.svg has %d paths; the trace is one", n)
	}
	// Amber, not the status green: green means "healthy" everywhere else in
	// this console, and a status colour used as an identity stops meaning
	// either thing.
	if strings.Contains(s, "#00ff88") {
		t.Error("ovl.svg uses the console's status green, which means 'healthy' elsewhere")
	}
}

// The size is the reason the traced drawing is usable at all, so it is asserted
// rather than left to a constant somebody may "tidy up" later.
func TestTheTreeIsDrawnLargerThanTheRaccoon(t *testing.T) {
	page := string(GraphHTML)

	for _, want := range []string{
		"const avatarSize = 32;",
		"const ovlAvatarSize = 48;",
		"const sizeOf = d => (d.overlay && d.kind !== 'ad') ? ovlAvatarSize : avatarSize;",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("missing %q", want)
		}
	}
	// A domain keeps its own symbol and its own size even if it was learnt over
	// the overlay, which is why sizeOf excludes kind 'ad'.
	if !strings.Contains(page, "d.kind !== 'ad'") {
		t.Error("sizeOf does not exclude domains, so an AD node learnt over the overlay would grow")
	}
	// Everything that is positioned by the symbol has to follow its size, or the
	// larger tree overlaps its own label and its neighbours.
	for _, want := range []string{
		".attr('width', sizeOf)",
		".attr('x', d => -sizeOf(d) / 2)",
		".attr('dy', d => sizeOf(d) / 2 + 8)",
		"d3.forceCollide().radius(d => sizeOf(d) / 2 + 14)",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("missing %q — something is still positioned by a fixed size", want)
		}
	}
	// sizeOf must be declared BEFORE the simulation that uses it: a const in the
	// same function body is in its temporal dead zone until then, so a
	// declaration left further down throws a ReferenceError at render time.
	if strings.Index(page, "const sizeOf =") > strings.Index(page, "d3.forceCollide().radius(d => sizeOf(d)") {
		t.Error("sizeOf is declared after the force simulation that calls it — that is a ReferenceError")
	}
}

func TestTheGraphInlinesTheOverlaySymbolRatherThanFetchingIt(t *testing.T) {
	page := string(GraphHTML)

	if !strings.Contains(page, "const OVL_NODE_URI") {
		t.Fatal("graph.gohtml must define OVL_NODE_URI next to AD_NODE_URI")
	}
	// Defined after AD_NODE_URI, so the three node symbols stay together.
	if strings.Index(page, "const OVL_NODE_URI") < strings.Index(page, "const AD_NODE_URI") {
		t.Error("OVL_NODE_URI is expected after AD_NODE_URI, in the same block")
	}
	if strings.Contains(page, "'/static/ovl.svg'") || strings.Contains(page, `"/static/ovl.svg"`) {
		t.Error("the page must use OVL_NODE_URI, not fetch /static/ovl.svg")
	}
}

// The same guarantee-by-construction as AD_NODE_URI: graph.gohtml is served as
// raw bytes, so the inline copy cannot be generated at build time. A drift
// fails here.
func TestTheInlinedOverlaySymbolIsTheDrawingInTheFile(t *testing.T) {
	page := string(GraphHTML)

	m := regexp.MustCompile("(?s)const OVL_NODE_URI = 'data:image/svg\\+xml,' \\+ encodeURIComponent\\(`(.*?)`\\);").FindStringSubmatch(page)
	if m == nil {
		t.Fatal("OVL_NODE_URI must be: 'data:image/svg+xml,' + encodeURIComponent(`<the svg verbatim>`);")
	}
	inline := m[1]

	if strings.Contains(inline, "${") || strings.Contains(inline, "`") {
		t.Fatal("the inlined svg must not contain template-literal syntax")
	}
	if strings.TrimSpace(inline) != strings.TrimSpace(string(OVLIcon)) {
		t.Errorf("OVL_NODE_URI has drifted from static/ovl.svg\n inline: %s\n file:   %s", inline, OVLIcon)
	}
}

// The raccoon rides in the tree, and it is composed rather than baked in.
//
// Baking it into static/ovl.svg would ship a SECOND copy of the raccoon's 30 kB
// of paths on a page that already inlines RACCOON_URI. So the asset stays the
// transport's symbol and the rider is added by the renderer, which also means
// the two scale together from one constant.
func TestTheRaccoonRidesInTheTreeWithoutASecondCopyOfItself(t *testing.T) {
	page := string(GraphHTML)

	for _, want := range []string{
		`.attr('class', 'ovl-rider')`,
		`.attr('href', RACCOON_URI)`,
		"const riderW = d => sizeOf(d) / 3;",
		// The CONDITION, not the selection it is applied to. This used to read
		// `nodes.filter(...)` and broke when the renderer started building node
		// internals only for entering and shape-changed nodes — a rename that
		// changed nothing about which nodes get a rider. The behaviour is
		// covered by TestOnlyTheTreeCarriesARider in a real browser; what this
		// line is for is the condition itself.
		".filter(d => d.overlay && d.kind !== 'ad')",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("missing %q", want)
		}
	}

	// Aspect from the logo's own viewBox, not a guess: the raccoon is wider
	// than it is tall, and forcing it square would squash the head.
	if !strings.Contains(page, "const riderAspect = 1650 / 2117;") {
		t.Error("the rider does not keep the logo's aspect ratio")
	}
	// Centred by halving its OWN size, not the node's.
	for _, want := range []string{
		".attr('x', d => -riderW(d) / 2)",
		".attr('y', d => -riderW(d) * riderAspect / 2)",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the rider is not centred on its own size: missing %q", want)
		}
	}

	// It has to paint AFTER the symbol, or the tree covers it.
	if strings.Index(page, "'ovl-rider'") < strings.Index(page, "'raccoon-avatar'") {
		t.Error("the rider is appended before the symbol, so the tree paints over it")
	}

	// Only overlay peers carry one. A plain rascal is already the raccoon, and
	// a domain is not an animal at all.
	if !strings.Contains(page, "d.overlay && d.kind !== 'ad'") {
		t.Error("the rider is not restricted to overlay peers")
	}

	// And no second glow: the tree underneath has one, and two shadows at a
	// third of the size blur the figure away.
	if !strings.Contains(page, ".ovl-rider {") || !strings.Contains(page, "filter: none;") {
		t.Error("the rider has no rule turning off the avatar glow it would otherwise inherit")
	}

	// The asset itself must stay free of the raccoon — that is the point.
	if strings.Contains(string(OVLIcon), "st0") || strings.Count(string(OVLIcon), "<path") != 1 {
		t.Error("static/ovl.svg has gained the raccoon's paths; the rider is supposed to be " +
			"composed from the copy the page already carries")
	}
}

// THE CROWN HAS TO BE FINDABLE ON THE TREE, AND IT WAS NOT.
//
// The operator's own node is marked with a crown, fixed at (14,-14). On a 48px
// world tree that spot is inside the amber leaves, so a gold glyph sat gold on
// gold. Two things were tried: moving it onto the rider's head (kept) and a
// dark backing disc for contrast (removed — it read as a hole punched in the
// drawing). The separation now comes from light: a gold glow that breathes.
func TestTheCrownSitsOnTheRidersHeadAndPulses(t *testing.T) {
	page := string(GraphHTML)

	// On the head, derived from the rider's own geometry rather than a magic
	// offset, so it follows if the sizes change again.
	if !strings.Contains(page, "? { x: 0, y: -riderW(d) * riderAspect / 2 - crownFont * 0.45, font: crownFont }") {
		t.Error("the crown is not positioned from the rider's height")
	}
	// A node with no rider keeps the old corner position: there the raccoon IS
	// the node and the crown has dark canvas behind it.
	if !strings.Contains(page, ": { x: 14, y: -14, font: 12 };") {
		t.Error("the non-overlay crown position changed; nothing asked for that")
	}

	// The disc is gone, and must not come back by accident.
	if strings.Contains(page, "node-crown-disc") {
		t.Error("the dark backing disc is back; it reads as a hole in the tree")
	}

	// The glow pulses.
	if !strings.Contains(page, "animation: crown-pulse") {
		t.Fatal("the crown does not pulse")
	}
	if !strings.Contains(page, "@keyframes crown-pulse") {
		t.Fatal("there is no crown-pulse animation defined")
	}
	kf := page[strings.Index(page, "@keyframes crown-pulse"):]
	kf = kf[:strings.Index(kf, "\n        }\n")+12]
	// Gold at both ends, brighter in the middle — a breath, not a blink.
	if strings.Count(kf, "255,211,78") < 2 {
		t.Error("the bright phase is not the console's bright gold")
	}
	// The dark edge has to survive the animation: a keyframe that sets `filter`
	// replaces the .node-badge shadow wholesale, so each frame must carry it.
	if strings.Count(kf, "rgba(0,0,0,0.75)") < 2 {
		t.Error("a keyframe drops the glyph's dark edge, which the keyframe filter " +
			"overrides — the crown would lose its outline mid-cycle")
	}

	// An animation nobody can turn off is a hostile animation. And the crown
	// still has to be findable without it, so the fallback is a held glow and
	// not no glow.
	reduced := page[strings.Index(page, "@media (prefers-reduced-motion: reduce)"):]
	idx := strings.Index(reduced[1:], "@media")
	if idx > 0 {
		reduced = reduced[:idx]
	}
	if !strings.Contains(reduced, ".node-crown") {
		t.Error("the crown's pulse does not honour prefers-reduced-motion")
	}
	if !strings.Contains(reduced, "animation: none") || !strings.Contains(reduced, "drop-shadow") {
		t.Error("with motion reduced the crown must hold a static glow, not lose it")
	}
}

// The node image has to CHOOSE, and the choice has to be ordered: a domain is a
// domain whatever transport reached it, so `ad` is tested before `overlay`.
func TestANodeOnTheOverlayIsDrawnAsTheTreeAndADomainStillAsItself(t *testing.T) {
	page := string(GraphHTML)

	const pick = ".attr('href', d => d.kind === 'ad' ? AD_NODE_URI : d.overlay ? OVL_NODE_URI : RACCOON_URI)"
	if !strings.Contains(page, pick) {
		t.Fatalf("the node image does not pick its symbol as expected; want exactly:\n  %s", pick)
	}
	// The flag comes from the daemon's topology payload, not from the console
	// guessing at an address shape.
	if !strings.Contains(page, "d.overlay") {
		t.Error("nothing reads the overlay flag the topology payload carries")
	}
}
