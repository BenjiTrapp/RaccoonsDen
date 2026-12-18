package static

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// THE LANGUAGE CHIP, AS THE PAGES CARRY IT.
//
// These are source-level guards over the two renderers. They are deliberately
// NOT the behavioural claim — that is implang_browser_test.go, and the
// load-bearing property (which peer resolves to which language) lives in a pure
// Go function in the controller, because the browser lane skips under -short
// and CI runs -short.
//
// What a source guard CAN hold, and these do: that no new peer-reaching fetch
// appeared, that the marks fetch is not awaited, that the two node-sizing paths
// cannot disagree, and that the CC-BY artwork is referenced rather than copied.

// jsFuncBody returns a function's source from a page, by brace counting.
//
// static/clickfix_langnote_test.go's extractJSFunc anchors on a closing brace in
// COLUMN 1, which is how graph.gohtml formats its functions. topology.gohtml
// indents its functions inside a <script> block, so that helper cannot find
// them, and Go's RE2 has no backreference to match the opening indentation.
func jsFuncBody(t *testing.T, page, name string) string {
	t.Helper()
	i := strings.Index(page, "function "+name+"(")
	if i < 0 {
		t.Fatalf("function %s( not found", name)
	}
	open := strings.Index(page[i:], "{")
	if open < 0 {
		t.Fatalf("function %s has no body", name)
	}
	depth := 0
	for j := i + open; j < len(page); j++ {
		switch page[j] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return page[i : j+1]
			}
		}
	}
	t.Fatalf("function %s body is unterminated", name)
	return ""
}

// normJS collapses every run of whitespace to one space.
//
// MANDATORY BEFORE ANY TEXT MATCH ON A PAGE. This branch has hit the
// prose-guard trap five times, and scripts/rust_stage_contract_test.go:354-360
// records the reason: markers, case and LINE BREAKS all have to go before text
// can be matched at all. topology.gohtml's single /api/node-details fetch is a
// one-line template literal; a scan keyed on its spelling breaks the moment
// that line wraps.
func normJS(s string) string { return strings.Join(strings.Fields(s), " ") }

// countEndpointUses counts QUOTED uses of an endpoint path, not every mention.
//
// This exists because the first version of this guard counted raw occurrences
// and went red on a COMMENT in the page that named the endpoint while promising
// not to add one — the prose-guard trap in mirror image. A fetch always quotes
// its path; prose does not.
func countEndpointUses(page, path string) int {
	n := 0
	for _, q := range []string{`"` + path, `'` + path, "`" + path} {
		n += strings.Count(page, q)
	}
	return n
}

func TestTheTopologyPageFetchesNodeDetailsFromExactlyOnePlace(t *testing.T) {
	page := string(TopologyHTML)
	norm := normJS(page)

	// One, and it is the operator's own "Fetch Remote Details" button. The chip
	// must read what that already returned and never trigger it: drawing a
	// topology may not be a discovery action on the target.
	if n := countEndpointUses(norm, "/api/node-details"); n != 1 {
		t.Errorf("the node-details endpoint is used %d times in topology.gohtml, want 1", n)
	}

	// The chip pass itself reaches nothing. A count scoped to one function would
	// watch the wrong lines, so this asserts the drawing code specifically.
	if body := jsFuncBody(t, page, "renderLangChips"); strings.Contains(body, "fetch(") {
		t.Error("renderLangChips fetches something; the chip draws from data already in the page")
	}
	if body := jsFuncBody(t, page, "applyChipGeometry"); strings.Contains(body, "fetch(") {
		t.Error("applyChipGeometry fetches something")
	}

	// And /api/exec is the other door to a peer: graph.gohtml reaches it from a
	// dozen places, and `info <peer>` through it sends to a peer with the string
	// /api/node-details appearing nowhere.
	for _, fn := range []string{"renderLangChips", "applyChipGeometry", "refreshImplMarks"} {
		if body := jsFuncBody(t, page, fn); strings.Contains(body, "/api/exec") {
			t.Errorf("%s reaches /api/exec", fn)
		}
	}
}

func TestTheMarksFetchIsFoldedInAndNotAwaited(t *testing.T) {
	page := string(TopologyHTML)

	if !strings.Contains(page, "/api/impl-marks") {
		t.Fatal("topology.gohtml never fetches the language marks")
	}

	// The refresh's Promise.all waits for its slowest member, and
	// static/graph.gohtml:41686-41699 measures what that costs: /api/topology
	// 5.6s and /api/chat 9.0s on a twelve-node mesh, because pkg/ipc's handleConn
	// calls its handler inline in the read loop so every request queues behind
	// the previous one. A cosmetic chip may not delay the graph.
	i := strings.Index(page, "Promise.all([")
	if i < 0 {
		t.Fatal("the refresh's Promise.all not found")
	}
	end := strings.Index(page[i:], "])")
	if end < 0 {
		t.Fatal("could not bound the Promise.all argument list")
	}
	if strings.Contains(page[i:i+end], "/api/impl-marks") {
		t.Error("the marks fetch is inside Promise.all, so the graph now waits for it")
	}
}

func TestALearnedMarkRedrawsWithoutRestartingTheSimulation(t *testing.T) {
	page := string(TopologyHTML)

	// A mark can arrive at any time, on a mesh whose nodes and edges are stable.
	// It must draw then, not minutes later when an unrelated link flaps — so the
	// marks fetch calls the chip pass itself.
	if body := jsFuncBody(t, page, "refreshImplMarks"); !strings.Contains(body, "renderLangChips(") {
		t.Error("the marks fetch does not redraw the chips, so a learned mark waits for an unrelated change")
	}
	// And a full re-render rebuilds nodeElements, so the chips must come back.
	if body := jsFuncBody(t, page, "renderGraph"); !strings.Contains(body, "renderLangChips(") {
		t.Error("renderGraph does not draw the chips, so they vanish on every re-render")
	}

	// RULING: the language is deliberately NOT a term in lastTopoHash. That hash
	// gates renderGraph(data), which restarts the force simulation — a language
	// change must not re-lay-out the operator's graph. The redraw above is
	// surgical instead.
	i := strings.Index(page, "const hash = ")
	if i < 0 {
		t.Fatal("the render hash not found")
	}
	line := page[i : i+strings.Index(page[i:], "\n")]
	for _, term := range []string{"lang", "implMark", "chip"} {
		if strings.Contains(strings.ToLower(line), term) {
			t.Errorf("the render hash includes %q, so a language change restarts the simulation: %s", term, line)
		}
	}
}

func TestTheChipGeometryComesFromOneFunctionUsedByBothSizingPaths(t *testing.T) {
	page := string(TopologyHTML)
	norm := normJS(page)

	// topology.gohtml sets a node's size in TWO independent places — the render
	// path (circle.core, crown, label) and applySettings (the node-size slider).
	// Written twice, the chip's geometry can be correct on first paint and wrong
	// after the slider moves, or the reverse. One function, called from both, is
	// why they cannot disagree.
	if n := strings.Count(norm, "chipGeometry("); n < 2 {
		t.Errorf("chipGeometry is referenced %d time(s); expected its definition plus at least one caller", n)
	}
	if body := jsFuncBody(t, page, "applyChipGeometry"); !strings.Contains(body, "chipGeometry(") {
		t.Error("applyChipGeometry does not use chipGeometry")
	}
	if body := jsFuncBody(t, page, "applySettings"); !strings.Contains(body, "renderLangChips(") {
		t.Error("applySettings does not resize the chips, so the node-size slider leaves them behind")
	}

	// The radius and offsets must come from settings.nodeSize, not be constants:
	// the mockup's radius-10 disc at (+13, -29) was derived for nodeSize 12 and
	// overlaps the crown's box even there.
	body := jsFuncBody(t, page, "chipGeometry")
	if !strings.Contains(body, "nodeSize") {
		t.Error("chipGeometry ignores nodeSize, so its numbers only hold at one setting")
	}
}

type mascotPage struct {
	name string
	body string
}

// mascotPages is every page that draws a language mark. Task 7 adds
// graph.gohtml to it; keeping the list here means a page that starts drawing a
// mascot without being added is the thing that shows up as a gap, rather than a
// licence condition quietly going unchecked on a second surface.
func mascotPages() []mascotPage {
	return []mascotPage{
		{"topology.gohtml", string(TopologyHTML)},
		{"graph.gohtml", string(GraphHTML)},
	}
}

// ── THE CONSOLE AT / ───────────────────────────────────────────────────────

func TestTheConsolePageStillFetchesNodeDetailsFromExactlyFivePlaces(t *testing.T) {
	norm := normJS(string(GraphHTML))

	// The five that were there before this feature: fetchPeerDetails,
	// fetchNodeTooltipDetails (hover), fetchAllNodeBadges,
	// vncViewerRefreshLoaderState and rmEnsureTargetHostnames.
	//
	// A census scoped to fetchAllNodeBadges would watch nine lines the chip does
	// not touch — the chip draws from its own pass, so a convenience fetch added
	// next to it would be invisible to a function-scoped count.
	if n := countEndpointUses(norm, "/api/node-details"); n != 5 {
		t.Errorf("the node-details endpoint is used %d times in graph.gohtml, want 5", n)
	}

	// /api/exec is the other door to a peer: `info <peer>` through it sends to a
	// peer with the string /api/node-details appearing nowhere.
	for _, fn := range []string{"renderLangChips", "refreshImplMarks", "langOfNode"} {
		body := jsFuncBody(t, string(GraphHTML), fn)
		if strings.Contains(body, "/api/exec") {
			t.Errorf("%s reaches /api/exec", fn)
		}
		if fn != "refreshImplMarks" && strings.Contains(body, "fetch(") {
			t.Errorf("%s fetches something; the chip draws from data already in the page", fn)
		}
	}
}

func TestTheChipPassDoesNotTouchTheBadgeRowOrItsSignature(t *testing.T) {
	page := string(GraphHTML)

	// __badgeSig's comment records the bug it was added to fix: nine animated
	// lightning paths rebuilt every 600 ms, restarting their flip-book from
	// frame zero every poll. Its members are the fields renderNodeBadges
	// BRANCHES on, and the mark is not one of them — it arrives on a different
	// clock, through a different fetch, onto the node datum rather than into
	// `details`. Reading a global in there would make the signature no longer
	// cover everything the function draws from, which is exactly how that bug
	// comes back.
	badges := jsFuncBody(t, page, "renderNodeBadges")
	for _, forbidden := range []string{"implMarks", "langOfNode", "lang-chip"} {
		if strings.Contains(badges, forbidden) {
			t.Errorf("renderNodeBadges references %s; the chip has its own pass for a reason", forbidden)
		}
	}
	if !strings.Contains(normJS(badges), "var sig = [details.os, details.elevated, details.username, details.hostname, details.profile, details.caps, details.latency_ms, details.internet]") {
		t.Error("the __badgeSig expression changed; the chip must not alter it")
	}
}

func TestTheChipPassCoversTheNodesTheBadgeRowSkips(t *testing.T) {
	body := jsFuncBody(t, string(GraphHTML), "langOfNode")

	// fetchAllNodeBadges skips `n.is_self || n.is_controller || n.operator`
	// (graph.gohtml:39010) because probing another operator's node with `info`
	// is noise rather than recon. The chip sends nothing, so it has no such
	// reason — and the design decided the self node is not special-cased. A
	// badge in that row could never have chipped those nodes.
	for _, skip := range []string{"is_self", "is_controller", ".operator"} {
		if strings.Contains(body, skip) {
			t.Errorf("langOfNode skips %s; the chip is not the badge row and sends nothing", skip)
		}
	}
}

func TestADomainNodeNeverWearsALanguageChip(t *testing.T) {
	// A domain is not a host. /api/node-details on `ad:example.com` asks a peer
	// about nothing, and a language chip on a domain would claim this console
	// knows what a DNS name is implemented in.
	body := jsFuncBody(t, string(GraphHTML), "langOfNode")
	if !strings.Contains(body, "'ad'") && !strings.Contains(body, `"ad"`) {
		t.Error("langOfNode does not exclude ad: nodes")
	}
}

func TestTheDetailPanelShowsTheThreeSelfHashesItNowParses(t *testing.T) {
	// The operator reading a node's details is the person who would compare a
	// hash against a feed by hand, and SHA-1 and MD5 are the forms AV/YARA
	// rules are keyed on. nodeDetailsFromInfo parses all three; the panel must
	// not swallow them.
	body := jsFuncBody(t, string(GraphHTML), "buildTooltipDetails")
	for _, key := range []string{"selfsha256", "selfsha1", "selfmd5"} {
		if !strings.Contains(body, key) {
			t.Errorf("the node tooltip does not show details.%s", key)
		}
	}
}

func TestTheMarkControlSaysTheClaimIsSessionOnly(t *testing.T) {
	// The operator layer WINS over the ledger, so it is the one whose silent
	// loss would hurt most — and it is RAM-only by design. setPeerNote
	// (controller/main.go:739-763) answers "Note saved" whether or not it
	// persisted; this must not copy that.
	page := string(TopologyHTML)
	body := jsFuncBody(t, page, "markImplementation")
	if !strings.Contains(body, "/api/impl-mark") {
		t.Fatal("markImplementation does not post to /api/impl-mark")
	}
	low := strings.ToLower(normJS(body + jsFuncBody(t, page, "selectNode")))
	if !strings.Contains(low, "session") {
		t.Error("the mark control never tells the operator the claim is session-scoped")
	}
	// And the control must offer only the two languages plus a clear.
	sel := jsFuncBody(t, page, "selectNode")
	for _, want := range []string{"'rust'", "'go'"} {
		if !strings.Contains(sel, want) {
			t.Errorf("the panel's mark control does not offer %s", want)
		}
	}
}

func TestTheMascotsAreReferencedNotInlined(t *testing.T) {
	// CC-BY ATTACHES TO THE COPY. This page's siblings carry their node marks as
	// inline data URIs (graph.gohtml's RACCOON_URI, AD_NODE_URI, OVL_NODE_URI),
	// and a further inline copy of the gopher would be a copy with no
	// attribution at it — while static/langselector_test.go would stay green,
	// because it scopes EvasionHTML only.
	//
	// Both files are already routed loopback-only by controller/graph.go, so
	// referencing them adds no served asset and the question does not arise.
	for _, page := range mascotPages() {
		if !strings.Contains(page.body, "/static/ferris.svg") {
			t.Errorf("%s does not reference /static/ferris.svg", page.name)
		}
		if !strings.Contains(page.body, "/static/gopher.svg") {
			t.Errorf("%s does not reference /static/gopher.svg", page.name)
		}
		// The embedded SVG sources must not have been pasted in.
		for _, mascot := range []struct{ name, marker string }{
			{"ferris.svg", "ferris"},
			{"gopher.svg", "gopher"},
		} {
			for _, uri := range []string{"data:image/svg+xml;base64,", "data:image/svg+xml,"} {
				idx := 0
				for {
					j := strings.Index(page.body[idx:], uri)
					if j < 0 {
						break
					}
					start := idx + j
					end := start + 400
					if end > len(page.body) {
						end = len(page.body)
					}
					if strings.Contains(strings.ToLower(page.body[start:end]), mascot.marker) {
						t.Errorf("%s inlines %s as a data URI; reference /static/%s instead",
							page.name, mascot.name, mascot.name)
					}
					idx = start + len(uri)
				}
			}
		}
	}
}

// ── GEOMETRY AT EVERY NODE SIZE, BY RUNNING THE SHIPPED FUNCTION ────────────
//
// /topology is the only page with a node-size slider (4..40), the only page
// where applySettings writes the chip's geometry, and the page whose crown the
// mockup's numbers collided with — and there is no browser harness for it
// anywhere in static/. Rather than assert that chipGeometry's body contains the
// string "nodeSize" and leave the clearance to a note, this lifts the SHIPPED
// function out of the page and runs it, which is the move adnode_test.go's
// harness already makes for the page's own code.
//
// It covers all 37 sizes rather than three, which is more than a browser test
// of the rendered result would.
func TestTheChipClearsEverythingAtEveryNodeSizeOnTheTopologyPage(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed; this measures the shipped chipGeometry by running it")
	}

	driver := jsFuncBody(t, string(TopologyHTML), "chipGeometry") + `
const out = [];
for (let ns = 4; ns <= 40; ns++) {
    const g = chipGeometry(ns);
    // The crown: text-anchor middle, baseline at -(nodeSize+6), font-size
    // nodeSize+8. Its em box is about 0.8 above the baseline and 0.2 below.
    const crownHalf = (ns + 8) / 2;
    const crownTop  = -(ns + 6) - 0.8 * (ns + 8);
    const crownBot  = -(ns + 6) + 0.2 * (ns + 8);
    out.push({
        ns: ns, r: g.r, cx: g.cx, cy: g.cy,
        coreGap: Math.hypot(g.cx, g.cy) - ns - g.r,
        crownXGap: (g.cx - g.r) - crownHalf,
        crownYOverlap: (g.cy + g.r > crownTop) && (g.cy - g.r < crownBot),
        labelGap: (ns + 15) - (g.cy + g.r),
    });
}
console.log(JSON.stringify(out));
`
	dir := t.TempDir()
	f := filepath.Join(dir, "chipgeom.js")
	if err := os.WriteFile(f, []byte(driver), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := exec.Command(nodeBin, f).Output()
	if err != nil {
		t.Fatalf("running the shipped chipGeometry: %v\n%s", err, raw)
	}

	var rows []struct {
		NS            float64 `json:"ns"`
		R             float64 `json:"r"`
		CX            float64 `json:"cx"`
		CY            float64 `json:"cy"`
		CoreGap       float64 `json:"coreGap"`
		CrownXGap     float64 `json:"crownXGap"`
		CrownYOverlap bool    `json:"crownYOverlap"`
		LabelGap      float64 `json:"labelGap"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatalf("parsing the geometry: %v\n%s", err, raw)
	}
	if len(rows) != 37 {
		t.Fatalf("got %d sizes, want 37 (the slider's 4..40)", len(rows))
	}

	for _, r := range rows {
		if r.CoreGap <= 0 {
			t.Errorf("nodeSize %.0f: the disc overlaps the node circle (gap %.1f)", r.NS, r.CoreGap)
		}
		// Two shapes separated on ONE axis do not intersect. The chip sits on
		// the upper-right diagonal, so the y ranges may well overlap the
		// crown's — the x separation is what carries it.
		if r.CrownYOverlap && r.CrownXGap <= 0 {
			t.Errorf("nodeSize %.0f: the disc overlaps the crown (xGap %.1f, y ranges overlap)", r.NS, r.CrownXGap)
		}
		if r.LabelGap <= 0 {
			t.Errorf("nodeSize %.0f: the disc reaches the label (gap %.1f)", r.NS, r.LabelGap)
		}
	}

	// AND IT MUST NOT BE FLAT. Equal-at-every-size is the trap
	// topomark_browser_test.go:384-390 already names: a constant passes every
	// clearance check at the default and is wrong at both ends of the slider.
	first, last := rows[0], rows[len(rows)-1]
	if first.CX == last.CX || first.R == last.R {
		t.Errorf("the geometry does not track nodeSize: at 4 it is r=%.1f cx=%.1f, at 40 r=%.1f cx=%.1f",
			first.R, first.CX, last.R, last.CX)
	}
}

func TestASelectedNodeDoesNotRepaintItsChip(t *testing.T) {
	// The chip's own CSS comment says a chip that recoloured on hover "would
	// read as a state change". Hover is handled — `.node:hover .lang-chip` is
	// (0,3,0) and beats `.node:hover circle` at (0,2,1). SELECTION was missed:
	// `.node.selected circle` is (0,2,1) and `.node .lang-chip` only (0,2,0),
	// so selecting a node paints its chip with the accent at 4px and a
	// drop-shadow — the very thing the comment guards against.
	page := string(TopologyHTML)
	if !strings.Contains(page, ".node.selected circle") {
		t.Skip("the selected-node rule this guards against is gone; re-derive the specificity")
	}
	if !strings.Contains(page, ".node.selected .lang-chip") {
		t.Error(".node.selected circle out-specifies .node .lang-chip, so selecting a node repaints its chip")
	}
}

func TestTheTopologyPanelShowsTheHashItJustLearned(t *testing.T) {
	// The spec's Decisions: "The detail panel shows the self-hashes it now
	// parses (selfmd5, selfsha1, selfsha256), not only uses them for the match:
	// the operator reading a node's details is the person who would compare a
	// hash by hand."
	//
	// /topology's panel is where the "Fetch Remote Details" button lives, so it
	// is the surface that CAUSES the learn, and (per the mark control's
	// placement) the one the operator works from. Pressing the button that makes
	// the chip appear and not being shown the hash it matched on is the gap.
	body := jsFuncBody(t, string(TopologyHTML), "fetchNodeDetails")
	for _, key := range []string{"selfsha256", "selfsha1", "selfmd5"} {
		if !strings.Contains(body, key) {
			t.Errorf("/topology's detail panel does not show data.%s", key)
		}
	}
}
