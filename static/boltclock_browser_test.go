package static

// THE CRACKLE MUST NOT COST A FRAME BUDGET AGAIN.
//
// The elevated-privilege marker draws three arcs per node, each a three-frame
// flip-book of two paths: 18 elements. When each of those elements carried its
// own `animation: bolt-flip ... infinite`, a mesh of ten root hosts put 180
// RUNNING ANIMATIONS on the page, and Firefox answered with "This page is
// slowing down Firefox". Measured on the live console at 20x CPU throttle it
// cost half the frame budget — 33.5ms a frame against 18.0ms with the
// animations silenced.
//
// It stayed hidden for a long time because of an unrelated accident: the badge
// probe (/api/node-details) ran behind a serialised IPC handler, timed out
// after 8 seconds, and the console CACHED the error response — so most nodes
// never got a marker at all. Making the IPC handler concurrent fixed the probe
// and the full cost arrived at once. A latent cost that only appears when
// something else gets faster is exactly the kind that needs a test rather than
// a memory.
//
// So this pins the three properties that keep it cheap:
//
//   1. THE MARKER IS STILL DRAWN. A test that only counted animations would
//      pass beautifully against a marker that had been deleted.
//   2. NO PER-ELEMENT ANIMATION. Ten elevated nodes must not add animations;
//      the flip-book is driven by one clock for the whole page.
//   3. IT ACTUALLY MOVES. A clock that never ticks is cheap and wrong — the
//      phase has to advance, or the arcs are a static decoration.
//
// Plus the reduced-motion branch, which was rewritten with the rest and would
// otherwise light the wrong frames: the old rule selected nth-of-type(1) and
// (2), which means nothing under the new data attributes.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/tunnel"
)

// elevatedMeshBrowser serves the console with a mesh whose every probed host
// answers "elevated" — the demo's containerised rascals do exactly that (pid 1,
// root), and it is the state that produced 180 animations.
type elevatedMeshBrowser struct {
	t   *testing.T
	cdp *tunnel.CDPClient
	ctx context.Context
}

const elevatedNodeCount = 12 // of which ten are probed hosts: 10 x 18 = 180 paths

func newElevatedMeshBrowser(t *testing.T) *elevatedMeshBrowser {
	return newElevatedMeshBrowserOpt(t, false)
}

// newElevatedMeshBrowserOpt can set prefers-reduced-motion BEFORE the page
// loads, which is the only way to reach the state a reduced-motion operator
// actually gets: boltClock returns early, so data-bolt-phase is never written
// and the phase-keyed rules can match nothing. Flipping the media feature after
// load leaves the clock already running and the attribute already set — a test
// that did that passed with the reduced-motion block deleted entirely, which is
// precisely the fault it was meant to catch.
func newElevatedMeshBrowserOpt(t *testing.T, reduceMotion bool) *elevatedMeshBrowser {
	t.Helper()
	if testing.Short() {
		t.Skip("needs a real browser; skipped under -short (CI runs -race -short)")
	}
	if _, err := tunnel.FindChrome(); err != nil {
		t.Skipf("no Chrome/Chromium on this host: %v", err)
	}

	ids := make([]string, elevatedNodeCount)
	for i := range ids {
		ids[i] = fmt.Sprintf("12D3KooWBoltNode%02dQwErTyUiOpAsDfGhJkLzXcVbNm", i)
	}
	nodes := make([]map[string]any, 0, len(ids))
	for i, id := range ids {
		n := map[string]any{"id": id}
		switch {
		case i == 0:
			n["is_self"] = true
			n["ip"] = "172.23.0.2"
			n["cidr_range"] = "172.23.0.0/24"
		case i == 1:
			// An operator wears a crown and is deliberately NOT probed, so the
			// count below is over probed hosts only.
			n["operator"] = true
			n["ip"] = "172.23.0.3"
			n["cidr_range"] = "172.23.0.0/24"
		default:
			n["ip"] = fmt.Sprintf("172.23.0.%d", i+10)
			n["cidr_range"] = "172.23.0.0/24"
		}
		nodes = append(nodes, n)
	}
	edges := make([]map[string]any, 0, len(ids))
	for i := 1; i < len(ids); i++ {
		edges = append(edges, map[string]any{"source": ids[0], "target": ids[i]})
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write(GraphHTML)
		case "/api/topology":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"nodes": nodes, "edges": edges})
		case "/api/node-details":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]string{
				"elevated": "true", "os": "linux/arm64", "username": "root",
				"hostname": "bolt-host", "pid": "1", "cwd": "/",
			})
		case "/api/auth-status":
			// The field is `signed`. With anything else the console keeps its
			// sign-in overlay up and the graph renders invisibly underneath —
			// every assertion here would then read a page nobody can see.
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"signed":true,"name":"alice"}`))
		default:
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{}`))
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	port, proc, profileDir, err := tunnel.LaunchHeadless("rd-boltclock")
	if err != nil {
		t.Skipf("could not launch headless Chrome: %v", err)
	}
	t.Cleanup(func() {
		if proc != nil {
			_ = proc.Kill()
			_, _ = proc.Wait()
		}
		_ = os.RemoveAll(profileDir)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	t.Cleanup(cancel)
	cdp := tunnel.NewCDPClient(port)
	if err := cdp.Connect(ctx); err != nil {
		t.Skipf("could not attach to headless Chrome: %v", err)
	}
	t.Cleanup(func() { _ = cdp.Close() })

	// A window with real height: at the headless default the topology panel is
	// about 120px tall and the badge pass has barely anything to decorate.
	if _, err := cdp.Call(ctx, "Emulation.setDeviceMetricsOverride", map[string]any{
		"width": 1500, "height": 1000, "deviceScaleFactor": 1, "mobile": false,
	}); err != nil {
		t.Fatalf("viewport: %v", err)
	}
	if reduceMotion {
		if _, err := cdp.Call(ctx, "Emulation.setEmulatedMedia", map[string]any{
			"features": []map[string]string{{"name": "prefers-reduced-motion", "value": "reduce"}},
		}); err != nil {
			t.Skipf("cannot emulate prefers-reduced-motion here: %v", err)
		}
	}
	if err := cdp.NavigateTo(ctx, srv.URL+"/"); err != nil {
		t.Fatalf("navigate: %v", err)
	}

	b := &elevatedMeshBrowser{t: t, cdp: cdp, ctx: ctx}

	// The markers arrive with the badge pass, which renderTopology schedules
	// 600ms after a poll and which then fetches node by node.
	deadline := time.Now().Add(60 * time.Second)
	for {
		if n := b.count(`.bolt-frame`); n > 0 {
			return b
		}
		if time.Now().After(deadline) {
			t.Fatalf("no elevated marker ever rendered, so there is nothing to " +
				"measure. Check TestEmbeddedInlineJSParsesWithNode first: if the " +
				"console's inline JS threw, the badge pass never runs")
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func (b *elevatedMeshBrowser) eval(js string) string {
	b.t.Helper()
	out, err := b.cdp.Execute(b.ctx, js)
	if err != nil {
		b.t.Fatalf("evaluate: %v", err)
	}
	return strings.Trim(out, `"`)
}

func (b *elevatedMeshBrowser) count(sel string) int {
	b.t.Helper()
	n, _ := strconv.Atoi(b.eval(`String(document.querySelectorAll('` + sel + `').length)`))
	return n
}

// animationNames reports the running animations grouped by name — the number
// that matters, read the way the browser reports it.
func (b *elevatedMeshBrowser) animationNames() map[string]int {
	b.t.Helper()
	raw := b.eval(`(function(){
		var by = {};
		document.getAnimations().forEach(function(a){
			var n = a.animationName || 'unnamed';
			by[n] = (by[n]||0) + 1;
		});
		return JSON.stringify(by);
	})()`)
	out := map[string]int{}
	if err := json.Unmarshal([]byte(strings.ReplaceAll(raw, `\"`, `"`)), &out); err != nil {
		b.t.Fatalf("animation names %q: %v", raw, err)
	}
	return out
}

func TestElevatedMarkerIsDrawnForEveryElevatedHost(t *testing.T) {
	b := newElevatedMeshBrowser(t)

	// Wait for the badge pass to work through every host; it is sequential.
	deadline := time.Now().Add(30 * time.Second)
	var paths, arcs int
	for {
		paths = b.count(`.bolt-frame`)
		arcs = b.count(`.elevated-bolt [data-bolt-arc]`)
		if paths >= 18*(elevatedNodeCount-2) {
			break
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(400 * time.Millisecond)
	}

	// Ten probed hosts, three arcs each, three frames of two paths per arc.
	wantArcs := 3 * (elevatedNodeCount - 2)
	wantPaths := 6 * wantArcs
	if arcs != wantArcs {
		t.Errorf("%d arcs are drawn, want %d (three per elevated host). The "+
			"marker's shape changed, and the animation budget this file guards "+
			"is stated in terms of it", arcs, wantArcs)
	}
	if paths != wantPaths {
		t.Errorf("%d frame paths are drawn, want %d. If this dropped to zero the "+
			"privilege marker is GONE, which is the failure an animation count "+
			"alone would have applauded", paths, wantPaths)
	}
}

func TestTheCrackleCostsNoAnimationPerElement(t *testing.T) {
	b := newElevatedMeshBrowser(t)
	time.Sleep(3 * time.Second) // let every host's badge land

	paths := b.count(`.bolt-frame`)
	if paths == 0 {
		t.Fatal("no marker on the page")
	}
	names := b.animationNames()

	// THE REGRESSION, named. `bolt-flip` was the per-element animation; its
	// return means one animation per path is back.
	if n := names["bolt-flip"]; n > 0 {
		t.Errorf("%d `bolt-flip` animations are running. The flip-book is back to "+
			"one infinite CSS animation per path — %d paths on this page — which "+
			"cost half the frame budget and had Firefox reporting the console as "+
			"slowing the browser down. It is driven by boltClock now; see the "+
			"measurements in the .elevated-bolt CSS block", n, paths)
	}

	// And the general form, so a RENAMED per-element animation is caught too.
	// The console's own furniture runs a handful (the operator crowns, the
	// link glow); what must not happen is a count that scales with the mesh.
	total := 0
	for _, n := range names {
		total += n
	}
	const budget = 16
	if total > budget {
		t.Errorf("%d animations are running with %d marker paths on the page "+
			"(%v). The budget is %d: anything that scales with the number of "+
			"elevated hosts is the fault this guards", total, paths, names, budget)
	}
}

func TestTheClockActuallyAdvancesThePhase(t *testing.T) {
	b := newElevatedMeshBrowser(t)

	// A clock that never ticks is cheap and wrong: the arcs would be a still
	// life. The phase cycles 0-1-2 every 240ms, so a second of sampling must
	// see more than one value.
	seen := map[string]bool{}
	for i := 0; i < 14; i++ {
		seen[b.eval(`String(document.getElementById('topo-svg').getAttribute('data-bolt-phase'))`)] = true
		time.Sleep(110 * time.Millisecond)
	}
	if len(seen) < 2 {
		keys := make([]string, 0, len(seen))
		for k := range seen {
			keys = append(keys, k)
		}
		t.Errorf("the bolt phase never changed (only saw %v) — the arcs are "+
			"static, so the marker reads as decoration rather than a live host", keys)
	}

	// And it stops when there is nothing to animate, instead of ticking over an
	// empty graph for the rest of the session.
	b.eval(`(function(){
		document.querySelectorAll('#topo-svg .elevated-bolt').forEach(function(e){ e.remove(); });
		return 'markers removed';
	})()`)
	stopped := false
	for i := 0; i < 20; i++ {
		if b.eval(`String(boltTimer === null)`) == "true" {
			stopped = true
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !stopped {
		t.Error("the clock keeps ticking with no marker left on the page")
	}
}

func TestReducedMotionShowsTheMarkerWithoutMoving(t *testing.T) {
	b := newElevatedMeshBrowserOpt(t, true)
	time.Sleep(3 * time.Second)

	// No clock at all under reduced motion, which is half the guarantee: the
	// marker must be legible without anything moving.
	if running := b.eval(`String(typeof boltTimer !== 'undefined' && boltTimer !== null)`); running != "false" {
		t.Errorf("the bolt clock is running under prefers-reduced-motion "+
			"(boltTimer!==null is %q): an operator who asked for no motion gets "+
			"a flickering marker", running)
	}

	// EXACTLY ONE FRAME PER ARC — the property, stated precisely.
	//
	// Nothing lit is the failure that matters: boltClock does not start under
	// reduced motion, so it never writes data-bolt-phase, so none of the
	// phase-keyed rules match and WITHOUT this media block the privilege marker
	// would be in the DOM and invisible on screen for every reduced-motion
	// operator. All three frames lit is the other direction, and would draw the
	// flip-book's frames on top of each other as a smear.
	//
	// One frame is two paths: the soft glow and the fine core.
	//
	// Recorded because it cost me a cycle: I first mutated this against the OLD
	// nth-of-type(1)/(2) rule expecting a failure, and it passed — correctly.
	// With the paths grouped per arc, that rule also lights exactly one frame
	// in every arc. It was a different correct implementation, not a bug, and
	// the mutation that does prove this assertion is removing the block.
	raw := b.eval(`(function(){
		var arcs = 0, perArc = [];
		document.querySelectorAll('#topo-svg .elevated-bolt [data-bolt-arc]').forEach(function(arc){
			arcs++;
			var on = 0;
			arc.querySelectorAll('.bolt-frame').forEach(function(f){
				if (getComputedStyle(f).opacity === '1') on++;
			});
			perArc.push(on);
		});
		var bad = perArc.filter(function(n){ return n !== 2; }).length;
		return JSON.stringify({arcs: arcs, wrong: bad, sample: perArc.slice(0, 6)});
	})()`)
	var got struct {
		Arcs, Wrong int
		Sample      []int
	}
	if err := json.Unmarshal([]byte(strings.ReplaceAll(raw, `\"`, `"`)), &got); err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	if got.Arcs == 0 {
		t.Fatal("no arcs on the page")
	}
	if got.Wrong != 0 {
		t.Errorf("%d of %d arcs do not show exactly one frame under reduced "+
			"motion (paths lit per arc, first few: %v; one frame is two paths — "+
			"glow and core). Zero means the marker is invisible for every "+
			"reduced-motion operator; more than one means the flip-book's frames "+
			"are drawn on top of each other", got.Wrong, got.Arcs, got.Sample)
	}
}
