package static

// THE TREE APPEARS ONLY FOR AN OVERLAY PEER. EVERYTHING ELSE STAYS A RACCOON.
//
// The picker is one expression — `d.kind === 'ad' ? AD : d.overlay ? OVL :
// RACCOON` — and a text assertion that the expression exists proves nothing
// about what gets drawn. Three ways it could be wrong and none of them would
// error:
//
//   - the flag goes STICKY. renderTopology carries node state across polls to
//     keep the layout from re-animating, and it copies x/y/vx/vy by id. If it
//     ever carried the whole previous object, a node that stopped being on the
//     overlay would keep its tree for the rest of the session.
//   - a DOMAIN learnt over the overlay grows a tree. AD nodes get their
//     cidr_range from the peer that observed them; one more copied field and
//     a directory would be drawn as a transport.
//   - the SIZE and the image come apart. They are two attributes read from two
//     places; a 48px raccoon or a 32px tree is a drawing nobody chose.
//
// So this feeds the page a mixed topology — one overlay peer, one plain peer,
// one domain — and reads back what the DOM actually holds.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/tunnel"
)

type topoBrowser struct {
	t   *testing.T
	cdp *tunnel.CDPClient
}

func newTopoBrowser(t *testing.T) *topoBrowser {
	t.Helper()
	if testing.Short() {
		t.Skip("needs a real browser; skipped under -short (CI runs -race -short)")
	}
	if _, err := tunnel.FindChrome(); err != nil {
		t.Skipf("no Chrome/Chromium on this host: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{}`))
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(GraphHTML)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	port, proc, profileDir, err := tunnel.LaunchHeadless("rd-topotest")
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

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	cdp := tunnel.NewCDPClient(port)
	if err := cdp.Connect(ctx); err != nil {
		t.Skipf("could not attach to headless Chrome: %v", err)
	}
	t.Cleanup(func() { _ = cdp.Close() })

	b := &topoBrowser{t: t, cdp: cdp}
	if err := cdp.NavigateTo(ctx, srv.URL+"/"); err != nil {
		t.Fatalf("navigate: %v", err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		out, _ := cdp.Execute(ctx, `(function(){try{
			return String(typeof renderTopology==='function');
		}catch(e){return 'err:'+e;}})()`)
		if strings.Contains(out, "true") {
			return b
		}
		if time.Now().After(deadline) {
			t.Fatalf("renderTopology never became available (last answer %q).\n"+
				"If the console's inline JS threw before DOMContentLoaded, every later "+
				"definition is lost — check TestEmbeddedInlineJSParsesWithNode first", out)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// render feeds a topology straight into the renderer, bypassing the poll.
func (b *topoBrowser) render(nodes []map[string]any) {
	b.t.Helper()
	payload, err := json.Marshal(map[string]any{"nodes": nodes, "edges": []any{}})
	if err != nil {
		b.t.Fatalf("marshal: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := b.cdp.Execute(ctx, `(function(){try{
		renderTopology(`+string(payload)+`); return 'ok';
	}catch(e){return 'err:'+e;}})()`)
	if err != nil || !strings.Contains(out, "ok") {
		b.t.Fatalf("renderTopology: %v %s", err, out)
	}
}

// renderWithEdges is render() with links, which the cluster-separation and
// operator-plane checks both need: an edgeless graph has no link elements to
// colour and the layout forces behave differently without them.
func (b *topoBrowser) renderWithEdges(nodes []map[string]any, edges []map[string]any) {
	b.t.Helper()
	payload, err := json.Marshal(map[string]any{"nodes": nodes, "edges": edges})
	if err != nil {
		b.t.Fatalf("marshal: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := b.cdp.Execute(ctx, `(function(){try{
		renderTopology(`+string(payload)+`); return 'ok';
	}catch(e){return 'err:'+e;}})()`)
	if err != nil || !strings.Contains(out, "ok") {
		b.t.Fatalf("renderTopology: %v %s", err, out)
	}
}

// markOf names WHICH symbol the node was drawn with, and at what size.
//
// The href is compared against the page's own constants rather than searched
// for a substring: RACCOON_URI is base64 and the other two are
// encodeURIComponent, so "728 724" never appears literally in either. Asking
// the page which constant it used is exact and survives a change of encoding.
func (b *topoBrowser) markOf(id string) (mark string, size string) {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	q := `(function(){try{
		var els = document.querySelectorAll('#topo-svg .topo-node');
		for (var i=0;i<els.length;i++){
			var d = els[i].__data__;
			if (d && d.id === ` + jsStr(id) + `){
				var img = els[i].querySelector('.raccoon-avatar');
				if (!img) return 'err:no avatar';
				var h = img.getAttribute('href');
				var which = h === OVL_NODE_URI ? 'tree'
						  : h === RACCOON_URI ? 'raccoon'
						  : h === AD_NODE_URI ? 'domain' : 'unknown';
				return which + '|' + img.getAttribute('width');
			}
		}
		return 'err:not rendered';
	}catch(e){return 'err:'+e;}})()`
	out, err := b.cdp.Execute(ctx, q)
	if err != nil {
		b.t.Fatalf("reading the mark of %s: %v", id, err)
	}
	out = strings.Trim(strings.TrimSpace(out), `"`)
	if strings.HasPrefix(out, "err:") {
		b.t.Fatalf("reading the mark of %s: %s", id, out)
	}
	parts := strings.SplitN(out, "|", 2)
	if len(parts) != 2 {
		b.t.Fatalf("unexpected answer for %s: %q", id, out)
	}
	return parts[0], parts[1]
}

// riderCount reports how many raccoon riders the node carries. Only an overlay
// node has one, and it must have exactly one.
func (b *topoBrowser) riderCount(id string) string {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := b.cdp.Execute(ctx, `(function(){try{
		var els = document.querySelectorAll('#topo-svg .topo-node');
		for (var i=0;i<els.length;i++){
			var d = els[i].__data__;
			if (d && d.id === `+jsStr(id)+`) return String(els[i].querySelectorAll('.ovl-rider').length);
		}
		return 'err:not rendered';
	}catch(e){return 'err:'+e;}})()`)
	if err != nil {
		b.t.Fatalf("counting riders on %s: %v", id, err)
	}
	return strings.Trim(strings.TrimSpace(out), `"`)
}

func mixedTopology() []map[string]any {
	return []map[string]any{
		{"id": "peer-on-overlay", "overlay": true, "cidr_range": "overlay"},
		{"id": "peer-on-ip", "ip": "10.0.0.7", "cidr_range": "10.0.0.0/24"},
		// A peer whose address simply failed to parse: no ip, no overlay flag.
		// Before the flag existed this was indistinguishable from an overlay
		// peer, and it must NOT get a tree.
		{"id": "peer-unparsed"},
		{"id": "ad:corp.local", "kind": "ad", "tier": "owned", "overlay": true},
	}
}

func TestOnlyAnOverlayPeerIsDrawnAsTheTree(t *testing.T) {
	b := newTopoBrowser(t)
	b.render(mixedTopology())

	if mark, size := b.markOf("peer-on-overlay"); mark != "tree" || size != "48" {
		t.Errorf("the overlay peer was drawn as %q at %s px, want the tree at 48", mark, size)
	}

	// THE POINT OF THIS TEST. Everything that is not on the overlay keeps the
	// raccoon, at the size it always had.
	for _, id := range []string{"peer-on-ip", "peer-unparsed"} {
		mark, size := b.markOf(id)
		if mark != "raccoon" {
			t.Errorf("%s was drawn as %q; only an overlay peer gets the tree", id, mark)
		}
		if size != "32" {
			t.Errorf("%s is drawn at %s px, want the raccoon's 32", id, size)
		}
	}

	// A domain stays a domain even with the flag set: the picker tests kind
	// first, on purpose. A directory is not a transport.
	if mark, size := b.markOf("ad:corp.local"); mark != "domain" || size != "32" {
		t.Errorf("the domain was drawn as %q at %s px; it carried the overlay flag and "+
			"must ignore it", mark, size)
	}
}

// Only the overlay node carries the raccoon riding in its tree.
func TestOnlyTheTreeCarriesARider(t *testing.T) {
	b := newTopoBrowser(t)
	b.render(mixedTopology())

	if got := b.riderCount("peer-on-overlay"); got != "1" {
		t.Errorf("the overlay peer has %s riders, want exactly 1", got)
	}
	for _, id := range []string{"peer-on-ip", "peer-unparsed", "ad:corp.local"} {
		if got := b.riderCount(id); got != "0" {
			t.Errorf("%s carries %s rider(s); only the tree has one", id, got)
		}
	}
}

// THE FLAG MUST NOT STICK. renderTopology carries layout state across polls by
// id so the graph does not re-animate; if it ever carried the whole previous
// node, a peer that left the overlay would keep its tree for the session.
func TestANodeThatLeavesTheOverlayGoesBackToBeingARaccoon(t *testing.T) {
	b := newTopoBrowser(t)

	b.render([]map[string]any{{"id": "p1", "overlay": true, "cidr_range": "overlay"}})
	if mark, _ := b.markOf("p1"); mark != "tree" {
		t.Fatalf("precondition failed: p1 was drawn as %q, not the tree", mark)
	}

	// Same id, same node — now reported over IP, which is what happens when a
	// bridge is restarted without the overlay.
	b.render([]map[string]any{{"id": "p1", "ip": "10.0.0.7", "cidr_range": "10.0.0.0/24"}})
	mark, size := b.markOf("p1")
	if mark != "raccoon" {
		t.Errorf("p1 was drawn as %q after it stopped being on the overlay — the flag "+
			"is sticky across polls", mark)
	}
	if size != "32" {
		t.Errorf("p1 is still drawn at %s px after leaving the overlay", size)
	}
	if got := b.riderCount("p1"); got != "0" {
		t.Errorf("p1 still carries %s rider(s) after leaving the overlay", got)
	}
}

// ── THE SELECTION RING BELONGS AROUND THE NODE, NOT ACROSS IT ──────────────
//
// The rings are a CSS animation whose keyframes used to carry ABSOLUTE radii
// (14..56), chosen when every node was 32px. The world tree is 48, so the
// brightest part of the pulse sat in the middle of the drawing. selectNode and
// pulseNode are outside renderTopology's scope, which is why they never
// followed the size change — and nothing failed, because a ring in the wrong
// place is still a ring.
//
// The radius is now travel from --sel-r0, published per node from sizeOf. That
// is only checkable in a real browser: the value exists nowhere in the DOM,
// only in the computed style of an animated element.

// ringStartOf pins the animation at its first keyframe and reads the computed
// radius back. Pausing with a zero delay is what makes this a measurement
// rather than a coin flip — unpaused, the sample would land wherever the
// 3.6-second clock happened to be.
func (b *topoBrowser) ringStartOf(id string) string {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := b.cdp.Execute(ctx, `(function(){try{
		var els = document.querySelectorAll('#topo-svg .topo-node');
		for (var i=0;i<els.length;i++){
			var d = els[i].__data__;
			if (d && d.id === `+jsStr(id)+`){
				var ring = els[i].querySelector('.node-select-pulse');
				if (!ring) return 'err:no selection ring';
				ring.style.animationPlayState = 'paused';
				ring.style.animationDelay = '0s';
				var img = els[i].querySelector('.raccoon-avatar');
				return getComputedStyle(ring).r + '|' + img.getAttribute('width');
			}
		}
		return 'err:not rendered';
	}catch(e){return 'err:'+e;}})()`)
	if err != nil {
		b.t.Fatalf("reading the ring of %s: %v", id, err)
	}
	out = strings.Trim(strings.TrimSpace(out), `"`)
	if strings.HasPrefix(out, "err:") {
		b.t.Fatalf("reading the ring of %s: %s", id, out)
	}
	return out
}

func (b *topoBrowser) selectInPage(id string) {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := b.cdp.Execute(ctx, `(function(){try{
		selectNode(`+jsStr(id)+`, '#00ff88'); return 'ok';
	}catch(e){return 'err:'+e;}})()`)
	if err != nil || !strings.Contains(out, "ok") {
		b.t.Fatalf("selectNode(%s): %v %s", id, err, out)
	}
}

func TestTheSelectionRingStartsOutsideTheNodeItMarks(t *testing.T) {
	b := newTopoBrowser(t)
	b.render(mixedTopology())

	cases := []struct {
		id       string
		wantHalf float64 // the node's own half-width
	}{
		{"peer-on-overlay", 24}, // the world tree, 48px
		{"peer-on-ip", 16},      // the raccoon, 32px
	}
	var seen []float64
	for _, tc := range cases {
		b.selectInPage(tc.id)
		got := b.ringStartOf(tc.id)
		parts := strings.SplitN(got, "|", 2)
		if len(parts) != 2 {
			t.Fatalf("unexpected answer for %s: %q", tc.id, got)
		}
		r, err := strconv.ParseFloat(strings.TrimSuffix(parts[0], "px"), 64)
		if err != nil {
			t.Fatalf("%s: could not read the radius from %q: %v", tc.id, parts[0], err)
		}
		half, err := strconv.ParseFloat(parts[1], 64)
		if err != nil {
			t.Fatalf("%s: could not read the width from %q: %v", tc.id, parts[1], err)
		}
		half /= 2
		if half != tc.wantHalf {
			t.Fatalf("precondition failed: %s is drawn at half-width %v, expected %v",
				tc.id, half, tc.wantHalf)
		}
		// THE POINT. Outside the drawing, not across it.
		if r <= half {
			t.Errorf("the selection ring on %s starts at r=%v, inside its own %v px "+
				"half-width — it is drawn ON the node instead of around it", tc.id, r, half)
		}
		seen = append(seen, r)
	}

	// And the two must DIFFER. Equal radii would mean the ring stopped
	// following the node size — which is the whole defect, and a flat value
	// large enough to clear the tree would still pass the check above.
	if len(seen) == 2 && seen[0] == seen[1] {
		t.Errorf("the tree and the raccoon both start their ring at r=%v; the radius "+
			"is flat again and no longer derived from the node's size", seen[0])
	}
}

// ── THE CLUSTER HULL HAS THE SAME PROBLEM AND THE SAME CAUSE ──────────────
//
// Its padding was a flat 25 measured from node CENTRES: 9px of air around a
// 32px raccoon and ONE pixel around the 48px tree. Worse, it was applied by
// scaling each hull vertex away from the CENTROID, which is not a polygon
// offset — a vertex moves along its own ray while the edges leaving it run
// elsewhere, so sideways clearance falls off with distance from the centroid.
// Measured before the fix, on three trees padded by 33: 32.9px of air for the
// node near the centroid, 24.5 and 25.2 for the two far ones, against a tree
// half-width of 24.
//
// Measured by SAMPLING THE RENDERED PATH, not by checking the padding value.
// The hull is a closed Catmull-Rom curve through the padded points and does
// not pass through them in a straight line, so the number that matters is how
// close the drawn curve actually comes to a node centre.

// hullClearances reports, for every node of a cluster, the closest the drawn
// hull comes to its centre, and the half-width it has to clear.
func (b *topoBrowser) hullClearances(cidr string) []struct {
	ID        string
	Clearance float64
	HalfWidth float64
} {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := b.cdp.Execute(ctx, `(function(){try{
		var centres = [];
		document.querySelectorAll('#topo-svg .topo-node').forEach(function(el){
			var d = el.__data__;
			if (!d || (d.cidr_range||'default') !== `+jsStr(cidr)+`) return;
			var img = el.querySelector('.raccoon-avatar');
			centres.push([d.id, d.x, d.y, (+img.getAttribute('width'))/2]);
		});
		if (!centres.length) return 'err:no nodes in that cluster';
		var paths = document.querySelectorAll('#topo-svg .cluster-hull');
		if (!paths.length) return 'err:no hull drawn at all';
		// .cluster-hull carries no id, so this cluster's hull is the one whose
		// sampled points sit closest to this cluster's nodes on average.
		var best = Infinity, bestPath = null;
		paths.forEach(function(p){
			var L = p.getTotalLength(), sum = 0, n = 24;
			for (var i=0;i<n;i++){
				var pt = p.getPointAtLength(L*i/n), near = Infinity;
				centres.forEach(function(c){
					var dx=pt.x-c[1], dy=pt.y-c[2];
					near = Math.min(near, Math.sqrt(dx*dx+dy*dy));
				});
				sum += near;
			}
			if (sum/n < best) { best = sum/n; bestPath = p; }
		});
		if (!bestPath) return 'err:could not match a hull to the cluster';
		var L = bestPath.getTotalLength(), n = 600;
		var per = centres.map(function(){ return Infinity; });
		for (var i=0;i<n;i++){
			var pt = bestPath.getPointAtLength(L*i/n);
			centres.forEach(function(c,k){
				var dx=pt.x-c[1], dy=pt.y-c[2];
				per[k] = Math.min(per[k], Math.sqrt(dx*dx+dy*dy));
			});
		}
		return centres.map(function(c,k){ return c[0]+'='+per[k].toFixed(2)+'/'+c[3]; }).join(' ');
	}catch(e){return 'err:'+e;}})()`)
	if err != nil {
		b.t.Fatalf("measuring the %s hull: %v", cidr, err)
	}
	out = strings.Trim(strings.TrimSpace(out), `"`)
	if strings.HasPrefix(out, "err:") {
		b.t.Fatalf("measuring the %s hull: %s", cidr, out)
	}
	var rows []struct {
		ID        string
		Clearance float64
		HalfWidth float64
	}
	for _, f := range strings.Fields(out) {
		id, rest, ok := strings.Cut(f, "=")
		if !ok {
			b.t.Fatalf("unexpected answer %q", out)
		}
		clr, half, ok := strings.Cut(rest, "/")
		if !ok {
			b.t.Fatalf("unexpected answer %q", out)
		}
		c, err1 := strconv.ParseFloat(clr, 64)
		h, err2 := strconv.ParseFloat(half, 64)
		if err1 != nil || err2 != nil {
			b.t.Fatalf("unexpected answer %q", out)
		}
		rows = append(rows, struct {
			ID        string
			Clearance float64
			HalfWidth float64
		}{id, c, h})
	}
	return rows
}

func TestTheClusterHullStaysOutsideEveryNodeItHolds(t *testing.T) {
	// Each case is a layout the old code got wrong in a different way. The
	// assertion is the same for all of them and is written against the node's
	// OWN half-width as read from the DOM, so a third node size later needs no
	// new case here.
	cases := []struct {
		name  string
		cidr  string
		nodes []map[string]any
	}{
		{
			// Two nodes used to take a separate code path entirely — a hand-made
			// four-point capsule with its own copy of the padding.
			name: "two trees",
			cidr: "overlay",
			nodes: []map[string]any{
				{"id": "ovl-1", "overlay": true, "cidr_range": "overlay"},
				{"id": "ovl-2", "overlay": true, "cidr_range": "overlay"},
			},
		},
		{
			name: "three trees",
			cidr: "overlay",
			nodes: []map[string]any{
				{"id": "ovl-1", "overlay": true, "cidr_range": "overlay"},
				{"id": "ovl-2", "overlay": true, "cidr_range": "overlay"},
				{"id": "ovl-3", "overlay": true, "cidr_range": "overlay"},
			},
		},
		{
			// THE CASE A PER-CLUSTER PADDING WOULD HAVE HIDDEN. One tree among
			// raccoons: the hull has to bulge around the tree without pushing
			// the raccoons' own edge out, so a single padding taken from the
			// largest node in the cluster would pass this test while making
			// every mixed hull baggy.
			name: "one tree among raccoons",
			cidr: "10.0.0.0/24",
			nodes: []map[string]any{
				{"id": "mix-tree", "overlay": true, "cidr_range": "10.0.0.0/24"},
				{"id": "mix-r1", "ip": "10.0.0.2", "cidr_range": "10.0.0.0/24"},
				{"id": "mix-r2", "ip": "10.0.0.3", "cidr_range": "10.0.0.0/24"},
				{"id": "mix-r3", "ip": "10.0.0.4", "cidr_range": "10.0.0.0/24"},
			},
		},
		{
			name: "raccoons only",
			cidr: "10.0.0.0/24",
			nodes: []map[string]any{
				{"id": "r1", "ip": "10.0.0.2", "cidr_range": "10.0.0.0/24"},
				{"id": "r2", "ip": "10.0.0.3", "cidr_range": "10.0.0.0/24"},
				{"id": "r3", "ip": "10.0.0.4", "cidr_range": "10.0.0.0/24"},
				{"id": "r4", "ip": "10.0.0.5", "cidr_range": "10.0.0.0/24"},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := newTopoBrowser(t)
			b.render(tc.nodes)
			// The hull is drawn from simulated positions; let the layout settle.
			time.Sleep(2500 * time.Millisecond)

			rows := b.hullClearances(tc.cidr)
			if len(rows) != len(tc.nodes) {
				t.Fatalf("measured %d nodes, expected %d", len(rows), len(tc.nodes))
			}
			for _, r := range rows {
				if r.Clearance <= r.HalfWidth {
					t.Errorf("the hull comes within %.1f px of %s, whose half-width is "+
						"%.0f — the curve runs through the drawing",
						r.Clearance, r.ID, r.HalfWidth)
				}
				// And the raccoons must not have LOST air either: the old flat
				// 25 is the look being preserved, so anything under ~24 for a
				// 32px node means the hull tightened where it should not have.
				if r.HalfWidth == 16 && r.Clearance < 24 {
					t.Errorf("the hull is only %.1f px from the raccoon %s; the flat "+
						"padding it replaces gave about 25", r.Clearance, r.ID)
				}
			}
		})
	}
}

// ── CLUSTERS GET THEIR OWN PATCH OF CANVAS ────────────────────────────────
//
// Nothing used to hold clusters apart: the forces knew about links, charge and
// collisions, all of which are per-NODE, so two clusters could interleave and
// their hulls crossed. Two outlines through one blob reads as a drawing error,
// not as two groups.
//
// Measured with isPointInFill against the RENDERED path rather than from the
// anchor positions, because the hull is a Catmull-Rom curve around padded point
// rings — where its outline actually goes is not where the maths says the
// centres are.
func (b *topoBrowser) viewport(w, h int) {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := b.cdp.Call(ctx, "Emulation.setDeviceMetricsOverride", map[string]any{
		"width": w, "height": h, "deviceScaleFactor": 1, "mobile": false,
	}); err != nil {
		b.t.Fatalf("viewport %dx%d: %v", w, h, err)
	}
	time.Sleep(400 * time.Millisecond)
}

// hullOverlap returns, for every ordered pair of hulls, how many of 300 sampled
// points on one outline fall inside the other's fill.
func (b *topoBrowser) hullOverlap() []int {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := b.cdp.Execute(ctx, `(function(){try{
		var hulls = [].slice.call(document.querySelectorAll('#topo-svg .cluster-hull'));
		if (hulls.length < 2) return 'err:fewer than two hulls were drawn';
		var svg = document.getElementById('topo-svg'), res = [];
		for (var i=0;i<hulls.length;i++) for (var j=0;j<hulls.length;j++) {
			if (i===j) continue;
			var A=hulls[i], B=hulls[j], L=A.getTotalLength(), inside=0, n=300;
			for (var k=0;k<n;k++){
				var pt=A.getPointAtLength(L*k/n);
				var p=svg.createSVGPoint(); p.x=pt.x; p.y=pt.y;
				if (B.isPointInFill(p)) inside++;
			}
			res.push(inside);
		}
		return res.join(',');
	}catch(e){return 'err:'+e;}})()`)
	if err != nil {
		b.t.Fatalf("measuring hull overlap: %v", err)
	}
	out = strings.Trim(strings.TrimSpace(out), `"`)
	if strings.HasPrefix(out, "err:") {
		b.t.Fatalf("measuring hull overlap: %s", out)
	}
	var counts []int
	for _, f := range strings.Split(out, ",") {
		n, err := strconv.Atoi(f)
		if err != nil {
			b.t.Fatalf("unexpected answer %q", out)
		}
		counts = append(counts, n)
	}
	return counts
}

// nodesOutsideThePane counts nodes the automatic topoFit left off-screen.
// forceCenter was removed when the cluster anchors went in — it pulled every
// node at the midpoint and fought the anchors for the same nodes — so this is
// the check that nothing drifts out of sight as a result.
func (b *topoBrowser) nodesOutsideThePane() string {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := b.cdp.Execute(ctx, `(function(){try{
		var svg=document.getElementById('topo-svg'), sb=svg.getBoundingClientRect();
		var off=0, tot=0;
		document.querySelectorAll('#topo-svg .topo-node').forEach(function(el){
			tot++;
			var r=el.getBoundingClientRect();
			if (r.left < sb.left-1 || r.right > sb.right+1 ||
			    r.top < sb.top-1 || r.bottom > sb.bottom+1) off++;
		});
		return off+'/'+tot;
	}catch(e){return 'err:'+e;}})()`)
	if err != nil {
		b.t.Fatalf("checking visibility: %v", err)
	}
	return strings.Trim(strings.TrimSpace(out), `"`)
}

// demoLikeTopology mirrors what the full-live demo actually produces: two
// operators and six relays in a /24, four overlay victims, and an anchor wired
// to everything. The anchor matters — a node connected to every cluster is what
// dragged them together, and a test without one passes while the real graph
// still overlaps.
func demoLikeTopology() ([]map[string]any, []map[string]any) {
	nodes := []map[string]any{
		{"id": "alice", "ip": "172.23.0.2", "cidr_range": "172.23.0.0/24",
			"operator": true, "opName": "alice"},
		{"id": "carol", "ip": "172.23.0.5", "cidr_range": "172.23.0.0/24",
			"operator": true, "opName": "carol"},
	}
	for i := 0; i < 6; i++ {
		nodes = append(nodes, map[string]any{
			"id": fmt.Sprintf("relay-%d", i),
			"ip": fmt.Sprintf("172.23.0.1%d", i), "cidr_range": "172.23.0.0/24"})
	}
	for i := 0; i < 4; i++ {
		nodes = append(nodes, map[string]any{
			"id": fmt.Sprintf("tree-%d", i), "overlay": true, "cidr_range": "overlay"})
	}
	edges := []map[string]any{{"source": "alice", "target": "carol"}}
	for _, n := range nodes {
		if n["id"] != "alice" && n["id"] != "carol" {
			edges = append(edges, map[string]any{"source": "alice", "target": n["id"]})
		}
	}
	return nodes, edges
}

func TestTheClusterHullsDoNotRunThroughEachOther(t *testing.T) {
	// Both shapes. The wide-and-short one is not academic: it is what broke the
	// first attempt, which sized the cluster ring from Math.min(w, h) — a
	// 756x122 pane gave a 39px radius and put two anchors 78px apart with 48px
	// nodes between them. The radius comes from the clusters' own footprints now.
	for _, vp := range [][2]int{{1440, 900}, {1280, 300}} {
		t.Run(fmt.Sprintf("%dx%d", vp[0], vp[1]), func(t *testing.T) {
			b := newTopoBrowser(t)
			b.viewport(vp[0], vp[1])
			nodes, edges := demoLikeTopology()
			b.renderWithEdges(nodes, edges)
			// Long enough for the layout AND the automatic topoFit at 1200ms.
			time.Sleep(6 * time.Second)

			for i, n := range b.hullOverlap() {
				if n > 0 {
					t.Errorf("hull pair %d: %d of 300 sampled outline points fall inside "+
						"the other hull — the two clusters are interleaved", i, n)
				}
			}
			if got := b.nodesOutsideThePane(); !strings.HasPrefix(got, "0/") {
				t.Errorf("%s nodes sit outside the visible pane after topoFit; removing "+
					"forceCenter must not push content out of sight", got)
			}
		})
	}
}

// ── THE OPERATOR PLANE IS MARKED, AND ONLY WHERE IT EXISTS ────────────────
//
// A link between two operators is an ordinary libp2p connection — same
// transport, same PSK. What differs is what runs through it: pkg/opchat seals
// chat content to the operator set, so the rascals relaying the topic hold no
// operator key and cannot decrypt it. The red edge says "both ends are
// operators, so this link also carries traffic the mesh forwards blind".
//
// The trap is marking too much. An operator-to-rascal link carries ordinary
// tasking and must stay green, or the colour stops meaning anything.
func (b *topoBrowser) operatorPlaneEdges() []string {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := b.cdp.Execute(ctx, `(function(){try{
		var out=[];
		document.querySelectorAll('#topo-svg .topo-link.op-plane').forEach(function(el){
			var d=el.__data__;
			var a=(d.source&&d.source.id)||d.source, z=(d.target&&d.target.id)||d.target;
			out.push([a,z].sort().join('~'));
		});
		return out.sort().join(' ');
	}catch(e){return 'err:'+e;}})()`)
	if err != nil {
		b.t.Fatalf("reading the operator edges: %v", err)
	}
	out = strings.Trim(strings.TrimSpace(out), `"`)
	if strings.HasPrefix(out, "err:") {
		b.t.Fatalf("reading the operator edges: %s", out)
	}
	if out == "" {
		return nil
	}
	return strings.Fields(out)
}

func TestOnlyALinkBetweenTwoOperatorsIsDrawnRed(t *testing.T) {
	b := newTopoBrowser(t)
	b.viewport(1440, 900)
	nodes, edges := demoLikeTopology()
	b.renderWithEdges(nodes, edges)
	time.Sleep(2 * time.Second)

	got := b.operatorPlaneEdges()
	want := []string{"alice~carol"}
	if len(got) != len(want) || (len(got) == 1 && got[0] != want[0]) {
		t.Errorf("the red edges are %v, want %v. alice is wired to every node here, "+
			"so marking a link merely because ONE end is an operator would light up "+
			"the whole graph", got, want)
	}

	// And the red one must say what it means. A colour with no explanation
	// invites the reading "a different protocol", which is not what this is.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tip, err := b.cdp.Execute(ctx, `(function(){try{
		var t = document.querySelector('#topo-svg .topo-link.op-plane title');
		return t ? t.textContent : '(none)';
	}catch(e){return 'err:'+e;}})()`)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"operator plane", "cannot decrypt"} {
		if !strings.Contains(tip, want) {
			t.Errorf("the red edge's tooltip does not mention %q: %s", want, tip)
		}
	}

	// TWO STROKES, PALE, AND NOT AN ALARM. The first version was a solid 2.5px
	// line at 85% opacity, which in this console reads as elevated-or-failed —
	// red is the alarm colour here. What this marks is a healthy link, so it has
	// to be noticeable and calm: a breathing halo under a pale dashed core,
	// after PurpleSkjaldborg's VPN tunnels.
	page := string(GraphHTML)
	core := page[strings.Index(page, "#topo-svg .topo-link.op-plane {"):]
	core = core[:strings.Index(core, "}")]
	halo := page[strings.Index(page, "#topo-svg .op-glow {"):]
	halo = halo[:strings.Index(halo, "}")]

	if !strings.Contains(core, "var(--red") || !strings.Contains(halo, "var(--red") {
		t.Error("the operator link is not drawn in the theme's red")
	}
	// Pale: the old 0.85 was the problem, so the opacity has to have come down.
	for _, tc := range []struct{ what, rule string }{{"core", core}, {"halo", halo}} {
		m := regexp.MustCompile(`stroke-opacity:\s*([0-9.]+)`).FindStringSubmatch(tc.rule)
		if m == nil {
			t.Errorf("the %s sets no stroke-opacity, so it cannot be pale", tc.what)
			continue
		}
		v, err := strconv.ParseFloat(m[1], 64)
		if err != nil || v > 0.5 {
			t.Errorf("the %s is drawn at opacity %s; it reads as an alarm rather than "+
				"a calm marker", tc.what, m[1])
		}
	}
	// Colour is still not the only channel: the core is dashed and the halo is
	// several times an ordinary link's width.
	if !strings.Contains(core, "stroke-dasharray") {
		t.Error("the operator core is not dashed; at this opacity colour would be " +
			"the only thing distinguishing it")
	}
	if !strings.Contains(halo, "stroke-width") {
		t.Error("the halo has no width of its own")
	}
	// Softly glowing, i.e. animated — and it must hold still for anyone who
	// asked for less motion.
	if !strings.Contains(halo, "animation") {
		t.Error("the halo does not breathe, so it is a wide flat stroke rather than " +
			"a glow")
	}
	if !strings.Contains(page, "@keyframes op-plane-breathe") {
		t.Error("the breathing keyframes are missing")
	}
	reduced := page[strings.Index(page, "@media (prefers-reduced-motion: reduce)"):]
	if !strings.Contains(reduced[:min(1200, len(reduced))], "op-glow") {
		t.Error("the operator link keeps animating under prefers-reduced-motion")
	}

	// The halo lives in its own layer BEFORE the links, or a 6px translucent
	// stroke paints over the thin lines beside it. Checked on the LAYER
	// CREATION order, which is where the stacking is now decided — this used to
	// look for the link join's source text and broke when the renderer stopped
	// recreating its layers on every poll.
	gi := strings.Index(page, `glow:     topoG.append('g')`)
	li := strings.Index(page, `links:    topoG.append('g')`)
	ni := strings.Index(page, `nodes:    topoG.append('g')`)
	if gi < 0 || li < 0 || ni < 0 {
		t.Fatal("the drawing layers are not created in one place any more")
	}
	if !(gi < li && li < ni) {
		t.Errorf("the layers are stacked wrongly (glow %d, links %d, nodes %d): the "+
			"halo must be under the links and both under the nodes", gi, li, ni)
	}
}

// The halo is one extra element per operator link and NOT per link, which is
// the mistake that would quietly double every line in the graph.
func TestTheHaloExistsOnlyForOperatorLinks(t *testing.T) {
	b := newTopoBrowser(t)
	b.viewport(1440, 900)
	nodes, edges := demoLikeTopology()
	b.renderWithEdges(nodes, edges)
	time.Sleep(2 * time.Second)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := b.cdp.Execute(ctx, `(function(){try{
		return [document.querySelectorAll('#topo-svg .op-glow').length,
		        document.querySelectorAll('#topo-svg .topo-link.op-plane').length,
		        document.querySelectorAll('#topo-svg .topo-link').length].join(',');
	}catch(e){return 'err:'+e;}})()`)
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Split(strings.Trim(strings.TrimSpace(out), `"`), ",")
	if len(f) != 3 {
		t.Fatalf("unexpected answer %q", out)
	}
	if f[0] != f[1] {
		t.Errorf("%s halos for %s operator links: they must come in pairs", f[0], f[1])
	}
	if f[0] != "1" {
		t.Errorf("expected exactly one operator link in this topology, got %s", f[0])
	}
	if f[2] == f[0] {
		t.Errorf("every link got a halo (%s of %s); only operator links carry one",
			f[0], f[2])
	}
}

// A graph with no second operator must have no red edges at all — the common
// case, and the one where a bug would be invisible because there is nothing to
// compare against.
func TestASoloOperatorProducesNoRedEdges(t *testing.T) {
	b := newTopoBrowser(t)
	b.viewport(1440, 900)
	b.renderWithEdges([]map[string]any{
		{"id": "alice", "ip": "172.23.0.2", "cidr_range": "172.23.0.0/24", "operator": true},
		{"id": "r1", "ip": "172.23.0.3", "cidr_range": "172.23.0.0/24"},
		{"id": "r2", "ip": "172.23.0.4", "cidr_range": "172.23.0.0/24"},
	}, []map[string]any{
		{"source": "alice", "target": "r1"},
		{"source": "alice", "target": "r2"},
		{"source": "r1", "target": "r2"},
	})
	time.Sleep(2 * time.Second)
	if got := b.operatorPlaneEdges(); len(got) != 0 {
		t.Errorf("a mesh with one operator has red edges %v; there is no operator "+
			"plane between an operator and a rascal", got)
	}
}

// ── A POLL THAT CHANGES NOTHING MUST TOUCH NOTHING ────────────────────────
//
// renderTopology used to open with `topoG.selectAll('*').remove()` and carry
// the coordinates over by id. That hid the layout jump and nothing else: every
// <image> was recreated, every CSS animation restarted from frame zero, and the
// selection rings — which live inside the node groups — were destroyed and
// re-added.
//
// The worst case is the one that prompted the change. An elevated node wears a
// flip-book of nine lightning paths with staggered animation delays, and
// renderNodeBadges rebuilt it 600 ms after every render, so the bolts reset
// every ten seconds.
//
// These assertions are only possible in a browser, because what they check is
// ELEMENT IDENTITY and ANIMATION TIME — neither of which exists in the markup.
func TestAnUnchangedPollReusesTheSameElementsAndKeepsTheAnimationsRunning(t *testing.T) {
	b := newTopoBrowser(t)
	b.viewport(1440, 900)
	nodes, edges := demoLikeTopology()
	b.renderWithEdges(nodes, edges)
	time.Sleep(2500 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Tag every node group and every link, select one node so its rings exist,
	// and note where the crown's animation has got to.
	stamp, err := b.cdp.Execute(ctx, `(function(){try{
		selectNode('peer-tagged-later', '#00ff88');
		return 'ok';
	}catch(e){return 'ok';}})()`)
	_ = stamp
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.cdp.Execute(ctx, `(function(){
		selectNode('alice', '#00ff88');
		window.__tag = 0;
		document.querySelectorAll('#topo-svg .topo-node').forEach(function(el){
			el.__tag = ++window.__tag; });
		document.querySelectorAll('#topo-svg .topo-link').forEach(function(el){
			el.__ltag = ++window.__tag; });
		return 'ok';})()`); err != nil {
		t.Fatal(err)
	}
	time.Sleep(900 * time.Millisecond)

	before, err := b.cdp.Execute(ctx, `(function(){try{
		var a = document.querySelectorAll('#topo-svg .node-crown');
		var t = 0;
		if (a.length && a[0].getAnimations) {
			var an = a[0].getAnimations();
			if (an.length) t = an[0].currentTime || 0;
		}
		return [document.querySelectorAll('#topo-svg .node-select-pulse').length,
		        Math.round(t)].join(',');
	}catch(e){return 'err:'+e;}})()`)
	if err != nil || strings.Contains(before, "err:") {
		t.Fatalf("before: %v %s", err, before)
	}

	// The SAME topology again — exactly what a poll with no change delivers.
	b.renderWithEdges(nodes, edges)
	time.Sleep(900 * time.Millisecond)

	after, err := b.cdp.Execute(ctx, `(function(){try{
		var untagged = 0, total = 0;
		document.querySelectorAll('#topo-svg .topo-node').forEach(function(el){
			total++; if (!el.__tag) untagged++; });
		var luntagged = 0, ltotal = 0;
		document.querySelectorAll('#topo-svg .topo-link').forEach(function(el){
			ltotal++; if (!el.__ltag) luntagged++; });
		var dup = 0;
		document.querySelectorAll('#topo-svg .topo-node').forEach(function(el){
			if (el.querySelectorAll('.raccoon-avatar').length > 1) dup++; });
		var a = document.querySelectorAll('#topo-svg .node-crown');
		var ct = 0;
		if (a.length && a[0].getAnimations) {
			var an = a[0].getAnimations();
			if (an.length) ct = an[0].currentTime || 0;
		}
		return [untagged, total, luntagged, ltotal, dup,
		        document.querySelectorAll('#topo-svg .node-select-pulse').length,
		        Math.round(ct)].join(',');
	}catch(e){return 'err:'+e;}})()`)
	if err != nil || strings.Contains(after, "err:") {
		t.Fatalf("after: %v %s", err, after)
	}

	bf := strings.Split(strings.Trim(strings.TrimSpace(before), `"`), ",")
	af := strings.Split(strings.Trim(strings.TrimSpace(after), `"`), ",")
	if len(bf) != 2 || len(af) != 7 {
		t.Fatalf("unexpected answers %q / %q", before, after)
	}
	num := func(s string) int { n, _ := strconv.Atoi(s); return n }

	// THE POINT: not one element was replaced.
	if num(af[0]) != 0 {
		t.Errorf("%s of %s node groups were recreated by a poll that changed nothing; "+
			"the renderer is still tearing down instead of updating", af[0], af[1])
	}
	if num(af[2]) != 0 {
		t.Errorf("%s of %s links were recreated by an unchanged poll", af[2], af[3])
	}
	// And nothing was added twice, which is the failure mode of building node
	// internals on the merged selection instead of on enter.
	if num(af[4]) != 0 {
		t.Errorf("%s node groups carry more than one avatar: the internals are being "+
			"appended again on every poll", af[4])
	}
	// The selection survives. Its rings are children of the node group, so they
	// are the most direct witness that the group was not replaced.
	if num(bf[0]) == 0 {
		t.Fatal("precondition failed: selecting a node produced no rings")
	}
	if num(af[5]) != num(bf[0]) {
		t.Errorf("the selection had %s rings and now has %s: the selection is lost on "+
			"every poll", bf[0], af[5])
	}
	// The crown's pulse kept running rather than restarting. currentTime going
	// BACKWARDS is the restart this change exists to prevent.
	if num(bf[1]) > 0 && num(af[6]) < num(bf[1]) {
		t.Errorf("the crown's animation went from %s ms back to %s ms: it restarted",
			bf[1], af[6])
	}
}

// A node that LEAVES must go, and a new one must arrive. Reuse must not become
// "never change anything".
func TestANodeThatArrivesOrLeavesIsStillDrawnCorrectly(t *testing.T) {
	b := newTopoBrowser(t)
	b.viewport(1440, 900)
	nodes, edges := demoLikeTopology()
	b.renderWithEdges(nodes, edges)
	time.Sleep(2 * time.Second)

	count := func() int {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		out, err := b.cdp.Execute(ctx,
			`String(document.querySelectorAll('#topo-svg .topo-node').length)`)
		if err != nil {
			t.Fatal(err)
		}
		n, _ := strconv.Atoi(strings.Trim(strings.TrimSpace(out), `"`))
		return n
	}
	full := count()
	if full != len(nodes) {
		t.Fatalf("precondition: %d groups for %d nodes", full, len(nodes))
	}

	// One peer drops off.
	b.renderWithEdges(nodes[:len(nodes)-1], []map[string]any{})
	time.Sleep(1500 * time.Millisecond)
	if got := count(); got != full-1 {
		t.Errorf("after a peer left there are %d groups, want %d: exit() is not "+
			"removing it", got, full-1)
	}

	// And it comes back.
	b.renderWithEdges(nodes, edges)
	time.Sleep(1500 * time.Millisecond)
	if got := count(); got != full {
		t.Errorf("after the peer returned there are %d groups, want %d", got, full)
	}
}

// A node whose SHAPE changes has to be redrawn — reuse must not freeze a stale
// picture. The sharpest case is a peer that becomes an operator: it gains a
// crown and a different glow.
func TestANodeThatBecomesAnOperatorIsRedrawn(t *testing.T) {
	b := newTopoBrowser(t)
	b.viewport(1440, 900)
	plain := []map[string]any{
		{"id": "alice", "ip": "172.23.0.2", "cidr_range": "172.23.0.0/24",
			"operator": true, "opName": "alice"},
		{"id": "p1", "ip": "172.23.0.3", "cidr_range": "172.23.0.0/24"},
	}
	b.renderWithEdges(plain, []map[string]any{{"source": "alice", "target": "p1"}})
	time.Sleep(1800 * time.Millisecond)

	crowns := func() int {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		out, err := b.cdp.Execute(ctx, `(function(){
			var n = 0;
			document.querySelectorAll('#topo-svg .topo-node').forEach(function(el){
				if (el.__data__ && el.__data__.id === 'p1')
					n = el.querySelectorAll('.node-crown').length;
			});
			return String(n);})()`)
		if err != nil {
			t.Fatal(err)
		}
		n, _ := strconv.Atoi(strings.Trim(strings.TrimSpace(out), `"`))
		return n
	}
	if got := crowns(); got != 0 {
		t.Fatalf("precondition: a plain peer already has %d crowns", got)
	}

	promoted := []map[string]any{plain[0], {
		"id": "p1", "ip": "172.23.0.3", "cidr_range": "172.23.0.0/24",
		"operator": true, "opName": "bob", "opVerified": true,
	}}
	b.renderWithEdges(promoted, []map[string]any{{"source": "alice", "target": "p1"}})
	time.Sleep(1800 * time.Millisecond)
	if got := crowns(); got != 1 {
		t.Errorf("a peer that became an operator has %d crowns, want 1: reusing the "+
			"group has frozen a stale drawing", got)
	}
}

// ── THE CACHED GRAPH IS A GUESS, AND SAYS SO ──────────────────────────────
//
// The first paint waits on /api/topology, which carries a ~3s collection
// window and queues behind everything else the page asked for: measured at 5.6
// to 12 seconds on a twelve-node mesh, because pkg/ipc's handleConn runs its
// handler inline in the read loop and one slow request holds the rest.
//
// So the last known shape is drawn immediately. The danger is obvious and is
// the thing these tests pin: a C2 console that shows a peer as present when it
// is gone is WORSE than one that shows nothing, because an operator acts on it.
// Cached nodes are therefore marked, dimmed, disclaimed in words — and dropped
// the moment a real collection does not mention them.
func TestTheCachedGraphIsDrawnAsUnconfirmedAndThenReplaced(t *testing.T) {
	b := newTopoBrowser(t)
	b.viewport(1440, 900)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Seed the cache the way a previous session would have left it: three peers,
	// one of which will be gone by the time the mesh answers.
	seed := `{"ts": Date.now(), "nodes":[
		{"id":"stays-1","ip":"10.0.0.2","cidr_range":"10.0.0.0/24","x":200,"y":200},
		{"id":"stays-2","ip":"10.0.0.3","cidr_range":"10.0.0.0/24","x":260,"y":220},
		{"id":"gone","ip":"10.0.0.9","cidr_range":"10.0.0.0/24","x":320,"y":240}],
		"edges":[{"source":"stays-1","target":"stays-2"}]}`
	if _, err := b.cdp.Execute(ctx, `(function(){
		var o = `+seed+`;
		localStorage.setItem('raccden-topo-' + location.host, JSON.stringify(o));
		return 'ok';})()`); err != nil {
		t.Fatal(err)
	}

	// Draw from the cache, exactly as the page does on load.
	out, err := b.cdp.Execute(ctx, `(function(){try{
		var drew = topoCacheDraw();
		return [drew,
		        document.querySelectorAll('#topo-svg .topo-node').length,
		        document.querySelectorAll('#topo-svg .topo-node.unconfirmed').length,
		        (document.getElementById('topo-cache-note')||{}).style ?
		          getComputedStyle(document.getElementById('topo-cache-note')).display : '?',
		        (document.getElementById('topo-cache-note')||{}).textContent || ''
		       ].join('|');
	}catch(e){return 'err:'+e;}})()`)
	if err != nil || strings.Contains(out, "err:") {
		t.Fatalf("drawing from cache: %v %s", err, out)
	}
	f := strings.Split(strings.Trim(strings.TrimSpace(out), `"`), "|")
	if len(f) < 5 {
		t.Fatalf("unexpected answer %q", out)
	}
	if f[0] != "true" {
		t.Fatal("topoCacheDraw() refused a fresh cache entry")
	}
	if f[1] != "3" {
		t.Errorf("the cache held three peers and %s were drawn", f[1])
	}
	// EVERY cached node is marked. One unmarked node is a node an operator
	// would read as confirmed.
	if f[2] != f[1] {
		t.Errorf("%s of %s cached nodes are marked unconfirmed; the rest read as "+
			"present when nothing has confirmed them", f[2], f[1])
	}
	if f[3] == "none" {
		t.Error("the header does not disclaim the cached graph; dimming alone cannot " +
			"carry a claim about whether a peer is there")
	}
	if !strings.Contains(f[4], "not confirmed") {
		t.Errorf("the disclaimer does not say the nodes are unconfirmed: %q", f[4])
	}

	// Now the real collection answers — WITHOUT `gone`.
	b.renderWithEdges([]map[string]any{
		{"id": "stays-1", "ip": "10.0.0.2", "cidr_range": "10.0.0.0/24"},
		{"id": "stays-2", "ip": "10.0.0.3", "cidr_range": "10.0.0.0/24"},
	}, []map[string]any{{"source": "stays-1", "target": "stays-2"}})
	// renderTopology does not clear the note; fetchTopology does. Call it the
	// way the real path does.
	b.cdp.Execute(ctx, `(function(){topoCacheNoteClear();return 'ok';})()`)
	time.Sleep(1500 * time.Millisecond)

	after, err := b.cdp.Execute(ctx, `(function(){try{
		var ids = [];
		document.querySelectorAll('#topo-svg .topo-node').forEach(function(el){
			ids.push((el.__data__||{}).id); });
		return [ids.sort().join(','),
		        document.querySelectorAll('#topo-svg .topo-node.unconfirmed').length,
		        getComputedStyle(document.getElementById('topo-cache-note')).display
		       ].join('|');
	}catch(e){return 'err:'+e;}})()`)
	if err != nil || strings.Contains(after, "err:") {
		t.Fatalf("after the real poll: %v %s", err, after)
	}
	af := strings.Split(strings.Trim(strings.TrimSpace(after), `"`), "|")
	if af[0] != "stays-1,stays-2" {
		t.Errorf("after a collection that did not mention it, the graph still holds "+
			"%q — a cached peer that is gone must disappear, not linger", af[0])
	}
	if af[1] != "0" {
		t.Errorf("%s nodes are still marked unconfirmed after a real collection", af[1])
	}
	if af[2] != "none" {
		t.Error("the header still disclaims the graph after it was confirmed")
	}
}

// A cached graph must never be written back as if it were confirmed, or one
// vanished peer survives every reload for ever.
func TestAnUnconfirmedGraphIsNotWrittenBackToTheCache(t *testing.T) {
	b := newTopoBrowser(t)
	b.viewport(1440, 900)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	if _, err := b.cdp.Execute(ctx,
		`(function(){localStorage.removeItem('raccden-topo-'+location.host);return 'ok';})()`); err != nil {
		t.Fatal(err)
	}
	// Render a graph whose nodes are flagged unconfirmed, as topoCacheDraw does.
	out, err := b.cdp.Execute(ctx, `(function(){try{
		renderTopology({nodes:[{id:'a',ip:'10.0.0.2',cidr_range:'10.0.0.0/24',unconfirmed:true}],
		                edges:[]});
		return String(localStorage.getItem('raccden-topo-'+location.host));
	}catch(e){return 'err:'+e;}})()`)
	if err != nil || strings.Contains(out, "err:") {
		t.Fatalf("%v %s", err, out)
	}
	if !strings.Contains(out, "null") {
		t.Errorf("an unconfirmed graph was written to the cache: %s", out)
	}

	// A confirmed one IS saved — the feature has to work, not just be safe.
	out, err = b.cdp.Execute(ctx, `(function(){try{
		renderTopology({nodes:[{id:'a',ip:'10.0.0.2',cidr_range:'10.0.0.0/24'}],edges:[]});
		var raw = localStorage.getItem('raccden-topo-'+location.host);
		var o = JSON.parse(raw||'null');
		return [raw ? 'saved' : 'nothing', o && o.nodes ? o.nodes.length : 0,
		        o && o.ts ? 'stamped' : 'no timestamp'].join('|');
	}catch(e){return 'err:'+e;}})()`)
	if err != nil || strings.Contains(out, "err:") {
		t.Fatalf("%v %s", err, out)
	}
	got := strings.Trim(strings.TrimSpace(out), `"`)
	if !strings.HasPrefix(got, "saved|1|stamped") {
		t.Errorf("a confirmed graph was not cached properly: %s", got)
	}
}

// Stale is not useful. A graph from last week is a guess nobody should be shown,
// even with a caveat — the caveat is the thing people stop reading.
func TestAnOldCacheEntryIsDroppedRatherThanDisclaimed(t *testing.T) {
	b := newTopoBrowser(t)
	b.viewport(1440, 900)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	out, err := b.cdp.Execute(ctx, `(function(){try{
		localStorage.setItem('raccden-topo-'+location.host, JSON.stringify({
			ts: Date.now() - 60*60*1000,
			nodes: [{id:'ancient',ip:'10.0.0.2',cidr_range:'10.0.0.0/24'}], edges: []}));
		return String(topoCacheDraw());
	}catch(e){return 'err:'+e;}})()`)
	if err != nil || strings.Contains(out, "err:") {
		t.Fatalf("%v %s", err, out)
	}
	if !strings.Contains(out, "false") {
		t.Error("an hour-old cache entry was drawn; it is a guess about a mesh that " +
			"has had an hour to change")
	}
}
