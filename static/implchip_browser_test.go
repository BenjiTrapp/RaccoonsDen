package static

// WHAT THE CHIP ACTUALLY DRAWS.
//
// The source guards in implchip_test.go hold that no new fetch appeared, that
// the marks are referenced rather than copied, and that the badge row was left
// alone. None of them can say what ends up in the DOM, and this repository's own
// harness states why: "a text assertion that the expression exists proves
// nothing about what gets drawn" (topomark_browser_test.go:6).
//
// Three ways the chip could be wrong with nothing erroring:
//
//   - it draws for EVERYBODY. The harness serves `{}` for every path but `/`,
//     so a test that only checks "a node with no mark has no chip" passes on an
//     implementation that draws no chip for anyone. Every case below therefore
//     asserts a positive and a negative.
//   - it arrives LATE AND NEVER. The marks land on their own clock, after the
//     render; if the redraw is missing the chip never appears on a cold load.
//   - the geometry COLLIDES. The crown and the ad-key badge both sit at
//     (14, -14) and the async badge row runs leftward from (-16, -14), so an
//     upper-right chip would overlap the crown on every operator node — which
//     is exactly what the mockup's numbers did.
//
// These run outside the -short lane, so they are NOT the guard of record: the
// load-bearing property (which peer resolves to which language) is a pure Go
// function in the controller, tested under -short because that is the lane CI
// runs.

import (
	"context"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	ferrisPath = "/static/ferris.svg"
	gopherPath = "/static/gopher.svg"
)

// deliverMarks answers the next /api/impl-marks with `marks` and drives the
// page's own refreshImplMarks, so the fetch → implMarks → renderLangChips
// wiring is what gets exercised rather than a hand-set global.
func (b *topoBrowser) deliverMarks(marks map[string]any) {
	b.t.Helper()
	payload, err := json.Marshal(marks)
	if err != nil {
		b.t.Fatalf("marshal marks: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	out, err := b.cdp.Execute(ctx, `(function(){try{
		if (!window.__origFetch) window.__origFetch = window.fetch;
		window.fetch = function(u){
			if (String(u).indexOf('/api/impl-marks') >= 0) {
				return Promise.resolve({ok:true, json:function(){
					return Promise.resolve(`+string(payload)+`);
				}});
			}
			return window.__origFetch.apply(this, arguments);
		};
		refreshImplMarks();
		return 'ok';
	}catch(e){return 'err:'+e;}})()`)
	if err != nil || !strings.Contains(out, "ok") {
		b.t.Fatalf("delivering marks: %v %s", err, out)
	}

	// Wait for the fetch to land, not for a chip to appear — waiting on the
	// drawing would make the assertions below circular.
	want := strconv.Itoa(len(marks))
	deadline := time.Now().Add(10 * time.Second)
	for {
		got, _ := b.cdp.Execute(ctx, `(function(){try{
			return String(Object.keys(implMarks).length);
		}catch(e){return 'err:'+e;}})()`)
		if strings.Contains(got, want) {
			return
		}
		if time.Now().After(deadline) {
			b.t.Fatalf("the marks never reached the page (implMarks holds %s, want %s entries)", got, want)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// chipOf reports the node's chip as "lang|cx|cy|r|count", or "none".
//
// The href is compared against the page's own paths: the chip REFERENCES
// /static/*.svg instead of inlining the artwork, so an exact comparison is
// possible here where markOf has to ask the page which constant it used.
func (b *topoBrowser) chipOf(id string) string {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := b.cdp.Execute(ctx, `(function(){try{
		var els = document.querySelectorAll('#topo-svg .topo-node');
		for (var i=0;i<els.length;i++){
			var d = els[i].__data__;
			if (d && d.id === `+jsStr(id)+`){
				var c = els[i].querySelector('.lang-chip');
				if (!c) return 'none';
				var img = els[i].querySelector('.lang-mark');
				var h = img ? img.getAttribute('href') : '';
				var which = h === `+jsStr(ferrisPath)+` ? 'rust'
						  : h === `+jsStr(gopherPath)+` ? 'go' : 'unknown:'+h;
				return which + '|' + c.getAttribute('cx') + '|' + c.getAttribute('cy')
					 + '|' + c.getAttribute('r') + '|' + els[i].querySelectorAll('.lang-chip').length;
			}
		}
		return 'err:not rendered';
	}catch(e){return 'err:'+e;}})()`)
	if err != nil {
		b.t.Fatalf("reading the chip of %s: %v", id, err)
	}
	out = strings.Trim(strings.TrimSpace(out), `"`)
	if strings.HasPrefix(out, "err:") {
		b.t.Fatalf("reading the chip of %s: %s", id, out)
	}
	return out
}

func chipNum(t *testing.T, chip string, field int) float64 {
	t.Helper()
	parts := strings.Split(chip, "|")
	if len(parts) < 5 {
		t.Fatalf("not a chip: %q", chip)
	}
	v, err := strconv.ParseFloat(parts[field], 64)
	if err != nil {
		t.Fatalf("field %d of %q: %v", field, chip, err)
	}
	return v
}

// chipTopology is the mixed graph every test below renders: one peer the ledger
// identified as Rust, one as Go, one the operator marked by hand, one the
// console knows nothing about, and a domain.
func chipTopology() []map[string]any {
	return []map[string]any{
		{"id": "12D3KooWChipRustFromLedger", "has_internet": true},
		{"id": "12D3KooWChipGoFromLedger", "has_internet": true},
		{"id": "12D3KooWChipMarkedByOperator", "has_internet": true},
		{"id": "12D3KooWChipNeverLearned", "has_internet": true},
		{"id": "12D3KooWChipOverlayTree", "has_internet": true, "overlay": true},
		{"id": "ad:corp.example.com", "kind": "ad", "tier": "observed"},
	}
}

func chipMarks() map[string]any {
	return map[string]any{
		"12D3KooWChipRustFromLedger":   map[string]any{"lang": "rust", "how": "build", "at": "2026-12-09T10:00:00Z"},
		"12D3KooWChipGoFromLedger":     map[string]any{"lang": "go", "how": "build", "at": "2026-12-09T10:05:00Z"},
		"12D3KooWChipMarkedByOperator": map[string]any{"lang": "rust", "how": "operator"},
		"12D3KooWChipOverlayTree":      map[string]any{"lang": "go", "how": "build", "at": "2026-12-09T10:10:00Z"},
		// A domain the controller would never resolve, delivered anyway: the
		// page must refuse it on its own rather than trusting what arrived.
		"ad:corp.example.com": map[string]any{"lang": "rust", "how": "build", "at": "2026-12-09T10:15:00Z"},
	}
}

func TestOnlyALearnedPeerWearsAChipAndItWearsTheRightMascot(t *testing.T) {
	b := newTopoBrowser(t)
	b.render(chipTopology())
	b.deliverMarks(chipMarks())

	cases := []struct {
		id       string
		wantLang string // "" = no chip at all
		why      string
	}{
		{"12D3KooWChipRustFromLedger", "rust", "the ledger identified it as a Rust core"},
		{"12D3KooWChipGoFromLedger", "go", "the ledger identified it as a Go rascal"},
		{"12D3KooWChipMarkedByOperator", "rust", "the operator marked it by hand"},
		{"12D3KooWChipOverlayTree", "go", "an overlay peer is still a peer"},
		{"12D3KooWChipNeverLearned", "", "the console knows nothing about it, so it wears nothing"},
		{"ad:corp.example.com", "", "a domain is not a host, even when a mark arrives for it"},
	}
	for _, c := range cases {
		chip := b.chipOf(c.id)
		if c.wantLang == "" {
			if chip != "none" {
				t.Errorf("%s has a chip (%s) but %s", c.id, chip, c.why)
			}
			continue
		}
		if chip == "none" {
			t.Errorf("%s has no chip, though %s", c.id, c.why)
			continue
		}
		if got := strings.SplitN(chip, "|", 2)[0]; got != c.wantLang {
			t.Errorf("%s wears the %s mascot, want %s (%s)", c.id, got, c.wantLang, c.why)
		}
		// Exactly one. A pass that appended without removing would draw a new
		// disc on every poll, stacked and invisible.
		if n := chipNum(t, chip, 4); n != 1 {
			t.Errorf("%s has %v chips, want exactly 1", c.id, n)
		}
	}
}

func TestTheChipClearsTheNodeTheCrownAndTheBadgeRow(t *testing.T) {
	nodes := chipTopology()
	// Make one marked node an operator, so the crown is actually drawn on a node
	// that also wears a chip — the collision the mockup's numbers produced.
	nodes[0]["operator"] = true
	nodes[0]["opName"] = "bob"

	b := newTopoBrowser(t)
	b.render(nodes)
	b.deliverMarks(chipMarks())

	for _, c := range []struct {
		id         string
		avatarHalf float64
	}{
		{"12D3KooWChipRustFromLedger", 16}, // 32px raccoon, and an operator
		{"12D3KooWChipOverlayTree", 24},    // 48px world tree
	} {
		chip := b.chipOf(c.id)
		if chip == "none" {
			t.Fatalf("%s has no chip to measure", c.id)
		}
		cx := chipNum(t, chip, 1)
		cy := chipNum(t, chip, 2)
		r := chipNum(t, chip, 3)

		// Clear of the node's own drawing.
		if cx-r <= c.avatarHalf {
			t.Errorf("%s: the chip's left edge is at %.1f, inside the %.0fpx node box",
				c.id, cx-r, c.avatarHalf)
		}
		// Clear of the crown and the ad-key badge, both at y = -14, and of the
		// async badge row, which runs leftward from x = -16 at the same y.
		if cy-r <= -14 && cy+r >= -14 {
			t.Errorf("%s: the chip spans y %.1f..%.1f, across the badge row at y = -14",
				c.id, cy-r, cy+r)
		}
		// Clear of the label, which sits below at dy = size/2 + 8.
		if labelY := c.avatarHalf + 8; cy+r >= labelY {
			t.Errorf("%s: the chip reaches y %.1f, into the label at y %.1f", c.id, cy+r, labelY)
		}
		// And it tracks the node's size rather than being a constant: the 48px
		// tree's chip must sit further out than the 32px raccoon's.
		if c.avatarHalf == 24 && cx <= 16+r+2 {
			t.Errorf("%s: the chip is at cx %.1f, no further out than a 32px node's", c.id, cx)
		}
	}
}

func TestAChipArrivingAfterTheFirstRenderStillDrawsAndThenStopsThrashing(t *testing.T) {
	b := newTopoBrowser(t)
	b.render(chipTopology())

	// Nothing yet: the marks have not landed. This is a cold load, and it is the
	// state every page starts in.
	if chip := b.chipOf("12D3KooWChipRustFromLedger"); chip != "none" {
		t.Fatalf("a chip appeared before any mark was delivered: %s", chip)
	}

	b.deliverMarks(chipMarks())
	if chip := b.chipOf("12D3KooWChipRustFromLedger"); chip == "none" {
		t.Fatal("a mark that arrived after the render never drew; on a cold load that is every peer")
	}

	// And it must not be rebuilt on an unchanged redraw. graph.gohtml's own
	// __badgeSig comment records what that costs: nine animated lightning paths
	// restarting from frame zero every poll.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := b.cdp.Execute(ctx, `(function(){try{
		var els = document.querySelectorAll('#topo-svg .topo-node');
		for (var i=0;i<els.length;i++){
			var d = els[i].__data__;
			if (d && d.id === `+jsStr("12D3KooWChipRustFromLedger")+`){
				var before = els[i].querySelector('.lang-chip');
				before.__chipTag = 'tagged';
				renderLangChips();
				renderLangChips();
				var after = els[i].querySelector('.lang-chip');
				if (!after) return 'err:the chip was removed by an unchanged redraw';
				return after.__chipTag === 'tagged' ? 'same' : 'replaced';
			}
		}
		return 'err:not rendered';
	}catch(e){return 'err:'+e;}})()`)
	if err != nil {
		t.Fatalf("checking chip reuse: %v", err)
	}
	if !strings.Contains(out, "same") {
		t.Errorf("an unchanged redraw rebuilt the chip: %s", out)
	}
}

func TestTheChipTooltipNamesItsProvenanceAndItsAge(t *testing.T) {
	b := newTopoBrowser(t)
	b.render(chipTopology())
	b.deliverMarks(chipMarks())

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	titleOf := func(id string) string {
		out, err := b.cdp.Execute(ctx, `(function(){try{
			var els = document.querySelectorAll('#topo-svg .topo-node');
			for (var i=0;i<els.length;i++){
				var d = els[i].__data__;
				if (d && d.id === `+jsStr(id)+`){
					var tl = els[i].querySelector('.lang-chip title');
					return tl ? tl.textContent : 'err:no title';
				}
			}
			return 'err:not rendered';
		}catch(e){return 'err:'+e;}})()`)
		if err != nil {
			t.Fatalf("reading the title of %s: %v", id, err)
		}
		return strings.Trim(strings.TrimSpace(out), `"`)
	}

	// STRUCTURE, NOT PROSE. The wording is deliberately not pinned:
	// pkg/evasion/rly_test.go:663-668 gives the reason, and
	// scripts/rust_stage_contract_test.go:354-360 records that this branch has
	// hit the prose-guard trap five times. What is asserted is a timestamp that
	// time.Parse accepts — which a placeholder and a dropped field both fail —
	// and that the two provenances read differently from each other.
	learned := titleOf("12D3KooWChipRustFromLedger")
	marked := titleOf("12D3KooWChipMarkedByOperator")

	if learned == "" || marked == "" {
		t.Fatalf("a chip has no tooltip (learned %q, marked %q)", learned, marked)
	}
	if learned == marked {
		t.Errorf("a learned mark and a hand mark read identically, so the tooltip does not say how it knows: %q", learned)
	}

	stamp := regexpRFC3339.FindString(learned)
	if stamp == "" {
		t.Errorf("the learned mark's tooltip carries no RFC3339 timestamp: %q", learned)
	} else if _, err := time.Parse(time.RFC3339, stamp); err != nil {
		t.Errorf("the tooltip's timestamp %q does not parse: %v", stamp, err)
	}
	if got := regexpRFC3339.FindString(marked); got != "" {
		t.Errorf("the operator's own mark claims a recorded time (%q); it is session state with no timestamp", got)
	}
}

// regexpRFC3339 matches a UTC RFC3339 instant. Compiled once: the tooltip test
// asserts a timestamp that time.Parse accepts rather than a sentence about one.
var regexpRFC3339 = regexp.MustCompile(`\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z`)

// ── THE TRANSITIONS NONE OF THE ABOVE EXERCISED ─────────────────────────────
//
// Every test above perturbs a SINGLE render. A fresh reviewer found both of the
// bugs that live in the gap, and both are transitions: a node rebuilt under a
// chip, and a mark whose provenance changed while its language did not.

func TestAChipSurvivesANodeRebuildWhenTheRosterLandsLate(t *testing.T) {
	// renderTopology rebuilds a node's children from scratch when its shapeKey
	// moves, and shapeKey holds `operator`, `opName`, `opVerified`,
	// `has_internet`, `away`, `name`, `color` and `tier`. The rebuild is
	// `d3.select(this).selectAll('*').remove()`, which takes the chip with it
	// while leaving __chipSig on the element — so a signature that trusts the
	// variable short-circuits and the chip never comes back, for the rest of the
	// session.
	//
	// This is the NORMAL path, not an edge case: the page's own measurement says
	// /api/chat answers in 9.0s against /api/topology's 5.6s, so the roster
	// lands after the first render and "a late roster rebuilds the two operator
	// nodes" — the very nodes the design says are not special-cased.
	//
	// graph.gohtml already wrote this lesson down for itself: "The guard checks
	// the DOM rather than trusting the variable."
	b := newTopoBrowser(t)
	nodes := chipTopology()
	b.render(nodes)
	b.deliverMarks(chipMarks())

	if chip := b.chipOf("12D3KooWChipRustFromLedger"); chip == "none" {
		t.Fatal("precondition: no chip before the rebuild")
	}

	// The late roster arrives: annotateOperators stamps the node, shapeKey moves.
	nodes[0]["operator"] = true
	nodes[0]["opName"] = "bob"
	nodes[0]["opVerified"] = true
	b.render(nodes)

	if chip := b.chipOf("12D3KooWChipRustFromLedger"); chip == "none" {
		t.Error("the chip is gone after the node was rebuilt, and nothing will bring it back")
	}

	// A plain flag flip does it too, and it happens on any poll.
	nodes[1]["has_internet"] = false
	b.render(nodes)
	if chip := b.chipOf("12D3KooWChipGoFromLedger"); chip == "none" {
		t.Error("the chip is gone after has_internet flipped")
	}
}

func TestTheTooltipFollowsAChangeOfProvenance(t *testing.T) {
	// The ordinary sequence: the ledger already says go, and the operator
	// presses Go to confirm it. The language did not change, so a signature
	// built from the language alone reuses the element and its <title> keeps
	// saying "matched this console's build ledger" with a timestamp — while the
	// panel's own row says "your mark". The chip would then lie about how it
	// knows, which is goal 2 of the design.
	b := newTopoBrowser(t)
	b.render(chipTopology())

	const peer = "12D3KooWChipGoFromLedger"
	b.deliverMarks(map[string]any{
		peer: map[string]any{"lang": "go", "how": "build", "at": "2026-12-09T10:05:00Z"},
	})
	fromLedger := b.chipTitleOf(peer)
	if fromLedger == "" {
		t.Fatal("precondition: no tooltip on the learned chip")
	}
	if regexpRFC3339.FindString(fromLedger) == "" {
		t.Fatalf("precondition: the learned tooltip has no timestamp: %q", fromLedger)
	}

	// Same language, different provenance.
	b.deliverMarks(map[string]any{
		peer: map[string]any{"lang": "go", "how": "operator"},
	})
	fromOperator := b.chipTitleOf(peer)
	if fromOperator == fromLedger {
		t.Errorf("the tooltip still claims the old provenance after a hand mark: %q", fromOperator)
	}
	if got := regexpRFC3339.FindString(fromOperator); got != "" {
		t.Errorf("the hand mark's tooltip still carries the ledger's timestamp %q", got)
	}

	// And back: clearing the hand mark lets the ledger speak again, so the
	// tooltip has to follow in that direction too.
	b.deliverMarks(map[string]any{
		peer: map[string]any{"lang": "go", "how": "build", "at": "2026-12-09T10:05:00Z"},
	})
	if back := b.chipTitleOf(peer); back != fromLedger {
		t.Errorf("after the mark was cleared the tooltip reads %q, want the ledger's %q", back, fromLedger)
	}
}

func TestClickingTheChipDoesNotProbeThePeer(t *testing.T) {
	// The chip is a child of the node group, so a click on it bubbles to
	// `nodes.on('click')`, which calls fetchPeerDetails -> /api/node-details ->
	// `info` ON THE TARGET. The chip sits OUTSIDE the node's own drawing, so it
	// enlarges the click target by a disc the operator is aiming at in order to
	// read its tooltip. That is the feature's first anti-goal reached through
	// the chip's own hit area.
	b := newTopoBrowser(t)
	b.render(chipTopology())
	b.deliverMarks(chipMarks())

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := b.cdp.Execute(ctx, `(function(){try{
		var hits = [];
		if (!window.__origFetch2) window.__origFetch2 = window.fetch;
		window.fetch = function(u){
			hits.push(String(u));
			return Promise.resolve({ok:true, json:function(){return Promise.resolve({});}});
		};
		var els = document.querySelectorAll('#topo-svg .topo-node');
		for (var i=0;i<els.length;i++){
			var d = els[i].__data__;
			if (d && d.id === `+jsStr("12D3KooWChipRustFromLedger")+`){
				var c = els[i].querySelector('.lang-chip');
				if (!c) { window.fetch = window.__origFetch2; return 'err:no chip'; }
				c.dispatchEvent(new MouseEvent('click', {bubbles:true, cancelable:true}));
				window.fetch = window.__origFetch2;
				return hits.filter(function(u){return u.indexOf('/api/node-details') >= 0;}).length === 0
					? 'quiet' : 'probed:' + hits.join(',');
			}
		}
		window.fetch = window.__origFetch2;
		return 'err:not rendered';
	}catch(e){window.fetch = window.__origFetch2 || window.fetch; return 'err:'+e;}})()`)
	if err != nil {
		t.Fatalf("clicking the chip: %v", err)
	}
	if !strings.Contains(out, "quiet") {
		t.Errorf("clicking the chip reached a peer: %s", out)
	}
}

// chipTitleOf returns the chip's tooltip text, or "".
func (b *topoBrowser) chipTitleOf(id string) string {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := b.cdp.Execute(ctx, `(function(){try{
		var els = document.querySelectorAll('#topo-svg .topo-node');
		for (var i=0;i<els.length;i++){
			var d = els[i].__data__;
			if (d && d.id === `+jsStr(id)+`){
				var tl = els[i].querySelector('.lang-chip title');
				return tl ? tl.textContent : '';
			}
		}
		return 'err:not rendered';
	}catch(e){return 'err:'+e;}})()`)
	if err != nil {
		b.t.Fatalf("reading the chip title of %s: %v", id, err)
	}
	out = strings.Trim(strings.TrimSpace(out), `"`)
	if strings.HasPrefix(out, "err:") {
		b.t.Fatalf("reading the chip title of %s: %s", id, out)
	}
	return out
}
