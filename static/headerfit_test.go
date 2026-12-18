package static

// THE HEADER ROW HAS TO FIT, AT EVERY WIDTH THAT IS STILL A ROW.
//
// At or below 1100px the header folds into a vertical drawer behind a burger
// and the question does not arise. Above that it is one horizontal row, and
// nothing checked that the row fits — so it did not. Measured before this file
// existed, when the drawer only took over at 900:
//
//   1280x800  last button's right edge at 1264 of 1280 — sixteen pixels spare
//   1100x800  1234 of 1100 — off-screen
//    950x800  off-screen, and off-screen even with four-digit badges and one
//             FEWER button than today
//
// Adding the Commands button to the header turned that sixteen pixels of slack
// at 1280 into a 57px overflow, which is how the whole band came to light. The
// answer is in two parts: the drawer takes over at 1100 instead of 900, and
// between 1101 and 1410 the labels come off. Below 1100 the row is not squeezed
// at all any more — it stops being a row, which is the honest thing to do at a
// width where nine labelled buttons do not fit however hard you tighten them.
//
// This is the test that keeps those bounds honest, because a button that has
// run off the right edge is invisible rather than wrong-looking.
//
// Only a browser can answer it: it is a question about layout at a given
// viewport, and the answer is in getBoundingClientRect.

import (
	"context"
	"strings"
	"testing"
	"time"
)

// headerFit reports the visible header buttons, whether the last one's right
// edge is still inside the header, and whether the row has wrapped.
//
// bigBadges inflates every counter to four digits first. That is not a
// contrived case — an operator with 1234 log lines is a Tuesday — and the
// badges sit inside the buttons, so they push the row wider as they grow. The
// 950px band failed only under this condition, which is exactly the kind of
// thing a screenshot at an empty session never shows.
func headerFit(t *testing.T, b *topoBrowser, w, h int, bigBadges bool) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := b.cdp.Call(ctx, "Emulation.setDeviceMetricsOverride", map[string]any{
		"width": w, "height": h, "deviceScaleFactor": 1, "mobile": false,
	}); err != nil {
		t.Fatalf("viewport %dx%d: %v", w, h, err)
	}
	time.Sleep(350 * time.Millisecond)

	big := "false"
	if bigBadges {
		big = "true"
	}
	out, err := b.cdp.Execute(ctx, `(function(){try{
		if (`+big+`) ['queue-badge','audit-badge','bluecheck-badge','chat-badge']
			.forEach(function(id){ var e=document.getElementById(id);
				if (e) e.textContent='1234'; });
		var h=document.getElementById('header');
		var acts=h.querySelector('.hdr-actions');
		var kids=[].slice.call(acts.children).filter(function(e){
			return getComputedStyle(e).display!=='none'; });
		if (!kids.length) return 'err:no visible header buttons';
		var first=kids[0].getBoundingClientRect();
		var last=kids[kids.length-1].getBoundingClientRect();
		var hb=h.getBoundingClientRect();
		var over=Math.round(last.right-hb.right);
		return [kids.length,
		        over>1 ? 'overflow:'+over : 'fits',
		        Math.abs(first.top-last.top)>4 ? 'wrapped' : 'one-row'].join('|');
	}catch(e){return 'err:'+e;}})()`)
	if err != nil {
		t.Fatalf("measuring the header at %dx%d: %v", w, h, err)
	}
	out = strings.Trim(strings.TrimSpace(out), `"`)
	if strings.HasPrefix(out, "err:") {
		t.Fatalf("measuring the header at %dx%d: %s", w, h, out)
	}
	return out
}

func TestTheHeaderRowFitsWhileItIsStillARow(t *testing.T) {
	// 1101 is one pixel above the drawer breakpoint — the tightest the
	// horizontal row ever has to be, and the width a "looks fine on my screen"
	// check never reaches. 1411 is one above the label band; 1401-1403 is the
	// window a 1400 bound left open and found by this test after I had already
	// written the "fix".
	widths := []int{1920, 1600, 1500, 1441, 1420, 1411, 1410, 1403, 1401,
		1400, 1280, 1200, 1152, 1101}

	for _, big := range []bool{false, true} {
		name := "empty badges"
		if big {
			name = "four-digit badges"
		}
		t.Run(name, func(t *testing.T) {
			b := newTopoBrowser(t)
			for _, w := range widths {
				got := headerFit(t, b, w, 800, big)
				if !strings.Contains(got, "|fits|") {
					t.Errorf("at %dpx the header row does not fit: %s — a button past "+
						"the right edge is invisible, not merely cramped", w, got)
				}
				if strings.Contains(got, "wrapped") {
					t.Errorf("at %dpx the header wrapped to a second row: %s — the "+
						"console's vertical split assumes one header row", w, got)
				}
			}
		})
	}
}

// The labels are what the band gives up, so the band has to actually give them
// up — and give them back. A media query that never matches is a fix that
// looks present and does nothing.
func TestTheHeaderLabelsAreDroppedOnlyInTheMiddleBand(t *testing.T) {
	b := newTopoBrowser(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	labelShown := func(w int) bool {
		t.Helper()
		if _, err := b.cdp.Call(ctx, "Emulation.setDeviceMetricsOverride", map[string]any{
			"width": w, "height": 800, "deviceScaleFactor": 1, "mobile": false,
		}); err != nil {
			t.Fatalf("viewport %d: %v", w, err)
		}
		time.Sleep(300 * time.Millisecond)
		out, err := b.cdp.Execute(ctx, `(function(){try{
			var e=document.querySelector('#cmdref-btn .btn-txt');
			return e ? getComputedStyle(e).display : 'err:no label';
		}catch(e){return 'err:'+e;}})()`)
		if err != nil {
			t.Fatalf("reading the label at %d: %v", w, err)
		}
		out = strings.Trim(strings.TrimSpace(out), `"`)
		if strings.HasPrefix(out, "err:") {
			t.Fatalf("reading the label at %d: %s", w, out)
		}
		return out != "none"
	}

	for _, tc := range []struct {
		w    int
		want bool
		why  string
	}{
		{1920, true, "a wide desktop has room for the words"},
		{1441, true, "comfortably above the band"},
		{1411, true, "one pixel above the band"},
		{1410, false, "the band's upper edge — measured, not rounded: the labelled " +
			"row needs about 1404px"},
		{1401, false, "the three-pixel window a 1400 bound left open"},
		{1400, false, "inside the band — the labels are what buys the space"},
		{1101, false, "one pixel above the drawer, the tightest horizontal case"},
		// At 1100 and below the header is a vertical drawer, where the existing
		// rule puts the labels BACK: there is a whole column for them and a
		// glyph-only drawer would be unreadable.
		{1100, true, "the drawer's first width — a full column has room for words"},
		{880, true, "the drawer has room for a full column of labels"},
	} {
		if got := labelShown(tc.w); got != tc.want {
			t.Errorf("at %dpx the header labels are shown=%v, want %v (%s)",
				tc.w, got, tc.want, tc.why)
		}
	}
}

// Glyph-only buttons must still say what they are. Dropping the label is only
// acceptable because the title survives it; a bare emoji with no tooltip is a
// guess.
func TestEveryHeaderButtonKeepsATooltipWhenItsLabelIsHidden(t *testing.T) {
	page := string(GraphHTML)
	i := strings.Index(page, `class="hdr-actions"`)
	if i < 0 {
		t.Fatal("no header actions")
	}
	block := page[i:]
	if end := strings.Index(block, `id="crackcoon-btn"`); end > 0 {
		block = block[:end]
	}

	for off := 0; ; {
		k := strings.Index(block[off:], `class="hdr-btn"`)
		if k < 0 {
			break
		}
		k += off
		end := strings.Index(block[k:], "</button>")
		if end < 0 {
			break
		}
		btn := block[k : k+end]
		off = k + end
		if !strings.Contains(btn, "title=") {
			t.Errorf("a header button has no tooltip, so it is unidentifiable once "+
				"its label is hidden: %s", strings.TrimSpace(btn[:min(120, len(btn))]))
		}
		if strings.Contains(btn, "btn-txt") && !strings.Contains(btn, "title=") {
			t.Error("a labelled button lost its title")
		}
	}
}

// ── AND AT 1100 IT STOPS BEING A ROW ──────────────────────────────────────
//
// Below this width nine labelled buttons do not fit however hard the padding is
// tightened, so the header folds into a drawer behind a burger instead. That is
// the honest answer at a width where squeezing only buys a few pixels — and it
// is what the user asked for after seeing the squeezed version.
//
// The breakpoint is the HEADER's alone: #main still stacks its panels at 900,
// because a horizontal toolbar runs out of room long before a vertical panel
// split does. Tying the two together would stack the console's panels on a
// laptop that only needed its toolbar folded, so this test pins them apart.
func TestTheHeaderFoldsIntoADrawerAtOrBelow1100(t *testing.T) {
	b := newTopoBrowser(t)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	probe := func(w int) string {
		t.Helper()
		if _, err := b.cdp.Call(ctx, "Emulation.setDeviceMetricsOverride", map[string]any{
			"width": w, "height": 800, "deviceScaleFactor": 1, "mobile": false,
		}); err != nil {
			t.Fatalf("viewport %d: %v", w, err)
		}
		time.Sleep(300 * time.Millisecond)
		out, err := b.cdp.Execute(ctx, `(function(){try{
			var burger=document.querySelector('.hdr-burger');
			var acts=document.querySelector('#header .hdr-actions');
			var main=document.getElementById('main');
			return ['burger=' + (burger ? getComputedStyle(burger).display : 'missing'),
			        'actions=' + getComputedStyle(acts).position,
			        'main=' + getComputedStyle(main).flexDirection].join(' ');
		}catch(e){return 'err:'+e;}})()`)
		if err != nil {
			t.Fatalf("probing at %d: %v", w, err)
		}
		out = strings.Trim(strings.TrimSpace(out), `"`)
		if strings.HasPrefix(out, "err:") {
			t.Fatalf("probing at %d: %s", w, out)
		}
		return out
	}

	// Hidden-or-not is the property that matters; the exact display keyword is
	// not. Asserting `inline-flex` is what the CSS writes was a mistake worth
	// recording — the computed value comes back `flex`, so the first version of
	// this test failed on a difference that means nothing.
	shown := func(probed string) bool {
		return !strings.Contains(probed, "burger=none") &&
			!strings.Contains(probed, "burger=missing")
	}

	// Still a row.
	for _, w := range []int{1920, 1280, 1101} {
		got := probe(w)
		if shown(got) {
			t.Errorf("at %dpx the burger is showing but the row still fits: %s", w, got)
		}
		if strings.Contains(got, "actions=absolute") {
			t.Errorf("at %dpx the toolbar is already a drawer: %s", w, got)
		}
	}

	// A drawer.
	for _, w := range []int{1100, 1024, 950, 760} {
		got := probe(w)
		if !shown(got) {
			t.Errorf("at %dpx there is no burger, so the folded toolbar cannot be "+
				"opened at all: %s", w, got)
		}
		if !strings.Contains(got, "actions=absolute") {
			t.Errorf("at %dpx the toolbar is not a drop-down drawer: %s", w, got)
		}
	}

	// THE TWO BREAKPOINTS ARE SEPARATE. Between 901 and 1100 the header is
	// folded while the main split is still side by side; at 900 and below both
	// have given up their horizontal layout.
	if got := probe(1000); !strings.Contains(got, "main=row") {
		t.Errorf("at 1000px the main panels have stacked: %s — that is the #main "+
			"breakpoint at 900 and it must not follow the header's", got)
	}
	if got := probe(880); !strings.Contains(got, "main=column") {
		t.Errorf("at 880px the main panels have not stacked: %s", got)
	}
}
