package static

// WINDOW CHROME, CHECKED BY LOOKING AT IT.
//
// REPORTED FROM THE RUNNING CONSOLE: the AD Breaker card's × sat immediately
// after its tabs instead of at the right edge, and its minimise button was
// missing entirely.
//
// Both had causes no text assertion could see:
//
//  1. THE CARD WAS NOT IN DOCK_WINDOWS. dockInit() injects the minimise button
//     for every registered window, so a card absent from that list has no
//     window chrome at all — it is a panel with an ×. Measured on the AD card:
//     inRegistry=false, minBtn=false, while loot-card had both.
//  2. THE STATS SPAN DID NOT GROW. The header is a flex row ending in
//     <span class="intel-stat" …>×</span>, and the span carried
//     `min-width:0;overflow:hidden;text-overflow:ellipsis` — styling that only
//     makes sense for a FLEXIBLE item — with no `flex`. So with no stats text
//     yet, nothing pushed the × right: measured at 802 against a header right
//     edge of 1475, i.e. 673px adrift. The Loot card has the identical markup
//     and only looked correct because its stats happened to be filled.
//
// `.intel-stat` is itself styled ONLY under `#intel-card`, so on these two
// cards the class matches no rule at all and the inline style does everything —
// the fourth instance in this project of "a class name that matches nothing
// produces no error".
//
// So these tests ask the browser for the geometry and for the registry, not for
// the markup.

import (
	"strings"
	"testing"
)

// EVERY CARD WITH A CLOSE BUTTON IS A WINDOW, AND EVERY WINDOW IS REGISTERED.
//
// This is the general form of defect 1. Checking only the AD card would have
// left rdp-card — found by this sweep — as the one embed you could not minimise.
func TestEveryClosableCardIsRegisteredForTheDock(t *testing.T) {
	b := newDockBrowser(t)

	var res struct {
		Registered int      `json:"registered"`
		Looked     int      `json:"looked"`
		Unlisted   []string `json:"unlisted"`
		NoMinBtn   []string `json:"noMinBtn"`
	}
	b.eval(`(function(){
		var ids = DOCK_WINDOWS.map(function (e) { return e.id; });
		var unlisted = [], noMin = [], looked = 0;
		Array.prototype.forEach.call(document.querySelectorAll('[id$="-card"]'), function (c) {
			var head = c.firstElementChild;
			if (!head) return;
			// A close control is what makes it a window rather than a layout div.
			if (!head.querySelector('[class*="close"]')) return;
			looked++;
			if (ids.indexOf(c.id) < 0) unlisted.push(c.id);
			else if (!head.querySelector('.win-min-btn')) noMin.push(c.id);
		});
		return JSON.stringify({
			registered: ids.length, looked: looked,
			unlisted: unlisted, noMinBtn: noMin
		});
	})()`, &res)

	// A SWEEP MUST PROVE IT SCANNED SOMETHING, or a clean result over an empty
	// set reads exactly like a clean result over the real thing.
	if res.Looked < 10 {
		t.Fatalf("the sweep found only %d closable cards; it is not looking at the "+
			"console's windows and a pass would mean nothing", res.Looked)
	}
	for _, id := range res.Unlisted {
		t.Errorf("%s has a close button but is not in DOCK_WINDOWS, so dockInit() "+
			"never gives it a minimise button — it is a panel with an ×, not a "+
			"window. This is how the AD Breaker shipped, and how rdp-card was the "+
			"one embed nobody could minimise", id)
	}
	for _, id := range res.NoMinBtn {
		t.Errorf("%s is registered and still has no .win-min-btn; dockInit() did not "+
			"reach it, so its head is not where dockHeadOf() looks", id)
	}
}

// THE CLOSE CONTROL SITS AT THE RIGHT EDGE OF ITS HEADER, EMPTY STATS OR NOT.
//
// This is the general form of defect 2, and the "or not" is the whole point: the
// AD card's × was only adrift because its stats span was empty, which is its
// state until the first query returns. A test that filled the stats first would
// have passed over the bug.
func TestEveryCardsCloseControlIsAtTheRightEdgeWithEmptyStats(t *testing.T) {
	b := newDockBrowser(t)

	// Open every registered window, empty every stats span — the state each card
	// is in before its first result — REMOVE THE INJECTED MINIMISE BUTTON, and
	// give each header more width than its content needs.
	//
	// THE MINIMISE BUTTON HAS TO GO, and that is the heart of this test.
	// `.win-min-btn` carries `margin-left: auto` itself, so once dockInit() has
	// injected it the free space is absorbed and EVERY close control looks
	// correctly placed. MEASURED: with the button present, removing the stats
	// span's flex and removing the close's own margin changed the gap not at all
	// — 12px either way. The layout must not depend on a script having run, so
	// it is measured without it.
	//
	// THE WIDTH IS ALSO NOT COSMETIC. Headless Chrome laid these cards out at
	// 714px, where the AD Breaker's six tabs fill the header completely and the
	// × lands at the right edge whatever the CSS says. The defect was reported
	// on a card 1320px wide, where 630px of slack decides where it goes.
	//
	// THE WIDTH IS NOT COSMETIC, it is the condition. MEASURED: headless Chrome
	// laid these cards out at 714px, where the AD Breaker's six tabs fill the
	// header completely — so the × ended up at the right edge whether anything
	// absorbed the free space or not, and removing the stats span's `flex`
	// changed nothing this test could see. The defect was reported on a card
	// 1320px wide, where the tabs end around 690 and 630px of slack decides
	// where the × goes. A test that cannot produce slack cannot see it.
	b.eval(`(function(){
		DOCK_WINDOWS.forEach(function (e) { try { if (e.open) e.open(); } catch (x) {} });
		Array.prototype.forEach.call(document.querySelectorAll('[class*="intel-stat"]'),
			function (el) { el.textContent = ''; });
		Array.prototype.forEach.call(document.querySelectorAll('[id$="-card"]'), function (c) {
			var head = c.firstElementChild;
			if (!head || !head.querySelector('[class*="close"]')) return;
			c.style.width = '1400px';
			c.style.maxWidth = 'none';
			var mn = head.querySelector('.win-min-btn');
			if (mn) mn.remove();
		});
		return "null";
	})()`, nil)

	var res struct {
		Looked int `json:"looked"`
		Adrift []struct {
			ID   string  `json:"id"`
			Gap  float64 `json:"gap"`
			Flex string  `json:"flex"`
		} `json:"adrift"`
	}
	b.eval(`(function(){
		var adrift = [], looked = 0;
		Array.prototype.forEach.call(document.querySelectorAll('[id$="-card"]'), function (c) {
			var head = c.firstElementChild;
			if (!head) return;
			var close = head.querySelector('[class*="close"]');
			if (!close) return;
			var rh = head.getBoundingClientRect();
			var rc = close.getBoundingClientRect();
			// A card that is not laid out has no geometry to judge.
			if (rh.width < 50 || rc.width < 1) return;
			looked++;
			var gap = rh.right - rc.right;
			if (gap > 60) {
				var st = head.querySelector('[class*="intel-stat"]');
				adrift.push({
					id: c.id, gap: gap,
					flex: st ? getComputedStyle(st).flex : '(no stats span)'
				});
			}
		});
		return JSON.stringify({looked: looked, adrift: adrift});
	})()`, &res)

	if res.Looked < 5 {
		t.Fatalf("only %d laid-out card headers were measured; the sweep is not "+
			"seeing the console's windows", res.Looked)
	}
	for _, x := range res.Adrift {
		t.Errorf("%s: its close control ends %.0fpx short of its header's right "+
			"edge (stats flex %q). The header is a flex row and nothing is absorbing "+
			"the free space, so the × sits wherever the tabs happen to end. Five "+
			"other .vc-head cards in this file put margin-left:auto on their close "+
			"span; this one does not, and it only looked right while dockInit()'s "+
			"minimise button was there to absorb the gap", x.ID, x.Gap, x.Flex)
	}
}

// THE MINIMISE BUTTON IS THE ONE THE OPERATOR LOOKED FOR, next to the ×.
//
// dockInit() inserts it before the close control; if that ordering breaks the
// button exists and nobody finds it, which is indistinguishable from the bug
// that was reported.
func TestTheMinimiseButtonSitsNextToTheCloseControl(t *testing.T) {
	b := newDockBrowser(t)
	b.eval(`(function(){ try { openADCard(); } catch (e) {} return "null"; })()`, nil)

	var got struct {
		Text      string  `json:"text"`
		MinRight  float64 `json:"minRight"`
		CloseLeft float64 `json:"closeLeft"`
		HeadRight float64 `json:"headRight"`
		Title     string  `json:"title"`
	}
	b.eval(`(function(){
		var h = document.getElementById('ad-card-head');
		var mn = h.querySelector('.win-min-btn');
		var cl = h.querySelector('[class*="close"]');
		if (!mn || !cl) return JSON.stringify({text: mn ? 'NO CLOSE' : 'NO MIN'});
		return JSON.stringify({
			text: mn.textContent, title: mn.title || '',
			minRight: mn.getBoundingClientRect().right,
			closeLeft: cl.getBoundingClientRect().left,
			headRight: h.getBoundingClientRect().right
		});
	})()`, &got)

	if got.Text == "NO MIN" {
		t.Fatal("the AD Breaker card has no minimise button — the defect that was " +
			"reported")
	}
	if got.Text == "NO CLOSE" {
		t.Fatal("the AD Breaker card has no close control")
	}
	if strings.TrimSpace(got.Text) != "_" {
		t.Errorf("the minimise button reads %q", got.Text)
	}
	if !strings.Contains(strings.ToLower(got.Title), "minimise") {
		t.Errorf("the button does not say what it does: %q", got.Title)
	}
	// It is BEFORE the close control and adjacent to it.
	if got.MinRight > got.CloseLeft {
		t.Errorf("the minimise button (right %.0f) is not before the close control "+
			"(left %.0f)", got.MinRight, got.CloseLeft)
	}
	if got.CloseLeft-got.MinRight > 40 {
		t.Errorf("%.0fpx between the minimise button and the ×; they are meant to be "+
			"one control group at the right edge", got.CloseLeft-got.MinRight)
	}
	if got.HeadRight-got.CloseLeft > 60 {
		t.Errorf("the control group is %.0fpx from the header's right edge",
			got.HeadRight-got.CloseLeft)
	}
}
