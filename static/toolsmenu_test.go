package static

// THE TOOLS MENU IS GROUPED BY THE UNIFIED KILL CHAIN, AND STAYS THAT WAY.
//
// Eighteen tools in one flat list is a list an operator reads top to bottom
// every single time. Grouped In / Through / Out, the phase they are in picks
// the third of the menu worth looking at.
//
// The reason this needs a test is drift, and it is the dull kind: a nineteenth
// tool gets appended at the bottom of the markup, which lands it under "Out"
// no matter what it does, and nothing breaks. Or a rename moves a label past
// its neighbour and the alphabetical order quietly stops being one. Both are
// invisible in a diff and obvious to the person using the menu.
//
// Parsed from the embedded page rather than from a list kept here, so this
// cannot pass while the menu says something else.

import (
	"context"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

var (
	toolHeadRe = regexp.MustCompile(`<div class="hdr-menu-head"[^>]*>(.*?)</div>`)
	tagRe      = regexp.MustCompile(`<[^>]+>`)
	entityRe   = regexp.MustCompile(`&#x[0-9A-Fa-f]+;`)
)

// toolItems finds the menu entries by walking FORWARD from each item class to
// its own </button> and then taking the text after the last '>' in between.
//
// Not a single regex, and the reason is a real one: Traffic Bender's tooltip
// contains the literal text "intercept start <lib> -- <cmd>". That is legal
// inside an attribute value, but it means a pattern like `[^>]*>` stops inside
// the title and the entry vanishes from the result — which it did, silently,
// and the count was 17 of 18. A test that cannot see one of the things it is
// counting is worse than no test.
func toolItems(block string) []struct {
	At    int
	Label string
} {
	var out []struct {
		At    int
		Label string
	}
	const marker = `class="hdr-menu-item"`
	for off := 0; ; {
		i := strings.Index(block[off:], marker)
		if i < 0 {
			return out
		}
		i += off
		end := strings.Index(block[i:], "</button>")
		if end < 0 {
			return out
		}
		inner := block[i : i+end]
		label := inner
		if k := strings.LastIndex(inner, ">"); k >= 0 {
			label = inner[k+1:]
		}
		label = strings.TrimSpace(entityRe.ReplaceAllString(label, ""))
		out = append(out, struct {
			At    int
			Label string
		}{i, label})
		off = i + end
	}
}

// toolsMenuSections returns the Tools menu as it is written in the page:
// heading name in order, and the item labels under each.
func toolsMenuSections(t *testing.T) ([]string, map[string][]string) {
	t.Helper()
	page := string(GraphHTML)
	i := strings.Index(page, `id="tools-menu"`)
	if i < 0 {
		t.Fatal("there is no Tools menu")
	}
	// Bounded at the next header button so a later menu cannot leak in.
	j := strings.Index(page[i:], `id="crackcoon-btn"`)
	if j < 0 {
		t.Fatal("could not find the end of the Tools menu")
	}
	block := page[i : i+j]

	type mark struct {
		at   int
		head bool
		text string
	}
	var marks []mark
	for _, m := range toolHeadRe.FindAllStringSubmatchIndex(block, -1) {
		name := strings.TrimSpace(tagRe.ReplaceAllString(block[m[2]:m[3]], ""))
		// "In · foothold" -> "In". The plain-language half is a gloss for the
		// reader, not part of the section's identity.
		if k := strings.Index(name, "·"); k >= 0 {
			name = strings.TrimSpace(name[:k])
		}
		marks = append(marks, mark{m[0], true, name})
	}
	for _, it := range toolItems(block) {
		marks = append(marks, mark{it.At, false, it.Label})
	}
	sort.Slice(marks, func(a, b int) bool { return marks[a].at < marks[b].at })

	var order []string
	items := map[string][]string{}
	cur := ""
	for _, mk := range marks {
		if mk.head {
			cur = mk.text
			order = append(order, cur)
			items[cur] = nil
			continue
		}
		if cur == "" {
			t.Errorf("the menu entry %q sits above every heading, so it belongs to no "+
				"kill-chain phase at all", mk.text)
			continue
		}
		items[cur] = append(items[cur], mk.text)
	}
	return order, items
}

func TestTheToolsMenuIsGroupedByTheUnifiedKillChain(t *testing.T) {
	order, items := toolsMenuSections(t)

	// In THIS order. The kill chain is a sequence and the menu reads as one;
	// alphabetising the headings themselves would put Out before Through.
	//
	// Three sections, not four. "Reference" held exactly one entry — Commands,
	// which is not a kill-chain phase — and a one-item heading reads as a
	// mistake, so it moved to a top-bar button (see
	// TestTheCommandReferenceIsAHeaderButtonAndNotAMenuSection).
	want := []string{"In", "Through", "Out"}
	if len(order) != len(want) {
		t.Fatalf("the menu has %d sections (%v), want %v", len(order), order, want)
	}
	for i := range want {
		if order[i] != want[i] {
			t.Errorf("section %d is %q, want %q — the chain is a sequence, not a set",
				i, order[i], want[i])
		}
	}

	for _, sec := range order {
		if len(items[sec]) == 0 {
			t.Errorf("the %q section is empty; an empty heading is a heading that "+
				"looks like a bug", sec)
		}
	}

	// THE DRIFT THIS CATCHES. A tool appended to the bottom of the markup lands
	// under the last heading whatever it does; a rename slips past its
	// neighbour. Both read fine in a diff.
	for _, sec := range order {
		got := items[sec]
		sorted := append([]string(nil), got...)
		sort.Slice(sorted, func(a, b int) bool {
			return strings.ToLower(sorted[a]) < strings.ToLower(sorted[b])
		})
		for i := range got {
			if got[i] != sorted[i] {
				t.Errorf("the %q section is not alphabetical:\n  got  %v\n  want %v",
					sec, got, sorted)
				break
			}
		}
	}
}

// Nothing may be LOST in a regrouping, and nothing may appear twice. Rewriting
// a menu by hand is exactly where an entry goes missing, and a missing entry is
// a feature that is still there and can no longer be reached.
func TestEveryToolSurvivedTheGrouping(t *testing.T) {
	_, items := toolsMenuSections(t)

	seen := map[string]int{}
	total := 0
	for _, labels := range items {
		for _, l := range labels {
			seen[l]++
			total++
		}
	}
	for l, n := range seen {
		if n > 1 {
			t.Errorf("%q appears %d times in the menu", l, n)
		}
	}

	// Counted against the buttons in the raw markup, not against a number
	// written here: the question is whether the grouping dropped one, and only
	// the page can answer that.
	page := string(GraphHTML)
	i := strings.Index(page, `id="tools-menu"`)
	j := strings.Index(page[i:], `id="crackcoon-btn"`)
	raw := strings.Count(page[i:i+j], `class="hdr-menu-item"`)
	if total != raw {
		t.Errorf("the markup holds %d menu items but only %d sit under a heading", raw, total)
	}

	// A spot-check that the classification is the agreed one rather than
	// whatever order the file happened to be in. One per section, each chosen
	// because putting it elsewhere would be defensible-sounding and wrong:
	//   - Evasion is a BUILD-time profile, so it is weaponization, not the
	//     defence evasion an operator does after landing.
	//   - Session Rider rides a looted session to reach things, which is
	//     credential access turned into movement, not the objective itself.
	//   - Browser Hooks collects from somebody else's browser; that is the
	//     objective, even though the hook is delivered like a payload.
	// Commands is deliberately absent: it is a reference, not a phase, and it
	// lives in the header now.
	for label, want := range map[string]string{
		"Evasion":       "In",
		"Session Rider": "Through",
		"Browser Hooks": "Out",
	} {
		found := ""
		for sec, labels := range items {
			for _, l := range labels {
				if l == label {
					found = sec
				}
			}
		}
		if found != want {
			t.Errorf("%q is under %q, want %q", label, found, want)
		}
	}
}

// The headings must not be buttons. They do nothing when clicked, a focusable
// element would plant dead stops in the keyboard path through the menu, and the
// document handler that closes the narrow-screen drawer fires on
// .hdr-menu-item — so a label built as one would shut the menu on a mis-click.
func TestTheSectionHeadingsAreNotClickableThings(t *testing.T) {
	page := string(GraphHTML)
	i := strings.Index(page, `id="tools-menu"`)
	j := strings.Index(page[i:], `id="crackcoon-btn"`)
	block := page[i : i+j]

	for _, m := range toolHeadRe.FindAllString(block, -1) {
		if strings.Contains(m, "onclick") {
			t.Errorf("a section heading has an onclick: %s", m)
		}
		if strings.Contains(m, "hdr-menu-item") {
			t.Errorf("a section heading is also a menu item, so clicking it closes "+
				"the drawer: %s", m)
		}
	}
	if !strings.Contains(page, ".hdr-menu-head {") {
		t.Error("the headings have no style of their own, so they read as entries")
	}
	// A heading has to be legible as a heading in the narrow-screen accordion
	// too, where .hdr-menu-pop loses its border and background.
	if !strings.Contains(page, ".hdr-menu-head:first-child") {
		t.Error("the first heading has no rule for its leading separator, so it " +
			"draws a divider against the popup's own border")
	}
}

// Each kill-chain heading has to say which phases it covers. "Through" is not
// self-explanatory, and a heading an operator has to guess at is a heading that
// makes them read the whole list anyway — which is the thing being fixed.
func TestEachKillChainHeadingExplainsItself(t *testing.T) {
	page := string(GraphHTML)
	i := strings.Index(page, `id="tools-menu"`)
	j := strings.Index(page[i:], `id="crackcoon-btn"`)
	block := page[i : i+j]

	heads := toolHeadRe.FindAllString(block, -1)
	for _, want := range []struct{ name, phase string }{
		{"In", "reconnaissance"},
		{"Through", "lateral movement"},
		{"Out", "exfiltration"},
	} {
		var found string
		for _, h := range heads {
			if strings.Contains(tagRe.ReplaceAllString(h, ""), want.name) {
				found = h
				break
			}
		}
		if found == "" {
			t.Errorf("no heading named %q", want.name)
			continue
		}
		if !strings.Contains(found, "title=") {
			t.Errorf("the %q heading carries no tooltip, so the phases it covers are "+
				"left to be guessed", want.name)
		}
		if !strings.Contains(found, want.phase) {
			t.Errorf("the %q heading does not name %q among its phases", want.name, want.phase)
		}
		if !strings.Contains(found, "hdr-menu-head-sub") {
			t.Errorf("the %q heading has no plain-language half; the kill-chain word "+
				"alone assumes the reader carries the phase list in their head",
				want.name)
		}
	}
}

// ── AND IT HAS TO FIT ON THE SCREEN IT OPENS ON ───────────────────────────
//
// Grouping cost height: four headings on top of eighteen entries is 802px,
// starting 45px below the top of the window. Measured before the cap — on a
// 1280x720 laptop the popup ran 127px past the bottom edge and on 1440x800 by
// 47, with overflow visible and no scrolling, so the last two entries could not
// be clicked at all. It already overflowed 720 by ~47 before the headings, but
// they made it worse, which makes it this change's problem.
//
// Only a browser can answer this: it is a question about layout at a given
// viewport, and the answer is in getBoundingClientRect, not in the markup.
func TestTheToolsMenuFitsAndScrollsOnAShortScreen(t *testing.T) {
	b := newTopoBrowser(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// 1280x720 is the short laptop; 1440x800 is the common one. Both failed.
	for _, vp := range [][2]int{{1280, 720}, {1440, 800}} {
		if _, err := b.cdp.Call(ctx, "Emulation.setDeviceMetricsOverride", map[string]any{
			"width": vp[0], "height": vp[1], "deviceScaleFactor": 1, "mobile": false,
		}); err != nil {
			t.Fatalf("viewport %v: %v", vp, err)
		}
		time.Sleep(300 * time.Millisecond)

		out, err := b.cdp.Execute(ctx, `(function(){try{
			document.getElementById('tools-menu').classList.add('open');
			var pop = document.querySelector('#tools-menu .hdr-menu-pop');
			var r = pop.getBoundingClientRect();
			var over = Math.round(r.bottom - window.innerHeight);
			// Can the LAST entry actually be reached? Capping the height
			// without a scroller would "fit" and still hide it.
			pop.scrollTop = pop.scrollHeight;
			var items = pop.querySelectorAll('.hdr-menu-item');
			var last = items[items.length-1].getBoundingClientRect();
			var pr = pop.getBoundingClientRect();
			var reachable = last.bottom <= pr.bottom + 1 && last.top >= pr.top - 1
						 && last.bottom <= window.innerHeight + 1;
			return [over, reachable ? 'reachable' : 'unreachable',
					items[items.length-1].textContent.trim()].join('|');
		}catch(e){return 'err:'+e;}})()`)
		if err != nil {
			t.Fatalf("viewport %v: %v", vp, err)
		}
		fields := strings.Split(strings.Trim(strings.TrimSpace(out), `"`), "|")
		if len(fields) != 3 {
			t.Fatalf("viewport %v: unexpected answer %q", vp, out)
		}
		over, verdict, lastLabel := fields[0], fields[1], fields[2]
		if over != "" && over[0] != '-' && over != "0" {
			t.Errorf("at %dx%d the Tools menu runs %s px past the bottom of the "+
				"window, so its last entries cannot be clicked", vp[0], vp[1], over)
		}
		if verdict != "reachable" {
			t.Errorf("at %dx%d the last entry (%s) cannot be scrolled into view — "+
				"capping the height without a scroller hides it just as well",
				vp[0], vp[1], lastLabel)
		}
	}
}

// ── THE COMMAND REFERENCE BELONGS IN THE HEADER, NOT IN A SECTION ─────────
//
// Grouping Tools by the Unified Kill Chain left Commands as a one-entry
// "Reference" heading, because it is not a phase — it is the reference for all
// of them. A heading with a single item under it reads as a mistake, and this
// is the most-reached thing in that menu, so it is a button of its own now.
//
// Ctrl+K already opened it; nothing about the shortcut changes. This is the
// discoverable half of it, which a keyboard shortcut alone never is.
func TestTheCommandReferenceIsAHeaderButtonAndNotAMenuSection(t *testing.T) {
	page := string(GraphHTML)

	i := strings.Index(page, `id="cmdref-btn"`)
	if i < 0 {
		t.Fatal("there is no command-reference button in the header")
	}
	start := strings.LastIndex(page[:i], "<button")
	btn := page[start:]
	btn = btn[:strings.Index(btn, "</button>")]

	if !strings.Contains(btn, "hdr-btn") {
		t.Error("the command reference is not a header button")
	}
	if !strings.Contains(btn, "toggleCommandPalette()") {
		t.Error("the button does not open the command palette")
	}
	// The shortcut has to be ON the button. A user who finds the button learns
	// the shortcut; a user who knows the shortcut never needed the button.
	if !strings.Contains(btn, "Ctrl+K") {
		t.Error("the button does not name the Ctrl+K shortcut, so the two halves of " +
			"the same feature never introduce each other")
	}
	// Same label treatment as its neighbours, or it loses its text on a narrow
	// screen while they keep theirs.
	if !strings.Contains(btn, `class="btn-txt"`) {
		t.Error("the button's label is not wrapped in .btn-txt like the other header " +
			"buttons, so it behaves differently when the header collapses")
	}
	if !strings.Contains(btn, "Commands") {
		t.Error("the button is a bare glyph with no word")
	}

	// Beside Loot, which is where it was asked for — and before the menus, so
	// the state buttons and the dropdowns stay separated.
	li, ci, ti := strings.Index(page, `id="loot-btn"`), i, strings.Index(page, `id="tools-menu"`)
	if !(li < ci && ci < ti) {
		t.Errorf("the command button is out of place (loot %d, commands %d, tools %d)",
			li, ci, ti)
	}

	// AND IT MUST NOT ALSO BE IN THE MENU. Two ways to reach one thing is fine;
	// a leftover "Reference" section with one item in it is what this replaced.
	_, items := toolsMenuSections(t)
	for sec, labels := range items {
		for _, l := range labels {
			if l == "Commands" {
				t.Errorf("Commands is still a menu entry under %q as well", sec)
			}
		}
	}
	tools := page[strings.Index(page, `id="tools-menu"`):]
	tools = tools[:strings.Index(tools, `id="crackcoon-btn"`)]
	if strings.Contains(tools, "Reference") {
		t.Error("the Tools menu still has a Reference heading with nothing under it")
	}
}

// R75 Minor 9 — the grouping test above checks a heading's named phases
// (TestEachKillChainHeadingExplainsItself) and its item set
// (TestEveryToolSurvivedTheGrouping) separately, and nothing ties the two
// together. That gap is exactly how the "In" heading came to name
// persistence as a phase it covers while offering no persistence card at
// all: the operator read the tooltip, went looking for the card, and
// found none — the finding R75 fixed by adding a caveat sentence rather
// than deleting the phase (persistence genuinely is phase 6 of the
// Unified Kill Chain's phases 1-8, so the phase LIST stays honest; the
// heading just has to stop implying a card follows from it).
//
// Proportionate to the one bug actually found, not a general "every named
// phase needs a matching card" framework: this checks the one phase/
// section pair it happened on. It degrades gracefully in both directions
// a future edit might take — a persistence card appearing under "In", or
// the phase list itself dropping the word — rather than pinning text that
// would go stale the moment either happens.
func TestInHeadingDoesNotPromiseAPersistenceCardItDoesNotOffer(t *testing.T) {
	_, items := toolsMenuSections(t)
	for _, label := range items["In"] {
		if strings.Contains(strings.ToLower(label), "persist") {
			// A persistence card exists now; the caveat this test checks for
			// would be stale, not missing. Nothing left to pin here.
			return
		}
	}

	page := string(GraphHTML)
	i := strings.Index(page, `id="tools-menu"`)
	j := strings.Index(page[i:], `id="crackcoon-btn"`)
	block := page[i : i+j]
	heads := toolHeadRe.FindAllString(block, -1)
	var inHeading string
	for _, h := range heads {
		if strings.Contains(tagRe.ReplaceAllString(h, ""), "In") {
			inHeading = h
			break
		}
	}
	if inHeading == "" {
		t.Fatal(`no "In" heading found`)
	}
	if !strings.Contains(inHeading, "persistence") {
		// The phase list no longer names persistence at all; there is
		// nothing left to caveat.
		return
	}
	if !strings.Contains(inHeading, "console terminal") {
		t.Errorf(`the "In" heading's tooltip names persistence among its phases but the `+
			`section offers no persistence card and the tooltip does not say where `+
			`persistence actually runs instead — the exact gap an operator hit by reading `+
			`the tooltip and finding no card: %s`, inHeading)
	}
}
