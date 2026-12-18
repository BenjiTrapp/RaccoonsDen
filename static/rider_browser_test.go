package static

import (
	"strings"
	"testing"
)

// The two tests the plan specifies, verbatim.

func TestTheRiderCardIsRegisteredAndItsClassesAreStyled(t *testing.T) {
	page := string(GraphHTML)
	if !strings.Contains(page, "{ id: 'rider-card',") {
		t.Error("the rider card is not in DOCK_WINDOWS, so dockInit gives it no " +
			"minimise button — a panel with an x, not a window")
	}
	// The rider lives under Tools, not on the top bar. It sat beside Loot for a
	// real reason — a stored session is only worth having if a browser can
	// carry it — so that link now has to be carried by the TITLE, because
	// position no longer carries it.
	i := strings.Index(page, `id="rider-btn"`)
	if i < 0 {
		t.Fatal("there is no button for the rider at all")
	}
	// Cut from the opening <button, not from the id: class= comes BEFORE id= in
	// the tag, so slicing forward from the id silently drops the class and the
	// assertion below would fail for the wrong reason.
	start := strings.LastIndex(page[:i], "<button")
	btn := page[start:]
	btn = btn[:strings.Index(btn, "</button>")]
	if !strings.Contains(btn, "openRiderCard()") {
		t.Error("the rider button does not open the rider card")
	}
	if !strings.Contains(btn, "hdr-menu-item") {
		t.Error("the rider is not a menu item; it was asked to live under Tools")
	}
	if !strings.Contains(btn, "closeHdrMenus()") {
		t.Error("the rider does not close the menu it was opened from, so the popup " +
			"stays over the card it just opened")
	}
	if !strings.Contains(btn, "Session Rider") {
		t.Error("the menu entry is an emoji with no name; inside a menu there is room " +
			"for the word and nothing to guess from")
	}
	if !strings.Contains(btn, "Loot") {
		t.Error("the entry no longer says what it rides. Beside Loot that was obvious " +
			"from where it sat; in a menu it has to be said")
	}
	// And it must be inside the TOOLS menu, not the engagement one, which is
	// hidden unless an engagement is active — the rider would have vanished.
	tools := page[strings.Index(page, `id="tools-menu"`):]
	tools = tools[:strings.Index(tools, `id="crackcoon-btn"`)]
	if !strings.Contains(tools, `id="rider-btn"`) {
		t.Error("the rider is not in the Tools menu. If it landed in the engagement " +
			"menu it would be invisible without an active engagement")
	}
}

func TestTheEgressSelectorStatesTheConsequenceOfEachChoice(t *testing.T) {
	page := string(GraphHTML)
	i := strings.Index(page, "id=\"rider-egress\"")
	if i < 0 {
		t.Fatal("there is no egress selector")
	}
	block := page[i:min(i+1600, len(page))]
	for what, want := range map[string]string{
		"impossible travel on direct": "impossible travel",
		"the TLS fingerprint on peer": "fingerprint",
		"the measured egress":         "verified",
	} {
		if !strings.Contains(block, want) {
			t.Errorf("the selector does not state %s (no %q)", what, want)
		}
	}
}

// Everything below pins a decision the plan left open, or a property the
// server measures that the card could silently flatten.

// The server reports three outcomes and the panel must carry all three. Two of
// them look alike from a distance — "we could not measure" and "we measured,
// and the proxy is not carrying the traffic" — and collapsing them into one
// "not verified" loses the only one that is actionable.
func TestTheEgressPanelCarriesAllThreeOutcomesNotTwo(t *testing.T) {
	page := string(GraphHTML)
	for _, id := range []string{"rider-egress-measured", "rider-egress-endpoint", "rider-egress-warning"} {
		if !strings.Contains(page, `id="`+id+`"`) {
			t.Errorf("no %s: the panel cannot show what the server measured", id)
		}
	}
	// Both the definition AND a call. Falsified: renaming only the definition
	// left the call site carrying the old name, so checking for the name alone
	// passed against a function that no longer existed.
	if !strings.Contains(page, "function riderEgressRender(") {
		t.Error("nothing renders the egress object, so the card would show the " +
			"mode that was selected rather than the address that was measured")
	}
	// The SUCCESS path specifically. Falsified: there are two call sites, one
	// in the error branch, so checking that the name is called anywhere passed
	// with the success branch no longer updating the panel at all.
	ok := strings.Index(page, "RIDER.session = j.session")
	if ok < 0 {
		t.Fatal("the start handler never records the session")
	}
	if !strings.Contains(page[ok:min(ok+260, len(page))], "riderEgressRender(") {
		t.Error("a successful start never renders the egress, so the panel would " +
			"keep whatever the previous ride measured")
	}
}

// Loopback is bypassed by the proxy arguments, so a page opened at 127.0.0.1
// reaches the console's own machine. Without this sentence someone tests
// against a local service, sees it work, and concludes the proxy works.
func TestTheEgressPanelSaysLoopbackDoesNotGoThroughThePeer(t *testing.T) {
	page := string(GraphHTML)
	i := strings.Index(page, "id=\"rider-egress\"")
	if i < 0 {
		t.Fatal("there is no egress selector")
	}
	block := page[i:min(i+3000, len(page))]
	// NOT just "127.0.0.1": that string also sits in the proxy field's
	// placeholder, so matching the literal passes even with the whole
	// explanation deleted. Falsified: removing the sentence while leaving the
	// placeholder escaped the first version of this test.
	if !strings.Contains(block, "reaches this machine and not the peer") {
		t.Error("the panel never says loopback skips the proxy, so a local test " +
			"target appears to prove a tunnel that is not being used")
	}
}

// SetCookieParams maps SameSite onto a protocol enum. A typo in a free-text
// field becomes a rejected call with nothing on screen to explain it, so the
// control has to be the one that cannot be mistyped.
func TestSameSiteIsAFixedControlAndNotFreeText(t *testing.T) {
	page := string(GraphHTML)
	i := strings.Index(page, `id="rider-ck-samesite"`)
	if i < 0 {
		t.Fatal("there is no SameSite control in the cookie editor")
	}
	// Walk back to the tag that opens it: a <select> is the fixed control, an
	// <input> is free text.
	start := strings.LastIndex(page[:i], "<")
	if start < 0 {
		t.Fatal("malformed markup around the SameSite control")
	}
	if !strings.HasPrefix(page[start:], "<select") {
		t.Errorf("the SameSite control is %.20q, not a <select>; the protocol takes "+
			"an enum, so a typo is a refused call with no visible cause",
			page[start:])
	}
	block := page[i:min(i+400, len(page))]
	for _, v := range []string{"Strict", "Lax", "None"} {
		if !strings.Contains(block, ">"+v+"<") {
			t.Errorf("the SameSite control offers no %q option", v)
		}
	}
}

// FindSession returns a skipped count precisely so that "2 candidates" cannot
// be read without "and 61 ignored". A card that renders the rows and drops the
// count turns an honest proposal back into a confident answer.
func TestTheSkippedCountIsRenderedAlongsideTheCandidates(t *testing.T) {
	page := string(GraphHTML)
	if !strings.Contains(page, `id="rider-finder-skipped"`) {
		t.Error("the Session Finder pane has nowhere to show the skipped count")
	}
	i := strings.Index(page, "function riderFinderRender")
	if i < 0 {
		t.Fatal("nothing renders the finder result")
	}
	block := page[i:min(i+1800, len(page))]
	// NOT Contains("skipped"): that is the parameter's own name in the
	// signature, so it matches with the body ignoring it entirely. Falsified:
	// dropping the count from the rendered string escaped the first version.
	if !strings.Contains(block, "not proposed") {
		t.Error("the finder renderer never puts the skipped count on screen, so " +
			"the number the server returns is dropped on the floor")
	}
}

// AuthTokens emits one section of a larger file. Handing someone a partial
// config they believe is complete is worse than handing them nothing.
func TestTheConfigExportSaysItIsOnlyOneSection(t *testing.T) {
	page := string(GraphHTML)
	i := strings.Index(page, "riderAuthTokens")
	if i < 0 {
		t.Fatal("there is no config export")
	}
	if !strings.Contains(page, `id="rider-tokens-out"`) {
		t.Error("the exported block has nowhere to be shown")
	}
	if !strings.Contains(page, "auth_tokens") {
		t.Error("the card never names the section it emits, so the output reads " +
			"as a whole config")
	}
}

// The stream allows one subscription, and the server distinguishes a genuine
// second view from a reload whose predecessor is still letting go. Reloading
// the console is the ordinary case; it must not be presented as an error.
func TestAStreamRefusalShowsTheServersOwnReason(t *testing.T) {
	page := string(GraphHTML)
	i := strings.Index(page, "function riderStreamOpen")
	if i < 0 {
		t.Fatal("nothing opens the stream")
	}
	block := page[i:min(i+2500, len(page))]
	if !strings.Contains(block, "riderMsg") {
		t.Error("the stream opener reports nothing, so a refusal is invisible")
	}
	if strings.Contains(block, "already streaming") || strings.Contains(block, "another view is") {
		t.Error("the card invents its own refusal text; the server distinguishes " +
			"three cases and only its own message tells them apart")
	}
}

// Every applied cookie comes back with its own row and its own reason. A card
// that shows a count instead is the aggregate "ok" the server side was built
// to avoid.
func TestApplyResultsAreRenderedPerCookieWithTheirReason(t *testing.T) {
	page := string(GraphHTML)
	i := strings.Index(page, "function riderApplyRender")
	if i < 0 {
		t.Fatal("nothing renders the apply result")
	}
	block := page[i:min(i+1500, len(page))]
	// "r.why", not "why": the empty-state line in the same function carries
	// class="why", which satisfied a bare Contains("why") with the reason span
	// deleted. Falsified: that is exactly how the first version escaped.
	for _, read := range []string{"r.applied", "r.why", "r.name"} {
		if !strings.Contains(block, read) {
			t.Errorf("the apply renderer never reads %q, so a refused cookie "+
				"arrives on screen without its reason", read)
		}
	}
	// Reading r.applied is not the same as showing it: the count above the rows
	// also reads it. Falsified: replacing the per-row label with a literal
	// "set" escaped the loop above, which would have put "set" beside every
	// cookie including the refused ones.
	if !strings.Contains(block, "NOT set") {
		t.Error("the rows never render the not-applied case, so a refused cookie " +
			"would be labelled the same as one that was set")
	}
}

// The plan's own egress test looks for the substring "verified", which the word
// "unverified" also satisfies — so it passes even with the claim deleted.
// Measured, not assumed: that mutation escaped it. This pins the distinction
// the panel actually has to draw, because "measured and clean" and "could not
// be measured" are the two states an operator must never confuse.
func TestThePanelDistinguishesVerifiedFromUnverified(t *testing.T) {
	page := string(GraphHTML)
	i := strings.Index(page, "id=\"rider-egress\"")
	if i < 0 {
		t.Fatal("there is no egress selector")
	}
	block := page[i:min(i+1800, len(page))]
	if !strings.Contains(block, "<b>verified</b>") {
		t.Error("the panel never states the verified case as its own claim; a bare " +
			"\"verified\" substring is also matched by \"unverified\"")
	}
	if !strings.Contains(block, "unverified") {
		t.Error("the panel never names the unverified case, so an egress that " +
			"could not be measured has no way to look different from one that was")
	}
	r := strings.Index(page, "function riderEgressRender(")
	if r < 0 {
		t.Fatal("nothing renders the egress object")
	}
	rb := page[r:min(r+1400, len(page))]
	if !strings.Contains(rb, "eg.verified") {
		t.Error("the renderer never reads the server's verified flag, so the panel " +
			"would present a measurement the server did not vouch for")
	}
}

// ── Driven in Chrome, not grepped ──────────────────────────────────────────
//
// Every finding against the first version of this card was invisible to a
// substring search over the source, and an independent review found all of
// them by running the page:
//
//   - the panes each carried an inline `display:flex`, which overrode
//     `.k8s-pane{display:none}`, so all five showed at once and the tabs did
//     nothing;
//   - the renderer read `eg.reason`, a field the server does not have, so a
//     detected leak rendered as "NOT verified: unchecked" — false twice over;
//   - the frame <img> was written into the element holding the message line,
//     deleting it, so every later message went nowhere.
//
// A test that asks the page what it looks like catches all three. A test that
// asks the source whether a word appears catches none of them.

func TestOnlyOneRiderPaneIsVisibleAtATime(t *testing.T) {
	b := newDockBrowser(t)
	var res struct {
		Open        []string `json:"open"`
		Total       int      `json:"total"`
		AfterSw     []string `json:"afterSw"`
		Unreachable []string `json:"unreachable"`
	}
	// The pane list is READ OUT OF THE PAGE, not written here. Falsified: with a
	// hard-coded list of five, adding a sixth pane that riderTab never switches
	// was invisible — the pane simply never appeared and nothing failed. A sweep
	// that carries its own idea of what exists cannot notice something new.
	b.eval(`(function(){
		openRiderCard();
		var panes = Array.prototype.map.call(
			document.querySelectorAll('[id^="rider-pane-"]'),
			function (p) { return p.id.replace('rider-pane-', ''); });
		function visible() {
			return panes.filter(function (t) {
				var p = document.getElementById('rider-pane-' + t);
				return p && getComputedStyle(p).display !== 'none';
			});
		}
		var first = visible();
		// Every pane must be reachable: a tab nobody can switch to is a dead one.
		var unreachable = [];
		panes.forEach(function (t) {
			riderTab(t);
			if (visible().indexOf(t) < 0) unreachable.push(t);
		});
		riderTab('candidates');
		return JSON.stringify({ open: first, total: panes.length,
			afterSw: visible(), unreachable: unreachable });
	})()`, &res)

	if res.Total < 5 {
		t.Fatalf("the sweep looked at %d panes — it is not finding the card", res.Total)
	}
	for _, t2 := range res.Unreachable {
		t.Errorf("pane %q cannot be switched to; riderTab's own list of tabs does "+
			"not include it, so the tab button shows nothing", t2)
	}
	if len(res.Open) != 1 {
		t.Errorf("%d panes are visible at once (%v); an inline display:flex on a "+
			".k8s-pane overrides its own display:none, and then the tabs do nothing",
			len(res.Open), res.Open)
	}
	if len(res.AfterSw) != 1 || (len(res.AfterSw) == 1 && res.AfterSw[0] != "candidates") {
		t.Errorf("after switching to Candidates the visible panes are %v; the tab "+
			"did not switch", res.AfterSw)
	}
}

func TestTheEgressPanelReadsTheFieldsTheServerActuallySends(t *testing.T) {
	b := newDockBrowser(t)
	var res struct {
		Leak      string `json:"leak"`
		Clean     string `json:"clean"`
		Unchecked string `json:"unchecked"`
		WarnShown bool   `json:"warnShown"`
		WarnText  string `json:"warnText"`
	}
	// The three shapes controller/riderapi.go's riderEgressReport can produce.
	// Field names copied from its json tags, not from memory.
	b.eval(`(function(){
		openRiderCard();
		var m = document.getElementById('rider-egress-measured');
		var w = document.getElementById('rider-egress-warning');
		riderEgressRender({measured:'1.2.3.4', direct:'1.2.3.4', verified:false,
			leak:true, comparison:'same', endpoint:'https://e.test',
			leak_warning:'the proxy is not carrying the traffic'}, '');
		var leak = m.textContent, warnShown = getComputedStyle(w).display !== 'none',
		    warnText = w.textContent;
		riderEgressRender({measured:'5.6.7.8', direct:'1.2.3.4', verified:true,
			leak:false, comparison:'differs', endpoint:'https://e.test'}, '');
		var clean = m.textContent;
		riderEgressRender({measured:'', verified:false, leak:false,
			unchecked:'the browser could not be asked', endpoint:'https://e.test'}, '');
		return JSON.stringify({ leak: leak, clean: clean, unchecked: m.textContent,
			warnShown: warnShown, warnText: warnText });
	})()`, &res)

	if !strings.Contains(res.Leak, "NOT carrying") {
		t.Errorf("a detected leak renders as %q; the one case that means stop must "+
			"say so, and reading a field the server does not send turns it into "+
			"a shrug", res.Leak)
	}
	if !res.WarnShown {
		t.Error("the warning banner stays hidden when the server sent a warning, " +
			"so the finding is invisible")
	}
	if !strings.Contains(res.WarnText, "not carrying") {
		t.Errorf("the banner text is %q, not the server's own sentence", res.WarnText)
	}
	if !strings.Contains(res.Clean, "verified") || strings.Contains(res.Clean, "NOT") {
		t.Errorf("a verified egress renders as %q", res.Clean)
	}
	if !strings.Contains(res.Unchecked, "could not be asked") {
		t.Errorf("an unmeasured egress renders as %q; the server's own reason is "+
			"in `unchecked`, and the first version of this card read `reason`, "+
			"which does not exist", res.Unchecked)
	}
}

// The plan's break-out test, verbatim.
func TestBreakOutOpensATabAndNotASecondBrowser(t *testing.T) {
	page := string(GraphHTML)
	if !strings.Contains(page, "riderBreakOut()") {
		t.Fatal("there is no break-out")
	}
	i := strings.Index(page, "function riderBreakOut")
	block := page[i:min(i+700, len(page))]
	if strings.Contains(block, "/api/rider/start") {
		t.Error("break-out starts a second browser; one session, two views — a " +
			"second browser is a second cookie jar")
	}
	if !strings.Contains(block, "window.open") {
		t.Error("break-out does not open a tab")
	}
}

// The plan's test rules out /api/rider/start, which is one way to open a second
// browser. It does not rule out the others, and "no second jar" is the property
// that actually matters: the session being ridden lives in the first browser's
// jar, so any second browser rides nothing.
func TestBreakOutCarriesTheSessionItIsAlreadyRiding(t *testing.T) {
	page := string(GraphHTML)
	i := strings.Index(page, "function riderBreakOut")
	if i < 0 {
		t.Fatal("there is no break-out")
	}
	block := page[i:min(i+700, len(page))]
	// The session must be in the URL that is OPENED, not merely somewhere in
	// the function. Falsified: the guard clause above the call also reads
	// RIDER.session, so a bare Contains() passed with the session stripped out
	// of the URL entirely — the tab would then have opened someone else's ride,
	// or none.
	o := strings.Index(block, "window.open(")
	if o < 0 {
		t.Fatal("break-out does not open a tab")
	}
	// Bounded at the end of that one line. Falsified twice: a 200-character
	// window after window.open( spilled into the NEXT function, which also
	// reads RIDER.session, so the assertion passed against a URL that carried
	// no session at all. A window into source text is only as good as its edge.
	rest := block[o:]
	if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
		rest = rest[:nl]
	}
	line := rest
	if !strings.Contains(line, "RIDER.session") {
		t.Errorf("the opened URL is %.80q and carries no session, so the tab "+
			"cannot be looking at the same ride — which is the one thing it is for",
			line)
	}
	for _, starts := range []string{"/api/rider/start", "riderStart(", "/api/rider/end"} {
		if strings.Contains(block, starts) {
			t.Errorf("break-out calls %s; a second view must change nothing about "+
				"the ride it is viewing", starts)
		}
	}
}

// ── Web storage ────────────────────────────────────────────────────────────
//
// A session is not only cookies. The two stores are addressed by
// {origin, isLocalStorage}, so one control for both would read one while the UI
// said the other — which is the defect the server side was built to refuse, and
// the card must not reintroduce it one layer up.

func TestTheTwoStoresAreOneControlWithTwoValuesNotOneGuess(t *testing.T) {
	page := string(GraphHTML)
	i := strings.Index(page, `id="rider-st-kind"`)
	if i < 0 {
		t.Fatal("there is no store selector")
	}
	start := strings.LastIndex(page[:i], "<")
	if !strings.HasPrefix(page[start:], "<select") {
		t.Errorf("the store selector is %.20q, not a <select>", page[start:])
	}
	block := page[i:min(i+300, len(page))]
	for _, v := range []string{`value="local"`, `value="session"`} {
		if !strings.Contains(block, v) {
			t.Errorf("the store selector offers no %s", v)
		}
	}
}

// `kind` is required on BOTH verbs, and the server refuses an empty one rather
// than guessing. A card that sends it on the read and forgets it on the write
// gets every write refused, which is the shape of defect that already cost two
// features on this branch.
func TestBothStorageCallsSendTheKind(t *testing.T) {
	page := string(GraphHTML)
	for _, fn := range []string{"function riderStorageLoad", "function riderStorageWrite"} {
		i := strings.Index(page, fn)
		if i < 0 {
			t.Fatalf("%s is missing", fn)
		}
		block := page[i:min(i+900, len(page))]
		if !strings.Contains(block, "riderStorageKind()") {
			t.Errorf("%s does not send the store kind; the server refuses an empty "+
				"one, so every call through it would be refused", fn)
		}
		if !strings.Contains(block, "RIDER.session") {
			t.Errorf("%s does not send the session", fn)
		}
	}
}

// The write answers with `sent` and `stored`, and only one of them is the
// truth. `sent` says the call left; `stored` says the page has the value. The
// cookie path exists because reporting the first as success is how a half
// restored session looks like a working one.
// The server reports FIVE outcomes for a write, and the two that must never be
// collapsed are "refused" — nothing left the console — and "sent_failed" /
// "unconfirmed", where the value DID leave and its fate is unknown. Reading one
// as the other is how a value already sitting in the page looks like one that
// never got there.
//
// This drives the real function with each state and reads the message it put on
// screen. A source-text version of this test was written first and TWO
// mutations escaped it: renaming a message while keeping its key, and deleting
// a whole state — because the explaining comment above the code contained the
// words the assertion looked for. Rule 8 of docs/UI_STYLEGUIDE.md, third time
// in one day.
func TestEachWriteOutcomeSaysSomethingDifferent(t *testing.T) {
	b := newDockBrowser(t)
	var res struct {
		Said map[string]string `json:"said"`
	}
	b.eval(`(function(){
		openRiderCard();
		RIDER.session = 'probe';
		document.getElementById('rider-st-key').value = 'k';
		// A SYNCHRONOUS thenable, because the eval helper does not await a
		// promise: the first version of this test read the message line before
		// the real promise had resolved and every outcome "said nothing at all".
		function syn(v) {
			return {
				then: function (f) { var r = f(v); return (r && r.then) ? r : syn(r); },
				catch: function () { return this; }
			};
		}
		var said = {}, real = window.fetch;
		['refused','sent_failed','unconfirmed','stored','not_stored'].forEach(function (st) {
			window.fetch = function () {
				return syn({ json: function () {
					// The error field IS in the fixture. The server sends one
					// for "refused" and for "sent_failed", and a fixture
					// without it let the card check the error first and call a
					// sent value refused -- the case this test is named for.
					// (No backticks here: this JS sits in a Go raw string.)
					return syn({ write: st, key: 'k', why: 'BECAUSE',
						error: (st === 'refused' || st === 'sent_failed')
							? 'Storage is not available' : '',
						items: [], read_back: st === 'stored', kind: 'local',
						origin: 'https://x.test', origin_from: 'page' });
				} });
			};
			riderStorageWrite();
			said[st] = document.getElementById('rider-say').textContent;
		});
		window.fetch = real;
		return JSON.stringify({ said: said });
	})()`, &res)

	if len(res.Said) != 5 {
		t.Fatalf("drove %d outcomes, not 5", len(res.Said))
	}
	seen := map[string]string{}
	for state, text := range res.Said {
		if strings.TrimSpace(text) == "" {
			t.Errorf("outcome %q says nothing at all", state)
			continue
		}
		if prev, dup := seen[text]; dup {
			t.Errorf("outcomes %q and %q say the same thing (%q); the server "+
				"distinguishes them because they mean different things to an "+
				"operator", prev, state, text)
		}
		seen[text] = state
	}
	// The one distinction that matters most: a value that left the console must
	// not read as one that did not.
	for _, left := range []string{"sent_failed", "unconfirmed"} {
		if strings.Contains(res.Said[left], "nothing was sent") {
			t.Errorf("%q renders as %q — the value DID leave the console, and "+
				"telling the operator otherwise is the one error they cannot "+
				"recover from here", left, res.Said[left])
		}
	}
	if !strings.Contains(res.Said["refused"], "nothing was sent") {
		t.Errorf("refused renders as %q without saying nothing was sent",
			res.Said["refused"])
	}
	// And each must SAY its own fact, not merely differ from the others.
	// Falsified twice, both my own fault and both rule 8: searching for "sent"
	// matched the state NAME that a generic fallback prints ("write state
	// sent_failed"), and it was case-sensitive against a message that says
	// "SENT". So the phrase asserted here is one the fallback cannot produce.
	for state, phrase := range map[string]string{
		"sent_failed": "left the console",
		"unconfirmed": "could not be read back",
	} {
		if !strings.Contains(res.Said[state], phrase) {
			t.Errorf("%q renders as %q and never says %q — the one fact that "+
				"tells the operator the value is out of the console",
				state, res.Said[state], phrase)
		}
	}
}

// `read_back` says whether `items` is a reading of the store at all. Absent
// items after a write that could not be read back are NOT an empty store, and
// saying they are is a claim about the page based on no observation.
func TestAnUnreadStoreIsNotReportedAsEmpty(t *testing.T) {
	b := newDockBrowser(t)
	var res struct {
		Unread string `json:"unread"`
		Empty  string `json:"empty"`
	}
	b.eval(`(function(){
		openRiderCard();
		var box = document.getElementById('rider-storage');
		riderStorageRender({ items: [], read_back: false, origin: 'https://x.test',
			origin_from: 'page', kind: 'local' });
		var unread = box.textContent;
		riderStorageRender({ items: [], read_back: true, origin: 'https://x.test',
			origin_from: 'page', kind: 'local' });
		return JSON.stringify({ unread: unread, empty: box.textContent });
	})()`, &res)

	if strings.Contains(res.Unread, "empty") {
		t.Errorf("a store that was never read renders as %q — a statement about "+
			"the page made without looking at it", res.Unread)
	}
	if !strings.Contains(res.Empty, "empty") {
		t.Errorf("a store that WAS read and is empty renders as %q, so the two "+
			"cases cannot be told apart", res.Empty)
	}
}

// An empty store and a store read at the wrong origin look identical. The
// server answers with the origin it used and where that came from precisely so
// they can be told apart, and a card that drops it recreates the ambiguity.
func TestTheStorageViewSaysWhichOriginItRead(t *testing.T) {
	page := string(GraphHTML)
	i := strings.Index(page, "function riderStorageRender")
	if i < 0 {
		t.Fatal("nothing renders the store")
	}
	block := page[i:min(i+900, len(page))]
	for _, field := range []string{"j.origin", "j.origin_from"} {
		if !strings.Contains(block, field) {
			t.Errorf("the store view never reads %s, so an empty result cannot be "+
				"told from one read at the wrong origin", field)
		}
	}
}

// The server accepts four mouse events and two key events — down, up, move,
// wheel — and refuses anything else as unknown, deliberately: input that
// silently vanishes looks exactly like a page that is not responding. The
// browser's own names are "mousedown" and "keydown", so passing ev.type
// through had EVERY event refused.
//
// Nothing could see it. The field guard checks which keys a request carries,
// not what is in them; the lints check markup; and the full-page view had the
// mapping while the card did not. It took someone reading both.
func TestTheCardTranslatesEventNamesTheServerWillAccept(t *testing.T) {
	page := string(GraphHTML)
	for _, want := range []string{
		"mousedown: 'down'", "mouseup: 'up'", "mousemove: 'move'",
		"keydown: 'down'", "keyup: 'up'",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("no mapping %s; the server refuses the browser's own event "+
				"names, so every event sent raw is refused and the ride looks "+
				"unresponsive", want)
		}
	}
	// And the raw name must not reach the request.
	for _, fn := range []string{"function riderSendInput", "function riderSendKey"} {
		i := strings.Index(page, fn)
		if i < 0 {
			t.Fatalf("%s is missing", fn)
		}
		block := page[i:min(i+900, len(page))]
		if strings.Contains(block, "event: ev.type") {
			t.Errorf("%s sends ev.type unchanged", fn)
		}
	}
	// Tab keeps its own meaning. Suppressing every default trapped focus inside
	// the picture, so the operator could not reach the rest of the card by
	// keyboard — forwarded to the ride, yes; swallowed here, no.
	k := strings.Index(page, "function riderSendKey")
	kb := page[k:min(k+700, len(page))]
	if !strings.Contains(kb, "'Tab'") {
		t.Error("every key's default is suppressed, so Tab is trapped in the view " +
			"and keyboard navigation out of it is impossible")
	}
}

// The store the request asks for must be the store the control shows. Hard-coding
// the card's kind passed every assertion, which means the card could read local
// storage while the selector said session — the same defect the server refuses,
// one layer up.
func TestTheStorageRequestCarriesTheKindTheControlShows(t *testing.T) {
	b := newDockBrowser(t)
	var res struct {
		ReadURL  string `json:"readURL"`
		WriteKey string `json:"writeKey"`
	}
	b.eval(`(function(){
		openRiderCard();
		RIDER.session = 'probe';
		document.getElementById('rider-st-kind').value = 'session';
		document.getElementById('rider-st-key').value = 'k';
		var seenURL = '', seenBody = '';
		var real = window.fetch;
		window.fetch = function (u, o) {
			if (String(u).indexOf('/api/rider/storage') === 0) {
				if (o && o.method === 'POST') seenBody = o.body; else seenURL = String(u);
			}
			return Promise.resolve({ json: function () { return Promise.resolve({}); } });
		};
		riderStorageLoad();
		riderStorageWrite();
		window.fetch = real;
		var k = '';
		try { k = JSON.parse(seenBody).kind; } catch (e) { k = '(unparsed)'; }
		return JSON.stringify({ readURL: seenURL, writeKey: k });
	})()`, &res)

	if !strings.Contains(res.ReadURL, "kind=session") {
		t.Errorf("the read asked %q while the control said session; the card can "+
			"read a store the operator is not looking at", res.ReadURL)
	}
	if res.WriteKey != "session" {
		t.Errorf("the write sent kind=%q while the control said session", res.WriteKey)
	}
}

// A reviewer drove the card in Chrome and found the storage verdict invisible:
// every message went to an element inside the Ride pane, so on any other tab
// the answer — "stored", "NOT stored", or a refusal — went nowhere. No text
// assertion could see it, which is why this one asks the browser.
func TestAMessageIsVisibleWhicheverTabIsOpen(t *testing.T) {
	b := newDockBrowser(t)
	var res struct {
		Panes   []string `json:"panes"`
		Hidden  []string `json:"hidden"`
		Checked int      `json:"checked"`
	}
	b.eval(`(function(){
		openRiderCard();
		var panes = Array.prototype.map.call(
			document.querySelectorAll('[id^="rider-pane-"]'),
			function (p) { return p.id.replace('rider-pane-', ''); });
		var hidden = [];
		panes.forEach(function (t) {
			riderTab(t);
			riderMsg('PROBE-' + t);
			// Find every element now carrying the text, and keep the tab only if
			// none of them is actually on screen.
			var seen = false;
			Array.prototype.forEach.call(document.querySelectorAll('#rider-card *'), function (el) {
				if (el.children.length === 0 && el.textContent === 'PROBE-' + t) {
					var r = el.getBoundingClientRect();
					if (r.width > 0 && r.height > 0) seen = true;
				}
			});
			if (!seen) hidden.push(t);
		});
		return JSON.stringify({ panes: panes, hidden: hidden, checked: panes.length });
	})()`, &res)

	if res.Checked < 5 {
		t.Fatalf("the sweep looked at %d panes — it is not finding the card", res.Checked)
	}
	for _, tab := range res.Hidden {
		t.Errorf("a message written while the %q tab is open lands nowhere visible; "+
			"the storage verdict and every refusal would be silently lost", tab)
	}
}

// A refusal from the leak gate arrives as an error with an empty cookie list.
// Read in the wrong order it renders as "nothing in the jar matches" — a
// sentence about the jar, for a refusal about the ride.
func TestEveryRiderFetchReadsTheErrorBeforeTheData(t *testing.T) {
	page := string(GraphHTML)
	for _, fn := range []string{
		"function riderJarLoad", "function riderStorageLoad", "function riderStorageWrite",
		"function riderFinder", "function riderApplyEdited", "function riderApplySelected",
		"function riderNavigate", "function riderAuthTokens",
	} {
		i := strings.Index(page, fn)
		if i < 0 {
			t.Errorf("%s is missing", fn)
			continue
		}
		block := page[i:min(i+1400, len(page))]
		if !strings.Contains(block, "j.error") {
			t.Errorf("%s never reads j.error, so a refusal is rendered as data — "+
				"a gate refusal would read as an empty result", fn)
		}
	}
}

// The last frame of a ride that has ended is a picture of a browser that no
// longer exists: the "looks live, is dead" failure the stream's own close
// handling exists to prevent, arriving through the card instead.
func TestEndingARideDropsTheLastFrame(t *testing.T) {
	page := string(GraphHTML)
	i := strings.Index(page, "function riderEnd")
	if i < 0 {
		t.Fatal("there is no riderEnd")
	}
	block := page[i:min(i+1400, len(page))]
	if !strings.Contains(block, "revokeObjectURL") {
		t.Error("ending a ride never revokes the frame's object URL, so the image " +
			"stays on screen and leaks its blob")
	}
	if !strings.Contains(block, "'none'") {
		t.Error("ending a ride leaves the last frame displayed; it is a picture of " +
			"a browser that no longer exists")
	}
	// And a refusal remembered from a previous ride must not silence the next.
	o := strings.Index(page, "function riderStreamOpen")
	ob := page[o:min(o+500, len(page))]
	if !strings.Contains(ob, "RIDER.refused = ''") {
		t.Error("the remembered refusal is never cleared, so every ride after a " +
			"refused one can never report its own stream closing")
	}
}

// A direct ride is marked verified with NO comparison, because there is nothing
// to compare it against — it is meant to leave from this machine. The card then
// claimed it "differs from this machine" about this machine's own address: a
// false sentence in the one panel whose whole job is to be trusted. Found by a
// reviewer reading the server's report shape against the card's renderer.
func TestADirectRideIsNotClaimedToDifferFromThisMachine(t *testing.T) {
	b := newDockBrowser(t)
	var res struct {
		Direct string `json:"direct"`
		Peer   string `json:"peer"`
	}
	b.eval(`(function(){
		openRiderCard();
		var m = document.getElementById('rider-egress-measured');
		// Exactly what the server sends for a direct ride: verified, measured,
		// and no comparison, because none was made.
		riderEgressRender({measured:'18.0.0.1', verified:true, leak:false,
			endpoint:'https://e.test'}, '');
		var direct = m.textContent;
		// And a proxied ride that really was compared.
		riderEgressRender({measured:'5.6.7.8', direct:'18.0.0.1', verified:true,
			leak:false, comparison:'differs', endpoint:'https://e.test'}, '');
		return JSON.stringify({ direct: direct, peer: m.textContent });
	})()`, &res)

	if strings.Contains(res.Direct, "differs") {
		t.Errorf("a direct ride renders as %q — it claims a comparison that was "+
			"never made, about an address that IS this machine's", res.Direct)
	}
	if !strings.Contains(res.Direct, "no comparison") {
		t.Errorf("a direct ride renders as %q without saying no comparison was "+
			"made, so it cannot be told from one that was", res.Direct)
	}
	if !strings.Contains(res.Peer, "differs") {
		t.Errorf("a compared ride renders as %q and no longer states the one "+
			"thing the comparison established", res.Peer)
	}
}

// The editor offered SameSite=None while having no Secure control, and the
// server refuses SameSite=None without Secure — so that choice could never
// succeed, and a __Host-/__Secure- name could never be set at all.
func TestTheCookieEditorCanExpressWhatTheServerRequires(t *testing.T) {
	page := string(GraphHTML)
	for _, id := range []string{"rider-ck-secure", "rider-ck-httponly", "rider-ck-session"} {
		if !strings.Contains(page, `id="`+id+`"`) {
			t.Errorf("the editor has no %s control, so a cookie needing it can "+
				"never be set and the SameSite=None option is unreachable", id)
		}
	}
	i := strings.Index(page, "function riderApplyEdited")
	if i < 0 {
		t.Fatal("there is no editor apply")
	}
	block := page[i:min(i+1200, len(page))]
	for _, field := range []string{"secure:", "http_only:", "session:"} {
		if !strings.Contains(block, field) {
			t.Errorf("the editor never sends %s, so the control is decoration", field)
		}
	}
}

// Starting a second ride used to overwrite the session id, leaving a Chrome
// running with whatever had been applied to it and no way to reach it from the
// card. A throwaway profile stops being throwaway the moment nobody can end it.
func TestStartingARideEndsThePreviousOne(t *testing.T) {
	page := string(GraphHTML)
	i := strings.Index(page, "function riderStart()")
	if i < 0 {
		t.Fatal("there is no riderStart")
	}
	block := page[i:min(i+600, len(page))]
	if !strings.Contains(block, "riderEnd()") {
		t.Error("starting a ride does not end the previous one, so its browser " +
			"and its profile outlive every way of reaching them")
	}
	if !strings.Contains(block, "RIDER.session") {
		t.Error("starting a ride does not check whether one is already running")
	}
}

// A wheel event with a zero delta is refused by the server, and the console
// must not scroll underneath the picture while the ride is scrolled.
func TestWheelAndMoveAreSentOnlyWhenTheyMeanSomething(t *testing.T) {
	page := string(GraphHTML)
	i := strings.Index(page, "function riderSendInput")
	if i < 0 {
		t.Fatal("there is no riderSendInput")
	}
	// Bounded at the function's own closing brace, not at a character count.
	// Rule 8 of docs/UI_STYLEGUIDE.md, applied to the test that was written
	// right after the rule: a 1200-character window cut the throttle off at
	// exactly byte 1200 and the assertion failed for the wrong reason.
	end := strings.Index(page[i:], "\n}")
	if end < 0 {
		t.Fatal("riderSendInput has no closing brace")
	}
	block := page[i : i+end]
	if !strings.Contains(block, "if (!d) return") {
		t.Error("a zero-delta wheel event is sent, and the server refuses it — so " +
			"an ordinary trackpad gesture produces a refusal for no reason")
	}
	if !strings.Contains(block, "preventDefault") {
		t.Error("scrolling the ride also scrolls the console underneath it")
	}
	// The COMPARISON, not the name. Falsified: deleting the guard line left
	// `RIDER.lastMove = now` in place, so Contains("RIDER.lastMove") passed with
	// no throttle at all. Rule 8 again, on the test written after the rule.
	if !strings.Contains(block, "RIDER.lastMove || 0") {
		t.Error("mouse moves are not throttled; one request per event floods both " +
			"the console and the protocol, and the frames cannot keep up anyway")
	}
	if !strings.Contains(block, "RIDER.lastMove = now") {
		t.Error("the throttle never records when it last sent, so it can never fire")
	}
}

// A stored cookie whose attributes were never recorded is REFUSED rather than
// applied with values nobody chose. Learning that only at apply time wastes the
// one step that matters, and the server already says which are missing — so the
// list says it too.
func TestTheStoredListSaysWhichRecordsWillBeRefused(t *testing.T) {
	b := newDockBrowser(t)
	var res struct {
		Withheld string `json:"withheld"`
		Fine     string `json:"fine"`
	}
	b.eval(`(function(){
		openRiderCard();
		RIDER.records = [
			{ index: 0, kind: 'cookie', user: 'OLDONE', domain: '.x.test',
			  source: { collector: 'c' }, unrecorded: ['Secure','HttpOnly'] },
			{ index: 1, kind: 'cookie', user: 'FRESH', domain: '.y.test',
			  source: { collector: 'c' } }
		];
		RIDER.selected = {};
		riderRecordsRender();
		var rows = document.getElementById('rider-records').textContent;
		return JSON.stringify({
			withheld: rows.indexOf('OLDONE') >= 0 ? rows.slice(rows.indexOf('OLDONE'), rows.indexOf('FRESH')) : '',
			fine: rows.indexOf('FRESH') >= 0 ? rows.slice(rows.indexOf('FRESH')) : ''
		});
	})()`, &res)

	if !strings.Contains(res.Withheld, "REFUSED") {
		t.Errorf("a record with unrecorded attributes renders as %q and gives no "+
			"warning, so the refusal is discovered only after it is selected and "+
			"applied", res.Withheld)
	}
	for _, attr := range []string{"Secure", "HttpOnly"} {
		if !strings.Contains(res.Withheld, attr) {
			t.Errorf("the row does not name %s as missing, so the operator cannot "+
				"tell what to supply", attr)
		}
	}
	if strings.Contains(res.Fine, "REFUSED") {
		t.Errorf("a complete record renders as %q and is wrongly marked refused",
			res.Fine)
	}
}
