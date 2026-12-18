package static

// THE /rly PAGE'S MARKUP, held to the two properties an HTML surface can lose
// without anything looking wrong: WHERE a warning sits, and WHETHER the prose
// beside a control came from the one place that owns it.
//
// Everything about WHAT the page says is checked in controller/, because that
// is where the authority lives (controller/rlysteps.go's step table, its
// honesty text and the pkg/evasion lint the warnings are derived from). What is
// checked HERE is the half that is a property of the document: the structure.

import (
	"regexp"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// A tiny structural reader. The assertions below are about CONTAINMENT — "this
// warning is inside that section" — and a Contains() over the whole page cannot
// express that, which is the entire reason the warning drifted into a footer in
// the first place.

// rlySectionOf returns the id of the <section> that encloses the first
// occurrence of needle, and false when needle is outside every section.
//
// The end of a section is found by counting nested <section> opens, so the
// answer is the INNERMOST enclosing one and not merely the nearest preceding
// start tag — the difference being what makes "moved to the page footer" fail
// instead of pass.
func rlySectionOf(page, needle string) (string, bool) {
	at := strings.Index(page, needle)
	if at < 0 {
		return "", false
	}
	idRe := regexp.MustCompile(`\bid="([a-zA-Z][a-zA-Z0-9_.:-]*)"`)
	best, bestID := -1, ""
	for i := 0; i < len(page); {
		s := strings.Index(page[i:], "<section")
		if s < 0 {
			break
		}
		s += i
		// Walk forward balancing <section …> against </section>.
		depth, j := 0, s
		end := -1
		for j < len(page) {
			o := strings.Index(page[j:], "<section")
			c := strings.Index(page[j:], "</section")
			switch {
			case c < 0:
				j = len(page)
			case o >= 0 && o < c:
				depth++
				j += o + len("<section")
			default:
				depth--
				j += c + len("</section")
				if depth == 0 {
					end = j
					j = len(page)
				}
			}
		}
		if end < 0 {
			end = len(page)
		}
		if s < at && at < end && s > best {
			best = s
			head := page[s:min(s+400, len(page))]
			if m := idRe.FindStringSubmatch(head); m != nil {
				bestID = m[1]
			}
		}
		i = s + len("<section")
	}
	if best < 0 {
		return "", false
	}
	return bestID, true
}

// rlyWarningPlacement is the check itself, as a function over page bytes so a
// test can run it on a page that is WRONG and watch it fail. A guard that can
// only be run against the one artefact it is meant to protect has never been
// shown to discriminate.
//
// It returns one complaint per control whose warning is not inside the control's
// own section.
func rlyWarningPlacement(page string) []string {
	var out []string
	for _, c := range []struct{ control, warning, what string }{
		{`id="rly-ctl-lifetime"`, `id="rly-warn-lifetime"`, "the lifetime switch"},
		{`id="rly-ctl-preset"`, `id="rly-warn-preset"`, "the preset that turns the relay transport on"},
	} {
		cs, ok := rlySectionOf(page, c.control)
		if !ok {
			out = append(out, c.control+" is in no <section> at all, so "+c.what+
				" has no section for a warning to be beside")
			continue
		}
		ws, ok := rlySectionOf(page, c.warning)
		if !ok {
			out = append(out, c.warning+" is in no <section>: the warning about "+c.what+
				" has left the step and is somewhere an operator can scroll past")
			continue
		}
		if cs != ws {
			out = append(out, c.warning+" sits in <section id="+ws+"> while "+c.control+
				" is in <section id="+cs+">: an operator who does not reach that other section "+
				"has not been warned about "+c.what)
		}
	}
	return out
}

// TestTheOpSecWarningIsBesideTheSwitch is a PLACEMENT test and not a styling
// one.
//
// The relay path's cost is real and published: this transport pairs through a
// conferencing provider's own TURN relay, which a commercial vendor documented
// in a ransomware intrusion — so it is a burned technique with signatures, and
// both this page's lifetime switch and its preset selector are controls that
// buy that cost. The warning therefore has to sit INSIDE the section holding
// the control it is about. A warning in a page footer is one an operator who
// scrolled past has not read, and the form was chosen over a flag reference
// precisely to make that impossible.
func TestTheOpSecWarningIsBesideTheSwitch(t *testing.T) {
	page := string(RlyHTML)
	if len(page) == 0 {
		t.Fatal("rly.gohtml is empty — the embed is not wired")
	}
	for _, c := range rlyWarningPlacement(page) {
		t.Error(c)
	}
}

// TestTheWarningPlacementGuardFailsOnAFooterWarning is the falsification of the
// test above: the same function, run over the real page with the warning moved
// to the footer, has to complain. Without this, "the warning is beside the
// switch" is a sentence a green run does not support.
func TestTheWarningPlacementGuardFailsOnAFooterWarning(t *testing.T) {
	page := string(RlyHTML)
	if len(rlyWarningPlacement(page)) != 0 {
		t.Skip("the real page already fails placement; the test above reports it")
	}

	// 1. The warning moved out of its section and into the page footer, which
	//    is the drift this guards against.
	moved, ok := rlyMoveWarningToFooter(page, `id="rly-warn-lifetime"`)
	if !ok {
		t.Fatal("could not relocate the lifetime warning, so this falsification proves nothing " +
			"about the guard")
	}
	if c := rlyWarningPlacement(moved); len(c) == 0 {
		t.Error("the placement guard passes a page whose lifetime warning sits in the footer, " +
			"which is exactly the arrangement it exists to refuse")
	} else {
		t.Logf("falsified as expected: %s", strings.Join(c, " / "))
	}

	// 2. And the warning deleted outright.
	gone := strings.Replace(page, `id="rly-warn-lifetime"`, `id="rly-warn-lifetime-gone"`, 1)
	if c := rlyWarningPlacement(gone); len(c) == 0 {
		t.Error("the placement guard passes a page with no lifetime warning at all")
	}
}

// rlyMoveWarningToFooter rewrites the page so the named warning element sits
// after every </section>, which is what "in a footer" means structurally.
func rlyMoveWarningToFooter(page, marker string) (string, bool) {
	at := strings.Index(page, marker)
	if at < 0 {
		return "", false
	}
	start := strings.LastIndex(page[:at], "<div")
	if start < 0 {
		return "", false
	}
	end := strings.Index(page[at:], "</div>")
	if end < 0 {
		return "", false
	}
	end += at + len("</div>")
	block := page[start:end]
	rest := page[:start] + page[end:]
	foot := strings.LastIndex(rest, "</body>")
	if foot < 0 {
		return "", false
	}
	return rest[:foot] + "<footer>" + block + "</footer>" + rest[foot:], true
}

// ---------------------------------------------------------------------------
// THE DISCLOSURE BLOCK. Carrying the dispatch disclosure is why this page
// exists, and until this section was written the only assertion that the page
// SHOWS it lived in controller/rlypage_browser_test.go's CDP probe — which is
// Chrome-gated and skipped by the `-short` run CI performs (.github/workflows/
// ci.yml runs `go test -json -count=1 -short ./static/ ./controller/
// ./kitgen/`). A page that dropped the block entirely would therefore have
// shipped green on every push: worse than an optimistic sentence, because the
// optimistic sentence is the defect this feature was built to answer. The
// negative guard (controller/rly_test.go's understatement sweep) does reach the
// page bytes, but it only looks for UNDERSTATEMENT — it cannot notice an
// absence, and silence is the failure mode here.
//
// So the positive claim is pinned where it runs: in `static`, which is not
// tool-gated.

// rlyWritesFeedInto reports whether one STATEMENT in the page writes the named
// feed field into the named element.
//
// It finds each place the element id appears as a JS string and reads to the end
// of that statement (the next `;`), which is how it tells the FILL apart from
// the FAILURE path: rlyLoad's catch block writes a literal into these same two
// elements, so a check for "the id and the field both appear somewhere on the
// page" would be satisfied by a page that only ever showed the load error.
//
// SCOPE, STATED. It is a source-text reader. A fill performed through a
// variable holding the id, or spread across two statements, reads as missing;
// and it can only prove that the page SAYS to write the feed's field there, not
// that the sentence arrives. The arrival is the browser test's claim, and that
// test not running in CI is the reason this one exists.
func rlyWritesFeedInto(page, id, field string) bool {
	for i := 0; i < len(page); {
		at := strings.Index(page[i:], "'"+id+"'")
		if at < 0 {
			return false
		}
		at += i
		end := strings.Index(page[at:], ";")
		if end < 0 {
			end = len(page) - at
		}
		if strings.Contains(page[at:at+end], field) {
			return true
		}
		i = at + len(id)
	}
	return false
}

// rlyDisclosureWiring returns one complaint per way the disclosure can be
// missing from the page: the element gone, or the element present with nothing
// writing the feed's sentence into it.
//
// IT COVERS BOTH RENDERING SITES. The disclosure is shown twice — at the top of
// the page, where an operator reads it before touching anything, and under the
// rendered posture, BESIDE THE FLAGS THEY COPY OUT, where it travels with every
// /api/rly/plan response. The second site had no test of any kind, not even a
// CDP probe field, so deleting that element or the line that fills it shipped
// green everywhere; and it is the site that matters when the page is used, since
// the flag line is what leaves this screen.
//
// WHY THE PATTERNS DIFFER BETWEEN THE SITES. The top block reads the step
// feed's object by name (`honesty.applied`), so the row can pin the whole
// expression. The posture pane reads the plan response's honesty object through
// a short local alias and writes BOTH sentences in one statement, so its row
// pins the two FIELD names and not the alias — looser by exactly one
// identifier, and stated here rather than left for a reader to discover. Both
// are named, because the pane joins them: dropping one of the two from the join
// is the cheap half of this defect.
//
// As a function over page bytes, so a test can run it on a page that is WRONG
// and watch it fail — see
// TestTheDisclosureWiringGuardFailsOnAPageThatDropsIt.
func rlyDisclosureWiring(page string) []string {
	var out []string
	for _, d := range []struct {
		id     string
		fields []string
		what   string
	}{
		{"rly-honesty-applied", []string{"honesty.applied"},
			"what this page does not apply to a host or an artefact"},
		{"rly-honesty-dispatch", []string{"honesty.dispatch"},
			"the one read-only `info` this feature dispatches"},
		{"rly-posture-applied", []string{".applied", ".dispatch"},
			"the disclosure beside the rendered flags an operator copies out"},
	} {
		if !strings.Contains(page, `id="`+d.id+`"`) {
			out = append(out, `the page has no id="`+d.id+`" element, so `+d.what+
				" has nowhere to be shown — and a page that says nothing about it reads as an all-clear")
			continue
		}
		for _, field := range d.fields {
			if !rlyWritesFeedInto(page, d.id, field) {
				out = append(out, "nothing writes the feed's "+field+" into #"+d.id+
					": the element is in the document and nothing ever fills it, so "+
					d.what+" never reaches the operator")
			}
		}
	}
	return out
}

// TestTheRlyPageShowsTheDisclosureItIsServed is the positive half of this
// page's honesty claim, pinned in a test that CI actually runs.
//
// controller/ already proves the disclosure is data, that the feed serves
// exactly it, and that no surface denies dispatching without naming the one
// read. None of that is worth anything if the page has no element to put it in
// or no line that puts it there, and that half had no non-browser assertion at
// all: the two ids appeared in no test file, only in a CDP probe string.
func TestTheRlyPageShowsTheDisclosureItIsServed(t *testing.T) {
	page := string(RlyHTML)
	if len(page) == 0 {
		t.Fatal("rly.gohtml is empty — the embed is not wired")
	}
	for _, c := range rlyDisclosureWiring(page) {
		t.Error(c)
	}
}

// TestTheDisclosureWiringGuardFailsOnAPageThatDropsIt falsifies the test above
// on both shapes of the defect, at BOTH rendering sites, because they fail
// different halves of it.
func TestTheDisclosureWiringGuardFailsOnAPageThatDropsIt(t *testing.T) {
	page := string(RlyHTML)
	if len(rlyDisclosureWiring(page)) != 0 {
		t.Skip("the real page already fails the disclosure wiring; the test above reports it")
	}

	// 1. THE BLOCK DELETED OUTRIGHT — the worst outcome for this page, and the
	//    one that used to ship green.
	gone, ok := rlyDeleteDisclosureBlock(page)
	if !ok {
		t.Fatal("could not delete the disclosure block, so this falsification proves nothing about " +
			"the guard")
	}
	if c := rlyDisclosureWiring(gone); len(c) != 2 {
		t.Errorf("a page with no disclosure block at all produced %d complaints, want one per "+
			"element: %v", len(c), c)
	} else {
		t.Logf("falsified as expected: %s", strings.Join(c, " / "))
	}

	// 2. THE ELEMENTS KEPT, THE CODE THAT FILLS THEM REMOVED. This is the
	//    shape every id check in this repository passes: the markup is right
	//    and the wrong thing fills it, which is the pair of bugs
	//    static/evasion.gohtml has on record.
	hollow, ok := rlyRemoveDisclosureFills(page)
	if !ok {
		t.Fatal("could not find the two statements that fill the disclosure, so this falsification " +
			"proves nothing")
	}
	if c := rlyDisclosureWiring(hollow); len(c) != 2 {
		t.Errorf("a page whose disclosure elements are never filled from the feed produced %d "+
			"complaints, want one per element: %v", len(c), c)
	} else {
		t.Logf("falsified as expected: %s", strings.Join(c, " / "))
	}

	// THE META-ASSERTION. Case 2 has to be invisible to the checks that existed
	// before: both ids are still in the markup, and the page still mentions
	// feed.honesty, so TestTheRlyPageRendersFromTheFeedAndNotFromItself stays
	// green on it. If a presence check would already have caught this, the
	// write check bought nothing.
	for _, pat := range []string{`id="rly-honesty-applied"`, `id="rly-honesty-dispatch"`, "feed.honesty"} {
		if !strings.Contains(hollow, pat) {
			t.Errorf("the hollow page no longer contains %s, so case 2 is being caught by a presence "+
				"check and this test is not measuring the write check", pat)
		}
	}

	// 3. THE POSTURE PANE'S COPY DELETED. The same two sentences are rendered
	//    a second time under the flags an operator copies out, and that
	//    element was in no test file and in no CDP probe field — so deleting
	//    it shipped green everywhere, including in a local run with Chrome.
	noPane, ok := rlyDeletePostureDisclosureElement(page)
	if !ok {
		t.Fatal("could not delete the posture pane's disclosure element, so this falsification " +
			"proves nothing about the guard")
	}
	if c := rlyDisclosureWiring(noPane); len(c) != 1 {
		t.Errorf("a page whose posture pane has no disclosure element produced %d complaints, "+
			"want exactly 1: %v", len(c), c)
	} else {
		t.Logf("falsified as expected: %s", strings.Join(c, " / "))
	}

	// 4. THE POSTURE PANE'S ELEMENT KEPT, ITS FILL EMPTIED — into exactly what
	//    the refusal path already writes there, which is why the check reads
	//    one STATEMENT and not the whole page: a page that only ever cleared
	//    this element would otherwise satisfy "the id and the field are both
	//    somewhere on the page".
	hollowPane, ok := rlyHollowPostureDisclosure(page)
	if !ok {
		t.Fatal("could not find the statement that fills the posture pane's disclosure, so this " +
			"falsification proves nothing")
	}
	if c := rlyDisclosureWiring(hollowPane); len(c) != 2 {
		t.Errorf("a page whose posture pane never fills its disclosure produced %d complaints, "+
			"want one per sentence: %v", len(c), c)
	} else {
		t.Logf("falsified as expected: %s", strings.Join(c, " / "))
	}

	// AND THE SAME META-ASSERTION for case 4: the element is still in the
	// markup and the page still reads data.honesty, so nothing that existed
	// before this row would have noticed.
	for _, pat := range []string{`id="rly-posture-applied"`, "data.honesty"} {
		if !strings.Contains(hollowPane, pat) {
			t.Errorf("the hollowed posture page no longer contains %s, so case 4 is being caught by "+
				"a presence check and this test is not measuring the write check", pat)
		}
	}
}

// rlyDeletePostureDisclosureElement removes the <p> the posture pane renders the
// disclosure into — the whole element, as a careless tidy-up of an "empty"
// paragraph would.
func rlyDeletePostureDisclosureElement(page string) (string, bool) {
	const marker = `id="rly-posture-applied"`
	at := strings.Index(page, marker)
	if at < 0 {
		return "", false
	}
	start := strings.LastIndex(page[:at], "<p")
	if start < 0 {
		return "", false
	}
	end := strings.Index(page[at:], "</p>")
	if end < 0 {
		return "", false
	}
	out := page[:start] + page[at+end+len("</p>"):]
	if strings.Contains(out, marker) {
		return "", false // not actually removed; a vacuous falsification
	}
	return out, true
}

// rlyHollowPostureDisclosure keeps the posture pane's element and replaces the
// statement that fills it with the cleared form the refusal path writes, which
// is the realistic shape of this defect: the line survives, the sentences stop
// arriving. It refuses to return a page it did not change.
func rlyHollowPostureDisclosure(page string) (string, bool) {
	const marker = "rlyEl('rly-posture-applied').textContent ="
	for i := 0; i < len(page); {
		at := strings.Index(page[i:], marker)
		if at < 0 {
			return "", false
		}
		at += i
		end := strings.Index(page[at:], ";")
		if end < 0 {
			return "", false
		}
		end += at + 1
		if strings.Contains(page[at:end], ".applied") {
			return page[:at] + marker + " '';" + page[end:], true
		}
		i = at + len(marker)
	}
	return "", false
}

// rlyDeleteDisclosureBlock removes the whole disclosure <div> from the page,
// which is the mutation the understatement guard cannot see: it reads the page
// for a claim, and this makes no claim at all.
func rlyDeleteDisclosureBlock(page string) (string, bool) {
	start := strings.Index(page, `<div class="disclosure"`)
	if start < 0 {
		return "", false
	}
	end := strings.Index(page[start:], "</div>")
	if end < 0 {
		return "", false
	}
	return page[:start] + page[start+end+len("</div>"):], true
}

// rlyRemoveDisclosureFills keeps both elements and their placeholders and takes
// away the two statements that put the feed's sentences in them. It refuses to
// return a page it did not actually change, because a no-op mutation would make
// the falsification above vacuous.
func rlyRemoveDisclosureFills(page string) (string, bool) {
	out := page
	for _, field := range []string{"honesty.applied", "honesty.dispatch"} {
		if strings.Count(out, field) != 1 {
			return "", false
		}
		out = strings.Replace(out, field, `''`, 1)
	}
	return out, true
}

// ---------------------------------------------------------------------------

// TestTheRlyPageRendersFromTheFeedAndNotFromItself. Every explanation on this
// page is fetched, so the assertions are on the WIRING: the two endpoints, and
// the fact that each step's label, reason and vocabulary is written from the
// feed's own fields. A page that fetched the feed and then painted its own
// labels would satisfy a "does it mention the URL" check and be a second copy.
func TestTheRlyPageRendersFromTheFeedAndNotFromItself(t *testing.T) {
	page := string(RlyHTML)
	for _, want := range []string{
		"/api/rly/steps",
		"/api/rly/plan",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page never calls %s", want)
		}
	}
	// The feed's fields, read by name. `why` is the one that matters: it is the
	// prose the terminal surface also renders, and the page must take it rather
	// than hold it.
	for _, want := range []string{"s.label", "s.why", "feed.choices", "feed.warnings", "feed.honesty"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not read %s from the feed, so that content is either absent "+
				"or written here — and written here means a second copy", want)
		}
	}
	// Four sections, four controls, each addressable by the step id the feed
	// uses, or the loop that fills them cannot find them.
	for _, id := range []string{"peer", "signal", "lifetime", "preset"} {
		for _, pat := range []string{`id="sec-` + id + `"`, `id="rly-label-` + id + `"`, `id="rly-why-` + id + `"`} {
			if !strings.Contains(page, pat) {
				t.Errorf("the page has no %s", pat)
			}
		}
	}
	// A step in the feed that this page has no section for must be REPORTED.
	// Silently dropping it is how the two surfaces would diverge while both
	// looked healthy — the page would simply show three steps.
	if !strings.Contains(page, "rly-drift") {
		t.Error("the page has no drift report, so a fifth step added to the Go table would " +
			"silently not appear here")
	}
}

// TestTheRlyPageIsEmbeddable. The console hosts this page in an iframe card, as
// it does /evasion, and the embedded rendering drops the chrome the parent
// already provides. Same mechanism, same query parameter — a page that needed
// its own would be a second convention.
func TestTheRlyPageIsEmbeddable(t *testing.T) {
	page := string(RlyHTML)
	if !strings.Contains(page, "embedded=1") {
		t.Error("the page does not look for ?embedded=1, so the console card would show the " +
			"standalone chrome inside the console")
	}
	if !strings.Contains(page, "classList.add('embedded')") {
		t.Error("the page never adds the embedded class")
	}
	if !strings.Contains(page, "body.embedded") {
		t.Error("the page has no body.embedded rules, so the class it adds changes nothing")
	}
}

// TestTheConsoleCanOpenTheRlyPage. A page nobody can reach is the dead end
// static/reachable_test.go exists for; the card, the Tools entry and the
// minimise roster are the three places the console needs it.
func TestTheConsoleCanOpenTheRlyPage(t *testing.T) {
	g := string(GraphHTML)
	for _, want := range []string{
		`data-src="/rly?embedded=1"`,
		`openEmbed('rly')`,
		`id="rly-card"`,
	} {
		if !strings.Contains(g, want) {
			t.Errorf("graph.gohtml has no %s, so the page is not reachable from the console", want)
		}
	}
	if !strings.Contains(g, `rly:     { card:'rly-card'`) && !strings.Contains(g, `rly: { card:'rly-card'`) {
		t.Error("EMBED_DEFS has no rly entry, so openEmbed('rly') would do nothing")
	}
}
