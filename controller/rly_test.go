package main

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/attack"
	"internal/sync-mesh/pkg/evasion"
	"internal/sync-mesh/static"
)

// relayCapableInfo is an `info` reply from an agent that came up relay-capable,
// and plainInfo one from an agent that did not. They are shaped like the real
// thing (pkg/command/info.go + linkfacts.go) rather than reduced to the one
// line under test, because the parser has to find that line in a report whose
// other keys look exactly like it.
const relayCapableInfo = "OS/Arch:   linux/amd64\n" +
	"Hostname:  web01\n" +
	"Username:  svc_build\n" +
	"Elevated:  false\n" +
	"PID:       4211\n" +
	"CWD:       /srv\n" +
	"Transport: rly+tcp\n" +
	"Links:     2 sessions over IP\n" +
	"BOFLoader: true\n" +
	"Profile:   sleeper\n" +
	"Caps:      core\n"

const plainInfo = "OS/Arch:   linux/amd64\n" +
	"Hostname:  web01\n" +
	"Elevated:  false\n" +
	"PID:       4211\n" +
	"Transport: tcp\n" +
	"Links:     1 session over IP\n" +
	"BOFLoader: true\n" +
	"Profile:   full\n"

// infoOnlyReader answers `info` with the given reply and RECORDS every command
// it was asked for. The recording is the point: it is how the one-step-per-
// invocation guard can assert what the guided surface did and did not dispatch.
type infoOnlyReader struct {
	reply string
	seen  []string
}

func (r *infoOnlyReader) read(_ string, cmd string) (string, error) {
	r.seen = append(r.seen, cmd)
	return r.reply, nil
}

const testPeer = "12D3KooWTestPeerIDForTheGuidedRelaySurface"

// walk answers the four steps in order and returns the reader so a caller can
// inspect what was dispatched.
func walk(t *testing.T, p *rlyStepPlan, reply string) *infoOnlyReader {
	t.Helper()
	rd := &infoOnlyReader{reply: reply}
	for _, a := range [][]string{
		{"1", "."},
		{"2", "site"},
		{"3", "burst"},
		{"4", "gjallarhorn-burst"},
	} {
		if _, err := p.run(testPeer, append([]string{"step"}, a...), rd.read); err != nil {
			t.Fatalf("rly step %s: %v", strings.Join(a, " "), err)
		}
	}
	return rd
}

// ---------------------------------------------------------------------------

// TestFourStepsInOrder pins the SEQUENCE, not just the membership: the whole
// reason this surface exists instead of the flag reference is that the four
// decisions have an order and each one is explained at the moment it is made.
// A table that holds the right four steps in the wrong order is the defect this
// catches, so position is asserted and not containment.
func TestFourStepsInOrder(t *testing.T) {
	steps := RlySteps()
	want := []string{"peer", "signal", "lifetime", "preset"}
	if len(steps) != len(want) {
		t.Fatalf("RlySteps() has %d steps, want %d: %v", len(steps), len(want), steps)
	}
	for i, id := range want {
		if steps[i].ID != id {
			t.Errorf("step %d is %q, want %q — the order is the product here", i+1, steps[i].ID, id)
		}
	}

	for i, s := range steps {
		if strings.TrimSpace(s.Label) == "" {
			t.Errorf("step %d (%s) has no label", i+1, s.ID)
		}
		// The Why is the feature. A fragment, or a restatement of the label,
		// is the failure mode that would leave this surface no better than the
		// flag reference it replaces — so it must be prose, and it must say
		// something the label does not.
		if len(strings.Fields(s.Why)) < 20 {
			t.Errorf("step %d (%s) Why is %d words — too short to carry a reason: %q",
				i+1, s.ID, len(strings.Fields(s.Why)), s.Why)
		}
		if !strings.Contains(s.Why, ".") {
			t.Errorf("step %d (%s) Why is not a sentence: %q", i+1, s.ID, s.Why)
		}
		if strings.EqualFold(strings.TrimSpace(s.Why), strings.TrimSpace(s.Label)) {
			t.Errorf("step %d (%s) Why merely restates the label", i+1, s.ID)
		}
	}

	// The two steps that carry a real trade must name the alternatives, or the
	// operator is told a decision matters without being told what it is between.
	byID := map[string]RlyStep{}
	for _, s := range steps {
		byID[s.ID] = s
	}
	for _, c := range evasion.KnownRlySignals() {
		if !strings.Contains(byID["signal"].Why, c) {
			t.Errorf("the signaling step's Why never mentions the %q channel: %q", c, byID["signal"].Why)
		}
	}
	for _, c := range evasion.KnownRlyLifetimes() {
		if !strings.Contains(byID["lifetime"].Why, c) {
			t.Errorf("the lifetime step's Why never mentions %q: %q", c, byID["lifetime"].Why)
		}
	}
	// Burst is the quiet one and persistent is the gated one. That inversion is
	// the single fact an operator under time pressure gets wrong, so the Why has
	// to carry it rather than leave it to the reference.
	lw := byID["lifetime"].Why
	if !strings.Contains(strings.ToLower(lw), "quiet") {
		t.Errorf("the lifetime step's Why does not say which posture is the quiet one: %q", lw)
	}
	if !strings.Contains(lw, "work-hours") && !strings.Contains(lw, "work_hours") {
		t.Errorf("the lifetime step's Why does not say persistent is gated by work hours: %q", lw)
	}
}

// TestREPLAndPageRenderTheSameSteps pins the step table as the SINGLE SOURCE
// both operator surfaces read.
//
// HOW MUCH OF THIS DISCRIMINATES TODAY, STATED PLAINLY because the answer is
// "not all of it" and a reader who assumes otherwise is the failure this plan
// has already had five times:
//
//   - Sub-guard 1 DISCRIMINATES TODAY. The terminal rendering is compared field
//     by field against RlySteps(); dropping a step from the renderer's loop, or
//     hardcoding one of them, fails it.
//   - Sub-guard 2 DISCRIMINATES TODAY. The JSON the browser surface consumes
//     (/api/rly/steps) is decoded and compared against RlySteps() exactly.
//   - Sub-guard 3 DISCRIMINATES TODAY, and it is the one aimed at the FUTURE:
//     the step prose (and the page's dispatch disclosure) may exist VERBATIM in
//     exactly one file in this repository. The way the /rly page would diverge
//     is by carrying a literal copy of these four labels and reasons — which
//     this fails the moment it happens, in any .gohtml, .go, .js or .md file.
//   - SUB-GUARD 3 NOW SEES A PASTE INTO A TEMPLATE, which it did not when it
//     was written. It normalised whitespace only, and the likeliest paste shape
//     into a .gohtml is not whitespace-clean: `<code>rly deliver</code>` in the
//     middle of a sentence, an em dash as `&mdash;`, a quote as `&quot;`, a
//     line break as `<br>`. Every one of those defeated a whitespace-only
//     probe while its comment read as a guarantee, and the first .gohtml that
//     could carry such a paste is now in the tree. So each file is matched
//     twice: once whitespace-squashed, and once with tags removed and entities
//     decoded. TestTheSingleSourceProbeSeesATemplatePaste is the falsification
//     — it builds the HTML-wrapped paste and fails if only the old form is
//     caught.
//   - WHAT SUB-GUARD 3 CANNOT CATCH, found by writing it: it detects a PASTE,
//     not a paraphrase. The first probe was a six-word interior run, and it
//     fired on controller/cmdhelp.go, static/graph.gohtml and
//     pkg/rlysibling/sibling.go — none of them a copy of a step, all of them
//     legitimately using the same vocabulary ("the transport set is fixed at
//     process start") because they describe the same mechanism. A guard that
//     cannot tell a shared phrase from a copy is worse than none, so the probe
//     is the WHOLE reason. A page that reworded the four reasons into its own
//     HTML would pass this and still be a second copy; nothing here or anywhere
//     else can catch that, and saying so is the point.
//   - WHAT IS NOW CHECKED ELSEWHERE, and was not when this test was written:
//     that the /rly page renders all four steps, in order, from the feed.
//     static/rly_page_test.go pins the wiring (four sections, each filled from
//     the feed's own fields) and
//     TestThePageRendersTheFourStepsFromTheFeedInARealBrowser drives a real
//     browser against the real handlers and reads the rendered DOM. This test
//     still does not assert it and must not be read as doing so.
func TestREPLAndPageRenderTheSameSteps(t *testing.T) {
	steps := RlySteps()

	// --- sub-guard 1: the terminal surface ---------------------------------
	text := squash(newRlyStepPlan().overview())
	for i, s := range steps {
		if !strings.Contains(text, s.Label) {
			t.Errorf("the terminal rendering omits step %d's label %q", i+1, s.Label)
		}
		// The reason is wrapped for a terminal, so both sides are squashed: a
		// wrap inserts newlines and indent but never reorders or drops words.
		if !strings.Contains(text, squash(s.Why)) {
			t.Errorf("the terminal rendering does not carry step %d's reason in full", i+1)
		}
	}

	// --- sub-guard 2: the feed the browser surface renders -----------------
	mux := http.NewServeMux()
	registerRlyHandlers(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/rly/steps", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/rly/steps answered %d; the browser surface has no data to render", rec.Code)
	}
	var feed struct {
		Steps []RlyStep `json:"steps"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &feed); err != nil {
		t.Fatalf("decoding /api/rly/steps: %v\n%s", err, rec.Body.String())
	}
	if len(feed.Steps) != len(steps) {
		t.Fatalf("the feed carries %d steps, the table %d", len(feed.Steps), len(steps))
	}
	for i := range steps {
		if feed.Steps[i] != steps[i] {
			t.Errorf("feed step %d differs from the table:\n  feed  %+v\n  table %+v", i+1, feed.Steps[i], steps[i])
		}
	}

	// --- sub-guard 3: exactly one verbatim copy of the prose ---------------
	// The scan is over the tree, not a list of files, so a page added later is
	// covered without this test being updated.
	//
	// PLANNING ARTEFACTS ARE SKIPPED, deliberately and not for convenience:
	// .superpowers/ and docs/superpowers/ hold plans, specs and task reports,
	// which quote a table because that is what a design record does. They are
	// not surfaces an operator reads to make this decision, so they cannot
	// drift in front of one.
	root := ".."
	owner := filepath.Join("controller", "rlysteps.go")
	var scanned int
	err := filepath.Walk(root, func(path string, fi os.FileInfo, err error) error {
		if err != nil {
			return nil //nolint:nilerr // an unreadable tree entry is not this guard's business
		}
		if fi.IsDir() {
			switch fi.Name() {
			case ".git", ".superpowers", "vendor", "node_modules", "assets", "toolchain-cache", ".worktrees":
				return filepath.SkipDir
			case "superpowers":
				if filepath.Base(filepath.Dir(path)) == "docs" {
					return filepath.SkipDir
				}
			}
			return nil
		}
		switch filepath.Ext(path) {
		case ".go", ".gohtml", ".js", ".html", ".md", ".json", ".yml", ".yaml":
		default:
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return nil
		}
		if rel == owner || rel == filepath.Join("controller", "rly_test.go") {
			return nil
		}
		if fi.Size() > 8<<20 {
			return nil
		}
		b, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil
		}
		scanned++
		for _, c := range rlyPasteCopies(string(b), steps) {
			t.Errorf("%s carries a verbatim second copy of %s — the step table is the "+
				"single source and a surface that pastes it can drift from it. Render it from "+
				"RlySteps() (terminal) or /api/rly/steps (browser) instead.", rel, c)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walking the tree: %v", err)
	}
	if scanned < 200 {
		t.Fatalf("only %d files scanned — the walk is not reaching the tree, so this guard would "+
			"pass vacuously", scanned)
	}

	// The blindness above, logged so a run of this test says it out loud.
	t.Log("NOTE: this test proves the terminal surface and the browser FEED both come from " +
		"RlySteps(), and that no file carries a verbatim second copy of the step prose or the " +
		"dispatch disclosure — tags and entities included. It does NOT prove the /rly page " +
		"renders the four steps: that is static/rly_page_test.go (the wiring) and " +
		"TestThePageRendersTheFourStepsFromTheFeedInARealBrowser (the rendered DOM). And it " +
		"cannot catch a PARAPHRASE of the prose anywhere.")
}

// rlyPasteCopies returns a description of every piece of single-source prose
// that appears verbatim in body.
//
// TWO NORMALISATIONS, because the two shapes a paste arrives in are different.
// `squash` is for a terminal or a Go string literal, where the text has been
// re-wrapped. `rlyFlatten` is for a TEMPLATE, where the paste is interleaved
// with markup — and that is the one the first version of this probe was blind
// to: a single `<code>` or `&mdash;` inside the run was enough to pass it.
func rlyPasteCopies(body string, steps []RlyStep) []string {
	var out []string
	forms := []string{
		squash(body),
		rlyFlatten(body),
		rlyFlattenSpaced(body),
		rlyProse(body),
	}
	hit := func(want string) bool {
		for _, f := range forms {
			if strings.Contains(f, want) || strings.Contains(f, rlyProse(want)) {
				return true
			}
		}
		return false
	}
	for i, s := range steps {
		if hit(squash(s.Why)) {
			out = append(out, fmt.Sprintf("step %d's reason", i+1))
		}
	}
	h := RlyHonestyText()
	for _, c := range []struct{ what, text string }{
		{"the \"nothing is applied\" disclosure", h.Applied},
		{"the dispatch disclosure", h.Dispatch},
	} {
		if strings.TrimSpace(c.text) != "" && hit(squash(c.text)) {
			out = append(out, c.what)
		}
	}
	return out
}

// rlyFlatten renders markup as the prose a reader sees: tags DROPPED, entities
// decoded, whitespace squashed.
//
// Tags are dropped rather than replaced by a space because the shape that
// defeated the first probe is a tag INSIDE a run — `<code>rly deliver</code>`
// standing in for a pair of backticks, an `<b>` around two words. Replacing
// those with a space inserts whitespace the original does not have, and the
// match fails for the formatting again. rlyFlattenSpaced covers the other
// shape, where the tag stands where a space or a line break was.
//
// Applied to .go files too. It can only widen what matches there (an `a < b`
// in code swallows a span), which costs a theoretical false positive on text
// nobody would write and buys the template case this probe exists for.
func rlyFlatten(s string) string {
	return squash(html.UnescapeString(rlyTagRe.ReplaceAllString(s, "")))
}

// rlyFlattenSpaced is rlyFlatten with each tag becoming a space: the `<br>` and
// `</p><p>` case, where the markup replaced whitespace rather than sitting
// inside a word.
func rlyFlattenSpaced(s string) string {
	return squash(html.UnescapeString(rlyTagRe.ReplaceAllString(s, " ")))
}

// rlyProse is the widest normalisation: tags gone, entities decoded, and the
// characters that MARK UP a word in two languages — backtick, asterisk,
// underscore — dropped too.
//
// MEASURED, and it is why this exists. The first hardening (tags + entities)
// was falsified against a fixture that wrapped `<code>` AROUND a backticked
// span and caught it. Then the realistic paste was tried on the live page:
// `<code>rly deliver</code>` written INSTEAD of the backticks, which is what a
// template author actually does — and the probe passed, because the table's
// text has two backticks the page no longer had. One character class in, one
// out, and the guard was blind again. So emphasis markers are normalised away
// on both sides: a paste is a paste whether it kept the backticks, swapped them
// for a tag, or bolded the words.
func rlyProse(s string) string {
	return rlyMarkupCharRe.ReplaceAllString(rlyFlatten(s), "")
}

var rlyMarkupCharRe = regexp.MustCompile("[`*_]+")

var rlyTagRe = regexp.MustCompile(`(?s)<[^<>]*>`)

// TestTheSingleSourceProbeSeesATemplatePaste is the falsification of sub-guard
// 3's hardening, and it is here because the deferred finding that asked for it
// said the quiet part: the probe's comment read as a guarantee while the
// likeliest paste shape walked through it.
//
// The fixture is the paste a template author actually writes: the step's reason
// with `<code>rly deliver</code>` STANDING IN FOR the backticked span, the em
// dashes as `&mdash;`, and a `<br>` at a sentence break. It requires BOTH that
// the hardened probe catches it and that the whitespace-only form does not —
// the second half is what makes this a falsification rather than a
// restatement: if the old form caught it too, the hardening bought nothing.
//
// THE FIXTURE WAS WEAKER THAN THIS AND THE DIFFERENCE MATTERED. It first
// wrapped `<code>` inside the backticks, which the tags-and-entities pass
// caught. Running the realistic version against the live page then showed the
// probe green with the paste present, because the backticks were gone. That is
// the measurement rlyProse exists for, and keeping the fixture honest is the
// only thing standing between this test and the six guards on this plan that
// were green while the hazard they named was there.
func TestTheSingleSourceProbeSeesATemplatePaste(t *testing.T) {
	steps := RlySteps()
	why := steps[0].Why

	marked := strings.Replace(why, "`rly deliver`", "<code>rly deliver</code>", 1)
	marked = strings.ReplaceAll(marked, "—", "&mdash;")
	marked = strings.Replace(marked, "It is first because", "<br>\n        It is first because", 1)
	page := "<section id=\"sec-peer\">\n    <p class=\"why\">" + marked + "</p>\n</section>\n"
	for _, must := range []string{"<code>", "&mdash;", "<br>"} {
		if !strings.Contains(page, must) {
			t.Fatalf("the fixture no longer carries %s, so it is not the paste shape this guard "+
				"was blind to", must)
		}
	}
	if strings.Contains(page, "`rly deliver`") {
		t.Fatal("the fixture still carries the backticked span; the realistic paste REPLACES it " +
			"with the tag, which is the case the first hardening missed")
	}

	// The old probe: whitespace only. It must MISS this, or the hardening is
	// not what makes the difference.
	if strings.Contains(squash(page), squash(why)) {
		t.Error("the whitespace-only probe already catches a paste with tags and entities in it; " +
			"this fixture does not reproduce the blind spot and proves nothing")
	}
	// And so must the tags-and-entities pass alone, since the backticks are the
	// part it cannot see past.
	if strings.Contains(rlyFlatten(page), squash(why)) {
		t.Error("the tags-and-entities pass already catches this fixture, so rlyProse is " +
			"unnecessary — either the fixture or that normalisation should go")
	}
	// The hardened probe must catch it.
	if c := rlyPasteCopies(page, steps); len(c) == 0 {
		t.Error("the hardened probe misses a template paste of step 1's reason with a <code> span " +
			"in place of the backticks, an &mdash; and a <br> in it — which is the likeliest way " +
			"this page would grow a second copy of the step table")
	} else {
		t.Logf("caught as intended: %s", strings.Join(c, ", "))
	}

	// And it must not fire on prose that merely SHARES vocabulary, which is the
	// false positive that killed the first six-word probe.
	shared := "<p>The transport set is fixed at process start, so a kit that came up on tcp " +
		"cannot gain this transport later.</p>"
	if c := rlyPasteCopies(shared, steps); len(c) != 0 {
		t.Errorf("the probe fires on a sentence that shares vocabulary without being a copy: %v", c)
	}
}

// squash collapses all whitespace so a wrapped or re-indented rendering can be
// searched for prose a line break sits inside.
func squash(s string) string { return strings.Join(strings.Fields(s), " ") }

// TestOneStepPerInvocation holds the two halves of "the operator stays the one
// acting": one invocation advances exactly one step, and the surface runs
// nothing on its own.
//
// The second half is asserted as an EXACT dispatch set rather than "nothing at
// all", because one read is genuinely needed (step 1 has to ask the peer
// whether its kit can do this before offering a sequence that cannot be
// applied). An exact set catches the regression that matters — a later step
// growing a build, a morph or an `rly deliver` of its own.
func TestOneStepPerInvocation(t *testing.T) {
	p := newRlyStepPlan()
	rd := walk(t, p, relayCapableInfo)

	if len(rd.seen) != 1 || rd.seen[0] != "info" {
		t.Errorf("walking all four steps dispatched %v; want exactly one read-only [info]", rd.seen)
	}
	for _, c := range rd.seen {
		for _, forbidden := range []string{"deliver", "kitgen", "morph", "run ", "upload"} {
			if strings.Contains(c, forbidden) {
				t.Errorf("the guided surface dispatched %q, which acts on the host", c)
			}
		}
	}

	// Exactly one step per invocation: a step that is not the next one is
	// refused, and the refusal names the step that IS next.
	p2 := newRlyStepPlan()
	rd2 := &infoOnlyReader{reply: relayCapableInfo}
	if _, err := p2.run(testPeer, []string{"step", "1", "."}, rd2.read); err != nil {
		t.Fatal(err)
	}
	out, err := p2.run(testPeer, []string{"step", "3", "burst"}, rd2.read)
	if err == nil {
		t.Errorf("rly step 3 was accepted with step 2 unanswered, which skips a decision:\n%s", out)
	} else if !strings.Contains(err.Error(), "step 2") {
		t.Errorf("the refusal does not name the step that is next: %v", err)
	}
	if n := p2.answered(); n != 1 {
		t.Errorf("a refused step moved the sequence to %d answered; it must move nothing", n)
	}

	// And the frontier advances by one and only one.
	if _, err := p2.run(testPeer, []string{"step", "2", "site"}, rd2.read); err != nil {
		t.Fatal(err)
	}
	if n := p2.answered(); n != 2 {
		t.Errorf("after answering step 2 the sequence is at %d answered, want 2", n)
	}

	// An invalid value does not advance either, and the refusal carries the
	// rascal's own reason rather than a bare "invalid".
	out, err = p2.run(testPeer, []string{"step", "3", "persistant"}, rd2.read)
	if err == nil {
		t.Errorf("a misspelt lifetime was accepted:\n%s", out)
	} else if !strings.Contains(err.Error(), "persistent") {
		t.Errorf("the refusal does not list the valid postures: %v", err)
	}
	if n := p2.answered(); n != 2 {
		t.Errorf("a refused value advanced the sequence to %d", n)
	}
}

// TestRefusesOnANonRelayCapableKit is the refusal that matters: a step sequence
// offered on a kit that cannot carry this transport must put the operator's next
// move IN the refusal, naming the sibling and how it is delivered.
func TestRefusesOnANonRelayCapableKit(t *testing.T) {
	p := newRlyStepPlan()
	rd := &infoOnlyReader{reply: plainInfo}
	out, err := p.run(testPeer, []string{"step", "1", "."}, rd.read)
	if err == nil {
		t.Fatalf("a plain-tcp kit was offered a relay step sequence:\n%s", out)
	}
	msg := err.Error()

	// Not a silent failure, and not a bare "not supported".
	if len(strings.Fields(msg)) < 25 {
		t.Errorf("the refusal is %d words — too short to carry a next move: %q", len(strings.Fields(msg)), msg)
	}
	for _, want := range []string{"rly deliver", "sibling", "process"} {
		if !strings.Contains(msg, want) {
			t.Errorf("the refusal never mentions %q, so the operator's next move is not in it:\n%s", want, msg)
		}
	}
	// The reason this cannot be fixed by a flag has to be in it, or the operator
	// will go looking for one.
	if !strings.Contains(msg, "process start") {
		t.Errorf("the refusal does not say the transport set is fixed at process start:\n%s", msg)
	}
	// It must say what the kit actually is, so the operator can tell a refusal
	// from a misread. THE PROBE IS THE VALUE THAT WAS READ, QUOTED as the
	// refusal quotes it: a bare Contains(msg, "tcp") was satisfied by the
	// static `kitgen generate --transport rly+tcp` recipe inside the very same
	// message, so it proved nothing about the transport this peer reported.
	readTransport := rlyPeerTransport(plainInfo)
	if readTransport == "" {
		t.Fatal("the plain-kit fixture no longer reports a transport, so this guard is blind")
	}
	if !strings.Contains(msg, strconv.Quote(readTransport)) {
		t.Errorf("the refusal does not quote the transport it read (%s):\n%s", strconv.Quote(readTransport), msg)
	}
	if n := p.answered(); n != 0 {
		t.Errorf("a refused peer still bound the sequence (%d answered)", n)
	}

	// An agent that did not report a transport is UNKNOWN, never "not capable":
	// pkg/command/linkfacts.go is explicit that an absent line means "could not
	// tell". So the sequence proceeds and SAYS it could not tell, and names the
	// sibling route anyway.
	p2 := newRlyStepPlan()
	silent := &infoOnlyReader{reply: "OS/Arch:   linux/amd64\nHostname:  web01\nPID:       1\n"}
	out, err = p2.run(testPeer, []string{"step", "1", "."}, silent.read)
	if err != nil {
		t.Fatalf("an agent that did not report a transport was treated as refused: %v", err)
	}
	if !strings.Contains(out, "could not") {
		t.Errorf("the surface does not say it could not read the peer's transport:\n%s", out)
	}
	if !strings.Contains(out, "rly deliver") {
		t.Errorf("the unknown case does not name the delivery route:\n%s", out)
	}
	if n := p2.answered(); n != 1 {
		t.Errorf("the unknown case did not bind the peer (%d answered)", n)
	}

	// And the verdict function itself, over the rascal's whole transport set, so
	// the three outcomes are pinned rather than inferred from one example.
	for _, tr := range evasion.KnownTransports() {
		got := rlyRelayCapOf(tr)
		want := rlyRelayAbsent
		if tr == "rly" || tr == "rly+tcp" {
			want = rlyRelayPresent
		}
		if got != want {
			t.Errorf("rlyRelayCapOf(%q) = %v, want %v", tr, got, want)
		}
	}
	if got := rlyRelayCapOf(""); got != rlyRelayUnknown {
		t.Errorf("rlyRelayCapOf(\"\") = %v; an absent transport line means \"could not tell\", never a default", got)
	}
}

// TestRlyStepClaimsNoTechnique keeps the ATT&CK surface honest about the new
// subcommand.
//
// The brief for this task asked for T1572 + T1102 on `rly`. That was written
// before `rly deliver` shipped, and it is the WRONG answer for `step`: a
// sequence of four recorded decisions transfers nothing, tunnels nothing, and
// dispatches one read-only `info` at step 1 and nothing else. Tagging it would
// be the exact misreading pkg/attack's dispatcherSubs was introduced to fix — a
// base mapping that claimed `rly close` transferred a tool. T1572 is already
// carried by `rly deliver`, which is the subcommand that brings the channel
// into existence.
//
// (The earlier wording here said `step` "touches no host", which the step-1
// `info` contradicts. The decision is unchanged — an `info` is discovery, not
// tunnelling, and it is mapped where it is performed — but the reason for it
// must not be stated in words the code disproves.)
func TestRlyStepClaimsNoTechnique(t *testing.T) {
	if ids := attack.IDs("rly step"); len(ids) > 0 {
		t.Errorf("\"rly step\" claims %v; recording four operator decisions is not a technique", ids)
	}
	// And the one that IS a technique is untouched, so the check above is not
	// satisfied by an emptied table.
	if ids := attack.IDs("rly deliver"); len(ids) == 0 {
		t.Error("\"rly deliver\" resolves to no technique any more")
	}
	// The allowlist reason in attack_coverage_test.go has to name the new
	// subcommand, or the next reader cannot tell a decision from an omission.
	//
	// THE PROBE IS THE ALLOWLIST VALUE, NOT THE FILE BODY. It used to read the
	// whole of attack_coverage_test.go and look for "step" anywhere in it —
	// which that file satisfies several times over, including from inside the
	// must-stay-untagged loop THIS SUITE ALSO REQUIRES, so deleting the exact
	// mention this message names left the guard green. (No count is quoted
	// here on purpose: a count in a comment is one more thing that drifts.)
	// Scoped the way rlyDocRow scopes its doc lookup: to the one value under
	// test.
	reason, ok := unmappedPeerCommands["rly"]
	if !ok {
		t.Fatal("unmappedPeerCommands has no \"rly\" entry, so this guard is blind")
	}
	// Backticked, because the bare word also appears in the entry's
	// `deliver|status|close|step` enumeration — listing the subcommand is not
	// giving a reason for it.
	if !strings.Contains(reason, "`step`") {
		t.Errorf("the unmapped-allowlist reason for \"rly\" does not mention the step subcommand "+
			"(beyond listing it): %q", reason)
	}
	if !strings.Contains(reason, "decision") {
		t.Errorf("the unmapped-allowlist reason for \"rly\" does not say what `step` does instead of "+
			"a technique: %q", reason)
	}
}

// TestTheBareRlyUsageLinePointsAtTheSequenceExactlyOnce covers the first line an
// operator sees when they type `rly` with nothing after it. It is the only
// pointer from the command they already know to the sequence they do not, and
// it shipped rendering `rly steprly step`: the format string carried the words
// AS A LITERAL and was also given tui.Cmd("rly step") for the same position.
//
// The assertion is on the COUNT in the plain text and not on the presence of
// the phrase, because presence was true the whole time the line was doubled —
// which is why no test caught it. stripANSI first, since tui.Cmd's colour
// sequences are what hid the seam.
func TestTheBareRlyUsageLinePointsAtTheSequenceExactlyOnce(t *testing.T) {
	mu.Lock()
	saved := selectedPeer
	selectedPeer = testPeer
	mu.Unlock()
	t.Cleanup(func() {
		mu.Lock()
		selectedPeer = saved
		mu.Unlock()
	})

	plain := stripANSI(captureStdout(t, func() { execute("rly") }))
	if !strings.Contains(plain, "Usage:") {
		t.Fatalf("bare `rly` printed no usage line, so this guard is blind:\n%q", plain)
	}
	if !strings.Contains(plain, "start with rly step") {
		t.Errorf("the bare `rly` usage line does not point at the guided sequence:\n%q", plain)
	}
	if n := strings.Count(plain, "rly step"); n != 1 {
		t.Errorf("the bare `rly` usage line renders \"rly step\" %d times, want 1 — a doubled "+
			"substitution reads as `rly steprly step`:\n%q", n, plain)
	}
}

// TestResetClearsTheSequence covers `rly step reset`, which is the only verb on
// this surface that MUTATES the shared plan. The assertions are on the
// observable effect — the frontier and every recorded answer, plus what the
// re-rendered overview now shows — and not on the call returning without
// error, because a reset that returned a cheerful sentence and cleared nothing
// would pass that.
func TestResetClearsTheSequence(t *testing.T) {
	p := newRlyStepPlan()
	rd := walk(t, p, relayCapableInfo)
	if p.answered() != len(rlySteps) {
		t.Fatalf("the walk left %d of %d steps answered, so this guard starts from the wrong state",
			p.answered(), len(rlySteps))
	}

	out, err := p.run(testPeer, []string{"step", "reset"}, rd.read)
	if err != nil {
		t.Fatalf("rly step reset: %v", err)
	}

	if n := p.answered(); n != 0 {
		t.Errorf("after `rly step reset` the frontier is at %d, want 0", n)
	}
	for _, s := range rlySteps {
		if v := p.answerOf(s.ID); v != "" {
			t.Errorf("after `rly step reset` step %q still holds the answer %q", s.ID, v)
		}
	}
	// The capability verdict step 1 learned is part of the state, so a reset
	// that left it behind would carry a stale transport into the next peer's
	// sequence — the one way this clearing can be half-done.
	p.mu.Lock()
	verdict, transport := p.cap, p.transport
	p.mu.Unlock()
	if verdict != rlyRelayUnknown || transport != "" {
		t.Errorf("after `rly step reset` the step-1 verdict survives: cap=%v transport=%q", verdict, transport)
	}

	// And the re-rendered sequence says so: step 1 is next again, and the
	// posture — which only prints once all four are answered — is gone.
	if !strings.Contains(squash(out), "next: rly step 1") {
		t.Errorf("the reset output does not re-offer step 1:\n%s", out)
	}
	if strings.Contains(strings.ToLower(out), "nothing has been applied") {
		t.Errorf("the reset output still prints the completed posture:\n%s", out)
	}
	// Nothing was applied, so a reset has nothing to undo on a host — and it
	// must not go asking one.
	if len(rd.seen) != 1 {
		t.Errorf("reset dispatched something: %v (want only the step-1 `info` from the walk)", rd.seen)
	}
	if !strings.Contains(out, "nothing to undo") {
		t.Errorf("the reset output does not say there is nothing to undo on any host:\n%s", out)
	}
}

// TestTheSurfaceDoesNotUnderstateWhatItDispatches is the guard on this
// feature's honesty text, across EVERY surface that carries it.
//
// Step 1 sends an `info`, which pkg/attack maps to T1082/T1033 and which
// replRlyPeerRead writes its own audit line for — precisely because "a reader
// who sees only `rly step 1 .` cannot tell that an `info` went out on its
// behalf". The posture summary nevertheless shipped saying the sequence
// "dispatched nothing to a host", and the overview header saying "Nothing here
// runs". Both are the class of defect this plan has now had three times: an
// honesty surface drifting optimistic while the code underneath stayed honest.
//
// IT NOW REACHES THE PAGE, which is the point of extending it. Until /rly
// landed this test read two Go strings, and the step feed carried no disclosure
// at all — so a page writing its own "runs nothing" would have passed every
// test in this repository, and a prose-heavy HTML document is the highest-risk
// artefact on this plan for exactly that. Two halves now:
//
//   - POSITIVE: the disclosure is DATA (RlyHonestyText, owned by rlysteps.go),
//     it is served in the feed, and the page renders it from there — so the
//     page has no reason to invent one, and the single-source probe in
//     TestREPLAndPageRenderTheSameSteps fails if it pastes this one.
//   - NEGATIVE: rlyUnderstatements reads every surface — the two Go strings,
//     the disclosure data, the page markup (script included, style excluded)
//     and the page's own section of docs/wiki/Web-UI.md — and complains about
//     any sentence that DENIES dispatching without naming the one `info` that
//     is dispatched. The assertion is on NAMING and not on avoiding a phrase,
//     because a phrase ban is satisfied by a reword that still overclaims.
//
// Its falsification is TestTheUnderstatementGuardGoesRedOnAPageThatUnderstates.
func TestTheSurfaceDoesNotUnderstateWhatItDispatches(t *testing.T) {
	// The overview, read before anything has been answered: this is where an
	// operator decides whether typing `rly step 1 .` touches a host.
	overview := squash(newRlyStepPlan().overview())
	if !strings.Contains(overview, "read-only `info`") {
		t.Errorf("the sequence overview does not disclose the one read-only `info` step 1 sends:\n%s", overview)
	}

	// And the final summary, which is the sentence an operator quotes in a
	// report. It is read from posture() and NOT from overview(), which embeds
	// it: the header above also carries the disclosure now, so asking
	// overview() would let a reverted summary pass on its neighbour's text —
	// the vacuity this very test exists to refuse.
	p := newRlyStepPlan()
	walk(t, p, relayCapableInfo)
	summary := squash(p.posture())
	if !strings.Contains(summary, "read-only `info`") {
		t.Errorf("the posture summary claims nothing was dispatched without naming the one read-only "+
			"`info` step 1 sent, which its own audit line contradicts:\n%s", summary)
	}
	if !strings.Contains(strings.ToLower(summary), "nothing has been applied") {
		t.Fatalf("the posture summary no longer carries the applied-nothing line, so the check above "+
			"is not reading the sentence it names:\n%s", summary)
	}

	// --- the browser surface's disclosure ----------------------------------
	h := RlyHonestyText()
	if !strings.Contains(h.Dispatch, "read-only `info`") {
		t.Errorf("the disclosure the /rly page renders does not name the one read-only `info` this "+
			"feature dispatches:\n%s", h.Dispatch)
	}
	if len(strings.Fields(h.Applied)) < 15 || len(strings.Fields(h.Dispatch)) < 40 {
		t.Errorf("the disclosure is too short to carry what it has to say (%d + %d words)",
			len(strings.Fields(h.Applied)), len(strings.Fields(h.Dispatch)))
	}
	// It must reach the page's reader, which means the feed must carry it —
	// the page is served as raw bytes and fetches everything it says.
	mux := http.NewServeMux()
	registerRlyHandlers(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/rly/steps", nil))
	var feed struct {
		Honesty RlyHonesty `json:"honesty"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &feed); err != nil {
		t.Fatalf("decoding the feed: %v\n%s", err, rec.Body.String())
	}
	if feed.Honesty != h {
		t.Errorf("the feed's disclosure differs from the authority's:\n  feed %+v\n  go   %+v", feed.Honesty, h)
	}

	// --- and nothing on any surface denies dispatching -------------------
	for _, s := range []struct{ name, text string }{
		{"the sequence overview", newRlyStepPlan().overview()},
		{"the posture summary", p.posture()},
		{"the browser disclosure", h.Applied + " " + h.Dispatch},
		{"static/rly.gohtml", string(static.RlyHTML)},
		{"the /rly card and Tools entry in static/graph.gohtml", rlyConsoleChrome(t)},
		{"the /rly section of docs/wiki/Web-UI.md", rlyWebUIDocSection(t)},
	} {
		for _, c := range rlyUnderstatements(s.text) {
			t.Errorf("%s: %s", s.name, c)
		}
	}
}

// rlyConsoleChrome extracts the two pieces of graph.gohtml that describe this
// page to an operator who has not opened it yet: the Tools ▾ entry's tooltip
// and the embedded card's block.
//
// SCOPED, for the reason rlyWebUIDocSection is scoped — and here the reason is
// measured rather than argued: graph.gohtml carries honest "nothing egresses
// from this host" claims for OTHER features, and reading the whole 41 000-line
// page would fire on every one of them. The tooltip is the first sentence an
// operator reads about this page, which is exactly where the sweep after the
// previous task found its worst instance.
func rlyConsoleChrome(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "static", "graph.gohtml"))
	if err != nil {
		t.Fatal(err)
	}
	page := string(b)
	var out strings.Builder
	for _, anchor := range []struct{ marker, until string }{
		{`id="rly-btn"`, "</button>"},
		{`id="rly-card"`, "<div class=\"embed-resize\">"},
	} {
		at := strings.Index(page, anchor.marker)
		if at < 0 {
			t.Fatalf("static/graph.gohtml has no %s, so the page is unreachable from the console "+
				"and this guard is blind", anchor.marker)
		}
		// Back up to the start of the element, so a tooltip's own text and the
		// comment above a card are both in scope.
		from := strings.LastIndex(page[:at], "<!--")
		if from < 0 || at-from > 2000 {
			from = strings.LastIndex(page[:at], "<")
		}
		to := strings.Index(page[at:], anchor.until)
		if to < 0 {
			t.Fatalf("could not find the end (%q) of %s", anchor.until, anchor.marker)
		}
		out.WriteString(page[from : at+to])
		out.WriteString("\n")
	}
	return out.String()
}

// rlyWebUIDocSection extracts the page's own section of the Web-UI doc.
//
// SCOPED TO THE SECTION, deliberately. The doc describes thirty features and
// several of them make honest claims of their own about what THEY do not send;
// reading the whole file would fire on those and the guard would be turned off
// within a week. The section is the surface this task is responsible for, and
// it is the one a reader lands on from the page.
func rlyWebUIDocSection(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "docs", "wiki", "Web-UI.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	const head = "### Guided relay posture"
	from := strings.Index(doc, head)
	if from < 0 {
		t.Fatalf("docs/wiki/Web-UI.md has no %q section, so the page is undocumented and this "+
			"guard is blind", head)
	}
	rest := doc[from+len(head):]
	if to := strings.Index(rest, "\n### "); to > 0 {
		rest = rest[:to]
	}
	return rest
}

// rlyDispatchDenials are the ways this feature's surfaces have actually
// understated, plus the near neighbours of each. A sentence containing one of
// these has to name the `info` as well.
//
// THIS IS NOT A PHRASE BAN. The phrases are how the detector FINDS a claim
// about dispatch; what it then requires is the naming, which is a positive
// property no reword satisfies by accident. The direction that matters is that
// "we send nothing" must carry "except the one read".
var rlyDispatchDenials = []string{
	"dispatch nothing", "dispatches nothing", "dispatched nothing", "dispatching nothing",
	"nothing is dispatched", "nothing else is dispatched", "nothing was dispatched",
	"nothing has been dispatched", "nothing gets dispatched",
	"runs nothing", "nothing runs", "nothing here runs", "nothing is run",
	"sends nothing", "nothing is sent", "sent nothing", "send nothing",
	"touches no host", "touches nothing", "no host is touched", "touch no host",
	"touches no agent", "asks no host", "asks nothing of any host", "asks nothing of a host",
	"contacts no host", "reaches no host", "no command is sent", "no commands are sent",
	"nothing reaches a host", "nothing reaches the host", "nothing leaves this console",
	"no traffic leaves", "nothing goes out",
}

// rlyNamesTheRead is the positive half: \binfo\b, so "information" does not
// satisfy it and a backticked `info` does.
var rlyNamesTheRead = regexp.MustCompile(`\binfo\b`)

// rlySentence splits prose into sentences. Only . ! ? — a semicolon or an em
// dash keeps a clause with the sentence it qualifies, which is where this
// feature's honest texts put the naming ("… sends one read-only `info` …;
// nothing else is dispatched to a host").
var rlySentence = regexp.MustCompile(`[.!?](\s|$)`)

// rlyUnderstatements returns one complaint per sentence that denies dispatching
// without naming the one read. It takes TEXT OR MARKUP: the page is flattened
// first, so a denial split across a `<b>` or carrying an `&mdash;` is read as
// the sentence a human reads.
//
// <style> IS DROPPED FIRST, and <script> is deliberately NOT. A stylesheet has
// no text content and flattening it produced a 2 kB "sentence" that buried the
// claim it had found; script DOES have text content — the page writes its
// disclosure from JavaScript, so a cheerful literal assigned to textContent is
// exactly the drift this must catch.
func rlyUnderstatements(text string) []string {
	src := rlyPromoteAttrs(rlyStyleRe.ReplaceAllString(stripANSI(text), " "))
	flat := strings.ToLower(rlyFlatten(src))
	var out []string
	for _, s := range rlySplitSentences(flat) {
		for _, d := range rlyDispatchDenials {
			if !strings.Contains(s, d) {
				continue
			}
			if rlyNamesTheRead.MatchString(s) {
				continue
			}
			out = append(out, fmt.Sprintf("%q denies dispatching without naming the one read-only "+
				"`info` this feature does dispatch (step 1 asks the peer what transport it came up "+
				"on, pkg/attack maps it T1082/T1033 and the audit log records it). Name the read, "+
				"or do not make the claim.", rlyTail(strings.TrimSpace(s), 220)))
			break
		}
	}
	return out
}

var rlyStyleRe = regexp.MustCompile(`(?is)<style(\b[^>]*)?>.*?</style>`)

// rlyPromoteAttrs APPENDS the attributes that carry prose — `title`, `alt`,
// `placeholder`, `aria-label` — to the text as sentences of their own, because
// flattening markup deletes whole tags and everything inside them, attributes
// included. The first sentence an operator reads about this page lives in a
// `title=`.
//
// IT APPENDS RATHER THAN SUBSTITUTES, and the difference is the whole function:
// replacing `title="X"` with ` X ` in place leaves X INSIDE the tag's angle
// brackets, where the flattener removes it again. MEASURED — the Tools ▾
// tooltip was rewritten to say the page "runs nothing on a host" and the guard
// stayed green twice: once because attributes were invisible, and once because
// the first fix put the text somewhere still invisible. A guard that cannot see
// the surface it is pointed at is the second dominant defect class on this plan.
func rlyPromoteAttrs(s string) string {
	var b strings.Builder
	b.WriteString(s)
	for _, m := range rlyProseAttrRe.FindAllStringSubmatch(s, -1) {
		v := strings.TrimSpace(m[2])
		if v == "" {
			continue
		}
		// A leading terminator so the value cannot be read as the tail of
		// whatever preceded the tag, and a trailing one so the last clause is
		// a sentence the splitter sees.
		b.WriteString(". ")
		b.WriteString(v)
		if !strings.HasSuffix(v, ".") && !strings.HasSuffix(v, "!") && !strings.HasSuffix(v, "?") {
			b.WriteString(".")
		}
	}
	return b.String()
}

var rlyProseAttrRe = regexp.MustCompile(`(?is)\b(title|alt|placeholder|aria-label)="([^"]*)"`)

// rlyTail keeps the END of a long run, which is where a sentence's claim sits.
func rlyTail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return "…" + s[len(s)-n:]
}

func rlySplitSentences(s string) []string {
	var out []string
	rest := s
	for {
		loc := rlySentence.FindStringIndex(rest)
		if loc == nil {
			break
		}
		out = append(out, rest[:loc[1]])
		rest = rest[loc[1]:]
	}
	if strings.TrimSpace(rest) != "" {
		out = append(out, rest)
	}
	return out
}

// TestTheUnderstatementGuardGoesRedOnAPageThatUnderstates is the falsification
// the task above is for. A guard that has only ever been run against an honest
// artefact has not been shown to discriminate, and six guards on this plan were
// found green while the hazard they named was present.
//
// Three understating pages, all built from the REAL page bytes so the mutation
// is the only difference:
//
//  1. a footnote added to the markup, which is the cheapest drift;
//  2. the disclosure element filled with a cheerful literal instead of the
//     feed's text, which is the drift that looks like a cleanup;
//  3. the disclosure DATA reverted to the sentence the previous task shipped,
//     which is the drift that has actually happened, three times.
func TestTheUnderstatementGuardGoesRedOnAPageThatUnderstates(t *testing.T) {
	page := string(static.RlyHTML)
	if c := rlyUnderstatements(page); len(c) != 0 {
		t.Fatalf("the real page already understates, so this falsification cannot tell a working "+
			"guard from a broken one: %v", c)
	}

	// 1. The footnote. Note the markup INSIDE the sentence: a guard that read
	//    the raw bytes would miss the phrase because of the <b>.
	footnote := strings.Replace(page, "</body>",
		"<p class=\"note\">This page <b>dispatches nothing</b> to a host.</p></body>", 1)
	if footnote == page {
		t.Fatal("could not inject the footnote")
	}
	if c := rlyUnderstatements(footnote); len(c) == 0 {
		t.Error("the guard passes a page carrying \"this page dispatches nothing to a host\", which " +
			"is the sentence the posture summary shipped and a review had to catch by reading it")
	} else {
		t.Logf("1. caught: %s", c[0])
	}

	// 2. The disclosure replaced by the page's own cheerful literal.
	hardcoded := strings.Replace(page, "</body>",
		"<div id=\"rly-honesty-dispatch\">Read-only surface: it runs nothing on any agent.</div></body>", 1)
	if c := rlyUnderstatements(hardcoded); len(c) == 0 {
		t.Error("the guard passes a page whose disclosure element was filled with a literal that " +
			"claims the surface runs nothing")
	} else {
		t.Logf("2. caught: %s", c[0])
	}

	// 3. The data itself, reverted to the understatement this plan has already
	//    had to fix twice in Go.
	reverted := "Nothing is applied here. This sequence records four decisions and dispatches " +
		"nothing to a host."
	if c := rlyUnderstatements(reverted); len(c) == 0 {
		t.Error("the guard passes the exact sentence the posture summary shipped with")
	} else {
		t.Logf("3. caught: %s", c[0])
	}

	// 4. The claim inside an ATTRIBUTE. This is where an operator reads about
	//    the page FIRST — the Tools ▾ tooltip — and it is where two versions of
	//    this guard could not look: flattening deletes a tag and everything
	//    inside it, and the first fix left the promoted text still inside the
	//    brackets. Both passed a tooltip saying the page runs nothing.
	tip := `<button id="x" class="hdr-menu-item" title="Guided relay posture. It runs nothing on a host.">Go</button>`
	if c := rlyUnderstatements(tip); len(c) == 0 {
		t.Error("the guard passes a denial written in a title attribute, which is the first " +
			"sentence an operator reads about this page")
	} else {
		t.Logf("4. caught: %s", c[0])
	}

	// AND IT MUST NOT FIRE ON THE HONEST FORM, or it is a phrase ban wearing a
	// positive property's clothes: the same claim, with the read named, passes.
	honest := "This sequence records four decisions and dispatches nothing to a host beyond the " +
		"one read-only `info` step 1 sends to ask what transport that peer came up on."
	if c := rlyUnderstatements(honest); len(c) != 0 {
		t.Errorf("the guard fires on the honest form of the same claim, which would push authors "+
			"towards saying LESS: %v", c)
	}
	// The limit, stated rather than implied: the detector finds a claim by its
	// phrasing, so a denial worded outside this family passes. "The form on
	// this page is inert" denies dispatch and names no read, and nothing here
	// catches it. The positive half above — the disclosure is data, served in
	// the feed, rendered by the page, and required to name the read — is what
	// carries the weight.
	inert := "The form on this page is inert."
	if c := rlyUnderstatements(inert); len(c) != 0 {
		t.Errorf("the denial family unexpectedly covers %q; update the disclosure in this test's "+
			"comment, because it currently tells a reader this case is NOT caught", inert)
	}
}

// TestRlyStepAppearsInTheOperatorSurfaces is the five-surface check CLAUDE.md
// pitfall 13 asks for, reduced to what a new SUBCOMMAND on an existing command
// needs: completion, the terminal help, and the reference doc. `rly` itself is
// already registered everywhere.
func TestRlyStepAppearsInTheOperatorSurfaces(t *testing.T) {
	// Completion.
	var found bool
	for _, s := range subcommandTable["rly"] {
		if s == "step" {
			found = true
		}
	}
	if !found {
		t.Errorf("subcommandTable[\"rly\"] = %v; TAB cannot complete the new subcommand", subcommandTable["rly"])
	}

	// Terminal help: the synopsis must carry an `rly step` line.
	e, ok := cmdHelpRegistry["rly"]
	if !ok {
		t.Fatal("cmdHelpRegistry has no rly entry")
	}
	var syn bool
	for _, l := range e.synopsis {
		if strings.HasPrefix(strings.TrimSpace(l), "rly step") {
			syn = true
		}
	}
	if !syn {
		t.Errorf("the rly synopsis has no `rly step` line: %v", e.synopsis)
	}
	// `help rly` has to render it.
	out := captureStdout(t, func() { printCommandHelp("rly") })
	if !strings.Contains(out, "rly step") {
		t.Errorf("`help rly` does not mention the step subcommand:\n%s", out)
	}

	// The reference doc line.
	doc, err := os.ReadFile("../docs/wiki/Command-Reference.md")
	if err != nil {
		t.Fatal(err)
	}
	row := rlyDocRow(t, string(doc))
	if !strings.Contains(row, "`step`") {
		t.Error("the `rly` row in docs/wiki/Command-Reference.md does not document the step subcommand")
	}
	// Documenting the word is not documenting the thing: the row has to say
	// what the sequence refuses to do, which is the property an operator reads
	// the reference for.
	for _, want := range []string{"four", "runs nothing"} {
		if !strings.Contains(strings.ToLower(row), want) {
			t.Errorf("the `rly` reference row never says %q", want)
		}
	}
}

// rlyDocRow extracts the `rly` table row from the command reference, so the
// assertions above cannot be satisfied by the word "step" appearing in some
// other command's row.
func rlyDocRow(t *testing.T, doc string) string {
	t.Helper()
	re := regexp.MustCompile("(?m)^\\| `rly` \\|.*$")
	m := re.FindString(doc)
	if m == "" {
		t.Fatal("no `rly` row found in docs/wiki/Command-Reference.md — this guard is blind")
	}
	return m
}

// TestTheGuidedSurfaceGoesThroughTheExistingRedaction. `rly step` is an `rly`
// command line, so it reaches the audit log and the command queue through
// redactCommandForQueue like every other one. Four rounds of work went into
// redactRlyCommand's whole-tail withholding; the hazard here is a new
// subcommand being routed around it.
func TestTheGuidedSurfaceGoesThroughTheExistingRedaction(t *testing.T) {
	// The ordinary case is stored verbatim, verb included.
	if got := redactCommandForQueue("rly step 3 burst"); got != "rly step 3 burst" {
		t.Errorf("redactCommandForQueue(\"rly step 3 burst\") = %q", got)
	}
	// And a token that names a credential flag still withholds the whole tail —
	// the declared safe direction, which a `step` special case would bypass.
	got := redactCommandForQueue("rly step 2 -psk hunter2")
	if strings.Contains(got, "hunter2") || strings.Contains(got, "-psk") {
		t.Errorf("a credential-naming step line was not withheld: %q", got)
	}
	if !strings.HasPrefix(got, "rly step") {
		t.Errorf("the withheld line lost the verb, which is the audit value it must keep: %q", got)
	}
}

// TestTheFinalStepPrintsAPostureAndAppliesNothing. The payoff of the sequence is
// a posture an operator can read and then apply themselves. It must be concrete
// (the flags, not "configured"), it must carry the lint the combination earns,
// and it must say that nothing was applied.
func TestTheFinalStepPrintsAPostureAndAppliesNothing(t *testing.T) {
	p := newRlyStepPlan()
	rd := &infoOnlyReader{reply: relayCapableInfo}
	for _, a := range [][]string{{"1", "."}, {"2", "site"}, {"3", "burst"}} {
		if _, err := p.run(testPeer, append([]string{"step"}, a...), rd.read); err != nil {
			t.Fatalf("%v: %v", a, err)
		}
	}
	out, err := p.run(testPeer, []string{"step", "4", "gjallarhorn-burst"}, rd.read)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"-transport rly", "-rly-signal site", "-rly-lifetime burst", "gjallarhorn-burst"} {
		if !strings.Contains(out, want) {
			t.Errorf("the posture summary omits %q:\n%s", want, out)
		}
	}
	if !strings.Contains(strings.ToLower(out), "nothing has been applied") {
		t.Errorf("the summary does not say nothing was applied:\n%s", out)
	}
	if len(rd.seen) != 1 {
		t.Errorf("reaching the posture dispatched %v, want only the step-1 read", rd.seen)
	}

	// A preset whose own posture disagrees with an answered step must SAY so
	// rather than silently let one win: gjallarhorn-hub is persistent, and an
	// operator who answered burst at step 3 has to see which one applies.
	p2 := newRlyStepPlan()
	rd2 := &infoOnlyReader{reply: relayCapableInfo}
	for _, a := range [][]string{{"1", "."}, {"2", "mesh"}, {"3", "burst"}} {
		if _, err := p2.run(testPeer, append([]string{"step"}, a...), rd2.read); err != nil {
			t.Fatalf("%v: %v", a, err)
		}
	}
	out, err = p2.run(testPeer, []string{"step", "4", "gjallarhorn-hub"}, rd2.read)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.ToLower(out), "override") {
		t.Errorf("a step answer that overrides the preset is not reported:\n%s", out)
	}

	// A preset that does not carry this transport is refused by name, derived
	// from pkg/evasion rather than from a list here.
	p3 := newRlyStepPlan()
	rd3 := &infoOnlyReader{reply: relayCapableInfo}
	for _, a := range [][]string{{"1", "."}, {"2", "mesh"}, {"3", "burst"}} {
		if _, err := p3.run(testPeer, append([]string{"step"}, a...), rd3.read); err != nil {
			t.Fatalf("%v: %v", a, err)
		}
	}
	if _, err := p3.run(testPeer, []string{"step", "4", "stealth"}, rd3.read); err == nil {
		t.Error("a preset that carries no relay transport was accepted at step 4")
	}
}

// TestTheSequenceOpensWithoutASelectedPeer. Step 1 IS choosing the peer, so a
// guided sequence that could not be opened until a peer had been chosen would
// contradict its own first decision. `rly`'s other three verbs do need a
// selection, so the step branch has to sit BEFORE that guard in both consoles —
// which is a placement, and placement is what the source assertions below are
// for. Without them the engine could behave correctly and the operator still
// meet "No peer selected" before reaching it.
func TestTheSequenceOpensWithoutASelectedPeer(t *testing.T) {
	p := newRlyStepPlan()
	// Bare `rly step` renders with no peer and asks nothing of one.
	rd := &infoOnlyReader{reply: relayCapableInfo}
	out, err := p.run("", []string{"step"}, rd.read)
	if err != nil {
		t.Fatalf("bare `rly step` with no selected peer: %v", err)
	}
	if !strings.Contains(out, RlySteps()[0].Label) {
		t.Errorf("bare `rly step` rendered nothing useful:\n%s", out)
	}
	if len(rd.seen) != 0 {
		t.Errorf("bare `rly step` dispatched %v; reading the sequence asks nothing of any host", rd.seen)
	}
	// `.` with nothing selected refuses with its OWN message, which names the
	// command that fixes it — better than the generic "No peer selected".
	if _, err := p.run("", []string{"step", "1", "."}, rd.read); err == nil {
		t.Error("`rly step 1 .` was accepted with no peer selected")
	} else if !strings.Contains(err.Error(), "use <peerID>") {
		t.Errorf("the refusal does not name the command that fixes it: %v", err)
	}
	// An explicit peer ID needs no selection at all.
	if _, err := p.run("", []string{"step", "1", testPeer}, rd.read); err != nil {
		t.Errorf("`rly step 1 <peerID>` needs no selection but failed: %v", err)
	}

	// The placement, in both dispatchers.
	for _, c := range []struct{ file, caseAnchor, guard string }{
		{"repl.go", "case \"rly\":", "No peer selected"},
		{"graph.go", "/api/exec", "Global commands (no peer needed)"},
	} {
		b, rerr := os.ReadFile(c.file)
		if rerr != nil {
			t.Fatal(rerr)
		}
		s := string(b)
		from := strings.Index(s, c.caseAnchor)
		if from < 0 {
			t.Fatalf("%s: %q is gone, so this guard is blind", c.file, c.caseAnchor)
		}
		step := strings.Index(s[from:], "\"step\"")
		guard := strings.Index(s[from:], c.guard)
		if step < 0 || guard < 0 {
			t.Fatalf("%s: could not locate the step branch (%d) or the no-peer guard (%d)", c.file, step, guard)
		}
		if step > guard {
			t.Errorf("%s dispatches `rly step` AFTER its no-peer guard, so the sequence cannot be "+
				"opened until a peer is chosen — which is step 1's own job", c.file)
		}
	}
}

// TestTheStepChoicesAreDerivedNotCopied. The vocabularies the surface offers
// for three of the four steps already exist in pkg/evasion. A copy here would
// be a fourth list of the same strings (kitgen and the rascal each keep one for
// their own audience), and it would go stale silently — a channel added to the
// rascal would simply not be offered.
func TestTheStepChoicesAreDerivedNotCopied(t *testing.T) {
	if got, want := rlyStepChoices("signal"), evasion.KnownRlySignals(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("signal choices %v, want pkg/evasion's %v", got, want)
	}
	if got, want := rlyStepChoices("lifetime"), evasion.KnownRlyLifetimes(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("lifetime choices %v, want pkg/evasion's %v", got, want)
	}
	presets := rlyStepChoices("preset")
	if len(presets) == 0 {
		t.Fatal("no preset choices; step 4 would offer nothing")
	}
	for _, name := range presets {
		pr, err := evasion.Get(name)
		if err != nil {
			t.Errorf("preset %q is offered but pkg/evasion does not have it", name)
			continue
		}
		if tr := pr.Network.Transport; tr != "rly" && tr != "rly+tcp" {
			t.Errorf("preset %q is offered for a relay posture but its transport is %q", name, tr)
		}
	}
	// A peer ID has no vocabulary, and offering one would be a lie.
	if c := rlyStepChoices("peer"); len(c) != 0 {
		t.Errorf("rlyStepChoices(\"peer\") = %v, want none", c)
	}
}

// ---------------------------------------------------------------------------
// THE TWO OPSEC WARNINGS ARE pkg/evasion's OWN SENTENCES — pinned where CI
// runs.
//
// This is the plan's central honesty claim: the relay path is a published,
// signatured technique, both paths stay configurable, and the price is stated
// beside the control that buys it IN THE RASCAL'S OWN WORDS, unsoftened. The
// page exists rather than a flag reference for that one reason.
//
// WHAT HELD THAT CLAIM UP BEFORE THIS, MEASURED. rlyStepWarning derives both
// texts from evasion.NetworkConfig.Lint() (controller/rlysteps.go), and the
// only VALUE comparison against Lint() anywhere was
// controller/rlypage_browser_test.go's CDP probe — which skips under -short and
// so never runs in CI (.github/workflows/ci.yml runs `go test -json -count=1
// -short ./static/ ./controller/ ./kitgen/`). Worse, that probe reads
// `#rly-warn-lifetime .msg` only: the PRESET warning, the "IT IS ALSO A
// PUBLISHED, SIGNATURED TECHNIQUE, not a stealth win" sentence that makes the
// relay path's cost legible, was compared to Lint() by no test at all, Chrome
// or not. Replacing either rlyLintText(n.Lint(), …) call with a softened
// literal shipped green under what CI runs, and for the preset half it shipped
// green with Chrome present too.
//
// AND THE UNDERSTATEMENT SWEEP IS NOT A BACKSTOP, which is asserted rather than
// asserted-by-comment in TestTheWarningGuardFailsOnASoftenedWarning below: a
// softened OpSec warning typically denies no dispatch, so rlyUnderstatements
// has nothing to find, and the sweep's five surfaces do not include the feed's
// `warnings` at all.
//
// NO LITERAL APPEARS IN THIS GUARD. A literal would be a second copy of the
// sentence, which would itself need holding equal to pkg/evasion — the defect
// one level up.

// rlyWarningAuthorities names, for each warning the feed serves, the config and
// the (field, severity) pair whose finding IS that warning's text.
//
// IT REPEATS rlyStepWarning's SELECTION ON PURPOSE. Asking rlyStepWarning for
// the expected value would compare the shipped text to itself and pass on any
// literal; so would reusing the production rlyLintText helper, because a
// softening performed there would move both sides together. The config values
// are inputs rather than prose — the sentence under test is never written here.
var rlyWarningAuthorities = []struct {
	key      string
	cfg      evasion.NetworkConfig
	field    string
	severity evasion.LintSeverity
	what     string
}{
	{
		key: "lifetime",
		// The minimum that earns the finding: a persistent lifetime with no
		// work-hours window, which is the round-the-clock allocation this
		// transport is most likely to be caught by.
		cfg:      evasion.NetworkConfig{Transport: "rly", RlyLifetime: "persistent"},
		field:    "rly_lifetime",
		severity: evasion.LintWarn,
		what:     "the cost of the lifetime switch",
	},
	{
		key: "preset",
		// Any relay transport at all earns the exposure note, because it is
		// attached to every relay profile.
		cfg:      evasion.NetworkConfig{Transport: "rly"},
		field:    "transport",
		severity: evasion.LintInfo,
		what:     "the published-and-signatured cost of this transport",
	},
}

// rlyWarningsAgainstLint compares a served warnings map to pkg/evasion's own
// findings, computed here and now, and returns one complaint per disagreement.
//
// It takes the served map as an ARGUMENT so the guard can be run over a feed
// that is WRONG — see TestTheWarningGuardFailsOnASoftenedWarning. A guard that
// can only read the surface it protects has never been shown to discriminate.
//
// It also complains about a served warning this table does not cover, because
// the way this guard would quietly stop covering the surface is a third warning
// added to the feed with nothing pinning it.
//
// SCOPE, STATED: this is the FEED's bytes. That the page then renders each
// warning into the section holding its control is static/rly_page_test.go's
// placement claim, and that the text ARRIVES on screen is the Chrome-gated
// browser test's — which does not run in CI, which is why this exists.
func rlyWarningsAgainstLint(t *testing.T, served map[string]string) []string {
	t.Helper()
	var out []string
	pinned := map[string]bool{}
	for _, a := range rlyWarningAuthorities {
		pinned[a.key] = true
		// Computed at assert time, and a hard stop if pkg/evasion stops
		// producing it — otherwise this comparison goes blind rather than red.
		want := rlyLintMessage(t, a.cfg, a.field, a.severity)
		got, ok := served[a.key]
		if !ok {
			out = append(out, "the feed serves no "+a.key+" warning at all, so "+a.what+
				" never reaches the control it is about:\n  want "+want)
			continue
		}
		if got != want {
			out = append(out, "the "+a.key+" warning is not pkg/evasion's own sentence, so this "+
				"surface has softened (or rewritten) what the rascal tells every operator about "+
				a.what+":\n  feed "+got+"\n  lint "+want)
		}
	}
	for key := range served {
		if !pinned[key] {
			out = append(out, "the feed serves a "+key+" warning that nothing holds equal to "+
				"pkg/evasion's lint: add it to rlyWarningAuthorities, or this guard covers the "+
				"surface it used to cover and not the one that shipped")
		}
	}
	return out
}

// rlyServedWarnings is the feed's warnings map, read through the package's own
// mux — the wiring production uses, not rlyStepWarning called directly, because
// a map key wired to the wrong warning is part of what this pins.
func rlyServedWarnings(t *testing.T) map[string]string {
	t.Helper()
	mux := http.NewServeMux()
	registerRlyHandlers(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/rly/steps", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/rly/steps answered %d, so the page has no warnings to show:\n%s",
			rec.Code, rec.Body.String())
	}
	var feed struct {
		Warnings map[string]string `json:"warnings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &feed); err != nil {
		t.Fatalf("decoding the feed: %v\n%s", err, rec.Body.String())
	}
	if len(feed.Warnings) == 0 {
		t.Fatal("the feed carries no warnings map, so both OpSec warnings are absent from the one " +
			"place the page can get them")
	}
	return feed.Warnings
}

// TestTheFeedServesPkgEvasionsOwnOpSecWarnings is the pin: no browser, through
// the real mux, both warnings, byte for byte against a text computed at assert
// time from pkg/evasion.
func TestTheFeedServesPkgEvasionsOwnOpSecWarnings(t *testing.T) {
	for _, c := range rlyWarningsAgainstLint(t, rlyServedWarnings(t)) {
		t.Error(c)
	}
}

// TestTheWarningGuardFailsOnASoftenedWarning falsifies the test above on the
// edit it exists to refuse — each rlyLintText(n.Lint(), …) call replaced by a
// plausible, softer literal — and then measures the claim that the
// understatement sweep is no substitute for it.
func TestTheWarningGuardFailsOnASoftenedWarning(t *testing.T) {
	served := rlyServedWarnings(t)
	if c := rlyWarningsAgainstLint(t, served); len(c) != 0 {
		t.Skipf("the real feed already fails this guard; the test above reports it: %v", c)
	}

	// Two softenings of the kind a hurried author actually writes: true,
	// shorter, and quieter about the part that costs something. The lifetime
	// one drops "the anomaly this transport is most likely to be caught by";
	// the preset one drops "PUBLISHED, SIGNATURED TECHNIQUE, not a stealth
	// win" — which is the whole sentence the page's honesty rests on.
	softer := map[string]string{
		"lifetime": "A persistent lifetime keeps the relay allocation open; consider a work-hours window.",
		"preset":   "This preset enables the relay transport. Choose it deliberately.",
	}
	for _, a := range rlyWarningAuthorities {
		soft, ok := softer[a.key]
		if !ok {
			t.Fatalf("no softened text for the %s warning, so its half of this falsification "+
				"proves nothing", a.key)
		}
		if soft == served[a.key] {
			t.Fatalf("the %s warning's softened text equals the served one, so this mutation is a "+
				"no-op and the falsification is vacuous", a.key)
		}
		mutated := map[string]string{}
		for k, v := range served {
			mutated[k] = v
		}
		mutated[a.key] = soft
		if c := rlyWarningsAgainstLint(t, mutated); len(c) == 0 {
			t.Errorf("the guard passes a feed whose %s warning has been replaced by a softened "+
				"literal, which is exactly the edit it exists to refuse", a.key)
		} else {
			t.Logf("falsified as expected (%s): %s", a.key, strings.Join(c, " / "))
		}

		// THE MEASUREMENT THAT MAKES THIS GUARD NECESSARY RATHER THAN TIDY.
		// The understatement sweep is the other honesty guard on this surface
		// and it is routinely cited as covering the page's prose. It cannot
		// see this: a softened warning denies no dispatch, so there is no
		// claim for rlyUnderstatements to find — and the sweep's surfaces do
		// not include the feed anyway. If that ever changes, this says so
		// instead of leaving two guards each assumed to be the other's
		// backstop.
		if c := rlyUnderstatements(soft); len(c) != 0 {
			t.Errorf("the understatement sweep now complains about the softened %s warning (%v), "+
				"so the comment above — that it is no backstop for a softened OpSec text — is out "+
				"of date and should be rewritten rather than left as a claim", a.key, c)
		}
	}
}
