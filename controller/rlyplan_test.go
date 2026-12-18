package main

// THE /rly SURFACE'S TWO SERVER-SIDE HALVES: the page bytes and the endpoint
// that turns four answers into a posture.
//
// The page's own markup is held to its structural properties in
// static/rly_page_test.go, where the bytes live. What is here is everything
// that needs the authority next to it: the routes, the refusal (which belongs
// to pkg/evasion and not to this package), and the posture's derivation from
// the rascal's own flag renderer.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/evasion"
	"internal/sync-mesh/static"
)

// rlyMux is the surface as the console wires it — one registration function, so
// a test cannot accidentally exercise a second wiring path that production does
// not have.
func rlyMux() *http.ServeMux {
	mux := http.NewServeMux()
	registerRlyHandlers(mux)
	return mux
}

func rlyPlanPost(t *testing.T, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/rly/plan", strings.NewReader(body))
	rlyMux().ServeHTTP(rec, req)
	return rec
}

// TestPlanEndpointRejectsAnUnknownLifetime is the refusal, and it asserts TWO
// things that are easy to confuse: that the answer is a 400 rather than a
// coerced posture, and that the reason is pkg/evasion's OWN message.
//
// The second is the one with teeth. The valid sets live in pkg/evasion, the
// rascal refuses anything outside them at startup, and that refusal carries the
// reason ("rather than fall back to its default posture"). A validator written
// here would be a second copy of the set AND a second, weaker sentence — so the
// message is compared byte for byte against what Lint() produces for the same
// value. A hand-rolled "invalid lifetime" fails this even when it also 400s.
func TestPlanEndpointRejectsAnUnknownLifetime(t *testing.T) {
	rec := rlyPlanPost(t, `{"peer":"`+testPeer+`","signal":"site","lifetime":"persistant","preset":"gjallarhorn-burst"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("an unknown lifetime answered %d, want 400 — a posture rendered from a value the "+
			"rascal would refuse at startup is a posture that cannot be applied:\n%s", rec.Code, rec.Body.String())
	}
	var got struct {
		Error string   `json:"error"`
		Field string   `json:"field"`
		Flags []string `json:"flags"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decoding the refusal: %v\n%s", err, rec.Body.String())
	}
	if len(got.Flags) != 0 {
		t.Errorf("the refusal still carried a posture (%v), so the bad value was coerced and then "+
			"reported", got.Flags)
	}
	if got.Field != "rly_lifetime" {
		t.Errorf("the refusal names field %q; the page cannot mark the offending control", got.Field)
	}
	want := rlyLintMessage(t, evasion.NetworkConfig{Transport: "rly", RlyLifetime: "persistant"},
		"rly_lifetime", evasion.LintError)
	if got.Error != want {
		t.Errorf("the refusal is not pkg/evasion's own, so this endpoint has a second validator:\n"+
			"  got  %q\n  want %q", got.Error, want)
	}

	// The same for the signaling channel, whose own message carries a reason
	// worth more than "invalid": a sealed rendezvous published into a third
	// party's storage the operator did not pick.
	rec = rlyPlanPost(t, `{"signal":"smtp","lifetime":"burst","preset":"gjallarhorn-burst"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("an unknown signal answered %d, want 400:\n%s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if want := rlyLintMessage(t, evasion.NetworkConfig{Transport: "rly", RlySignal: "smtp"},
		"rly_signal", evasion.LintError); got.Error != want {
		t.Errorf("the signal refusal is not pkg/evasion's own:\n  got  %q\n  want %q", got.Error, want)
	}

	// And a preset that carries no relay transport, which is refused for the
	// reason the preset step exists: enabling a published, signatured technique
	// is always something an operator did by name.
	rec = rlyPlanPost(t, `{"signal":"mesh","lifetime":"burst","preset":"stealth"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("a non-relay preset answered %d, want 400:\n%s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.Error, "gjallarhorn") {
		t.Errorf("the preset refusal does not name the presets that DO carry the transport: %q", got.Error)
	}

	// A method it does not serve must say so rather than answer an empty
	// posture, which would read as "these four answers amount to nothing".
	rec = httptest.NewRecorder()
	rlyMux().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/rly/plan", nil))
	if rec.Code == http.StatusOK {
		t.Errorf("GET /api/rly/plan answered 200:\n%s", rec.Body.String())
	}
}

// rlyLintMessage is the message pkg/evasion produces for one field at one
// severity, so the assertions here compare against the authority instead of a
// literal.
//
// IT IS COMPUTED AT ASSERT TIME, and it refuses to return nothing. An empty
// answer would turn a comparison into "" == "" the day pkg/evasion stopped
// producing the finding — the shape in which a guard goes blind while staying
// green — so a missing finding is a hard stop that names the field. An
// AMBIGUOUS answer is a hard stop too: with two findings on the same field and
// severity, "the surface serves pkg/evasion's own text" no longer says WHICH
// text, and the surfaces take the first.
//
// The severity is a parameter because two different claims lean on this: the
// refusals above want the LintError for a value the rascal would reject, and
// TestTheFeedServesPkgEvasionsOwnOpSecWarnings (controller/rly_test.go) wants
// the warn and the info the two OpSec warnings are derived from. One selector,
// so there is no second copy of "how a finding is found" to drift.
func rlyLintMessage(t *testing.T, n evasion.NetworkConfig, field string, sev evasion.LintSeverity) string {
	t.Helper()
	var hits []string
	for _, f := range n.Lint() {
		if f.Field == field && f.Severity == sev {
			hits = append(hits, f.Message)
		}
	}
	switch len(hits) {
	case 1:
		return hits[0]
	case 0:
		t.Fatalf("pkg/evasion no longer produces a %s finding for %s, so an assertion that a "+
			"surface serves pkg/evasion's own words would be comparing two empty strings and this "+
			"guard is blind", sev, field)
	default:
		t.Fatalf("pkg/evasion now produces %d %s findings for %s (%q), so \"the surface serves "+
			"pkg/evasion's own text\" no longer identifies ONE text — and the surfaces take the "+
			"first. Pick the one the guard means, here and in rlyStepWarning.", len(hits), sev, field, hits)
	}
	return ""
}

// TestPlanEndpointRendersTheRascalsOwnPosture. The payoff of the four answers
// is a posture an operator applies themselves, so it has to be CONCRETE (the
// flags, not "configured") and it has to be the rascal's own rendering —
// pkg/evasion's RascalFlags — rather than a string assembled here that only
// looks like it.
func TestPlanEndpointRendersTheRascalsOwnPosture(t *testing.T) {
	rec := rlyPlanPost(t, `{"peer":"`+testPeer+`","signal":"site","lifetime":"burst","preset":"gjallarhorn-burst"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("a valid plan answered %d:\n%s", rec.Code, rec.Body.String())
	}
	var got struct {
		Flags     []string `json:"flags"`
		Recipe    string   `json:"recipe"`
		Overrides []string `json:"overrides"`
		Lint      []struct {
			Severity string `json:"severity"`
			Field    string `json:"field"`
			Message  string `json:"message"`
		} `json:"lint"`
		Honesty struct {
			Applied  string `json:"applied"`
			Dispatch string `json:"dispatch"`
		} `json:"honesty"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decoding the posture: %v\n%s", err, rec.Body.String())
	}

	// The flags are the rascal's, field for field: build the same config the
	// four answers describe and ask pkg/evasion to render it.
	prof, err := evasion.Get("gjallarhorn-burst")
	if err != nil {
		t.Fatal(err)
	}
	n := prof.Network
	n.RlySignal, n.RlyLifetime = "site", "burst"
	want := n.RascalFlags()
	if strings.Join(got.Flags, " ") != strings.Join(want, " ") {
		t.Errorf("the posture's flags are not pkg/evasion's rendering of the answers:\n  got  %v\n  want %v",
			got.Flags, want)
	}
	if !strings.Contains(got.Recipe, "gjallarhorn-burst") || !strings.Contains(got.Recipe, "kitgen") {
		t.Errorf("the kit recipe is not a command an operator can run: %q", got.Recipe)
	}
	// The lint the combination earns travels WITH the posture: this transport's
	// exposure is an info-level finding on every relay profile, and a posture
	// shown without it would be the honesty gap the lint exists to close.
	if len(got.Lint) == 0 {
		t.Error("the posture carries no lint, so the exposure pkg/evasion attaches to every relay " +
			"profile never reaches the operator")
	}
	var sawTransport bool
	for _, f := range got.Lint {
		if f.Field == "transport" {
			sawTransport = true
		}
	}
	if !sawTransport {
		t.Error("the posture's lint has no transport finding; that is the one that says this is a " +
			"published, signatured technique")
	}
	if got.Honesty.Applied == "" || got.Honesty.Dispatch == "" {
		t.Error("the posture is returned without the disclosure, so a page could render the flags " +
			"and nothing about what was and was not done")
	}

	// NO CREDENTIAL REACHES THE RESPONSE. The transport needs the mesh PSK, and
	// the posture names the flag; what it must never do is carry a value.
	// RascalFlags appends a flag and its value as separate slice elements
	// (pkg/evasion/network.go's RascalFlags), so an exact element match is the
	// right shape for this check.
	for _, flag := range got.Flags {
		if flag == "-psk" {
			t.Error("the posture renders a -psk flag; the PSK is supplied at launch and has no " +
				"business in a rendered posture")
		}
	}
	// WHAT USED TO BE HERE. A `strings.Contains(body, "hunter2")` branch, under
	// a comment claiming the response was checked for echoing a secret-shaped
	// input — against a request whose peer was testPeer. Nothing on that path
	// ever carried the string, so the branch was unreachable and the comment
	// was the only thing asserting anything. The real property, with an input
	// that really carries the value, is
	// TestThePlanEndpointEchoesThePeerAndPutsItNowhereElse below.

	// A disagreement between an answered step and the preset must be REPORTED
	// rather than resolved silently: the hub preset is persistent, and an
	// operator who answered burst has made two statements that differ.
	rec = rlyPlanPost(t, `{"signal":"mesh","lifetime":"burst","preset":"gjallarhorn-hub"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("the hub preset answered %d:\n%s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Overrides) == 0 {
		t.Error("a step answer that overrides the preset's own value is not reported, so which of " +
			"the two applies is left for the operator to guess")
	}
}

// rlySecretShapedPeer is a credential-shaped value typed into the one free-text
// control this page has. It is not a peer id, and the endpoint neither knows
// nor cares — which is the point: whatever an operator puts in that box has to
// be handled as if it could be a secret, because a hurried one will eventually
// paste the wrong line into it.
const rlySecretShapedPeer = "hunter2-correct-horse-battery-staple"

// TestThePlanEndpointEchoesThePeerAndPutsItNowhereElse replaces an assertion
// that could not fail.
//
// WHAT WAS THERE BEFORE, AND WHY IT WAS WORSE THAN NOTHING. The posture test
// posted `{"peer":testPeer,…}` and then asked whether the response body
// contained "hunter2". No input on that path ever carried that string, so the
// branch was unreachable while its comment — "the response echoed a
// secret-shaped input" — read as a verified property. It sat one line below a
// -psk check that IS real, which made the pair look like two checks of equal
// strength.
//
// WHAT THE HONEST PROPERTY IS. The peer IS echoed, deliberately
// (rlyPlanResponse.Peer in rlyplan.go): the pane has to say which peer the
// posture was rendered for, or an operator with two tabs open cannot tell which
// answer they are reading. So "nothing secret-shaped comes back" is the wrong
// claim. The right one — and the one this plan's constraint actually states —
// is that the value reaches the operator's own screen and NOTHING ELSE:
//
//   - it is in the response's `peer` field, asserted, so dropping it becomes a
//     visible change rather than a quiet one;
//   - it is in NO other field: not the launch flags, not the flag line, not the
//     kit recipe, not an override, not a lint message. Those are what an
//     operator pastes into a shell and what kitgen bakes into an artefact, so a
//     peer id arriving there is a peer id arriving in a build;
//   - it reaches no audit entry and no log line.
//
// THE TWO HALVES THAT KEEP THIS FROM BECOMING DECORATION. "The sentinel is not
// in the audit file" passes just as well when no audit logger is wired at all,
// and "not in the captured log" passes just as well when the capture missed the
// writer. So both sinks are PROVEN LIVE first, with a probe written through
// each and read back; if a probe does not arrive the test fails there rather
// than reporting a clean path it never observed.
//
// SCOPE, STATED. The behavioural half covers the two sinks this surface is
// adjacent to (pkg/audit, which the sibling `rly step 1 <peerID>` path does
// write to, and the process logger). "No file was written" is covered by a
// source-text check over rlyplan.go only: a write performed for this handler by
// a function in another file would evade it.
func TestThePlanEndpointEchoesThePeerAndPutsItNowhereElse(t *testing.T) {
	// A real audit logger at a temp path. This is the persisted artefact a peer
	// id would reach first if this endpoint ever grew a log line, because the
	// terminal half of the same feature already writes one.
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	al, err := audit.New(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	savedAudit := auditLog
	auditLog = al
	t.Cleanup(func() { auditLog = savedAudit; al.Close() })

	// And the process logger, into a buffer.
	var logged bytes.Buffer
	savedOut, savedFlags, savedPrefix := log.Writer(), log.Flags(), log.Prefix()
	log.SetOutput(&logged)
	t.Cleanup(func() {
		log.SetOutput(savedOut)
		log.SetFlags(savedFlags)
		log.SetPrefix(savedPrefix)
	})

	// THE PROBES. Both sinks have to be demonstrably live, or the absences
	// below are statements about a dead file and an unread buffer.
	const probe = "rly-plan-sink-probe"
	auditLog.Log(audit.EventCommandSent, probe, probe, probe)
	log.Printf("%s", probe)
	if b, rerr := os.ReadFile(auditPath); rerr != nil || !strings.Contains(string(b), probe) {
		t.Fatalf("the audit probe did not reach %s (%v), so this test cannot tell a clean path from "+
			"an unwired logger", auditPath, rerr)
	}
	if !strings.Contains(logged.String(), probe) {
		t.Fatal("the log probe did not reach the captured writer, so the log-line check below is blind")
	}

	rec := rlyPlanPost(t, `{"peer":"`+rlySecretShapedPeer+`","signal":"site","lifetime":"burst",`+
		`"preset":"gjallarhorn-burst"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("a plan carrying a secret-shaped peer answered %d:\n%s", rec.Code, rec.Body.String())
	}
	var got struct {
		Peer      string   `json:"peer"`
		Flags     []string `json:"flags"`
		FlagLine  string   `json:"flag_line"`
		Recipe    string   `json:"recipe"`
		Overrides []string `json:"overrides"`
		Lint      []struct {
			Message string `json:"message"`
		} `json:"lint"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decoding the posture: %v\n%s", err, rec.Body.String())
	}

	// ECHOED, ON PURPOSE — to the operator's own screen.
	if got.Peer != rlySecretShapedPeer {
		t.Errorf("the response does not echo the peer that was answered (%q, want %q); the posture "+
			"pane can no longer say which peer it was rendered for", got.Peer, rlySecretShapedPeer)
	}

	// AND NOWHERE A SHELL OR A BUILD CAN REACH.
	var lint strings.Builder
	for _, f := range got.Lint {
		lint.WriteString(f.Message)
		lint.WriteString("\n")
	}
	for _, f := range []struct{ what, text string }{
		{"the launch flags", strings.Join(got.Flags, " ")},
		{"the flag line", got.FlagLine},
		{"the kit recipe", got.Recipe},
		{"the override list", strings.Join(got.Overrides, " ")},
		{"a lint message", lint.String()},
	} {
		if strings.Contains(f.text, rlySecretShapedPeer) {
			t.Errorf("%s carries what was typed into the peer box (%q): that is a line an operator "+
				"pastes into a shell or kitgen bakes into an artefact, and the peer belongs only in "+
				"the `peer` field:\n%s", f.what, rlySecretShapedPeer, f.text)
		}
	}

	// NOT IN THE PERSISTED AUDIT TRAIL.
	trail, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(trail), rlySecretShapedPeer) {
		t.Errorf("what was typed into the peer box reached the audit file at %s, which is a durable "+
			"artefact on disk:\n%s", auditPath, trail)
	}
	// NOT IN A LOG LINE.
	if strings.Contains(logged.String(), rlySecretShapedPeer) {
		t.Errorf("what was typed into the peer box reached a log line:\n%s", logged.String())
	}

	// AND NO FILE IS WRITTEN FROM THIS HANDLER'S OWN FILE. A source-text check,
	// narrower than the two above: it reads rlyplan.go and nothing else.
	src, err := os.ReadFile("rlyplan.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, write := range []string{"os.Create", "os.WriteFile", "os.OpenFile", "auditLog.Log"} {
		if strings.Contains(string(src), write) {
			t.Errorf("rlyplan.go calls %s: this endpoint persists nothing by design, and the four "+
				"answers include a free-text field an operator may have pasted a credential into",
				write)
		}
	}
}

// /evasion: no html/template, so there is no server-side rendering step in
// which a step could be dropped or an entity double-escaped.
func TestPageIsServedAndEmbeddable(t *testing.T) {
	for _, url := range []string{"/rly", "/rly?embedded=1"} {
		rec := httptest.NewRecorder()
		rlyMux().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, url, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s answered %d", url, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Errorf("GET %s served Content-Type %q", url, ct)
		}
		if !strings.EqualFold(rec.Body.String(), string(static.RlyHTML)) {
			t.Errorf("GET %s did not serve static.RlyHTML verbatim (%d bytes vs %d)",
				url, rec.Body.Len(), len(static.RlyHTML))
		}
	}
	// The embedded rendering is the PAGE's decision, from the query it was
	// opened with — the same mechanism /evasion uses. A server-side branch here
	// would be a second convention for one behaviour.
	if !strings.Contains(string(static.RlyHTML), "embedded=1") {
		t.Error("the page does not read ?embedded=1, so the console card cannot hide the standalone chrome")
	}
}

// rlyPackageSources returns every non-test Go file in this package, by name.
//
// IT WALKS THE DIRECTORY rather than naming files, which is the fix for a guard
// that used to iterate []string{"graph.go", "rlysteps.go", "rlyplan.go",
// "rly.go"}: a second mux.HandleFunc("/rly", …) added in main.go, or in a new
// rlypage.go, left that list's count at 1 and the test green — while two doc
// comments claimed, unqualified, that a second registration of any of the three
// routes would fail. The deviation from the brief's "route beside /evasion" was
// argued on this guard's strength, so the guard has to be as wide as the
// argument that leaned on it.
//
// It fails rather than returns a short map, because a read that silently found
// nothing would make every count below zero and every complaint a different
// sentence than the one a reader would act on.
func rlyPackageSources(t *testing.T) map[string]string {
	t.Helper()
	ents, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range ents {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, rerr := os.ReadFile(name)
		if rerr != nil {
			t.Fatalf("reading %s: %v", name, rerr)
		}
		out[name] = string(b)
	}
	// This package has ~88 non-test files. A floor well under that catches a
	// read that returned the wrong directory or nothing at all, which is the
	// way a whole-package scan goes quietly blind.
	if len(out) < 20 {
		t.Fatalf("the package walk found %d non-test .go files, which cannot be this package — the "+
			"registration scan below would be reading almost nothing", len(out))
	}
	return out
}

// rlyHandleFuncRE matches a route registration on any mux variable, so the
// scan does not depend on the receiver being called `mux`.
var rlyHandleFuncRE = regexp.MustCompile(`\.HandleFunc\(\s*"([^"]*)"`)

// rlyRegistrationsOf counts the registrations of one route path across the given
// sources and names the files they are in.
//
// IT TAKES THE SOURCES AS AN ARGUMENT so the guard can be run over a package
// that is WRONG — see TestTheWiringGuardSeesASecondRegistrationInANewFile. A
// guard that can only read the tree it protects has never been shown to
// discriminate.
//
// SCOPE, STATED: this is a SOURCE-TEXT scan of this package's non-test files. A
// route registered by string concatenation, through a path held in a variable,
// from another package, or with a mux wrapper that is not named HandleFunc
// would evade it. It catches the shape every registration in this package
// actually uses, which is the shape a second one would be written in.
func rlyRegistrationsOf(sources map[string]string, path string) (int, []string) {
	var total int
	var where []string
	for _, name := range slices.Sorted(maps.Keys(sources)) {
		var inFile int
		for _, m := range rlyHandleFuncRE.FindAllStringSubmatch(sources[name], -1) {
			if m[1] == path {
				inFile++
			}
		}
		if inFile > 0 {
			total += inFile
			where = append(where, fmt.Sprintf("%s×%d", name, inFile))
		}
	}
	return total, where
}

// rlyCallSiteRE matches a CALL to registerRlyHandlers and not its declaration,
// so the one-call-site count is not inflated by `func registerRlyHandlers(`.
var rlyCallSiteRE = regexp.MustCompile(`(^|[^\w.])registerRlyHandlers\(`)

// TestTheRlySurfaceHasOneWiringPath. The step feed, the plan endpoint and the
// page are registered by ONE function, called from ONE place, and each of the
// three routes appears exactly ONCE in this package's source. Two registration
// paths for one surface is how a route ends up served in production and absent
// from every test, or registered twice on a mux that panics on the second.
//
// It reads EVERY non-test .go file in the package (rlyPackageSources), which is
// what makes the sentence above true of a new file as well as of the four the
// surface lives in today. Its scope and its blind spots are stated on
// rlyRegistrationsOf, and its falsification — a second registration added in a
// file this test was never told about — is
// TestTheWiringGuardSeesASecondRegistrationInANewFile.
func TestTheRlySurfaceHasOneWiringPath(t *testing.T) {
	sources := rlyPackageSources(t)

	// One call site, anywhere in the package — not just in graph.go, which is
	// where it happens to be today.
	var calls int
	var callers []string
	for _, name := range slices.Sorted(maps.Keys(sources)) {
		src := sources[name]
		n := len(rlyCallSiteRE.FindAllString(src, -1))
		if strings.Contains(src, "func registerRlyHandlers(") {
			n-- // the declaration, which rlyCallSiteRE's own pattern also matches
		}
		if n > 0 {
			calls += n
			callers = append(callers, fmt.Sprintf("%s×%d", name, n))
		}
	}
	if calls != 1 {
		t.Errorf("registerRlyHandlers is called %d times (%s), want exactly 1: a second call site is "+
			"a second wiring path for one surface", calls, strings.Join(callers, ", "))
	}

	// And nothing registers an /rly route behind its back.
	for _, path := range []string{"/rly", "/api/rly/steps", "/api/rly/plan"} {
		n, where := rlyRegistrationsOf(sources, path)
		if n != 1 {
			t.Errorf("%q is registered %d times (%s), want exactly 1 — a second registration of a "+
				"route this surface owns is either a mux panic or a route whose behaviour depends on "+
				"which file was read first", path, n, strings.Join(where, ", "))
		}
	}
}

// TestTheWiringGuardSeesASecondRegistrationInANewFile is the falsification of
// the test above, and it is the reason that test walks the directory instead of
// naming files.
//
// The old guard iterated a hard-coded list of the four files the surface lives
// in. This test adds the second registration to a file NAME THAT WAS NOT ON
// THAT LIST — rlypage.go, the file the brief's own wording would have created —
// and requires a complaint, then asserts that the old, listed-files form would
// have stayed silent. The second half is what stops the widening from becoming
// decoration: if a narrower scan would already have caught this, the widening
// bought nothing and the test says so.
func TestTheWiringGuardSeesASecondRegistrationInANewFile(t *testing.T) {
	sources := rlyPackageSources(t)
	for _, path := range []string{"/rly", "/api/rly/steps", "/api/rly/plan"} {
		if n, where := rlyRegistrationsOf(sources, path); n != 1 {
			t.Fatalf("the real package already registers %q %d times (%s); the test above reports it "+
				"and this falsification would prove nothing", path, n, strings.Join(where, ", "))
		}
	}

	const secondReg = "func rlyPageRouteAgain(mux *http.ServeMux) {\n" +
		"\tmux.HandleFunc(\"/rly\", func(w http.ResponseWriter, r *http.Request) {})\n}\n"
	mutated := map[string]string{}
	for k, v := range sources {
		mutated[k] = v
	}
	mutated["rlypage.go"] = "package main\n\nimport \"net/http\"\n\n" + secondReg

	if n, where := rlyRegistrationsOf(mutated, "/rly"); n == 1 {
		t.Error("the wiring guard counts one registration of /rly on a package that has two, the " +
			"second in a file the guard was never told about — which is the arrangement it exists " +
			"to refuse")
	} else {
		t.Logf("falsified as expected: /rly registered %d times (%s)", n, strings.Join(where, ", "))
	}

	// THE META-ASSERTION. The old guard's file list, run over the same mutated
	// package: it has to stay green, or widening the scan was not the fix.
	oldList := map[string]string{}
	for _, name := range []string{"graph.go", "rlysteps.go", "rlyplan.go", "rly.go"} {
		if src, ok := mutated[name]; ok {
			oldList[name] = src
		}
	}
	if n, _ := rlyRegistrationsOf(oldList, "/rly"); n != 1 {
		t.Errorf("the OLD listed-files guard already caught a second registration in rlypage.go "+
			"(count %d), so walking the package bought nothing and this test is measuring the wrong "+
			"thing", n)
	}
}
