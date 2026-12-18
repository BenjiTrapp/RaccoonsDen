package main

import (
	"os"
	"strings"
	"testing"
)

// `socks` and `forward` open a listener for the OPERATOR's own tooling, so they
// must run on the operator's rascal whatever peer tab is open.
//
// WHY THESE TESTS EXIST. Every rascal registers both commands. Sending one to a
// peer therefore succeeds and reports a listener — on the far side, bound to
// that peer's 127.0.0.1, where nothing of the operator's can reach it. The web
// console's /api/exec dispatch did exactly that whenever a peer tab was open,
// because it had no notion of a local command, and said
// "forward: 127.0.0.1:33389 → 10.0.0.5:3389" while mstsc found nothing
// listening. A confident success message over a dead port is the failure shape
// that matters most here.
func TestOperatorLocalCommandsAreRecognised(t *testing.T) {
	for _, cmd := range []string{
		"socks start 12D3KooWAAAA",
		"forward start 10.0.0.5:3389",
		"forward status",
		"socks stop",
	} {
		if !isLocalOnlyCommand(cmd) {
			t.Errorf("%q is not treated as operator-local, so the console would send "+
				"it to the selected peer and the listener would open where the "+
				"operator cannot reach it", cmd)
		}
	}
	// Everything else must keep going to the peer. A false positive here would
	// run a peer's command on the operator's own machine.
	for _, cmd := range []string{
		"run whoami",
		"relay socks",     // a different command that merely mentions socks
		"socksomething",   // prefix, not the command
		"forwarder start", // ditto
		"ps",
		"",
	} {
		if isLocalOnlyCommand(cmd) {
			t.Errorf("%q is treated as operator-local; it would run on the operator's "+
				"own machine instead of the selected peer", cmd)
		}
	}
}

// The selected peer means "the EXIT" for these commands, and the exit sits at a
// different argument position in each: `socks start <exit>` but
// `forward start <host:port> <exit>`. Putting it in the wrong slot would hand a
// peer ID to the target parser, or a host:port to the peer decoder.
func TestSelectedPeerBecomesTheExitAtTheRightPosition(t *testing.T) {
	const sel = "12D3KooWRvdXkwJ2E5FxSQQrY1JyBNstCqQytMueRoXCYnda1ksy"

	cases := []struct {
		in   string
		want string
	}{
		// socks: exit is argument 2.
		{"socks start", "socks start " + sel},
		{"socks start --padding", "socks start " + sel + " --padding"},
		// forward: exit is argument 3, AFTER the target.
		{"forward start 10.0.0.5:3389", "forward start 10.0.0.5:3389 " + sel},
		{"forward start 10.0.0.5:3389 --port 33389",
			"forward start 10.0.0.5:3389 " + sel + " --port 33389"},
		// An explicit exit peer is left alone.
		{"socks start 12D3KooWOTHER", "socks start 12D3KooWOTHER"},
		{"forward start 10.0.0.5:3389 12D3KooWOTHER --padding",
			"forward start 10.0.0.5:3389 12D3KooWOTHER --padding"},
		// stop/status take no exit peer; appending one would be a parse error.
		{"forward stop", "forward stop"},
		{"forward status", "forward status"},
		{"socks status", "socks status"},
	}
	for _, c := range cases {
		got, err := localOperatorCommand(c.in, sel)
		if err != nil {
			t.Errorf("localOperatorCommand(%q): %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("localOperatorCommand(%q)\n  got  %q\n  want %q", c.in, got, c.want)
		}
	}
}

// A `start` with no exit peer and nothing selected must be refused, not guessed.
// A forward spliced to an arbitrary peer would either fail to reach the target
// or reach it from somewhere the operator did not choose.
func TestStartWithoutAnyExitPeerIsRefused(t *testing.T) {
	for _, cmd := range []string{"socks start", "forward start 10.0.0.5:3389"} {
		if got, err := localOperatorCommand(cmd, ""); err == nil {
			t.Errorf("localOperatorCommand(%q, \"\") = %q with no error; an exit peer "+
				"chosen by coin flip is worse than a refusal", cmd, got)
		} else if !strings.Contains(err.Error(), "exit peer") {
			t.Errorf("refusal for %q says %q, want the missing exit peer named", cmd, err)
		}
	}

	// But a missing TARGET is the command's own business to report: it has a
	// better message than anything inventable here, and swallowing it would turn
	// a clear error into a confusing one.
	if got, err := localOperatorCommand("forward start", "12D3KooWAAAA"); err != nil {
		t.Errorf("`forward start` with nothing else was rejected here (%v); the "+
			"command itself explains what a target looks like", err)
	} else if got != "forward start" {
		t.Errorf("`forward start` was rewritten to %q; a peer ID would land in the "+
			"host:port slot and be reported as a bad target", got)
	}
}

// The console's dispatch must actually use this decision, and it must do so
// BEFORE the global-command switch: that switch ends in a default that answers
// "global command not recognized or peer ID required" — for a command that needs
// no peer at all.
func TestWebDispatchHandlesLocalCommandsBeforeTheGlobalSwitch(t *testing.T) {
	src, err := os.ReadFile("graph.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)

	iLocal := strings.Index(s, "isLocalOnlyCommand(req.Command)")
	if iLocal < 0 {
		t.Fatal("/api/exec does not consult isLocalOnlyCommand, so `forward` and " +
			"`socks` are dispatched to the selected peer and open their listener there")
	}
	iGlobal := strings.Index(s, "// Global commands (no peer needed)")
	if iGlobal < 0 {
		t.Fatal("the global-command block is gone; this test's premise no longer holds")
	}
	if iLocal > iGlobal {
		t.Error("the local-command intercept comes AFTER the global switch, whose " +
			"default answers \"global command not recognized or peer ID required\" — " +
			"so `forward start …` with no peer selected fails there and never reaches " +
			"the intercept")
	}
	if !strings.Contains(s, "localOperatorCommand(req.Command, req.ID)") {
		t.Error("the intercept does not use req.ID as the exit peer, so the selected " +
			"peer means nothing in the console")
	}
}

// Both operator surfaces must use the SAME insertion rule. The terminal REPL and
// the web console dispatch separately, and this project has already been bitten
// by a command that behaved differently depending on which one the operator
// used. `forward` arrived with its own inline copy of the rule; `socks` had had
// one all along.
func TestBothSurfacesShareTheExitPeerRule(t *testing.T) {
	repl, err := os.ReadFile("repl.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(repl)

	if n := strings.Count(s, "localOperatorCommand("); n < 2 {
		t.Errorf("repl.go calls localOperatorCommand %d time(s); both `forward` and "+
			"`socks` must use it, or the terminal and the console will disagree about "+
			"what a selected peer means", n)
	}
	// The old inline rule must be gone, not merely unused: left in place it is the
	// copy someone edits next.
	for _, leftover := range []string{
		`socksArgs = append([]string{"start", peer}`,
		`fwdArgs = append([]string{"start", args[1], sel}`,
	} {
		if strings.Contains(s, leftover) {
			t.Errorf("repl.go still contains its own insertion (%s); two copies of this "+
				"rule is exactly how the surfaces drifted before", leftover)
		}
	}
}

// Two viewers, two routes, and neither may claim the other's name.
//
// WHY THIS IS PINNED. The screenshot viewer (pkg/rdpview, which speaks no RDP)
// was registered as "/ws/rdp" and kept that name after its card was renamed to
// "Screen". Adding the real RDP client made the collision audible —
// ServeMux.HandleFunc PANICS on a duplicate pattern, so the controller crashed
// on start. That was luck: a mux that merely overwrote would have served the
// screenshot streamer on the honest-looking route for ever.
func TestTheTwoDesktopViewersHaveDistinctRoutes(t *testing.T) {
	src, err := os.ReadFile("graph.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)

	if n := strings.Count(s, `mux.HandleFunc("/ws/rdp"`); n != 1 {
		t.Errorf(`/ws/rdp is registered %d times; the mux panics on a duplicate and the `+
			`controller will not start`, n)
	}
	if !strings.Contains(s, `mux.HandleFunc("/ws/rdp", rdpViewer.ServeWS)`) {
		t.Error("/ws/rdp is not served by the real RDP client; the route name would be a lie")
	}
	if !strings.Contains(s, `mux.HandleFunc("/ws/screen", rdpview.Handler(`) {
		t.Error("the screenshot viewer is not on /ws/screen, so it is either gone or " +
			"claiming a name it does not earn")
	}

	// The console must agree, or the Screen card connects to the RDP client and
	// gets a protocol it cannot read.
	page, err := os.ReadFile("../static/graph.gohtml")
	if err != nil {
		t.Fatal(err)
	}
	ps := string(page)
	if strings.Contains(ps, "'/ws/rdp?peer='") {
		t.Error("the console's Screen card still connects to /ws/rdp with a peer parameter; " +
			"that route is now the real RDP client, which takes addr/user, not peer")
	}
	if !strings.Contains(ps, "'/ws/screen?peer='") {
		t.Error("the console's Screen card does not use /ws/screen")
	}
}

// A working route nobody can find is not a feature.
//
// WHY THIS EXISTS. The real RDP client shipped with /rdpview and /ws/rdp
// serving correctly and NO way to reach them from the console: no card, no
// Tools entry, no mention outside a code comment. An operator had to know the
// URL. That is the four-surface drift CLAUDE.md warns about, and it was my own
// omission rather than someone else's.
func TestRDPViewerIsReachableFromTheConsole(t *testing.T) {
	page, err := os.ReadFile("../static/graph.gohtml")
	if err != nil {
		t.Fatal(err)
	}
	s := string(page)

	for _, want := range []struct{ what, needle string }{
		{"a Tools menu entry", `openEmbed('rdp')`},
		{"the embed definition", `rdp:     { card:'rdp-card'`},
		{"the card markup", `id="rdp-card"`},
		// A PREFIX, NOT THE WHOLE ATTRIBUTE. This read
		// `data-src="/rdpview"` with the closing quote, and went red the moment
		// the console started passing the embed flag — `data-src="/rdpview?embedded=1"`,
		// added 2026-11-26 so the framed page hides the title the card head
		// already shows. What this line is for is that SOMETHING leads to the
		// route; the query string is not its business, and
		// static/embedcard_test.go's TestEveryEmbedDefHasACardAndADockRow is
		// what requires the flag itself, for all six frames.
		{"the iframe pointing at the route", `data-src="/rdpview`},
		{"drag/resize wiring", `wireEmbedCard('rdp')`},
		{"an Esc path out of the card", `closeEmbed('rdp')`},
	} {
		if !strings.Contains(s, want.needle) {
			t.Errorf("the console is missing %s (%q); the route works and nothing leads to it",
				want.what, want.needle)
		}
	}

	// The two viewers must stay distinguishable in the UI as well as in the
	// routes: one speaks RDP, the other streams screenshots.
	if !strings.Contains(s, "RDP Viewer") {
		t.Error("nothing in the console is labelled \"RDP Viewer\"")
	}
	if strings.Contains(s, "'RDP · '") {
		t.Error("the per-peer screenshot viewer is titled \"RDP\" again; it speaks no RDP " +
			"and was renamed to \"Screen\" for exactly that reason")
	}
}

// The viewer page must answer with a CONNECT FORM when it has no target.
// Embedded in a card, a parameterless page would open onto a black canvas with
// no way to say where to connect — the dead end this whole package replaces.
func TestViewerPageAsksForATargetWhenItHasNone(t *testing.T) {
	src, err := os.ReadFile("../pkg/rdpclient/page.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	if !strings.Contains(s, `q.Get("addr") == "" || q.Get("user") == ""`) {
		t.Error("Page() does not branch on a missing target, so the embedded card would " +
			"render a blank canvas")
	}
	if !strings.Contains(s, "connectHTML") {
		t.Error("there is no connect form to serve")
	}
	// The form has to state the constraint an operator cannot guess.
	if !strings.Contains(s, "from THIS console") {
		t.Error("the form does not say that the connection is made from the console, so a " +
			"target only a peer can reach looks like a broken viewer")
	}
	if !strings.Contains(s, "forward start") {
		t.Error("the form does not show the forward composition, which is the answer for a " +
			"target behind a peer")
	}
}
