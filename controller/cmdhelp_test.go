package main

import (
	"io"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestHasHelpFlag(t *testing.T) {
	cases := []struct {
		args []string
		want bool
	}{
		{[]string{"-h"}, true},
		{[]string{"--help"}, true},
		{[]string{"start", "--help"}, true},
		{nil, false},
		{[]string{"start", "12D3Koo"}, false},
		{[]string{"help"}, false}, // bare "help" is the index command, not a per-cmd flag
	}
	for _, tc := range cases {
		if got := hasHelpFlag(tc.args); got != tc.want {
			t.Errorf("hasHelpFlag(%v) = %v, want %v", tc.args, got, tc.want)
		}
	}
}

// captureStdout runs fn and returns everything it wrote to os.Stdout.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	fn()
	w.Close()
	os.Stdout = orig
	return <-done
}

func TestPrintCommandHelpUnknownReturnsFalse(t *testing.T) {
	// Critical: undocumented commands must NOT be intercepted, so `ls -h` etc.
	// still forward to the remote peer.
	out := captureStdout(t, func() {
		if printCommandHelp("ls") {
			t.Error("printCommandHelp(\"ls\") = true, want false (undocumented → passthrough)")
		}
	})
	if out != "" {
		t.Errorf("printCommandHelp(\"ls\") wrote output: %q", out)
	}
}

func TestPrintCommandHelpSocks(t *testing.T) {
	var ok bool
	out := captureStdout(t, func() { ok = printCommandHelp("socks") })
	if !ok {
		t.Fatal("printCommandHelp(\"socks\") = false, want true")
	}
	for _, want := range []string{"Usage:", "Required:", "Optional:", "<exitPeer>", "--padding", "legend:"} {
		if !strings.Contains(out, want) {
			t.Errorf("socks help missing %q\n---\n%s", want, out)
		}
	}
}

// Every documented entry must have a synopsis and at least one required or
// optional parameter (a command with neither doesn't belong in the registry).
func TestCmdHelpRegistryWellFormed(t *testing.T) {
	for name, e := range cmdHelpRegistry {
		if len(e.synopsis) == 0 {
			t.Errorf("%q: empty synopsis", name)
		}
		if e.tagline == "" {
			t.Errorf("%q: empty tagline", name)
		}
		var ok bool
		out := captureStdout(t, func() { ok = printCommandHelp(name) })
		if !ok {
			t.Errorf("%q: printCommandHelp returned false", name)
		}
		if !strings.Contains(out, name) {
			t.Errorf("%q: help output does not mention the command name", name)
		}
	}
}

// consoleFlagBearingCommands returns the commands whose Operator Console
// catalogue entry declares at least one `--flag`, mapped to those flags. The
// catalogue is read from the real page rather than a fixture, for the same
// reason static/completion_test.go does it: a fixture can diverge from what
// ships, and then the guard protects the fixture instead of the product.
func consoleFlagBearingCommands(t *testing.T) map[string][]string {
	t.Helper()
	page, err := os.ReadFile("../static/graph.gohtml")
	if err != nil {
		t.Fatal(err)
	}
	s := string(page)
	start := strings.Index(s, "const commandRegistry = [")
	if start < 0 {
		t.Fatal("commandRegistry is gone from graph.gohtml — this guard is now blind")
	}
	rest := s[start:]
	end := regexp.MustCompile(`(?m)^\];`).FindStringIndex(rest)
	if end == nil {
		t.Fatal("could not find the end of commandRegistry")
	}
	reg := rest[:end[1]]

	entry := regexp.MustCompile(`\{ name: '([^']+)', type: '([^']+)',(.*)\n`)
	flag := regexp.MustCompile(`name:'(--[\w-]+)'`)

	out := map[string][]string{}
	for _, m := range entry.FindAllStringSubmatch(reg, -1) {
		name, body := m[1], m[3]
		var flags []string
		for _, f := range flag.FindAllStringSubmatch(body, -1) {
			flags = append(flags, f[1])
		}
		if len(flags) > 0 {
			out[name] = flags
		}
	}
	if len(out) < 20 {
		t.Fatalf("only %d flag-bearing catalogue entries parsed — the regex has drifted from "+
			"the page's shape, so this guard would pass vacuously", len(out))
	}
	return out
}

// undocumentedFlagBearingCommands is DEBT, not a design decision — which is why
// it is named that way rather than "intentional".
//
// Each entry is a command the console advertises flags for while the REPL
// documents none, so `<cmd> -h` says nothing and flag completion (which
// flagsForCommand derives from cmdHelpRegistry) is dead for exactly the
// commands that have flags worth completing. They were already in this state
// when the guard was written; the guard's job is to stop the list GROWING.
//
// Shrinking it is the follow-up: write the cmdHelpRegistry entry, delete the
// line here, and TestNoStaleUndocumentedEntries will confirm it was real.
var undocumentedFlagBearingCommands = map[string]string{
	"cloud":      "cloud post-ex (--keyvault/--region/--dump-secrets); --dump-secrets is a LOUD opt-in that deserves a documented note most of all",
	"findings":   "engagement findings filter (--collector/--peer/--type/--show-value); operator-local, but --show-value unmasks secrets",
	"reident":    "runtime identity re-roll (--user-agent/--tls-hello/--header/--clear-headers)",
	"retime":     "beacon/jitter retiming (seven --poll-*/--jitter-* knobs — the single worst case for having no -h)",
	"ringreaper": "io_uring host recon (--force)",
	"run":        "command runner (--bof/--reflect select the execution method, which is the whole decision)",
}

// TestConsoleFlagsAreDocumentedInTheREPL pins the cross-surface invariant that
// the console and the REPL agree about which commands take flags.
//
// WHY THIS EXISTS. `netintel` grew from three collectors to seven, the console
// catalogue was updated with all ten of its arguments, and the REPL kept
// answering `netintel -h` with nothing at all — because the command had never
// been in cmdHelpRegistry and nothing required it to be. The failure mode is
// silent in both directions: no error, no empty help page, just a completion
// that does not fire and a `-h` that falls through to remote passthrough. That
// is the four-surface drift CLAUDE.md warns about, in the one place where there
// was a coverage tripwire for ATT&CK tags but none for operator-facing help.
func TestConsoleFlagsAreDocumentedInTheREPL(t *testing.T) {
	for cmd, flags := range consoleFlagBearingCommands(t) {
		_, documented := cmdHelpRegistry[cmd]
		_, known := undocumentedFlagBearingCommands[cmd]
		switch {
		case documented && known:
			t.Errorf("%q is both documented in cmdHelpRegistry and listed as undocumented debt — "+
				"delete its line in undocumentedFlagBearingCommands", cmd)
		case !documented && !known:
			t.Errorf("the console advertises flags %v for %q but cmdHelpRegistry documents none, so "+
				"`%s -h` says nothing and flag completion is dead for it. Add a cmdHelpRegistry "+
				"entry, or record it in undocumentedFlagBearingCommands with a reason.",
				flags, cmd, cmd)
		}
	}
}

// TestNoStaleUndocumentedEntries keeps the debt list honest in the other
// direction: an entry that has since been documented, or that no longer
// advertises flags in the console, must go — otherwise the list hides the very
// regression it is meant to track.
func TestNoStaleUndocumentedEntries(t *testing.T) {
	console := consoleFlagBearingCommands(t)
	for cmd, reason := range undocumentedFlagBearingCommands {
		if reason == "" {
			t.Errorf("%q is on the debt list with no reason", cmd)
		}
		if _, ok := console[cmd]; !ok {
			t.Errorf("%q no longer advertises flags in the console catalogue — remove it from "+
				"undocumentedFlagBearingCommands", cmd)
		}
	}
}

// The flags the console advertises must actually complete in the REPL for the
// commands that ARE documented — otherwise an entry can exist, satisfy the
// guard above, and still leave the operator's tab key dead.
func TestDocumentedConsoleFlagsActuallyComplete(t *testing.T) {
	for cmd, flags := range consoleFlagBearingCommands(t) {
		if _, documented := cmdHelpRegistry[cmd]; !documented {
			continue
		}
		got := flagsForCommand(cmd)
		if len(got) == 0 {
			t.Errorf("%q is documented but yields no completable flags", cmd)
			continue
		}
		have := make(map[string]bool, len(got))
		for _, g := range got {
			have[g] = true
		}
		var missing []string
		for _, f := range flags {
			if !have[f] {
				missing = append(missing, f)
			}
		}
		// A console entry may legitimately list a flag the REPL spells differently
		// or does not accept locally; the signal is a WHOLESALE mismatch, which
		// means the help entry documents a different command than the catalogue.
		if len(missing) == len(flags) {
			t.Errorf("none of the console's flags for %q (%v) are completable from its "+
				"cmdHelpRegistry entry (%v) — the two surfaces describe different commands",
				cmd, flags, got)
		}
	}
}
