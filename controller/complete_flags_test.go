package main

import (
	"regexp"
	"strings"
	"testing"
	"unicode"

	"internal/sync-mesh/static"
)

func TestFlagTokens(t *testing.T) {
	cases := map[string][]string{
		"--https":                  {"--https"},
		"--shell cmd|powershell":   {"--shell"},
		"--raw, --no-seal":         {"--raw", "--no-seal"},
		"--port N":                 {"--port"},
		"-path":                    {"-path"},
		"--provider aws|gcp|azure": {"--provider"},
		"--regions r1,r2":          {"--regions"}, // the comma belongs to the VALUE
		"--via <peer[,peer]>":      {"--via"},     //  ...as it does here
		"--timeout=SEC":            {"--timeout"}, // = separated
		"<host>":                   nil,           // a positional is not a flag
		"<pass|nthash|-|-env>":     nil,           // contains '-' but is not a flag
		"":                         nil,
		"--":                       nil,
		"-":                        nil,
	}
	for in, want := range cases {
		got := flagTokens(in)
		if len(got) != len(want) {
			t.Errorf("flagTokens(%q) = %v, want %v", in, got, want)
			continue
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("flagTokens(%q) = %v, want %v", in, got, want)
				break
			}
		}
	}
}

// The point of deriving from cmdhelp.go is breadth: before this exactly ONE command had
// flag completion. If this number collapses, the derivation broke.
func TestFlagCompletionCoversTheDocumentedCommands(t *testing.T) {
	withFlags := 0
	for cmd := range cmdHelpRegistry {
		if len(flagsForCommand(cmd)) > 0 {
			withFlags++
		}
	}
	if withFlags < 25 {
		t.Errorf("only %d of %d documented commands yield flags — the derivation is not working",
			withFlags, len(cmdHelpRegistry))
	}
	// Spot-checks against what cmdhelp.go documents for winrm.
	got := flagsForCommand("winrm")
	for _, want := range []string{"--shell", "--https", "--port", "--kerberos", "--keytab", "--via"} {
		found := false
		for _, g := range got {
			if g == want {
				found = true
			}
		}
		if !found {
			t.Errorf("winrm flags %v are missing %s", got, want)
		}
	}
	// A flag must never carry its value hint along.
	for _, f := range got {
		if strings.ContainsAny(f, " \t|<>") {
			t.Errorf("winrm flag %q still carries its value hint", f)
		}
	}
	// socks must offer exactly what pkg/command/socks.go accepts. The hardcoded list that
	// used to live in complete() also offered "--on", which that file does not accept at
	// all — Tab was suggesting a flag that does not exist. Deriving from the help is what
	// surfaced it, so this test pins both directions.
	socks := flagsForCommand("socks")
	wantSocks := []string{"--backup", "--chain", "--padding", "--port", "--rotate", "--rotate-bytes"}
	if strings.Join(socks, " ") != strings.Join(wantSocks, " ") {
		t.Errorf("socks flags = %v, want exactly %v (what pkg/command/socks.go parses)", socks, wantSocks)
	}
	for _, g := range socks {
		if g == "--on" {
			t.Error("--on is offered again; pkg/command/socks.go does not accept it")
		}
	}
	// An undocumented command yields nothing rather than guessing.
	if f := flagsForCommand("no-such-command"); f != nil {
		t.Errorf("an undocumented command yielded %v", f)
	}
}

func TestCompleteFlagReplacesTheWholeLine(t *testing.T) {
	// liner's completer contract: return the full replacement line.
	got := completeFlag("winrm host user pass --ht", strings.Fields("winrm host user pass --ht"))
	if len(got) != 1 || got[0] != "winrm host user pass --https" {
		t.Errorf("completeFlag = %v, want one full line ending in --https", got)
	}
	// A flag already on the line is not offered again: repeating one is never meant, and
	// it keeps the list short while the operator builds the command up.
	line := "winrm h u p --https --h"
	got = completeFlag(line, strings.Fields(line))
	for _, g := range got {
		if strings.HasSuffix(g, "--https") {
			t.Errorf("an already-used flag was offered again: %v", got)
		}
	}
	// A prefix matching nothing yields nothing (liner then leaves the line alone).
	if g := completeFlag("winrm h u p --zzz", strings.Fields("winrm h u p --zzz")); len(g) != 0 {
		t.Errorf("a non-matching prefix yielded %v", g)
	}
	// Bare command, no flag token yet.
	if g := completeFlag("winrm", []string{"winrm"}); g != nil {
		t.Errorf("a bare command yielded %v", g)
	}
}

// The end-to-end path: complete() must route a flag token to the flag completer for any
// documented command, not only the one that used to have a hardcoded list.
func TestCompleteDispatchesFlagsGenerically(t *testing.T) {
	for _, c := range []struct{ line, want string }{
		{"winrm h u p --ht", "winrm h u p --https"},
		{"smb h u p --s", ""}, // only asserts it does not panic / returns something sane
	} {
		got := complete(c.line)
		if c.want == "" {
			continue
		}
		found := false
		for _, g := range got {
			if g == c.want {
				found = true
			}
		}
		if !found {
			t.Errorf("complete(%q) = %v, want it to contain %q", c.line, got, c.want)
		}
	}
	// A positional still completes as before — flags must not have shadowed it.
	if got := complete("armory inf"); len(got) == 0 {
		t.Error("subcommand completion regressed")
	}
}

// The web REPL keeps its own copy of the subcommand table (static/graph.gohtml), because
// it completes in the browser with no round trip. The two copies had already drifted: the
// web one was missing intercept, proxy, logtap, tunnel and three armory subcommands, so an
// operator could Tab-complete them in the terminal and not in the browser — with nothing
// anywhere saying so. This keeps them equal.
func TestWebSubcommandTableMatchesTheTerminalOne(t *testing.T) {
	page := string(static.GraphHTML)
	start := strings.Index(page, "const subcommands = {")
	if start < 0 {
		t.Fatal("the web subcommand table is gone; completion there is silently narrower")
	}
	end := strings.Index(page[start:], "};")
	if end < 0 {
		t.Fatal("could not find the end of the web subcommand table")
	}
	block := page[start : start+end]

	// Parse `'cmd': ['a', 'b', …],` out of the JS object literal.
	entryRe := regexp.MustCompile(`'([a-z0-9-]+)'\s*:\s*\[([^\]]*)\]`)
	itemRe := regexp.MustCompile(`'([^']+)'`)
	web := map[string][]string{}
	for _, m := range entryRe.FindAllStringSubmatch(block, -1) {
		var items []string
		for _, i := range itemRe.FindAllStringSubmatch(m[2], -1) {
			items = append(items, i[1])
		}
		web[m[1]] = items
	}
	if len(web) == 0 {
		t.Fatal("parsed no entries out of the web subcommand table")
	}

	for cmd, goSubs := range subcommandTable {
		webSubs, ok := web[cmd]
		if !ok {
			t.Errorf("the web REPL cannot complete the subcommands of %q (terminal has %v)", cmd, goSubs)
			continue
		}
		if strings.Join(webSubs, ",") != strings.Join(goSubs, ",") {
			t.Errorf("%q subcommands differ:\n  terminal %v\n  web      %v", cmd, goSubs, webSubs)
		}
	}
	for cmd := range web {
		if _, ok := subcommandTable[cmd]; !ok {
			t.Errorf("the web REPL completes subcommands for %q, which the terminal does not", cmd)
		}
	}
}

// Trailing-space handling, which was broken on this side too: complete() trimmed the line
// and THEN asked the trimmed copy for a trailing space, so `socks ` + Tab never reached the
// subcommand branch and a finished command completed to itself.
func TestCompleteDistinguishesFinishedWordsFromTypedOnes(t *testing.T) {
	has := func(got []string, want string) bool {
		for _, g := range got {
			if g == want {
				return true
			}
		}
		return false
	}

	// A finished command word lists its subcommands.
	got := complete("socks ")
	for _, want := range []string{"socks start", "socks stop", "socks status"} {
		if !has(got, want) {
			t.Errorf("complete(%q) = %v, want it to contain %q", "socks ", got, want)
		}
	}

	// Still typing it: the command name completes, and subcommands do not appear yet.
	got = complete("sock")
	if !has(got, "socks") {
		t.Errorf("complete(%q) = %v, want it to contain %q", "sock", got, "socks")
	}
	if has(got, "socks start") {
		t.Errorf("complete(%q) offered a subcommand while the name was unfinished: %v", "sock", got)
	}

	// A finished subcommand must not be re-offered as a prefix match of itself.
	got = complete("armory inf")
	if !has(got, "armory info") {
		t.Errorf("complete(%q) = %v, want it to contain %q", "armory inf", got, "armory info")
	}

	// Flag completion only fires while a flag token is being typed, never after a space —
	// after a space the next thing is a value or a positional, not another flag.
	if got = complete("winrm h u p --https "); has(got, "winrm h u p --https --port") {
		t.Errorf("a flag was completed after a finished word: %v", got)
	}
}

// The prompt handed to liner must contain NO control character. This is liner's own
// precondition (PromptWithSuggestion scans for unicode.C and returns ErrInvalidPrompt),
// and violating it is silent: the probe in runREPL reads the error as "no console" and
// drops to the basic-input fallback, so the terminal loses TAB completion, history and
// the arrow keys with no message. That is exactly what shipped — the prompt was ANSI
// coloured — which made the liner dependency and all of complete() dead code.
func TestLinerPromptHasNoControlCharacters(t *testing.T) {
	mu.Lock()
	selectedPeer, peerCount = "", 4
	mu.Unlock()
	plain := getPromptPlain()

	mu.Lock()
	selectedPeer = "12D3KooWExampleLongPeerIdentifier"
	mu.Unlock()
	withPeer := getPromptPlain()

	mu.Lock()
	selectedPeer = ""
	mu.Unlock()

	for _, p := range []struct{ label, s string }{{"no peer", plain}, {"peer selected", withPeer}} {
		if p.s == "" {
			t.Errorf("%s: the prompt is empty; liner's cursor arithmetic needs the real one", p.label)
		}
		for i, r := range p.s {
			if unicode.Is(unicode.C, r) {
				t.Errorf("%s: prompt %q carries control character %q at %d — liner will reject it "+
					"and the REPL will silently fall back to basic input", p.label, p.s, r, i)
			}
		}
	}

	// It must still be the real prompt, not a placeholder: the text liner prints is what
	// the operator reads, and its width is what liner's redraw maths depends on.
	if !strings.Contains(plain, "4 peers") || !strings.HasSuffix(plain, "> ") {
		t.Errorf("the plain prompt lost its content: %q", plain)
	}
	if !strings.Contains(withPeer, "12D3KooWExample") {
		t.Errorf("the plain prompt dropped the selected peer: %q", withPeer)
	}

	// The coloured prompt is still coloured — the fallback REPL prints it itself.
	if !strings.Contains(getPrompt(), "\x1b[") {
		t.Error("getPrompt lost its colour; the fallback REPL renders that one")
	}
}

// Completion must not invent subcommands. `busybof` takes "list" or a TOOL NAME
// (`busybof bf-ls /etc`); it has never had an "exec". Offering one sent
// operators into an error about a missing BOF object — "tool 'exec' not
// available on linux/arm64" — for a command that does not exist, which reads
// like a broken build rather than a typo.
func TestBusyBofCompletionOffersNoSubcommandItDoesNotHave(t *testing.T) {
	subs, ok := subcommandTable["busybof"]
	if !ok {
		t.Fatal("busybof lost its completion entry")
	}
	for _, s := range subs {
		if s == "exec" || s == "run" {
			t.Errorf("completion offers `busybof %s`, which the command does not "+
				"implement — the rascal treats it as a tool name and fails", s)
		}
	}
	var hasList bool
	for _, s := range subs {
		if s == "list" {
			hasList = true
		}
	}
	if !hasList {
		t.Error("`busybof list` is the only way to discover the target's tools; " +
			"completion must still offer it")
	}
}
