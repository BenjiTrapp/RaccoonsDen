package main

import (
	"regexp"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/tui"
)

// forceTTY makes the colouring path active for a test. Colouring is off when stdout is
// not a terminal (see noColor), and under `go test` it never is — without this every
// dispatch assertion would be comparing plain text to plain text and passing vacuously.
func forceTTY(t *testing.T) {
	t.Helper()
	prev := stdoutIsTTY
	stdoutIsTTY = func() bool { return true }
	t.Cleanup(func() { stdoutIsTTY = prev })
}

const esc = "\x1b"

func TestColorizePeerOutputDispatch(t *testing.T) {
	forceTTY(t)
	t.Setenv("NO_COLOR", "")
	// Unknown verb → passthrough unchanged.
	in := "arbitrary\noutput"
	if got := colorizePeerOutput("whoami", in); got != in {
		t.Fatalf("unknown verb should pass through, got %q", got)
	}
	// Empty output → unchanged.
	if got := colorizePeerOutput("ls", ""); got != "" {
		t.Fatalf("empty output should pass through")
	}
}

func TestNoColorDisables(t *testing.T) {
	forceTTY(t)
	t.Setenv("NO_COLOR", "1")
	ls := "MODE        SIZE  NAME\ndrwxr-xr-x  4096  subdir"
	if got := colorizePeerOutput("ls", ls); got != ls {
		t.Fatalf("NO_COLOR must disable coloring, got %q", got)
	}
}

func TestColorizeLsColorsDirsAndHidden(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	ls := strings.Join([]string{
		"MODE        SIZE   NAME",
		"drwxr-xr-x  4096   subdir",
		"-rw-r--r--  120    notes.txt",
		"-rwxr-xr-x  8192   run.sh",
		"-rw-r--r--  10     .hidden",
	}, "\n")
	out := colorizeLs(ls)
	if !strings.Contains(out, esc) {
		t.Fatal("expected ANSI in ls output")
	}
	lines := strings.Split(out, "\n")
	// Header bold+gray.
	if !strings.Contains(lines[0], esc) {
		t.Fatalf("header not styled: %q", lines[0])
	}
	// Directory row colored.
	if !strings.Contains(lines[1], esc) {
		t.Fatalf("dir row not colored: %q", lines[1])
	}
	// A plain regular file's NAME gets no name-color (only the size is greyed),
	// but the row is still touched (size color). Ensure hidden dotfile is dimmed.
	if !strings.Contains(lines[4], "\x1b[2m") { // tui.Dim
		t.Fatalf("hidden file not dimmed: %q", lines[4])
	}
}

func TestColorizeLsPassesThroughGarbage(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	// A single-token line can't match the MODE/SIZE/NAME row regex → untouched.
	in := "MODE SIZE NAME\nlonelytoken"
	out := colorizeLs(in)
	if strings.Contains(strings.Split(out, "\n")[1], esc) {
		t.Fatalf("non-matching row should be untouched: %q", out)
	}
}

func TestLsNameStyle(t *testing.T) {
	cases := []struct {
		mode, name string
		wantColor  bool
		wantDim    bool
	}{
		{"drwxr-xr-x", "dir", true, false},
		{"-rw-r--r--", "file", false, false},
		{"-rwxr-xr-x", "run.sh", true, false},  // executable
		{"Lrwxrwxrwx", "link", true, false},    // symlink
		{"-rw-r--r--", ".bashrc", false, true}, // hidden regular
		{"drwxr-xr-x", ".config", true, true},  // hidden dir
	}
	for _, c := range cases {
		color, dim := lsNameStyle(c.mode, c.name)
		if (color != "") != c.wantColor {
			t.Errorf("%s %s: color=%q wantColor=%v", c.mode, c.name, color, c.wantColor)
		}
		if dim != c.wantDim {
			t.Errorf("%s %s: dim=%v want=%v", c.mode, c.name, dim, c.wantDim)
		}
	}
}

func TestColorizePsSelfAndSecurity(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	ps := strings.Join([]string{
		"USER       PID %CPU %MEM COMMAND",
		"user      4242  1.2  0.5 ./rascal  (self)",
		"root       910  0.1  0.2 /opt/CrowdStrike/csfalconservice",
		"user      4243  0.0  0.1 sleep",
	}, "\n")
	out := colorizePs(ps)
	lines := strings.Split(out, "\n")
	if !strings.Contains(lines[0], esc) {
		t.Fatalf("ps header not styled: %q", lines[0])
	}
	if !strings.Contains(lines[1], esc) || !strings.Contains(lines[1], "(self)") {
		t.Fatalf("self row not gold-tagged: %q", lines[1])
	}
	if !strings.Contains(lines[2], "CrowdStrike") {
		t.Fatalf("security row not annotated: %q", lines[2])
	}
	// A benign process row is untouched.
	if strings.Contains(lines[3], esc) {
		t.Fatalf("benign row should not be colored: %q", lines[3])
	}
}

func TestFirstToken(t *testing.T) {
	if firstToken("  LS -la /tmp") != "ls" {
		t.Fatal("firstToken should lowercase + take first word")
	}
	if firstToken("") != "" {
		t.Fatal("empty firstToken")
	}
}

// ── key/value and env colouring ──────────────────────────────────────────────

// The exact TEXT must survive colouring: pkg/command/info.go marks Elevated,
// BOFLoader, Profile, Caps and SelfSHA256 as load-bearing keys that the controller
// and the web UI parse out of this output. A colourizer that reflows or pads would
// break those parsers silently.
func TestColorizeKeyValueKeepsTheText(t *testing.T) {
	raw := "OS/Arch:   linux/arm64\n" +
		"Hostname:  93d5d6163d42\n" +
		"Username:\n" +
		"Elevated:  true\n" +
		"PID:       1\n" +
		"CWD:       /\n" +
		"BOFLoader: false\n" +
		"Profile:   minimal\n" +
		"Caps:      core,bof\n" +
		"SelfSHA256: 66d9f9baf5941b5b6994c5897e7dc90ca04b9f5223450405c6e866d8d335f2d4\n"
	got := colorizeKeyValue(raw)
	if stripANSI(got) != raw {
		t.Errorf("colouring changed the text:\n want %q\n  got %q", raw, stripANSI(got))
	}
	// Elevated:true is the one value that must shout — administrative rights.
	if !strings.Contains(got, tui.BrightRed+tui.Bold+"true") {
		t.Error("Elevated:true is not highlighted")
	}
	// ...and Elevated:false must NOT use the same alarm colour.
	if strings.Contains(colorizeKeyValue("Elevated:  false\n"), tui.BrightRed) {
		t.Error("Elevated:false was painted as an alarm")
	}
	// A digest stays dim: it is for copying, not reading.
	if !strings.Contains(got, tui.Gray+"66d9f9baf") {
		t.Error("the SHA-256 digest is not dimmed")
	}
	if !strings.Contains(got, tui.Cyan+"/") {
		t.Error("the CWD path is not coloured as a path")
	}
	if !strings.Contains(got, tui.Blue+"1"+tui.Reset) {
		t.Error("the numeric PID is not coloured")
	}
	// An empty value must not produce a stray escape pair.
	if strings.Contains(got, tui.Reset+tui.Reset) {
		t.Error("an empty value emitted a doubled reset")
	}
}

func TestColorizeEnvKeepsTheText(t *testing.T) {
	raw := "HOME=/root\n" +
		"HOSTNAME=93d5d6163d42\n" +
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin\n" +
		"RD_WITNESS_BIN=/usr/local/bin/gowitness\n"
	got := colorizeEnv(raw)
	if stripANSI(got) != raw {
		t.Errorf("colouring changed the text:\n want %q\n  got %q", raw, stripANSI(got))
	}
	if !strings.Contains(got, tui.Magenta+"HOME") {
		t.Error("the variable name is not coloured")
	}
	// PATH separators dimmed, so the entries can be counted at a glance.
	if strings.Count(got, tui.Gray+":"+tui.Reset) != 2 {
		t.Errorf("PATH separators not dimmed: %q", got)
	}
	// A non-PATH value keeps its colons untouched.
	if strings.Contains(colorizeEnv("TZ=Europe/Berlin\n"), tui.Gray+":") {
		t.Error("a non-path value had its colons touched")
	}
}

// The fallback must be conservative: colouring prose that merely contains a colon
// would mangle output, which is worse than leaving it grey.
func TestLooksLikeKeyValueIsConservative(t *testing.T) {
	yes := []string{
		"A: 1\nB: 2\nC: 3",
		"OS/Arch:   linux/arm64\nHostname:  h\nPID:       1",
		"Key: v\nOther: v\nThird: v\ntrailing note without a colon",
	}
	for _, s := range yes {
		if !looksLikeKeyValue(s) {
			t.Errorf("should be treated as key/value:\n%s", s)
		}
	}
	no := []string{
		"",
		"just one line: value",
		"A: 1\nB: 2", // too few
		"note: this is prose\nand this is more\nand more still\nand yet more",
		"Error: something failed\nbecause reasons\nand more reasons\nand even more",
		"12:30:01 started\n12:30:02 running\n12:30:03 done", // timestamps, not keys
	}
	for _, s := range no {
		if looksLikeKeyValue(s) {
			t.Errorf("should NOT be treated as key/value:\n%s", s)
		}
	}
}

// NO_COLOR must still win, including for the new formatters.
func TestNoColorDisablesTheNewFormatters(t *testing.T) {
	forceTTY(t)
	t.Setenv("NO_COLOR", "1")
	for _, c := range []struct{ cmd, out string }{
		{"info", "Elevated:  true\nPID: 1\nCWD: /\n"},
		{"env", "HOME=/root\nPATH=/a:/b\nTZ=X\n"},
	} {
		if got := colorizePeerOutput(c.cmd, c.out); got != c.out {
			t.Errorf("NO_COLOR ignored for %s: %q", c.cmd, got)
		}
	}
}

// The verb dispatch must reach the new formatters, and an unknown verb with
// key/value-shaped output must get the fallback.
func TestColorizeDispatch(t *testing.T) {
	forceTTY(t)
	if got := colorizePeerOutput("info", "Elevated:  true\n"); !strings.Contains(got, tui.BrightRed) {
		t.Error("the info verb did not reach the key/value formatter")
	}
	if got := colorizePeerOutput("env", "HOME=/root\n"); !strings.Contains(got, tui.Magenta) {
		t.Error("the env verb did not reach the env formatter")
	}
	kv := "Alpha: 1\nBeta: 2\nGamma: 3\n"
	if got := colorizePeerOutput("somethingelse", kv); got == kv {
		t.Error("key/value-shaped output from an unknown verb was not coloured")
	}
	prose := "we could not reach the host\nand the retry also failed\nso nothing happened\n"
	if got := colorizePeerOutput("somethingelse", prose); got != prose {
		t.Error("prose from an unknown verb was coloured")
	}
}

// Colour must be off when stdout is not a terminal. Escapes in a pipe are noise for
// every consumer — a log file, a grep, another script — and the live-demo smoke test
// greps exactly such a transcript.
func TestNoColorWhenStdoutIsNotATTY(t *testing.T) {
	prev := stdoutIsTTY
	stdoutIsTTY = func() bool { return false }
	t.Cleanup(func() { stdoutIsTTY = prev })

	for _, c := range []struct{ cmd, out string }{
		{"info", "Profile:   minimal\nCaps:      core,bof\nElevated:  true\n"},
		{"env", "HOME=/root\nPATH=/a:/b\nTZ=X\n"},
		{"ls", "MODE       SIZE  NAME\ndrwxr-xr-x -     bin/\n"},
	} {
		got := colorizePeerOutput(c.cmd, c.out)
		if got != c.out {
			t.Errorf("%s coloured a non-terminal stdout:\n %q", c.cmd, got)
		}
		if strings.Contains(got, "\x1b[") {
			t.Errorf("%s emitted an escape into a pipe", c.cmd)
		}
	}
	// The concrete pattern the demo greps for has to survive untouched.
	piped := colorizePeerOutput("info", "Profile:   minimal\n")
	if !regexp.MustCompile(`Profile: *minimal`).MatchString(piped) {
		t.Errorf("the smoke test's pattern no longer matches piped output: %q", piped)
	}
}
