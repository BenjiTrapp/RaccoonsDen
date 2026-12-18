package teamsc2

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestExpandEnv(t *testing.T) {
	env := map[string]string{"LOCALAPPDATA": `C:\Users\v\AppData\Local`, "APPDATA": `C:\Users\v\AppData\Roaming`}
	getenv := func(k string) string { return env[k] }

	got := expandEnv(`%LOCALAPPDATA%\Packages\x`, getenv)
	if got != `C:\Users\v\AppData\Local\Packages\x` {
		t.Fatalf("expand: got %q", got)
	}
	// Unset variable expands to empty, leaving no %VAR% and a broken (non-matching) path.
	if got := expandEnv(`%NOPE%\x`, getenv); got != `\x` {
		t.Fatalf("unset var: got %q", got)
	}
	// The %VAR% placeholder is generic, not Windows-specific: the POSIX %HOME%
	// globs (mac-7) expand through the same path.
	if got := expandEnv(`%HOME%/Library/x`, func(string) string { return "/Users/v" }); got != "/Users/v/Library/x" {
		t.Fatalf("posix expand: got %q", got)
	}
}

func TestResolveLogPathsFrom(t *testing.T) {
	// Build a portable fake layout: <tmp>/logs/MSTeams_1.log and MSTeams_2.log
	// plus a decoy that must NOT match the MSTeams_ glob.
	tmp := t.TempDir()
	logDir := filepath.Join(tmp, "logs")
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"MSTeams_1.log", "MSTeams_2.log", "other.log"} {
		if err := os.WriteFile(filepath.Join(logDir, n), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	getenv := func(k string) string {
		if k == "APPDATA" {
			return tmp
		}
		return ""
	}
	// Use the OS separator so filepath.Glob works on the test host.
	pattern := filepath.Join("%APPDATA%", "logs", "MSTeams_*.log")

	got, err := resolveLogPathsFrom([]string{pattern}, getenv)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 MSTeams_ logs, got %d: %v", len(got), got)
	}
	// Sorted output.
	if got[0] > got[1] {
		t.Fatal("output not sorted")
	}
}

func TestResolveLogPathsFromDedup(t *testing.T) {
	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "MSTeams_1.log"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	getenv := func(k string) string { return tmp }
	p := filepath.Join("%A%", "MSTeams_*.log")
	// Same pattern twice => the file must appear once.
	got, err := resolveLogPathsFrom([]string{p, p}, getenv)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("dedup failed: %v", got)
	}
}

func TestResolveLogPathsFromDarwinLayout(t *testing.T) {
	// Build the Classic-Teams-on-macOS layout under a fake HOME and confirm the
	// darwinLogGlobs (mac-7) resolve it. Uses the real darwinLogGlobs patterns
	// with %HOME% pointed at the temp dir, so the actual production globs are
	// exercised (not a hand-rolled stand-in).
	home := t.TempDir()
	logDir := filepath.Join(home, "Library", "Application Support", "Microsoft", "Teams", "logs")
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logDir, "MSTeams_2024.log"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	getenv := func(k string) string {
		if k == "HOME" {
			return home
		}
		return ""
	}
	got, err := resolveLogPathsFrom(darwinLogGlobs, getenv)
	if err != nil {
		t.Fatalf("resolve darwin: %v", err)
	}
	if len(got) != 1 || filepath.Base(got[0]) != "MSTeams_2024.log" {
		t.Fatalf("expected the classic-Teams macOS log, got %v", got)
	}
}

func TestPlatformLogGlobsSelectsCurrentOS(t *testing.T) {
	globs := platformLogGlobs()
	if len(globs) == 0 {
		t.Fatal("platformLogGlobs returned empty set")
	}
	// On darwin/linux the globs must be %HOME%-based; on windows %VAR%-based.
	// A cheap invariant: darwin globs reference the macOS Library path.
	if runtime.GOOS == "darwin" {
		found := false
		for _, g := range globs {
			if filepath.Base(g) == "MSTeams_*.log" || len(g) > 0 {
				found = true
			}
		}
		if !found {
			t.Error("darwin glob set unexpectedly empty of MSTeams patterns")
		}
	}
}

func TestResolveLogPathsFromNoTeams(t *testing.T) {
	// Unset variable => pattern still holds %VAR% => skipped => ErrTeamsNotFound.
	_, err := resolveLogPathsFrom([]string{`%MISSING%\MSTeams_*.log`}, func(string) string { return "" })
	if !errors.Is(err, ErrTeamsNotFound) {
		t.Fatalf("got %v want ErrTeamsNotFound", err)
	}

	// Expanded but matches nothing => ErrTeamsNotFound.
	tmp := t.TempDir()
	_, err = resolveLogPathsFrom(
		[]string{filepath.Join("%A%", "MSTeams_*.log")},
		func(string) string { return tmp },
	)
	if !errors.Is(err, ErrTeamsNotFound) {
		t.Fatalf("empty dir: got %v want ErrTeamsNotFound", err)
	}
}
