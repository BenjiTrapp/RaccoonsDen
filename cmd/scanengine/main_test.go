package main

// Tests for the pieces of the CLI that decide WHICH files get scanned and HOW
// the result is rendered, because those are the parts this program owns. The
// engine's answers are its own and are exercised by pkg/scanengine's live test;
// what a caller of this tool is trusting is that the walk found the right set,
// that the extension filter means what it says, and that a scan failure is shown
// as a failure rather than as a benign row.

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

// collect is the join between "what the operator asked for" and "what gets
// scanned". A walk that misses a file under-reports; one that lists a file twice
// scans it twice and reports it twice. Both are pinned here.
func TestCollectWalksDirectoriesAndFiltersExtensions(t *testing.T) {
	dir := t.TempDir()
	write := func(name string) string {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	exe := write("a.exe")
	dll := write(filepath.Join("sub", "b.dll"))
	write("c.txt")

	all, err := collect(nil, []string{dir}, nil)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if len(all) != 3 {
		t.Errorf("a walk with no filter found %d files, want all 3: %v", len(all), all)
	}

	only, err := collect(nil, []string{dir}, splitExts("exe,dll"))
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	got := map[string]bool{}
	for _, p := range only {
		got[p] = true
	}
	if len(only) != 2 || !got[exe] || !got[dll] {
		t.Errorf("extension filter matched %v, want exactly %s and %s", only, exe, dll)
	}
}

// The same file named two ways must be scanned once. The engine is asked per
// target, so a duplicate is a doubled cost and a doubled line in a report that
// the operator reads as two findings.
func TestCollectDedupesRepeatedTargets(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "one.bin")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Named as a file twice AND found again by walking its directory.
	got, err := collect([]string{f, f}, []string{dir}, nil)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("collect returned %d entries for one file named three ways: %v", len(got), got)
	}
	if got[0] != f {
		t.Errorf("collect returned %q, want the path as given (%q)", got[0], f)
	}
}

// -file accepts shell-style globs, which the shell does not expand when the
// argument is quoted — so the tool must.
func TestCollectExpandsGlobs(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"a.exe", "b.exe", "c.txt"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := collect([]string{filepath.Join(dir, "*.exe")}, nil, nil)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if len(got) != 2 {
		t.Errorf("glob *.exe matched %d files, want 2: %v", len(got), got)
	}
}

// -ext is human input: "exe, DLL" must mean ".exe" and ".dll". A missing dot or
// the wrong case silently matching nothing is the failure this guards.
func TestSplitExtsNormalises(t *testing.T) {
	got := splitExts(" .EXE , dll,,.Ps1 ")
	want := []string{".exe", ".dll", ".ps1"}
	if len(got) != len(want) {
		t.Fatalf("splitExts returned %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("splitExts[%d] = %q, want %q (from %v)", i, got[i], want[i], got)
		}
	}
	if got := splitExts(""); got != nil {
		t.Errorf("splitExts(\"\") = %v, want nil so an absent filter adds nothing", got)
	}
}

func TestHasExtIgnoresCase(t *testing.T) {
	exts := splitExts(".exe")
	if !hasExt("/tmp/Thing.EXE", exts) {
		t.Error("hasExt did not match an uppercase extension against a lowercase filter")
	}
	if hasExt("/tmp/thing.txt", exts) {
		t.Error("hasExt matched .txt against a .exe filter")
	}
}

// trunc keeps the TAIL of a long path, because the tail is what identifies the
// file; the fixture is chosen so a head-keeping bug fails.
func TestTruncKeepsTheTail(t *testing.T) {
	if got := trunc("abc", 5); got != "abc" {
		t.Errorf("trunc of a short string changed it: %q", got)
	}
	long := "/very/long/path/to/some/deeply/nested/payload.exe"
	const n = 12
	got := trunc(long, n)
	if !strings.HasPrefix(got, "…") {
		t.Errorf("trunc(%q, %d) = %q, want an ellipsis marking what was dropped", long, n, got)
	}
	if !strings.HasSuffix(long, strings.TrimPrefix(got, "…")) {
		t.Errorf("trunc(%q, %d) = %q, which does not end with the file's own tail", long, n, got)
	}
	if rc := utf8.RuneCountInString(got); rc != n {
		t.Errorf("trunc(%q, %d) is %d runes wide, want %d", long, n, rc, n)
	}
}

func TestHumanSize(t *testing.T) {
	cases := []struct {
		n    int
		want string
	}{
		{0, "0"},
		{512, "512"},
		{1024, "1.0K"},
		{1536, "1.5K"},
		{1 << 20, "1.0M"},
		{3 << 19, "1.5M"},
	}
	for _, c := range cases {
		if got := humanSize(c.n); got != c.want {
			t.Errorf("humanSize(%d) = %q, want %q", c.n, got, c.want)
		}
	}
}

// With no engine flag the built-in scanner is used, so a run with NO TARGETS is
// the usage error: there is nothing to scan. The exit status is "usage",
// distinct from a runtime failure, so a wrapper can tell the two apart.
func TestRunWithNoTargetsIsAUsageError(t *testing.T) {
	_, _, err := captureOutput(t, func() error { return run(nil) })
	if err != errUsage {
		t.Fatalf("run with no targets returned %v, want errUsage", err)
	}
}

// -builtin and -engine name two different detectors; asking for both is a
// mistake, not a preference to resolve silently.
func TestBuiltinAndEngineAreMutuallyExclusive(t *testing.T) {
	_, _, err := captureOutput(t, func() error {
		return run([]string{"-builtin", "-engine", "whatever.dll", "-file", "x"})
	})
	if err == nil || err == errUsage {
		t.Fatalf("run with both engines returned %v, want a specific error", err)
	}
}

// The default engine (no -engine, no -builtin) is this tree's scanner, and the
// JSON says so in engine.source — the whole point of the attribution field.
func TestRunDefaultsToBuiltinAndReportsIt(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "note.txt")
	if err := os.WriteFile(f, []byte("a plain, benign text file\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	out, _, err := captureOutput(t, func() error {
		return run([]string{"-file", f, "-json"})
	})
	if err != nil {
		t.Fatalf("run -json: %v", err)
	}
	var doc struct {
		Engine struct {
			Source string `json:"source"`
		} `json:"engine"`
		Results []struct {
			Format  string `json:"format"`
			Verdict string `json:"verdict"`
			SHA256  string `json:"sha256"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, out)
	}
	if doc.Engine.Source != "builtin" {
		t.Errorf("engine.source = %q, want builtin", doc.Engine.Source)
	}
	if len(doc.Results) != 1 {
		t.Fatalf("got %d results, want 1", len(doc.Results))
	}
	if doc.Results[0].Format != "text" || doc.Results[0].Verdict != "benign" {
		t.Errorf("plain text result = %+v, want text/benign", doc.Results[0])
	}
	if doc.Results[0].SHA256 == "" {
		t.Error("sha256 was not reported")
	}
}

// The end-to-end shape of -list-exports against the real DLL: the header must
// report the whole surface AND that the tool drives all of it. This is the CLI
// wiring — that run() reaches scanengine.Exports and countBound agrees — for the
// one branch that works on a host that cannot load the engine. The DLL is
// gitignored and absent in CI, so this SKIPS there rather than failing; a
// missing third-party binary is not a broken build.
func TestListExportsAgainstTheEngineFixture(t *testing.T) {
	path := filepath.Join("..", "..", "tools", "scan.dll")
	if _, err := os.Stat(path); err != nil {
		t.Skipf("engine fixture not present (%s); -list-exports needs the operator-supplied DLL", path)
	}
	out, _, err := captureOutput(t, func() error {
		return run([]string{"-engine", path, "-list-exports"})
	})
	if err != nil {
		t.Fatalf("run -list-exports: %v", err)
	}
	if !strings.Contains(out, "33 exports (33 driven by this tool)") {
		t.Errorf("the listing did not report the full, fully-driven surface:\n%s", out)
	}
}

// captureOutput runs fn with stdout and stderr redirected to pipes and returns
// what each received. The output under test is a couple of dozen short lines, far
// under a pipe buffer, so reading after fn returns cannot deadlock.
func captureOutput(t *testing.T, fn func() error) (stdout, stderr string, err error) {
	t.Helper()
	or, ow, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	er, ew, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = ow, ew
	err = fn()
	ow.Close()
	ew.Close()
	os.Stdout, os.Stderr = oldOut, oldErr

	ob, _ := io.ReadAll(or)
	eb, _ := io.ReadAll(er)
	or.Close()
	er.Close()
	return string(ob), string(eb), err
}
