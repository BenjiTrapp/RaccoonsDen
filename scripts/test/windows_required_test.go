// Package test guards scripts/test/windows-required-tests.txt: the one
// list of Windows-only test names that ci.yml's test-windows job and
// scripts/test/run-windows-tests.sh must both read, and must not re-copy.
package test

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"unicode/utf16"
)

// repoRoot returns the repository root from this package's own directory,
// which is scripts/test/.
func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	root := filepath.Clean(filepath.Join(wd, "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("resolved repo root %q does not contain go.mod: %v", root, err)
	}
	return root
}

// requiredListPath is relative to this package's directory, i.e.
// scripts/test/windows-required-tests.txt.
const requiredListPath = "windows-required-tests.txt"

// parseRequiredListLine applies the ONE canonical transform all three
// readers of windows-required-tests.txt must agree on (review finding
// I-2): strip a trailing '\r' (so a CRLF-saved file still parses
// identically — PowerShell's own Get-Content already does this natively,
// but neither the Go nor the shell reader did before this fix), cut the
// line at its first '#' (an INLINE comment, not only a whole-line one —
// "TestFoo  # why" must yield "TestFoo", not "TestFoo  # why"), then trim
// surrounding whitespace. Returns ok=false for a line that is blank, or
// becomes blank once its comment is removed.
func parseRequiredListLine(line string) (name string, ok bool) {
	line = strings.TrimRight(line, "\r")
	if i := strings.IndexByte(line, '#'); i >= 0 {
		line = line[:i]
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return "", false
	}
	return line, true
}

// readRequiredList applies parseRequiredListLine to every line of the
// list file — the Go side of the three readers
// TestAllThreeRequiredListReadersAgree checks against each other.
func readRequiredList(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(requiredListPath)
	if err != nil {
		t.Fatalf("reading %s: %v", requiredListPath, err)
	}
	var names []string
	for _, line := range strings.Split(string(data), "\n") {
		if name, ok := parseRequiredListLine(line); ok {
			names = append(names, name)
		}
	}
	return names
}

var testIdentRe = regexp.MustCompile(`\bTest[A-Za-z0-9_]+\b`)

// stripCommentLines drops every line whose trimmed text starts with '#' —
// both ci.yml's own YAML comments and a PowerShell/bash comment line
// embedded in a `run: |` block or a shell script. A line of PROSE that
// happens to mention a test's name (ci.yml carries exactly one such line,
// explaining why pkg/dllhunt joined this job, as this guard's own
// development found) is not a maintained second copy of the required-test
// list; an executable line that names one — a quoted string in a
// PowerShell array, an identifier in a case/grep pattern — is exactly
// what this guard exists to catch, and no such line starts with '#'.
func stripCommentLines(data string) string {
	lines := strings.Split(data, "\n")
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

// TestWindowsRequiredListIsTheOnlyCopy walks .github/workflows/ci.yml and
// scripts/test/run-windows-tests.sh and fails if either file's EXECUTABLE
// content (comment lines stripped — see stripCommentLines) contains a
// Test-prefixed identifier that also appears in the list file. One copy of
// the required-test names, enforced — the second hand-maintained copy this
// project keeps producing is the defect this test exists to stop.
func TestWindowsRequiredListIsTheOnlyCopy(t *testing.T) {
	root := repoRoot(t)
	required := readRequiredList(t)
	requiredSet := make(map[string]bool, len(required))
	for _, n := range required {
		requiredSet[n] = true
	}

	consumers := []string{
		filepath.Join(root, ".github", "workflows", "ci.yml"),
		filepath.Join(root, "scripts", "test", "run-windows-tests.sh"),
	}

	for _, path := range consumers {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("reading %s: %v", path, err)
		}
		found := map[string]bool{}
		for _, m := range testIdentRe.FindAllString(stripCommentLines(string(data)), -1) {
			if requiredSet[m] {
				found[m] = true
			}
		}
		if len(found) > 0 {
			names := make([]string, 0, len(found))
			for n := range found {
				names = append(names, n)
			}
			sort.Strings(names)
			t.Errorf("%s carries its own copy of required test names, which belong only in %s: %v", path, requiredListPath, names)
		}
	}
}

// TestEveryRequiredWindowsTestExistsInTheTree asserts that every name in
// the list is a real `func <name>(t *testing.T)` declaration in some
// *_test.go file under pkg/. A name that no longer exists must red here,
// because a renamed test silently leaving the gate is how coverage goes to
// zero unnoticed.
func TestEveryRequiredWindowsTestExistsInTheTree(t *testing.T) {
	root := repoRoot(t)
	required := readRequiredList(t)

	declared := map[string]bool{}
	pkgDir := filepath.Join(root, "pkg")
	err := filepath.WalkDir(pkgDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		for _, name := range topLevelTestFuncNames(t, path) {
			declared[name] = true
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walking %s: %v", pkgDir, err)
	}

	for _, name := range required {
		if !declared[name] {
			t.Errorf("required test %s has no func %s(t *testing.T) declaration under pkg/", name, name)
		}
	}
}

// windowsOnlyPackages are the four packages whose //go:build windows test
// files must gate-list every top-level Test func.
var windowsOnlyPackages = []string{
	filepath.Join("pkg", "persist"),
	filepath.Join("pkg", "persistwire"),
	filepath.Join("pkg", "command"),
	filepath.Join("pkg", "dllhunt"),
}

// TestEveryWindowsOnlyTestInTheFourPackagesIsRequired is the reverse
// direction: it parses the four gated packages' //go:build windows test
// files and fails for any top-level Test* not in the list. This is the
// direction that found finding C2 (pkg/command/limit_writer_test.go's six
// tests, present in the tree but absent from ci.yml's own list).
func TestEveryWindowsOnlyTestInTheFourPackagesIsRequired(t *testing.T) {
	root := repoRoot(t)
	required := readRequiredList(t)
	requiredSet := make(map[string]bool, len(required))
	for _, n := range required {
		requiredSet[n] = true
	}

	var extra []string
	for _, pkg := range windowsOnlyPackages {
		dir := filepath.Join(root, pkg)
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("reading %s: %v", dir, err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			path := filepath.Join(dir, e.Name())
			if !isWindowsOnlyTestFile(t, path) {
				continue
			}
			for _, name := range topLevelTestFuncNames(t, path) {
				if !requiredSet[name] {
					extra = append(extra, pkg+": "+name)
				}
			}
		}
	}
	if len(extra) > 0 {
		sort.Strings(extra)
		t.Errorf("windows-only test(s) exist in the tree but are not in %s — a build-tag mistake or a renamed gate would hide them with no measured effect:\n%s", requiredListPath, strings.Join(extra, "\n"))
	}
}

// knownGOOS is the standard $GOOS value set — used only to decide whether
// a build-constraint tag names a DIFFERENT operating system than windows.
// An architecture tag (arm64, amd64, ...) or a repo-local capability tag
// (nocap_bof, nocap_recon, ...) is deliberately NOT in this set; see
// isWindowsOnlyTestFile's own doc comment for why that is load-bearing,
// not an oversight.
var knownGOOS = map[string]bool{
	"aix": true, "android": true, "darwin": true, "dragonfly": true,
	"freebsd": true, "hurd": true, "illumos": true, "ios": true, "js": true,
	"linux": true, "netbsd": true, "openbsd": true, "plan9": true,
	"solaris": true, "wasip1": true, "windows": true, "zos": true,
}

// isWindowsOnlyBuildExpr reports whether expr compiles for the exact
// build this repo's runner actually produces (GOOS=windows, GOARCH=arm64,
// no extra -tags — ourBuild below) AND would NOT compile under any OTHER
// real GOOS at the same GOARCH/tags (otherGOOS below, checked for every
// GOOS in knownGOOS except windows). Both conditions are real
// requirements, not one evaluation standing in for both — review finding
// I-3's own worked example is why a single evaluation is not enough:
//
//   - "windows && arm64" must be IN SCOPE (genuinely windows-only; the
//     fact that it also restricts GOARCH does not change that nothing
//     else can ever compile it). ourBuild("windows")=true,
//     ourBuild("arm64")=true -> true. Every otherGOOS("windows")=false,
//     so the AND is false under every other GOOS. In scope.
//   - "windows && !nocap_bof" must be IN SCOPE (the realistic case this
//     repo's own capability tags create — pkg/command tags test files
//     with !nocap_bof/!nocap_recon constantly). ourBuild treats an
//     unrecognised tag as NOT set (the default `go test`, no -tags,
//     state), so !nocap_bof evaluates true, and ourBuild is true; every
//     otherGOOS forces windows false regardless of nocap_bof, so the
//     second condition holds too. In scope.
//   - "windows || linux" must stay OUT of scope: it compiles under BOTH,
//     so it is not windows-EXCLUSIVE, and it already runs in the
//     existing non-Windows CI lane — otherGOOS("linux") evaluates true
//     (linux=true via the "tag == goos" arm, the OR's other arm
//     irrelevant), so the "not under any other GOOS" condition fails and
//     isWindowsOnlyBuildExpr correctly returns false.
//   - "!nocap_bof" alone (no windows reference at all) must stay OUT of
//     scope: it is portable, so it also compiles under otherGOOS="linux"
//     (nocap_bof still unset, !false=true, independent of GOOS), and is
//     correctly excluded for the same reason as above.
func isWindowsOnlyBuildExpr(expr constraint.Expr) bool {
	ourBuild := func(tag string) bool { return tag == "windows" || tag == "arm64" }
	if !expr.Eval(ourBuild) {
		return false // would not even be compiled into the binary we actually ship
	}
	for goos := range knownGOOS {
		if goos == "windows" {
			continue
		}
		otherGOOS := func(tag string) bool { return tag == goos || tag == "arm64" }
		if expr.Eval(otherGOOS) {
			return false // also compiles under a non-windows GOOS — not exclusive
		}
	}
	return true
}

// isWindowsOnlyTestFile reports whether path is compiled into the
// windows/arm64 build of its package AND would not be compiled into any
// other platform's build — i.e. it is genuinely windows-only, the
// property TestEveryWindowsOnlyTestInTheFourPackagesIsRequired exists to
// gate. Two independent sources can establish that, and review finding
// I-3 found the previous version (an exact `expr.String() == "windows"`
// compare) missed both:
//
//   - a bare "//go:build windows" or the legacy "// +build windows" (both
//     handled identically by go/build/constraint.Parse) via
//     isWindowsOnlyBuildExpr, now closing the realistic conjunction case
//     ("//go:build windows && arm64", or the capability-tag combination
//     this repo's own packages actually use).
//   - Go's OWN implicit filename-based constraint: a file named
//     "*_windows_test.go" is windows-only by filename alone, with or
//     without an explicit //go:build line — the previous version skipped
//     such a file entirely if it carried no explicit constraint comment.
//
// Residual, named rather than silently assumed away (the two-part
// question): a file whose ONLY windows-only clause is spelled through a
// GOARCH this runner does not build (e.g. "windows && 386") is correctly
// excluded here, because it would never be compiled into the arm64
// binaries this runner actually ships — excluding it is intentional, not
// a gap, since there is nothing in such a file for the gate to require.
func isWindowsOnlyTestFile(t *testing.T, path string) bool {
	t.Helper()
	if strings.HasSuffix(path, "_windows_test.go") {
		return true
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
	if err != nil {
		t.Fatalf("parsing %s: %v", path, err)
	}
	for _, group := range f.Comments {
		// Build constraints must precede the package clause.
		if group.Pos() > f.Package {
			break
		}
		for _, c := range group.List {
			expr, err := constraint.Parse(c.Text)
			if err != nil {
				continue // not a build-constraint comment at all
			}
			if isWindowsOnlyBuildExpr(expr) {
				return true
			}
		}
	}
	return false
}

// topLevelTestFuncNames returns every top-level func in path whose name
// starts with "Test" and whose signature is a test function
// (func Name(t *testing.T)), via go/ast rather than string matching.
func topLevelTestFuncNames(t *testing.T, path string) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatalf("parsing %s: %v", path, err)
	}
	var names []string
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil {
			continue
		}
		name := fn.Name.Name
		if !strings.HasPrefix(name, "Test") {
			continue
		}
		if !isTestSignature(fn) {
			continue
		}
		names = append(names, name)
	}
	return names
}

// isTestSignature reports whether fn has exactly one parameter of type
// *testing.T, the shape `go test` itself runs as a top-level test.
func isTestSignature(fn *ast.FuncDecl) bool {
	params := fn.Type.Params
	if params == nil || len(params.List) != 1 || len(params.List[0].Names) != 1 {
		return false
	}
	star, ok := params.List[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	sel, ok := star.X.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkgIdent, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	return pkgIdent.Name == "testing" && sel.Sel.Name == "T"
}

// ──────────────────────────────────────────────────────────────────────────
//  I-2: three readers of windows-required-tests.txt, agreement TESTED,
//  not asserted in a comment. extractBashFunctionBody /
//  extractCiRequiredPipeline pull the REAL, shipped logic out of the two
//  shell/YAML consumers (never a Go re-implementation of what they do —
//  a re-implementation could drift from the shipped text the same way
//  three independent parsers already had) and run it for real.
// ──────────────────────────────────────────────────────────────────────────

// heredocStartRe matches a bash heredoc introducer ("<<DELIM", "<<-DELIM",
// "<<'DELIM'", or `<<"DELIM"`) and captures the delimiter — used by
// extractBashFunctionBody to skip over a heredoc BODY when looking for
// the function's own closing brace.
var heredocStartRe = regexp.MustCompile(`<<-?\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?`)

// extractBashFunctionBody returns the lines strictly between
// "<name>() {" and that function's own closing "}" (a bare brace at
// column 0 — this repo's own convention; see
// scripts/test/join-windows-rascal.sh's extract_function_body for the
// precedent and the reason: a whole-file scan cannot be used here either,
// since the extracting code's own source would then self-match).
//
// Heredoc-aware: cleanup()'s own body embeds a PowerShell `if { … } else
// { … }` block inside a `<<PS1 … PS1` heredoc, and PowerShell's own
// closing brace for that "else" arm sits at column 0 — indistinguishable
// from this bash function's own closing brace by a naive per-line scan.
// Once a line matches heredocStartRe, every line up to and including one
// that equals the captured delimiter is treated as heredoc BODY, never
// checked against the "}" terminator.
func extractBashFunctionBody(t *testing.T, scriptPath, name string) string {
	t.Helper()
	data, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("reading %s: %v", scriptPath, err)
	}
	header := name + "() {"
	var body []string
	in := false
	heredocTerm := ""
	for _, line := range strings.Split(string(data), "\n") {
		if !in {
			if strings.TrimSpace(line) == header {
				in = true
			}
			continue
		}
		if heredocTerm != "" {
			body = append(body, line)
			if line == heredocTerm {
				heredocTerm = ""
			}
			continue
		}
		if line == "}" {
			break
		}
		body = append(body, line)
		if m := heredocStartRe.FindStringSubmatch(line); m != nil {
			heredocTerm = m[1]
		}
	}
	if len(body) == 0 {
		t.Fatalf("could not extract %s() from %s — the extractor or the function's own declaration drifted", name, scriptPath)
	}
	return strings.Join(body, "\n")
}

// shellQuote produces a single-quoted shell literal safe for any content,
// including an embedded single quote.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// runBash runs script with bash -c and returns stdout, failing the test
// on a non-zero exit (the caller decides what "zero" means for its own
// script).
func runBash(t *testing.T, script string) string {
	t.Helper()
	out, err := exec.Command("bash", "-c", script).Output()
	if err != nil {
		t.Fatalf("running extracted bash script: %v\nscript:\n%s\noutput:\n%s", err, script, out)
	}
	return string(out)
}

// pwshPath returns the absolute path to a pwsh binary, or "" if none is
// on PATH. Every caller must treat "" as a named, loud skip of ONLY the
// pwsh half of its check — never a silent pass of the whole test (several
// of these guards also exercise the shell reader, which has no such
// dependency and must still run).
func pwshPath() string {
	p, err := exec.LookPath("pwsh")
	if err != nil {
		return ""
	}
	return p
}

// runPwsh runs script by writing it to a temporary .ps1 file and invoking
// `pwsh -NoProfile -NonInteractive -File <script>.ps1`, returning stdout.
// NOT `-Command -` with the script piped over stdin: measured directly
// (od -c) that PowerShell 7's own PSReadLine wraps stdout in bracketed-
// paste-mode escape sequences ("\x1b[?1h ... \x1b[?1l") specifically in
// that invocation shape, which corrupted this test's own name
// comparisons with escape-code noise before this was caught. `-File`
// produces byte-for-byte clean output.
func runPwsh(t *testing.T, pwsh, script string) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "guard-*.ps1")
	if err != nil {
		t.Fatalf("creating temp .ps1: %v", err)
	}
	if _, err := f.WriteString(script); err != nil {
		t.Fatalf("writing temp .ps1: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("closing temp .ps1: %v", err)
	}
	cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", f.Name())
	out, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		stderr := ""
		if errors.As(err, &exitErr) {
			stderr = string(exitErr.Stderr)
		}
		t.Fatalf("running extracted pwsh script: %v\nscript:\n%s\nstderr:\n%s", err, script, stderr)
	}
	return string(out)
}

// splitNonEmptyLines splits s on "\n" and drops blank lines/whitespace,
// used to turn a bash/pwsh stdout capture into a comparable name list.
func splitNonEmptyLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

// assertSameNames fails t with the symmetric difference if got and want
// (as sets) disagree — printing both directions by name, never only
// "they differ".
func assertSameNames(t *testing.T, label string, want, got []string) {
	t.Helper()
	wantSet := map[string]bool{}
	for _, n := range want {
		wantSet[n] = true
	}
	gotSet := map[string]bool{}
	for _, n := range got {
		gotSet[n] = true
	}
	var missingFromGot, extraInGot []string
	for n := range wantSet {
		if !gotSet[n] {
			missingFromGot = append(missingFromGot, n)
		}
	}
	for n := range gotSet {
		if !wantSet[n] {
			extraInGot = append(extraInGot, n)
		}
	}
	if len(missingFromGot) == 0 && len(extraInGot) == 0 {
		return
	}
	sort.Strings(missingFromGot)
	sort.Strings(extraInGot)
	t.Errorf("%s disagrees with the Go reader's %d names: missing %v, extra %v", label, len(want), missingFromGot, extraInGot)
}

// extractCiRequiredPipeline returns the lines of ci.yml's own
// `$required = Get-Content … | ForEach-Object { … } | Where-Object { … }`
// pipeline — the EXACT text ci.yml ships, not a transcription of it.
func extractCiRequiredPipeline(t *testing.T, ciYmlPath string) []string {
	t.Helper()
	data, err := os.ReadFile(ciYmlPath)
	if err != nil {
		t.Fatalf("reading %s: %v", ciYmlPath, err)
	}
	var collected []string
	collecting := false
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if !collecting && strings.HasPrefix(trimmed, "$required = Get-Content") {
			collecting = true
		}
		if collecting {
			collected = append(collected, line)
			if strings.Contains(line, "Where-Object { $_ -ne '' }") {
				break
			}
		}
	}
	return collected
}

// TestAllThreeRequiredListReadersAgree shells out to the REAL
// required_test_names() extracted from scripts/test/run-windows-tests.sh,
// and to the REAL $required pipeline extracted from
// .github/workflows/ci.yml (via pwsh, skipped — loudly, by name, never
// silently — if pwsh is not on PATH), and asserts both produce exactly
// the same 55 names readRequiredList does. Before this test, the
// equivalence of the three readers was asserted in a comment; review
// finding I-2 named that as the project's signature defect ("ten stale
// copies of one verb list") relocated into this file's own format rather
// than removed by it.
func TestAllThreeRequiredListReadersAgree(t *testing.T) {
	root := repoRoot(t)
	goNames := readRequiredList(t)
	absListPath := filepath.Join(root, "scripts", "test", requiredListPath)

	shellScriptPath := filepath.Join(root, "scripts", "test", "run-windows-tests.sh")
	body := extractBashFunctionBody(t, shellScriptPath, "required_test_names")
	shellScript := "REQUIRED_LIST=" + shellQuote(absListPath) + "\n" +
		"required_test_names() {\n" + body + "\n}\n" +
		"required_test_names\n"
	shellNames := splitNonEmptyLines(runBash(t, shellScript))
	assertSameNames(t, "the shell reader (scripts/test/run-windows-tests.sh's own required_test_names)", goNames, shellNames)

	ciYmlPath := filepath.Join(root, ".github", "workflows", "ci.yml")
	pipeline := extractCiRequiredPipeline(t, ciYmlPath)
	if len(pipeline) == 0 {
		t.Fatalf("could not extract ci.yml's own $required pipeline — the extractor or ci.yml's own text drifted")
	}
	pwsh := pwshPath()
	if pwsh == "" {
		t.Log("SKIPPED the pwsh half of this guard (no pwsh on PATH): ci.yml's own reader is unverified by this run — named, not silent. The shell-reader half above still ran.")
		return
	}
	pwshScript := strings.ReplaceAll(strings.Join(pipeline, "\n"), "scripts/test/windows-required-tests.txt", absListPath) + "\n$required\n"
	pwshNames := splitNonEmptyLines(runPwsh(t, pwsh, pwshScript))
	assertSameNames(t, "the pwsh reader (.github/workflows/ci.yml's own $required pipeline)", goNames, pwshNames)
}

// ──────────────────────────────────────────────────────────────────────────
//  I-1: the "--- PASS: <name>" gate must be anchored to a TOP-LEVEL line,
//  never satisfied by a failed parent's own passing subtest. Tested here
//  against the REAL, extracted logic from both consumers, over a
//  synthetic log carrying exactly that shape.
// ──────────────────────────────────────────────────────────────────────────

// extractCiMissingPredicateLine returns the `{ ... }` predicate body of
// ci.yml's own `$missing = $required | Where-Object { ... }` line — the
// exact text the real gate evaluates per name, not a transcription.
func extractCiMissingPredicateLine(t *testing.T, ciYmlPath string) string {
	t.Helper()
	data, err := os.ReadFile(ciYmlPath)
	if err != nil {
		t.Fatalf("reading %s: %v", ciYmlPath, err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.Contains(line, "-notmatch") {
			continue
		}
		open := strings.IndexByte(line, '{')
		closeIdx := strings.LastIndexByte(line, '}')
		if open < 0 || closeIdx <= open {
			continue
		}
		return strings.TrimSpace(line[open+1 : closeIdx])
	}
	t.Fatalf("could not find ci.yml's own '-notmatch' predicate line — the extractor or ci.yml's own text drifted")
	return ""
}

// TestGateAnchorsOnTopLevelPassLinesNotSubtests pins review finding I-1:
// go test -v prints a parent as "--- PASS: Name (0.00s)" at column 0 and
// a subtest as "    --- PASS: Name/row (0.00s)", indented. An unanchored
// substring/regex match is satisfied by the subtest line even when the
// PARENT itself reports "--- FAIL: Name" — which is exactly the shape
// TestSlotVerifyUsesTheRecordedGenuineHash (ten rows) and
// TestSlotRevertIsIdempotentWhenTheGenuineIsAlreadyBack (ruling P11's own
// two additions) carry. This runs the REAL extracted shell function and
// the REAL extracted pwsh predicate against a fixture log built to
// contain precisely that shape, and asserts both correctly refuse the
// FAILED parent's name while accepting the genuinely PASSED one.
func TestGateAnchorsOnTopLevelPassLinesNotSubtests(t *testing.T) {
	root := repoRoot(t)
	const fixtureLog = "--- FAIL: TestFoo (0.00s)\n" +
		"    --- PASS: TestFoo/row1 (0.00s)\n" +
		"    --- FAIL: TestFoo/row2 (0.00s)\n" +
		"--- PASS: TestBar (0.01s)\n"

	logPath := filepath.Join(t.TempDir(), "fixture-win-test.log")
	if err := os.WriteFile(logPath, []byte(fixtureLog), 0o644); err != nil {
		t.Fatalf("writing fixture log: %v", err)
	}

	cases := []struct {
		name       string
		wantPassed bool
	}{
		{"TestFoo", false}, // the PARENT failed; a subtest's own PASS must not satisfy it
		{"TestBar", true},  // a genuine top-level PASS
	}

	shellScriptPath := filepath.Join(root, "scripts", "test", "run-windows-tests.sh")
	body := extractBashFunctionBody(t, shellScriptPath, "name_passed")
	for _, c := range cases {
		script := "name_passed() {\n" + body + "\n}\n" +
			fmt.Sprintf("if name_passed %s %s; then echo PASSED; else echo NOTPASSED; fi\n", shellQuote(c.name), shellQuote(logPath))
		got := strings.TrimSpace(runBash(t, script)) == "PASSED"
		if got != c.wantPassed {
			t.Errorf("shell name_passed(%q): got passed=%v, want %v (fixture log:\n%s)", c.name, got, c.wantPassed, fixtureLog)
		}
	}

	ciYmlPath := filepath.Join(root, ".github", "workflows", "ci.yml")
	predicate := extractCiMissingPredicateLine(t, ciYmlPath)
	pwsh := pwshPath()
	if pwsh == "" {
		t.Log("SKIPPED the pwsh half of this guard (no pwsh on PATH): ci.yml's own predicate is unverified by this run — named, not silent. The shell-reader half above still ran.")
		return
	}
	for _, c := range cases {
		script := fmt.Sprintf(
			"$log = Get-Content %s -Raw\n$_ = %s\n$missing = @($_) | Where-Object { %s }\nif ($missing) { Write-Output 'MISSING' } else { Write-Output 'FOUND' }\n",
			pwshStringLiteral(logPath), pwshStringLiteral(c.name), predicate,
		)
		gotMissing := strings.TrimSpace(runPwsh(t, pwsh, script)) == "MISSING"
		wantMissing := !c.wantPassed
		if gotMissing != wantMissing {
			t.Errorf("pwsh predicate for %q: got missing=%v, want %v (fixture log:\n%s)", c.name, gotMissing, wantMissing, fixtureLog)
		}
	}
}

// pwshStringLiteral produces a single-quoted PowerShell string literal
// (doubling an embedded single quote, PowerShell's own escape rule).
func pwshStringLiteral(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// ──────────────────────────────────────────────────────────────────────────
//  I-7: nothing previously guarded controller ruling P12's own
//  .gitignore fix (!scripts/test/, immediately after the bare "test*"
//  pattern) — a future tidy-up that dropped the negation would be
//  silent: new files under scripts/test/ would again be invisible to
//  `git status` and silently refused by a plain `git add`, which is
//  exactly how this task's own first pass nearly shipped a commit whose
//  message claimed files it did not contain.
// ──────────────────────────────────────────────────────────────────────────

// TestScriptsTestDirectoryIsNotGitIgnored asserts, via the real `git
// check-ignore`, that a brand-new file under scripts/test/ is NOT
// ignored. Falsifiable by deleting the "!scripts/test/" line from
// .gitignore: `git check-ignore -q` would then exit 0 (ignored) instead
// of 1, and this test would fail with that fact stated plainly.
func TestScriptsTestDirectoryIsNotGitIgnored(t *testing.T) {
	root := repoRoot(t)
	probe := filepath.Join("scripts", "test", "__windows_required_test_go_ignore_probe.tmp")

	cmd := exec.Command("git", "check-ignore", "-q", probe)
	cmd.Dir = root
	err := cmd.Run()
	if err == nil {
		t.Fatalf("scripts/test/ is git-ignored again: 'git check-ignore -q %s' exited 0 (ignored) — "+
			"a new file created there would be invisible to `git status` and silently dropped by a "+
			"plain `git add`, exactly the trap controller ruling P12 fixed. Check .gitignore still "+
			"carries '!scripts/test/' immediately after the bare 'test*' pattern.", probe)
		return
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("running 'git check-ignore -q %s': %v", probe, err)
	}
	if exitErr.ExitCode() != 1 {
		t.Fatalf("'git check-ignore -q %s' exited %d, want 1 (not ignored) or 0 (ignored) — git itself may have changed this command's contract", probe, exitErr.ExitCode())
	}
}

// ──────────────────────────────────────────────────────────────────────────
//  Round-2 re-review findings (not in the original review's ten):
//    N-2: cleanup must verify a removal by query, never report "removed"
//         unconditionally after a non-terminating Remove-Item failure.
//    UTF-16LE: the remote run's own log encoding must never be UTF-16LE
//         (Windows PowerShell 5.1's Tee-Object default), which defeats
//         both this script's own gate and ci.yml's identically.
// ──────────────────────────────────────────────────────────────────────────

// utf16LEFixture builds a byte-accurate UTF-16LE-with-BOM file (0xFF 0xFE,
// then each rune as a little-endian 16-bit code unit) — the exact shape
// Windows PowerShell 5.1's Tee-Object (no -Encoding parameter before
// PowerShell 6; defaults to "Unicode" = UTF-16LE) writes, confirmed by
// hand against a real `pwsh ... | Out-File -Encoding unicode` capture
// before this function was written. Used to PROVE the defect against
// real bytes, not to reason about encodings.
func utf16LEFixture(lines ...string) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0xFF, 0xFE})
	text := strings.Join(lines, "\n") + "\n"
	for _, r := range text {
		for _, u := range utf16.Encode([]rune{r}) {
			buf.WriteByte(byte(u))
			buf.WriteByte(byte(u >> 8))
		}
	}
	return buf.Bytes()
}

// TestRemoteLogIsNeverUTF16Encoded pins the round-2 re-review's readiness
// blocker: the remote run is `ssh … powershell …` — Windows PowerShell
// 5.1, not pwsh — and 5.1's Tee-Object defaults to UTF-16LE, which
// defeats a single-byte-assuming `grep`/`-notmatch` completely. ci.yml is
// immune only because its own step is `shell: pwsh` (PowerShell 7,
// UTF8NoBOM by default); this script's remote step is the one place the
// distinction is load-bearing.
//
// First proves the defect is real, against a byte-accurate UTF-16LE
// fixture and the REAL extracted name_passed() — not a claim about what
// "should" happen with such a file. Then asserts the shipped script never
// produces that shape: no Tee-Object anywhere in the remote-run
// construction, and -Encoding ascii specified on the Out-File that
// replaced it.
func TestRemoteLogIsNeverUTF16Encoded(t *testing.T) {
	root := repoRoot(t)

	fixture := utf16LEFixture(
		"--- FAIL: TestFoo (0.00s)",
		"    --- PASS: TestFoo/row1 (0.00s)",
		"--- PASS: TestBar (0.01s)",
	)
	if len(fixture) < 2 || fixture[0] != 0xFF || fixture[1] != 0xFE {
		t.Fatalf("utf16LEFixture did not produce a real UTF-16LE-with-BOM file: first bytes %v", fixture[:min(2, len(fixture))])
	}
	logPath := filepath.Join(t.TempDir(), "utf16-fixture.log")
	if err := os.WriteFile(logPath, fixture, 0o644); err != nil {
		t.Fatalf("writing UTF-16LE fixture: %v", err)
	}

	scriptPath := filepath.Join(root, "scripts", "test", "run-windows-tests.sh")
	body := extractBashFunctionBody(t, scriptPath, "name_passed")
	script := "name_passed() {\n" + body + "\n}\n" +
		fmt.Sprintf("if name_passed %s %s; then echo PASSED; else echo NOTPASSED; fi\n", shellQuote("TestBar"), shellQuote(logPath))
	got := strings.TrimSpace(runBash(t, script))
	if got != "NOTPASSED" {
		t.Fatalf("expected a byte-accurate UTF-16LE fixture to defeat name_passed even for a genuinely-passing name %q (demonstrating the exact defect this runner must never reproduce), got %q — either grep learned to read UTF-16LE, or this fixture is not really UTF-16LE", "TestBar", got)
	}

	data, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("reading %s: %v", scriptPath, err)
	}
	text := string(data)
	if strings.Contains(text, "Tee-Object -FilePath") {
		t.Errorf("%s still pipes the remote test run through Tee-Object -FilePath — Windows PowerShell 5.1's own default encoding for it is UTF-16LE, which the check above just proved defeats the gate completely", scriptPath)
	}
	if !strings.Contains(text, "-Encoding ascii") {
		t.Errorf("%s no longer specifies -Encoding ascii on the remote log write — the log's encoding is unverified again", scriptPath)
	}
}

// TestCleanupVerifiesRemovalByQueryNotByAssumption pins N-2: cleanup()
// must prove a removal by querying Test-Path AFTER Remove-Item, and must
// never print "removed <path>" when the path is still there. Runs the
// REAL extracted cleanup() body from the shipped script, with a local
// `remote_ps` shell function substituted for the script's own transport
// seam — the substitute's only job is to feed cleanup()'s own heredoc to a
// REAL local pwsh via a temp .ps1 file (never re-implementing cleanup()'s own
// PowerShell text), so this test exercises the actual shipped logic
// against actual local directories, with no network and no host.
func TestCleanupVerifiesRemovalByQueryNotByAssumption(t *testing.T) {
	root := repoRoot(t)
	pwsh := pwshPath()
	if pwsh == "" {
		t.Skip("no pwsh on PATH: this guard needs a real PowerShell to execute the extracted cleanup() logic")
	}
	scriptPath := filepath.Join(root, "scripts", "test", "run-windows-tests.sh")
	body := extractBashFunctionBody(t, scriptPath, "cleanup")

	runCleanup := func(t *testing.T, remoteRoot, workdir string) string {
		t.Helper()
		shim := filepath.Join(t.TempDir(), "ssh-shim-input.ps1")
		script := "set -u\n" +
			"REMOTE_ROOT=" + shellQuote(remoteRoot) + "\n" +
			"WORKDIR=" + shellQuote(workdir) + "\n" +
			"SSH_BASE_OPTS=\"\"\n" +
			"RD_WIN_SSH_OPTS=\"\"\n" +
			"RD_WIN_HOST=\"unused-by-this-shim\"\n" +
			"ssh() {\n  echo 'the extracted cleanup() must go through remote_ps, never ssh directly' >&2\n  exit 97\n}\n" +
			"remote_ps() {\n  cat > " + shellQuote(shim) + "\n  " + shellQuote(pwsh) + " -NoProfile -NonInteractive -File " + shellQuote(shim) + "\n}\n" +
			"cleanup() {\n" + body + "\n}\n" +
			"cleanup\n"
		out, err := exec.Command("bash", "-c", script).CombinedOutput()
		if err != nil {
			// cleanup() is allowed to exit non-zero in the failure case
			// (that is the point); only a shell SYNTAX error should fail
			// the test outright, which a non-zero exit alone does not
			// distinguish — the assertions below check behaviour, not
			// exit code.
			t.Logf("extracted cleanup() exited non-zero (expected in the failure-case subtest): %v", err)
		}
		return string(out)
	}

	t.Run("RemovableDirectoryIsActuallyRemoved", func(t *testing.T) {
		target := filepath.Join(t.TempDir(), "scratch")
		if err := os.MkdirAll(target, 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		out := runCleanup(t, target, t.TempDir())
		if !strings.Contains(out, "removed "+target) {
			t.Errorf("expected cleanup to report removal of %s; got:\n%s", target, out)
		}
		if strings.Contains(out, "CLEANUP FAILED") {
			t.Errorf("cleanup reported CLEANUP FAILED for a directory it could actually remove; got:\n%s", out)
		}
		if _, err := os.Stat(target); !os.IsNotExist(err) {
			t.Errorf("expected %s to be gone after cleanup, stat error: %v", target, err)
		}
	})

	t.Run("UnremovableDirectoryIsReportedFailedNeverRemoved", func(t *testing.T) {
		parent := t.TempDir()
		target := filepath.Join(parent, "scratch")
		if err := os.MkdirAll(target, 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		// Removing a child requires write+execute on the PARENT; denying
		// write on the parent reproduces the re-review's own "locked
		// file/long path/AV scan" class of real-world Remove-Item failure
		// without needing any of those specific causes.
		if err := os.Chmod(parent, 0o500); err != nil {
			t.Fatalf("Chmod: %v", err)
		}
		t.Cleanup(func() { os.Chmod(parent, 0o700) })

		out := runCleanup(t, target, t.TempDir())
		if !strings.Contains(out, "CLEANUP FAILED") {
			t.Errorf("expected a loud CLEANUP FAILED message when removal genuinely fails; got:\n%s", out)
		}
		if strings.Contains(out, "removed "+target) {
			t.Errorf("cleanup claimed removal of a directory it could not remove — this is the exact defect N-2 pins; got:\n%s", out)
		}
		if _, err := os.Stat(target); err != nil {
			t.Errorf("expected %s to still exist (the removal should have failed), stat error: %v", target, err)
		}
	})
}

// mpSuppressingCmdlets are the Defender cmdlets that would SUPPRESS or
// erase a detection rather than merely read one — never allowed anywhere
// in this script. Exclusion-list cmdlets are included: adding an
// exclusion for the scratch dir so this script's own shipped evasion
// content stops being seen is the exact dishonesty named in this task's
// own dispatch, not a narrower case of the same read.
var mpSuppressingCmdlets = []string{
	"Add-MpPreference",
	"Set-MpPreference",
	"Remove-MpPreference",
	"Remove-MpThreatDetection",
	"Clear-MpThreatDetection",
	"Set-MpThreatDetection",
}

// TestDefenderDetectionCountIsMeasuredNeverSuppressed pins the
// controller's own host-verification finding: this run's own checkout
// (which ships the catalogue's evasion content, e.g.
// static/evasion.gohtml) tripped a Defender detection the project's
// published baseline did not account for. The runner must MEASURE that
// — a before/after (Get-MpThreatDetection | Measure-Object).Count query
// and a printed delta — and must never contain a cmdlet that would
// suppress or erase it. The query itself needs a real host and is
// deliberately NOT executed by this test or by this round's own
// verification; see the report for that choice stated explicitly.
func TestDefenderDetectionCountIsMeasuredNeverSuppressed(t *testing.T) {
	root := repoRoot(t)
	scriptPath := filepath.Join(root, "scripts", "test", "run-windows-tests.sh")
	data, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("reading %s: %v", scriptPath, err)
	}
	text := string(data)

	if !strings.Contains(text, "Get-MpThreatDetection") {
		t.Errorf("%s no longer queries Get-MpThreatDetection at all — the Defender detection count this run causes is unmeasured", scriptPath)
	}
	if n := strings.Count(text, "defender_detection_count"); n < 3 { // 1 definition + at least 2 call sites (before/after)
		t.Errorf("%s defines or calls defender_detection_count %d time(s), want at least 3 (one definition, a before call, an after call) — expected a BEFORE and an AFTER measurement, not one bare count", scriptPath, n)
	}
	if !strings.Contains(text, "defender_delta") {
		t.Errorf("%s computes no defender_delta — a before/after count with no delta printed is not the measurement the controller asked for", scriptPath)
	}
	if !strings.Contains(text, "evasion") {
		t.Errorf("%s never explains a non-zero Defender delta as expected (the shipped checkout's own evasion content) — an unexplained non-zero delta reads as an anomaly to chase rather than the known, honest trace this run leaves", scriptPath)
	}

	for _, cmdlet := range mpSuppressingCmdlets {
		if strings.Contains(text, cmdlet) {
			t.Errorf("%s contains %q — a Defender detection-suppressing or exclusion-list-modifying cmdlet has no place here: manipulating the exclusion list so this run's own shipped content stops being seen, or erasing detection history, is the dishonesty this project forbids, not a fix", scriptPath, cmdlet)
		}
	}
}

// ──────────────────────────────────────────────────────────────────────────
//  Round-3 re-review findings:
//    N-3 (Critical): defender_before/defender_after carry the same
//         trailing '\r' REMOTE_ROOT already needed stripping, which
//         broke `defender_delta=$(( after - before ))` under
//         `set -euo pipefail` and killed the run AFTER the log was
//         pulled back but BEFORE the 55-name gate — no run could ever
//         produce a verdict.
//    N-4 (Important): a failed read-only Defender query must report
//         "unknown" and let the run continue, never abort it.
// ──────────────────────────────────────────────────────────────────────────

// TestDefenderCountStripsCRAndNeverAbortsTheRun runs the REAL extracted
// defender_count_or_unknown() (which itself calls the real extracted
// defender_detection_count()) against a local `remote_ps` shim that emits
// CRLF-terminated numbers — the exact shape PowerShell's own
// Write-Output leaves after "$(...)" strips only the trailing '\n',
// reproducing N-3's own failure mode byte-for-byte — and against a shim
// that fails outright, reproducing N-4's. Both must leave the REAL
// extracted report_defender_delta() able to run to completion under
// `set -euo pipefail` without the shell dying first.
func TestDefenderCountStripsCRAndNeverAbortsTheRun(t *testing.T) {
	root := repoRoot(t)
	scriptPath := filepath.Join(root, "scripts", "test", "run-windows-tests.sh")
	countBody := extractBashFunctionBody(t, scriptPath, "defender_detection_count")
	orUnknownBody := extractBashFunctionBody(t, scriptPath, "defender_count_or_unknown")
	reportBody := extractBashFunctionBody(t, scriptPath, "report_defender_delta")

	// runWithShim: remote_ps() is overridden to run psBehaviour instead of a
	// real network call — defender_detection_count's own body still calls the
	// real "remote_ps <<'PS1' … PS1" construct; only the `remote_ps` name
	// itself resolves to the shim. A direct `ssh` is stubbed to fail loudly,
	// so a future edit that bypasses the transport seam reds here instead of
	// quietly reaching for the network.
	runWithShim := func(t *testing.T, psBehaviour string) string {
		t.Helper()
		script := "set -euo pipefail\n" +
			"SSH_BASE_OPTS=\"\"\n" +
			"RD_WIN_SSH_OPTS=\"\"\n" +
			"RD_WIN_HOST=\"unused-by-this-shim\"\n" +
			"ssh() {\n  echo 'the extracted Defender query must go through remote_ps, never ssh directly' >&2\n  return 97\n}\n" +
			"remote_ps() {\n" + psBehaviour + "\n}\n" +
			"defender_detection_count() {\n" + countBody + "\n}\n" +
			"defender_count_or_unknown() {\n" + orUnknownBody + "\n}\n" +
			"report_defender_delta() {\n" + reportBody + "\n}\n" +
			"defender_before=\"$(defender_count_or_unknown)\"\n" +
			"echo \"    detections before: ${defender_before}\"\n" +
			"echo \"==> [1/4] cross-compiling (this line must still be reached)\"\n" +
			"defender_after=\"$(defender_count_or_unknown)\"\n" +
			"report_defender_delta \"${defender_before}\" \"${defender_after}\"\n" +
			"echo \"=== THE NAME GATE WOULD RUN HERE ===\"\n"
		out, err := exec.Command("bash", "-c", script).CombinedOutput()
		if err != nil {
			t.Fatalf("script exited non-zero (it must reach the name-gate marker regardless of the Defender query's own outcome): %v\noutput:\n%s", err, out)
		}
		return string(out)
	}

	t.Run("CRLFCountsStillArithmeticAndReachTheGate", func(t *testing.T) {
		// A stateful shim: first invocation answers "3\r\n", every
		// later one "4\r\n" — reproducing a genuine before/after
		// change, both ends CRLF-terminated exactly as PowerShell's
		// Write-Output leaves them.
		shim := `if [ ! -f /tmp/n3-shim-called ]; then touch /tmp/n3-shim-called; printf '3\r\n'; else printf '4\r\n'; fi`
		t.Cleanup(func() { os.Remove("/tmp/n3-shim-called") })
		os.Remove("/tmp/n3-shim-called")
		out := runWithShim(t, shim)
		if !strings.Contains(out, "=== THE NAME GATE WOULD RUN HERE ===") {
			t.Fatalf("the real-time name gate marker was never reached; output:\n%s", out)
		}
		if !strings.Contains(out, "delta: 1") {
			t.Errorf("expected a computed delta of 1 (4 - 3) despite the CRLF terminators; got:\n%s", out)
		}
		if strings.Contains(out, "invalid arithmetic operator") || strings.Contains(out, "unbound variable") {
			t.Errorf("the CRLF defeated the arithmetic exactly as N-3 described; got:\n%s", out)
		}
	})

	t.Run("FailedQueryReportsUnknownAndStillReachesTheGate", func(t *testing.T) {
		out := runWithShim(t, "return 255")
		if !strings.Contains(out, "=== THE NAME GATE WOULD RUN HERE ===") {
			t.Fatalf("a failed read-only Defender query must never prevent the name gate from running; output:\n%s", out)
		}
		if !strings.Contains(out, "detections before: unknown") {
			t.Errorf("expected the honest 'unknown' state for a failed query, got:\n%s", out)
		}
		if strings.Contains(out, "detections before: 0") {
			t.Errorf("a failed query must never be reported as a zero count; got:\n%s", out)
		}
	})

	// Wiring check: extracting defender_count_or_unknown/
	// report_defender_delta and running THEM in isolation (above) cannot
	// detect a script whose two real call sites quietly kept calling the
	// unwrapped defender_detection_count() directly — exactly the shape
	// of the pre-N-3 bug, and a mutation this test's own isolated
	// extraction is blind to. Checked separately, on the whole file.
	data, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("reading %s: %v", scriptPath, err)
	}
	text := string(data)
	if strings.Count(text, `defender_before="$(defender_count_or_unknown)"`) != 1 {
		t.Errorf("%s's own defender_before assignment no longer calls defender_count_or_unknown() — it must, not the raw defender_detection_count(), or N-3's CR strip and N-4's failure tolerance are defined but never actually used", scriptPath)
	}
	if strings.Count(text, `defender_after="$(defender_count_or_unknown)"`) != 1 {
		t.Errorf("%s's own defender_after assignment no longer calls defender_count_or_unknown() — same hazard as defender_before, the other endpoint", scriptPath)
	}
	if !strings.Contains(text, `report_defender_delta "${defender_before}" "${defender_after}"`) {
		t.Errorf("%s no longer calls report_defender_delta with both endpoints — the delta would be computed inline again, unprotected by the numeric check", scriptPath)
	}
}
