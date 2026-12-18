package command

// Task 8b (2026-11-09), round 2 — the structural guard for the asymmetry
// that produced six leaked `rdtest-dllproxy-scan-<unixnano>` values in a
// real lab host's HKCU\...\Run key. See dllProxyScanRunKeyFixture's own
// comment (persist_apply_dllproxy_windows_test.go) for the fix to the
// ONE site this guard is about; see this task's own report
// (.superpowers/sdd/2026-11-07-hijack-hunt-visualisation/task-8b-report.md)
// for the review round that reshaped this file.
//
// THE ASYMMETRY THIS GUARD ENCODES, inventoried rather than assumed:
// every unix and darwin persistence test in pkg/command redirects the
// position it writes into a sandbox with t.Setenv("HOME", ...) —
// persist_apply_unix_test.go, persist_test.go, persist_apply_test.go and
// persist_apply_dylibproxy_darwin_test.go between them call t.Setenv
// ("HOME", ...) 3+2+4+8 times, and the darwin file alone uses
// t.TempDir() 93 times. A Windows per-user Run value (and, per round 2's
// own review, a scheduled task created via schtasks, or a startup-folder
// drop under a path that is NOT resolved from an environment variable —
// persist_probe_windows.go's own startup-folder probe reads %APPDATA%,
// which IS t.Setenv-able, so that fourth position does not share this
// hole today) cannot be redirected that way. That is exactly why
// dllProxyScanRunKeyFixture, alone among this package's persistence-
// family fixtures, ever had to lean on a teardown that survives process
// death, and why the per-run unixnano name it used to generate was the
// wrong answer: t.Cleanup is a guarantee for a process that SURVIVES,
// and the lab host's own EDR (Fibratus — see
// dllProxyRequireRegistryRunKeyWrite) kills this one dead mid-test.
//
// ROUND 2 OF REVIEW FOUND THREE STRUCTURAL GAPS IN ROUND 1'S OWN GUARD,
// each a version of the same mistake this project keeps re-making — "a
// guard that forbids a list of names in one declaration shape gets
// evaded by the next shape" — and each fixed below, by name:
//
//  1. The census only ever parsed pkgs["command"] from
//     parser.ParseDir(fset, ".", nil, 0) — a `package command_test` file
//     (the ordinary Go external-test-package convention, not an
//     evasion) dropped into pkg/command's own directory parses into a
//     SEPARATE map entry, pkgs["command_test"], which the census never
//     looked at. Fixed by abandoning package-grouped parsing entirely:
//     allRepoTestGoFiles below walks every *_test.go file in the whole
//     module from its root and parses each with parser.ParseFile
//     directly — which also makes the CHECKED scope finally match what
//     realPersistenceWriteAllowlist's own reason already CLAIMED (a
//     repo-wide inventory), rather than one package's directory.
//  2. namedCallableBodiesIn only recognised `var name = ...` at the top
//     level, not `const name = ...` — `const probeSchtasksBin =
//     "schtasks"` was invisible to this guard for no reason connected to
//     what it names, only to which token introduced it. Fixed by
//     accepting token.CONST alongside token.VAR below.
//  3. The literal-primitive scan only recognised "schtasks" as an EXACT,
//     bare string anywhere in a body — `exec.Command("reg", "add",
//     `HKCU\...\CurrentVersion\Run`, ...)` and `exec.Command
//     ("powershell", ..., "New-ItemProperty -Path
//     'HKCU:\...\CurrentVersion\Run' ...")` both reach the SAME real Run
//     key through a shell, naming neither "schtasks" nor any Go
//     identifier referencesMethodNamed could see. Fixed by adding a
//     SECOND literal check, scoped to exec.Command/exec.CommandContext's
//     own argument list, for the real position's own path fragments —
//     see realPersistenceWriteShellCommandFragments' own comment for why
//     it is scoped to the call's arguments rather than scanned bare
//     everywhere the way "schtasks" is, which is a real, stated boundary
//     and not an oversight (pkg/scanengine/strings_test.go's own
//     TestExtractIndicators feeds the literal bytes
//     "HKLM\...\CurrentVersion\Run" to a string-indicator EXTRACTOR as
//     test input — never executes it, never writes anywhere — and a
//     bare scan for that fragment would flag an unrelated, correct test
//     as if it were this task's own finding).
//
// ROUND 2 ALSO FOUND THE ALLOWLIST ITSELF WAS A CITATION, NOT A CONTRACT:
// the reviewer reverted dllProxyScanRunKeyFixture's own fix (put
// time.Now().UnixNano() back, removed the DeleteValue call) INSIDE the
// allowlisted declaration, and both guards stayed green, because nothing
// ever read the allowlist's own reason string to check it was still
// true. requireRegistryWriteContract below fixes that: any allowlisted
// declaration that references a registry create/write method must ALSO
// reference DeleteValue OUTSIDE any t.Cleanup closure (a DeleteValue
// reachable only through t.Cleanup is exactly "relies solely on
// t.Cleanup," the property this whole task exists to forbid) and must
// reference neither time.Now nor UnixNano. The allowlist's prose still
// explains WHY the exemption is granted; this converts "and it still
// does what it says" from an assumption into something this guard
// checks every run.
//
// WHAT THIS GUARD DELIBERATELY DOES NOT RE-PROVE: that the LaunchAgents/
// LaunchDaemons writes in persist_apply_dylibproxy_darwin_test.go, and
// the plain file writes every unix test makes, are sandboxed. That is
// already independently true (t.Setenv("HOME", ...) precedes every one
// of them, by inspection — this task's own inventory, repeated above),
// and is a property of WHERE a path points, not of WHICH primitive wrote
// it (os.WriteFile is also how t.TempDir()-backed fixtures write their
// own fully sandboxed content, so flagging the primitive would flag
// nearly every fixture in this package). A future task that wants that
// property checked mechanically, rather than by citation, needs a
// different shape of guard — one that reads the HOME/XDG-redirecting
// t.Setenv calls, not the file-write primitives — and this file does not
// attempt it.

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// realPersistenceWriteMethods are the registry.Key methods that put a
// value into a REAL, non-sandboxed Windows registry hive — exhaustively
// enumerated from vendor/golang.org/x/sys/windows/registry/value.go's own
// `func (k Key) Set...` set, plus CreateKey (the call that opens or
// creates the key a Set method then writes into), and CreateService /
// ChangeServiceConfig — the same class of position (a service, naming a
// real binary the SCM will launch) as a Run key, named by the brief
// itself; no test in this package calls either one today (grep
// confirms it), and the cost of listing both now is two words.
//
// Matched by referencesMethodNamed, which looks at the SELECTOR NAME
// only (sel.Name in x.Method(...)), not the receiver and not the
// package: registry.Key's and mgr.Mgr's own method sets are what makes
// something a real-position write, regardless of what the receiving
// variable or the importing package's own name or alias is.
var realPersistenceWriteMethods = []string{
	"CreateKey",
	"SetStringValue",
	"SetDWordValue",
	"SetQWordValue",
	"SetExpandStringValue",
	"SetStringsValue",
	"SetBinaryValue",
	"CreateService",
	"ChangeServiceConfig",
}

// realPersistenceWriteBareLiteralFragments are literal fragments that
// name a real-persistence-write primitive wherever they are SPELLED OUT,
// in any top-level declaration this file can reach — not only inside a
// call's own argument list. "schtasks" (persist.go's own
// windowsPersistInstall passes it, bare, to exec.Command to create a
// real scheduled task) is scanned this way, deliberately, to close the
// declaration-shape gap round 2 found: `const probeSchtasksBin =
// "schtasks"` names the primitive at the DECLARATION, regardless of how
// (or whether) anything in this file later passes that identifier to
// exec.Command, and a scan keyed to the call site alone would miss it
// if the identifier were renamed between the two. This bare, call-
// agnostic scan costs nothing extra here: confirmed by grep (case-
// insensitively — finding A2.2 below), this guard's own file is the
// ONLY *_test.go file in the whole repo containing the substring
// "schtasks" in any spelling (755 *_test.go files measured 2026-11-12);
// dllProxyScanRunKeyFixture, the one allowlisted fixture, is caught by
// CreateKey/SetStringValue, not by this literal, and contains no
// spelling of "schtasks" itself. Corrected here (round 3 review M4):
// an earlier revision of this comment claimed the fixture ALSO
// contained the substring, which was never true.
//
// Matched case-insensitively by referencesLiteralFragment (finding
// A2.2): `exec.Command("SCHTASKS", "/Create", ...)` reaches the exact
// same real scheduled-task position as the lower-case spelling, because
// Windows resolves a binary name passed to CreateProcess without regard
// to case — "schtasks" below is spelled lower-case only because that is
// what persist.go's own windowsPersistInstall happens to use today, not
// because any other spelling is safe.
var realPersistenceWriteBareLiteralFragments = []string{
	"schtasks",
}

// realPersistenceWriteShellCommandFragments are literal fragments that
// name a real persistence POSITION when they appear inside an argument
// to exec.Command or exec.CommandContext — round 2's fix for shell-
// mediated real writes that never name "schtasks" at all:
// `exec.Command("reg", "add", `HKCU\...\CurrentVersion\Run`, "/v", ...)`
// and `exec.Command("powershell", "-Command", "New-ItemProperty -Path
// 'HKCU:\...\CurrentVersion\Run' ...")` both reach the SAME real Run key
// dllProxyScanRunKeyFixture does, through a shell rather than through
// registry.Key's own methods.
//
// SCOPED TO exec.Command'S OWN ARGUMENTS, deliberately, and this is a
// real cost, stated rather than hidden: a bare, call-agnostic scan for
// `CurrentVersion\Run` the way "schtasks" above is scanned would ALSO
// match pkg/scanengine/strings_test.go's own TestExtractIndicators,
// which feeds that exact byte string to a string-indicator EXTRACTOR as
// test input — never executes it, never writes anywhere — and flagging
// it would be a false positive against an unrelated, correct test, not
// a finding this task is about. Shell-mediated writes necessarily reach
// the shell through exec.Command or exec.CommandContext in Go (there is
// no other sanctioned way in this codebase to spawn one), so scoping to
// THEIR OWN argument list is the right boundary, not a weaker one in
// practice — but it is still a boundary: a path fragment handed to
// exec.Command through a renamed identifier (`path := runKeyPath;
// exec.Command("reg", "add", path, ...)`) is not resolved back to its
// own declaration by execCommandArgContainsFragment and would not be
// caught. "schtasks" above does not share this hole, because it is rare
// enough in this repo's test corpus to scan everywhere without that
// cost; these two fragments are not.
//
// Matched case-insensitively by execCommandArgContainsFragment (round 3
// review Important 2, the same reasoning as finding A2.2 above): a
// Windows registry key path is resolved case-insensitively too, so
// `HKCU\software\microsoft\windows\currentversion\run` reaches the
// same real position as the canonical-cased spelling below.
var realPersistenceWriteShellCommandFragments = []string{
	`CurrentVersion\Run`,
	`Start Menu\Programs\Startup`,
}

// realPersistenceWriteAllowance names one (file, top-level declaration)
// pair this repo's test suite is permitted to write a real,
// non-sandboxed persistence position from, and the reason it is safe to.
// file is a SLASH-SEPARATED PATH RELATIVE TO THE MODULE ROOT (e.g.
// "pkg/command/persist_apply_dllproxy_windows_test.go"), not a bare
// basename — round 2's own repo-wide walk means two files with the same
// basename in different packages are now both in scope, and a bare name
// would no longer uniquely identify either. Every entry here is a claim
// about ONE declaration's body, not a general exemption for its file —
// the same discipline huntWindowsRawCallAllowlist
// (pkg/dllhunt/presence_test.go) already documents.
type realPersistenceWriteAllowance struct {
	file, decl, reason string
}

var realPersistenceWriteAllowlist = []realPersistenceWriteAllowance{
	{
		file: "pkg/command/persist_apply_dllproxy_windows_test.go",
		decl: "dllProxyScanRunKeyFixture",
		reason: "the only test fixture in this package — and, per this task's own repo-wide " +
			"inventory (grep for SetStringValue/SetDWordValue/SetBinaryValue/SetExpandStringValue/" +
			"SetStringsValue/SetQWordValue/registry.CreateKey/schtasks across every *_test.go in " +
			"the module, and now CHECKED repo-wide by this guard's own walk, not merely claimed), " +
			"the only one anywhere in the repo — that writes a real, non-sandboxed persistence " +
			"position: a per-user HKCU Run value. Every other persistence-family test redirects " +
			"its own position into a sandbox with t.Setenv(\"HOME\", ...); the registry cannot be " +
			"redirected that way. This function writes under one of two FIXED names " +
			"(dllProxyScanRunKeyNamePrimary/Secondary, not a time.Now()-derived one) and deletes " +
			"any value already sitting under that name BEFORE writing, which is what makes the " +
			"value removable even when the writing process is killed mid-test — requireRegistryWriteContract " +
			"below checks that claim is still true, every run, rather than trusting this sentence.",
	},
}

// namedCallableBody pairs a name attribution with the piece of code that
// name owns — a *ast.FuncDecl's own body, or the whole value expression
// of a package-level `var name = ...` or `const name = ...` declaration.
type namedCallableBody struct {
	Name string
	Body ast.Node
}

// namedCallableBodiesIn walks f's top-level declarations only (a body
// nested inside an already-named declaration — a local closure, a `for`
// loop — is reached by ast.Inspect descending into it from there, so it
// needs no separate top-level entry) and returns one entry per
// declaration shape that can hold a reference to a primitive and be
// reached by a name: every *ast.FuncDecl (function or method, receiver
// or not), and every package-level `var name = ...` OR `const name =
// ...` declaration's value expression.
//
// BOTH token.VAR AND token.CONST, which round 1 of this task's guard did
// not do (round 2's Important 2): `const probeSchtasksBin = "schtasks"`
// is Go's grammar for a *ast.GenDecl with Tok == token.CONST, identical
// in every other respect to the `var` shape the original scan already
// covered, and nothing about which keyword introduces a declaration
// changes whether the value it holds is a real-persistence-write
// primitive.
func namedCallableBodiesIn(f *ast.File) []namedCallableBody {
	var out []namedCallableBody
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Body == nil {
				continue
			}
			out = append(out, namedCallableBody{Name: d.Name.Name, Body: d.Body})
		case *ast.GenDecl:
			if d.Tok != token.VAR && d.Tok != token.CONST {
				continue
			}
			for _, spec := range d.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, val := range vs.Values {
					if i >= len(vs.Names) {
						continue
					}
					out = append(out, namedCallableBody{Name: vs.Names[i].Name, Body: val})
				}
			}
		}
	}
	return out
}

// referencesMethodNamed reports whether node's subtree contains a
// selector expression (`x.Method`, anywhere — called or not) whose
// SELECTOR name equals method, for ANY x. Unlike a call-shaped scan
// keyed to a specific receiver or package name, this survives a renamed
// receiver variable (dllProxyScanRunKeyFixture itself uses two: k for
// the open handle, k2 inside its t.Cleanup closure) and a renamed or
// aliased import of the registry package — the method name on
// registry.Key's own type is what makes the write real, not what the
// local variable or import is called.
func referencesMethodNamed(node ast.Node, method string) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if found {
			return false
		}
		if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == method {
			found = true
			return false
		}
		return true
	})
	return found
}

// referencesPackageSelector reports whether node's subtree references a
// SPECIFIC "pkg.Name" selector — e.g. "time.Now" — where pkg is the
// literal import identifier. Used only for time.Now, which is specific
// enough (unlike a bare method name) that requiring the package
// qualifier avoids flagging an unrelated type's own differently-scoped
// Now() method.
func referencesPackageSelector(node ast.Node, want string) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if found {
			return false
		}
		if sel, ok := n.(*ast.SelectorExpr); ok {
			if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name+"."+sel.Sel.Name == want {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

// referencesLiteralFragment reports whether node's subtree contains a
// string literal whose UNQUOTED value CONTAINS want, anywhere — not
// scoped to any particular call. See
// realPersistenceWriteBareLiteralFragments' own comment for why this is
// safe to use bare (only for "schtasks") and why the shell-command
// fragments below are NOT scanned this way.
//
// Case-folded at the comparison site, on BOTH sides (finding A2.2): the
// fragment itself (strings.ToLower(want)) and every scanned string
// literal (strings.ToLower(v)). Windows resolves a binary name passed
// to exec.Command case-INsensitively — SCHTASKS.exe, SchTasks.exe and
// schtasks.exe are the same real position to CreateProcess — so a
// comparison that only matched the one spelling "schtasks" happens to
// be spelled with today would let exec.Command("SCHTASKS", "/Create",
// ...) write the identical real scheduled task while reading as clean.
// Folding both sides, not only the scanned text, makes this guard's
// reach match the PRIMITIVE's reach (case-insensitive) rather than its
// own typography (one fixed spelling).
func referencesLiteralFragment(node ast.Node, want string) bool {
	found := false
	wantFolded := strings.ToLower(want)
	ast.Inspect(node, func(n ast.Node) bool {
		if found {
			return false
		}
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		v, err := strconv.Unquote(lit.Value)
		if err == nil && strings.Contains(strings.ToLower(v), wantFolded) {
			found = true
			return false
		}
		return true
	})
	return found
}

// execCommandArgContainsFragment reports whether node's subtree contains
// a call to exec.Command or exec.CommandContext with a string argument
// literal CONTAINING fragment. See
// realPersistenceWriteShellCommandFragments' own comment for the full
// reasoning and the stated boundary (an argument passed through a
// renamed identifier is not resolved back to its own declaration).
//
// Case-folded at the comparison site, on BOTH sides, for the SAME
// reason referencesLiteralFragment is (round 3 review Important 2):
// Windows resolves a REGISTRY KEY PATH case-insensitively too, not only
// a binary name — `exec.Command("reg", "add",
// `HKCU\software\microsoft\windows\currentversion\run`, ...)` reaches
// the exact same real Run key as the canonical-cased spelling. The
// first revision of this task folded only the "schtasks" scanner
// (referencesLiteralFragment) and left this one, its sibling in the
// same file, comparing case-sensitively — the identical finding
// (A2.2: "the guard's reach matches its typography, not the
// primitive's reach") in the second of the two literal scanners. The
// fold does not widen the stated pkg/scanengine/strings_test.go
// boundary (realPersistenceWriteShellCommandFragments' own comment):
// that test's literal is not inside an exec.Command call at all, so it
// is excluded by the SCOPE (exec.Command's own arguments) regardless of
// case-folding.
func execCommandArgContainsFragment(node ast.Node, fragment string) bool {
	found := false
	fragmentFolded := strings.ToLower(fragment)
	ast.Inspect(node, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkg, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		name := pkg.Name + "." + sel.Sel.Name
		if name != "exec.Command" && name != "exec.CommandContext" {
			return true
		}
		for _, arg := range call.Args {
			lit, ok := arg.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				continue
			}
			v, uerr := strconv.Unquote(lit.Value)
			if uerr == nil && strings.Contains(strings.ToLower(v), fragmentFolded) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

// hitNamesFor runs the full catalogue of real-persistence-write checks
// (registry.Key/mgr.Mgr methods, the bare "schtasks" literal, the
// exec.Command shell-command fragments) against one declaration's body
// and returns the names of whichever matched, for the main guard's own
// per-declaration decision and — fed a synthetic fixture instead of a
// real repo file — for the allowlist-contract tests below, so both
// reach the SAME classification logic rather than a hand-duplicated
// copy that could drift from it.
func hitNamesFor(body ast.Node) []string {
	var hitNames []string
	for _, method := range realPersistenceWriteMethods {
		if referencesMethodNamed(body, method) {
			hitNames = append(hitNames, method)
		}
	}
	for _, frag := range realPersistenceWriteBareLiteralFragments {
		if referencesLiteralFragment(body, frag) {
			hitNames = append(hitNames, `"`+frag+`"`)
		}
	}
	for _, frag := range realPersistenceWriteShellCommandFragments {
		if execCommandArgContainsFragment(body, frag) {
			hitNames = append(hitNames, `exec.Command(...) arg containing "`+frag+`"`)
		}
	}
	return hitNames
}

// moduleRootDir walks up from the current working directory (go test
// always runs with the package's own source directory as cwd) until it
// finds go.mod, and returns that directory — the repo's single module
// root (confirmed by `find . -name go.mod -not -path './vendor/*'`
// returning exactly one result). Round 2's own fix for Important 1: the
// original guard only ever parsed its OWN package directory, which
// could not see a sibling `package command_test` file, and did not
// match realPersistenceWriteAllowlist's own reason text, which already
// claimed a repo-wide inventory.
func moduleRootDir(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd: %v — this guard is now blind", err)
	}
	for {
		if _, serr := os.Stat(filepath.Join(dir, "go.mod")); serr == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("walked up from %s to the filesystem root without finding go.mod — "+
				"this guard is now blind", dir)
		}
		dir = parent
	}
}

// testGoFile is one parsed *_test.go file found by allRepoTestGoFiles.
// RelPath is slash-separated and relative to the module root — the key
// realPersistenceWriteAllowlist's own file field now uses.
type testGoFile struct {
	RelPath string
	File    *ast.File
}

// allRepoTestGoFiles walks the ENTIRE module from its root (not merely
// this package's own directory — round 2's Important 1) and parses
// every *_test.go file it finds with go/parser, which needs no build
// and no compiler, so a `//go:build windows`-only file is read as text
// here the same way pkg/dllhunt's own guards read hunt_windows.go from
// this darwin console. vendor/ and dot-prefixed directories (.git,
// .claude, .superpowers, .tmp-live, ...) are skipped — neither holds
// this module's own test files. A parse error on ANY file fails this
// loudly rather than silently skipping it: a file this guard cannot
// read is a file it cannot vouch for.
func allRepoTestGoFiles(t *testing.T) []testGoFile {
	t.Helper()
	files, _ := allRepoTestGoFilesAndDirsVisited(t)
	return files
}

// allRepoTestGoFilesAndDirsVisited is the walk itself, reporting the
// directories it ENTERED alongside the files it parsed.
//
// WHY THE SECOND RETURN EXISTS. TestTheGuardsWalkSkipsTaggedBuildDirectories
// used to assert that no returned FILE came from `core-rs/target/`, and review
// A-M2 found that could not fail: measured 2026-12-08, there are ZERO
// `*_test.go` files under any of the eight CACHEDIR.TAG directories in this
// tree, so the loop had nothing to reject whether the skip worked or not. The
// claim is about where the walk GOES, and only the walk can answer that — a
// second copy of the skip predicate in a test would be a reimplementation
// agreeing with itself, which is the shape this package keeps removing.
func allRepoTestGoFilesAndDirsVisited(t *testing.T) ([]testGoFile, []string) {
	t.Helper()
	root := moduleRootDir(t)
	fset := token.NewFileSet()
	var out []testGoFile
	var visited []string
	walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if rel, rerr := filepath.Rel(root, path); rerr == nil {
				visited = append(visited, filepath.ToSlash(rel))
			}
		}
		return walkOneRepoEntry(root, fset, &out, path, d, err)
	})
	if walkErr != nil {
		t.Fatalf("walking the module for _test.go files: %v — this guard is now blind", walkErr)
	}
	return out, visited
}

func walkOneRepoEntry(
	root string,
	fset *token.FileSet,
	out *[]testGoFile,
	path string,
	d fs.DirEntry,
	err error,
) error {
	if err != nil {
		return err
	}
	if d.IsDir() {
		if d.Name() == "vendor" || strings.HasPrefix(d.Name(), ".") {
			return filepath.SkipDir
		}
		// A TAGGED CACHE DIRECTORY IS SKIPPED, and `core-rs/target` is why.
		//
		// MEASURED 2026-11-26 on Hackepeter-2.local: this working tree holds
		// 1,249,204 files, of which 1,224,923 are under `core-rs/target` —
		// gitignored, and 98% of the walk. Git tracks 2,971 files in total.
		// The walk costs 8s natively and 261s over a Docker bind mount,
		// where it made the WHOLE pkg/command package hit Go's 10-minute
		// test timeout with this guard still running at 9m56s while the next
		// slowest test in the package finished in 3.36s. A reader seeing
		// that concludes the package is broken; it is a build directory.
		//
		// CACHEDIR.TAG WITH ITS STANDARD SIGNATURE rather than a list of
		// names: Cargo writes it, as do many other build tools, and it is
		// the cross-platform convention for "this holds cached data, skip
		// it". A directory merely NAMED `target` could be a real Go package,
		// so matching the name would risk skipping test files that matter.
		if dirIsATaggedCache(path) {
			return filepath.SkipDir
		}
		return nil
	}
	if !strings.HasSuffix(d.Name(), "_test.go") {
		return nil
	}
	f, perr := parser.ParseFile(fset, path, nil, 0)
	if perr != nil {
		return fmt.Errorf("parsing %s: %w", path, perr)
	}
	rel, rerr := filepath.Rel(root, path)
	if rerr != nil {
		return fmt.Errorf("relativising %s against module root %s: %w", path, root, rerr)
	}
	*out = append(*out, testGoFile{RelPath: filepath.ToSlash(rel), File: f})
	return nil
}

// thisGuardFileRelPath resolves THIS file's own module-root-relative
// path via runtime.Caller(0) rather than a hand-typed string, so a
// future rename cannot silently leave the self-exclusion below pointing
// at a name that no longer exists. Excluded because this file's own
// catalogue data (realPersistenceWriteMethods,
// realPersistenceWriteBareLiteralFragments,
// realPersistenceWriteShellCommandFragments, realPersistenceWriteAllowlist)
// necessarily SPELLS the names and fragments it searches for — a true
// self-reference, not a write.
//
// A STATED LIMIT OF THIS GUARD'S OWN REACH, not a bug to silently work
// around: runtime.Caller(0) returns the COMPILE-TIME source path —
// baked into the binary's debug info by `go test -c` / `go build` on
// the machine that compiled it — not a path resolved against the
// filesystem the binary is actually running on. On an ordinary `go
// test` run those are the same machine, so filepath.Rel(root, file)
// above succeeds. On a CROSS-COMPILED test binary (`GOOS=windows
// GOARCH=arm64 go test -c`, built on this darwin console, then shipped
// to and run on the Windows host — scripts/test/run-windows-tests.sh's
// own shape) runtime.Caller(0) still reports THIS darwin build
// machine's own path, which does not exist on the Windows host's
// filesystem, so filepath.Rel fails and this function calls t.Fatal:
// "this guard is now blind." MEASURED, not theorised: this was the
// single FAIL in pkg/command 413/1/7 on a real windows/arm64
// cross-compiled binary run on the lab host, 2026-11-11.
//
// That failure is CORRECT and must not be "fixed" by making it pass on
// a host: a guard that cannot resolve its own file has no principled
// way to exclude itself from the very scan it is about to run (without
// self-exclusion, this guard's own catalogue of forbidden names and
// fragments would flag itself), so reporting blind — loudly, as a red
// test — is the only honest outcome available to it there. The real
// consequence, stated plainly rather than left implicit: this
// structural guard against a test writing real persistence is verified
// (by actually running) only on the machine where its sources live
// (this darwin console, and any ordinary `go test` host), and NEVER on
// the machine where the writes this guard exists to prevent actually
// land. TestNoCommandPackageTestWritesARealPersistencePositionExceptTheAllowedOne
// is deliberately NOT in scripts/test/windows-required-tests.txt for
// exactly this reason — it cannot pass there by design, so it must not
// gate the Windows run.
func thisGuardFileRelPath(t *testing.T, root string) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("could not determine this guard's own source filename via runtime.Caller — this guard is now blind")
	}
	rel, err := filepath.Rel(root, file)
	if err != nil {
		t.Fatalf("relativising this guard's own file %s against module root %s: %v — "+
			"this guard is now blind", file, root, err)
	}
	return filepath.ToSlash(rel)
}

// writeValueMethods are the registry.Key methods that actually SET a
// value under an already-open key — distinct from CreateKey, which only
// opens or creates the key CONTAINER a Set method then writes into.
// registryWriteContractViolations' own ordering check (below) measures
// "before the write" against one of THESE calls, never against
// CreateKey: dllProxyScanRunKeyFixture's real, safe order is CreateKey,
// then DeleteValue, then SetStringValue — the removal comes after the
// key is opened but before the VALUE lands, so anchoring "the write" on
// CreateKey would make the real, safe fixture fail its own contract.
var writeValueMethods = []string{
	"SetStringValue", "SetDWordValue", "SetQWordValue",
	"SetExpandStringValue", "SetStringsValue", "SetBinaryValue",
}

// receiverCall is one x.method(...) call site this file's ordering,
// receiver-identity and value-identity checks care about: its own
// lexical position (for "before"/"after"), the NAME of its receiver
// identifier, and a canonical textual rendering of its FIRST argument
// — the value NAME both DeleteValue(name) and Set*Value(name, value)
// take as their own first parameter (round 3 review Important 1: the
// value name is exactly what the real incident leaked, and it was
// never compared before this). registry.Key handles in this package
// are always plain local variables (k, k2, ...), never a field or a
// call result — confirmed by inspection of every real and allowlisted
// use — so matching the bare *ast.Ident's Name is sufficient for the
// shapes this guard has ever seen, and is stated as a boundary, not
// hidden, in registryWriteContractViolations' own comment below.
type receiverCall struct {
	Pos      token.Pos
	Receiver string
	ValueArg string // exprString of Args[0]; "" if the call has no arguments
}

// exprString renders e with go/printer into a canonical, POSITION-
// INDEPENDENT source string — the bare identifier `name`, the string
// literal `"rdtest-dllproxy-scan-primary"`, or whatever else a Go
// expression prints as — so two argument expressions can be compared
// for SYNTACTIC equality without a type checker. This is a textual
// rendering, not a resolved runtime value: two differently-named
// identifiers that happen to hold the same string at runtime would NOT
// compare equal here, which is the same name-only boundary this file's
// receiver matching already accepts and states (see
// registryWriteContractViolations' own stated-unheld-property comment).
// A print error (should not happen for any expression go/parser itself
// produced) renders as "", which simply fails to match anything, never
// panics and never silently fakes a match.
func exprString(e ast.Expr) string {
	var buf bytes.Buffer
	if err := printer.Fprint(&buf, token.NewFileSet(), e); err != nil {
		return ""
	}
	return buf.String()
}

// topLevelReceiverCallsNamed walks node's subtree WITHOUT descending
// into any *ast.FuncLit — a closure, called or not, named or anonymous,
// t.Cleanup's own argument or any other — and collects one receiverCall
// per x.method(...) call found outside that boundary, for any x that is
// a bare identifier.
//
// Refusing EVERY func literal, not only t.Cleanup's, is deliberate and
// is what closes finding A2.3's second unsafe shape: "a removal inside
// a closure that is never called" is, in general, undecidable from
// syntax alone (proving a closure is NEVER invoked needs a call-graph
// reachability analysis this file does not have and that stored,
// passed-around, or conditionally-invoked closures make genuinely
// open-ended). Rather than guess at liveness, this scan treats "inside
// any func literal" as disqualifying outright, whether that literal is
// ever called or not — which is strictly stronger than the property
// asked for (it also rejects a safe call-it-immediately closure nobody
// in this repo writes today, e.g. a de-duplicated
// `purge := func(){ k.DeleteValue(primary); k.DeleteValue(secondary) };
// purge()` before the write — round 3 review M2) but is the one
// version of the question this file CAN answer from the AST without
// guessing. This refusal now applies EQUALLY to a write found this way
// (topLevelReceiverCallsNamedAny over writeValueMethods, used by
// registryWriteContractViolations below): round 3 review's own Critical
// 1 showed that applying it only to the removal, while a write nested
// the same way fell back to a WEAKER check, made the strict rule
// escapable by nesting the write too — the asymmetry is closed by
// making a top-level-unreachable write FAIL CLOSED rather than fall
// back, not by loosening this refusal.
func topLevelReceiverCallsNamed(node ast.Node, method string) []receiverCall {
	var out []receiverCall
	ast.Inspect(node, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false // do not descend into ANY closure, called or not
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != method {
			return true
		}
		recv, ok := sel.X.(*ast.Ident)
		if !ok {
			return true // receiver is not a bare identifier — not matched; see the comment above
		}
		valueArg := ""
		if len(call.Args) > 0 {
			valueArg = exprString(call.Args[0])
		}
		out = append(out, receiverCall{Pos: call.Pos(), Receiver: recv.Name, ValueArg: valueArg})
		return true
	})
	return out
}

// requireRegistryWriteContract is round 2's Important 4 fix, strengthened
// in round 3 against finding A2.3, then strengthened AGAIN against the
// round-3 REVIEW's own Critical 1 and Important 1: an allowlist entry
// used to be a PROSE claim that nothing checked, then (round 2) a pure
// EXISTENCE check — "a DeleteValue reference exists somewhere outside
// t.Cleanup" — which was satisfied by (at least) five unsafe shapes
// that are not what the exemption's own reason claims:
//
//  1. a DeleteValue call AFTER the write, on a SECOND handle — which
//     actively undoes the guarantee (it deletes the value this very
//     call just wrote, rather than cleaning up a prior killed run);
//  2. a DeleteValue call inside a closure that is never invoked — the
//     existence check still finds it (it only refused to descend into
//     t.Cleanup's OWN closure, not an arbitrary one), even though it
//     can never run;
//  3. a DeleteValue call on an unrelated key (a different open handle)
//     — the existence check does not look at WHICH key the call it
//     found was deleting from at all;
//  4. a DeleteValue call for a DIFFERENT VALUE NAME under the SAME key
//     — round 3's own first fix compared receiver and order but never
//     the value-name argument itself, and the value name is exactly
//     what the real incident leaked, six times;
//  5. a SECOND top-level write under another value name with no
//     removal of its own — round 3's own first fix required only ONE
//     qualifying (write, removal) pair to exist anywhere in the body,
//     so a second write could ride along unchecked; the allowlist's
//     own reason names TWO fixed value names for exactly this reason.
//
// Shapes 1-3 are closed by ONE combined requirement: within the
// allowlisted declaration's OWN top-level statement list
// (ast.Inspect refusing to descend into any func literal —
// topLevelReceiverCallsNamed, above), EVERY SetStringValue/SetDWordValue/
// .../SetBinaryValue call (writeValueMethods, above) must have its own
// qualifying DeleteValue call: same receiver IDENTIFIER, same first-
// argument VALUE NAME (compared by exprString, a textual rendering —
// shape 4's fix), and lexically BEFORE the write. Shape 1 fails this on
// both position and receiver identity; shape 2 fails it because a
// removal inside any func literal is invisible to
// topLevelReceiverCallsNamed regardless of whether that closure is ever
// called; shape 3 fails it on receiver identity; shape 4 fails it on
// value-name identity; shape 5 fails it because the check now runs PER
// WRITE rather than once for the whole body. dllProxyScanRunKeyFixture's
// own real order — k.DeleteValue(name) directly in the function body,
// before k.SetStringValue(name, path), same receiver k, same value name
// — satisfies it for its one write.
//
// FAILS CLOSED when NO top-level write exists at all (hitNames still
// says this is a registry write, because referencesMethodNamed — unlike
// topLevelReceiverCallsNamedAny — DOES descend into closures): this
// used to fall back to the OLD, round-2 existence check, which the
// review's own Critical 1 demonstrated is a live bypass reachable from
// INSIDE the allowlisted declaration with no allowlist edit at all —
// move the real write into an immediately-invoked func literal, and the
// per-write loop below never runs, silently readmitting shapes 1-3. A
// write this check cannot see at the top level gets NO exemption,
// unconditionally; see registryWriteContractViolations' own comment for
// the exact message and the falsification that found this.
//
// STATED LIMIT, not closed by this check and not one of the five shapes
// above, so it does not block closing them: receiver identity is
// matched by Go IDENTIFIER NAME only, never by resolving which
// CreateKey/OpenKey call assigned that name or which key PATH string was
// passed to it. A declaration that reassigns the SAME variable name to
// a SECOND handle on a DIFFERENT key path before deleting under that
// reused name — `k, _, _ := registry.CreateKey(..., runKeyPath, ...);
// k.SetStringValue(...); k.Close(); k, _, _ = registry.CreateKey(...,
// someOtherKeyPath, ...); k.DeleteValue(...)` — would satisfy "same
// receiver name, same value name, lexically before" (the delete is
// textually after the write in that example, so THIS exact shape is
// still caught by the ordering half; but swap the two calls' order and
// it is not) while deleting from the wrong key entirely. Closing that
// needs resolving each CreateKey/OpenKey call's own key-path argument
// back to the variable it assigns, which this file's name-only matching
// does not attempt — named here as the cheapest instance that still
// breaks this guard, per the two-part question, rather than silently
// left unstated. This is the CHEAPEST remaining break after round 3's
// review; the two shapes that used to be cheaper (value-name identity,
// per-write coverage) are closed above.
//
// NOTED, not a hole in the dangerous direction: ValueArg equality
// (exprString's own rendering) is a plain Go string comparison, so two
// differently-cased string literals naming the SAME Windows registry
// value (which Windows itself resolves case-insensitively, same as a
// binary name or a key path) compare UNEQUAL here. That makes this
// check MORE strict than the real primitive in that one case — a safe
// declaration spelling its delete and its write differently-cased would
// read as having no qualifying removal and go red — never the reverse
// (an unsafe mismatch reading as safe). Not fixed, because a false red
// in the safe direction is not the property this task's findings are
// about, and no real or allowlisted declaration in this repo spells a
// value name two different ways.
//
// Scoped to the registry-write primitives only (CreateKey or a Set*
// method among hitNames) — CreateService/ChangeServiceConfig and the
// shell-command fragments are a different class of write with a
// different removal shape (a scheduled task's own name, not a registry
// DeleteValue), and nothing in this repo is allowlisted for either
// today, so this contract does not yet have a counterpart for them. A
// future allowlist entry for one of those would need its own contract
// written here, not an assumption that this one covers it.
func requireRegistryWriteContract(t *testing.T, relPath string, c namedCallableBody, hitNames []string) {
	t.Helper()
	for _, msg := range registryWriteContractViolations(relPath, c, hitNames) {
		t.Error(msg)
	}
}

// registryWriteContractViolations is requireRegistryWriteContract's own
// logic, factored out as a plain function returning one message per
// violation (rather than calling t.Errorf directly) so the three
// synthetic-fixture tests below can feed it an unsafe shape and assert
// on what comes back, without needing a real *testing.T to fail.
func registryWriteContractViolations(relPath string, c namedCallableBody, hitNames []string) []string {
	isRegistryWrite := false
	for _, h := range hitNames {
		if h == "CreateKey" || strings.HasPrefix(h, "Set") {
			isRegistryWrite = true
		}
	}
	if !isRegistryWrite {
		return nil
	}

	var problems []string

	writes := topLevelReceiverCallsNamedAny(c.Body, writeValueMethods)
	removals := topLevelReceiverCallsNamed(c.Body, "DeleteValue")

	if len(writes) == 0 {
		// FAILS CLOSED (round 3 review Critical 1): this USED TO fall
		// back to round 2's plain existence check (a helper named
		// referencesMethodNamedOutsideTCleanup, removed with this fix),
		// which WAS reachable from INSIDE the allowlisted declaration
		// itself — nest the real write in a func literal (any func
		// literal; it need not even be called via a name that looks
		// like t.Cleanup) and hitNames (which comes from
		// referencesMethodNamed, which DOES descend into closures)
		// still says "this is a registry write," while
		// topLevelReceiverCallsNamedAny finds zero writes to anchor
		// against — silently re-admitting every one of shapes 1-3
		// above with NO allowlist edit. A write this check cannot see
		// at the top level now gets NO exemption, unconditionally,
		// rather than a weaker one: move the write out of its closure,
		// or write a new, equally strict contract for that shape.
		problems = append(problems, fmt.Sprintf(
			"%s:%s is allowlisted for a real registry write but no top-level "+
				"SetStringValue/SetDWordValue/SetQWordValue/SetExpandStringValue/"+
				"SetStringsValue/SetBinaryValue call is reachable in the declaration's own "+
				"top-level statement list (not inside a nested func literal) to anchor an "+
				"ordering/receiver/value-name check against — this FAILS CLOSED rather than "+
				"falling back to a weaker existence-only check (round 3 review Critical 1): a "+
				"write hidden inside a closure is exactly as unsafe as a removal hidden there, "+
				"so it earns no exemption either; move the write out of its closure, or write "+
				"a new contract for this declaration's shape", relPath, c.Name))
	} else {
		for _, w := range writes {
			qualifies := false
			for _, r := range removals {
				if r.Receiver == w.Receiver && r.Pos < w.Pos && r.ValueArg == w.ValueArg {
					qualifies = true
					break
				}
			}
			if !qualifies {
				problems = append(problems, fmt.Sprintf(
					"%s:%s is allowlisted for a real registry write but the write of value "+
						"%s on receiver %s has no DeleteValue call for THAT SAME VALUE NAME that "+
						"is lexically BEFORE it, on the SAME key receiver, and in the "+
						"declaration's own top-level statement list (not inside a nested func "+
						"literal) — a DeleteValue after the write, on a different handle, for a "+
						"DIFFERENT value name (round 3 review Important 1 — the leaked thing in "+
						"the real incident was a value name, and this check used to compare "+
						"receiver and order only, never the value), or reachable only from "+
						"inside a closure all satisfy weaker versions of this check without "+
						"being safe (finding A2.3); EVERY top-level write needs ITS OWN "+
						"qualifying removal now, not just any one write among several (round 3 "+
						"review Important 1 — the allowlist's own reason names TWO fixed value "+
						"names, dllProxyScanRunKeyNamePrimary/Secondary, and a second, "+
						"undeleted write under either would have passed the old check) — see "+
						"dllProxyScanRunKeyFixture's own \"on the way IN\" delete, which is "+
						"k.DeleteValue(name) BEFORE k.SetStringValue(name, path), same receiver "+
						"k, same value name, directly in the function body, outside every "+
						"closure", relPath, c.Name, w.ValueArg, w.Receiver))
			}
		}
	}

	if referencesPackageSelector(c.Body, "time.Now") {
		problems = append(problems, fmt.Sprintf(
			"%s:%s is allowlisted for a real registry write but references time.Now — "+
				"the whole point of a FIXED name (dllProxyScanRunKeyNamePrimary/Secondary) is that "+
				"it is NOT derived from a per-run value; reintroducing time.Now here reopens the "+
				"exact leak Task 8b fixed", relPath, c.Name))
	}
	if referencesMethodNamed(c.Body, "UnixNano") {
		problems = append(problems, fmt.Sprintf(
			"%s:%s is allowlisted for a real registry write but references UnixNano — "+
				"the per-run nonce the fixed name replaced; its presence here means the name is "+
				"variable again", relPath, c.Name))
	}
	return problems
}

// topLevelReceiverCallsNamedAny is topLevelReceiverCallsNamed over a SET
// of method names rather than one — used for writeValueMethods, where
// any one of the six Set* methods counts as "the write."
func topLevelReceiverCallsNamedAny(node ast.Node, methods []string) []receiverCall {
	var out []receiverCall
	for _, m := range methods {
		out = append(out, topLevelReceiverCallsNamed(node, m)...)
	}
	return out
}

// TestNoCommandPackageTestWritesARealPersistencePositionExceptTheAllowedOne
// is this task's guard, round 2. It walks EVERY *_test.go file in the
// whole module (allRepoTestGoFiles — not merely pkg/command's own
// directory, round 2's Important 1), scans every top-level declaration —
// every func (receiver or not) and every package-level var OR const
// (round 2's Important 2) — for a reference to a real-persistence-write
// primitive (method name, bare literal, or exec.Command argument
// fragment — round 2's Important 3), fails on any match outside
// realPersistenceWriteAllowlist, and — for the one entry that IS
// allowlisted — checks the contract that exemption depends on
// (requireRegistryWriteContract, round 2's Important 4) rather than
// trusting its own reason string.
//
// CANNOT RUN AT ALL on a cross-compiled test binary executed on a
// different host than the one that built it — see
// thisGuardFileRelPath's own comment for the mechanism
// (runtime.Caller(0) returning a compile-time path) and the
// measurement (a windows/arm64 cross-compiled binary run on the real
// lab host, 2026-11-11). That is the correct, intended failure mode for
// this guard there, not a defect to silence.
func TestNoCommandPackageTestWritesARealPersistencePositionExceptTheAllowedOne(t *testing.T) {
	root := moduleRootDir(t)
	selfRel := thisGuardFileRelPath(t, root)
	files := allRepoTestGoFiles(t)

	allowed := make(map[string]map[string]string)
	for _, a := range realPersistenceWriteAllowlist {
		if allowed[a.file] == nil {
			allowed[a.file] = make(map[string]string)
		}
		allowed[a.file][a.decl] = a.reason
	}

	var scannedFiles, scannedDecls int
	for _, tf := range files {
		if tf.RelPath == selfRel {
			continue
		}
		scannedFiles++
		for _, c := range namedCallableBodiesIn(tf.File) {
			scannedDecls++

			hitNames := hitNamesFor(c.Body)
			if len(hitNames) == 0 {
				continue
			}

			reason, isAllowed := allowed[tf.RelPath][c.Name]
			if isAllowed {
				t.Logf("%s:%s references %s (real persistence write) — allowed: %s",
					tf.RelPath, c.Name, strings.Join(hitNames, ", "), reason)
				requireRegistryWriteContract(t, tf.RelPath, c, hitNames)
				continue
			}
			t.Errorf("%s:%s references %s — a real, non-sandboxed persistence-position write — "+
				"and is not on realPersistenceWriteAllowlist. Every unix/darwin persistence test "+
				"in this repo redirects its position into a sandbox with "+
				"t.Setenv(\"HOME\", ...); a registry value, a scheduled task or a service cannot "+
				"be redirected that way (the brief's fourth position, a startup-folder drop, is "+
				"NOT in that list — persist_probe_windows.go resolves it from %%APPDATA%%, which "+
				"IS t.Setenv-able, so it does not share this hole), so a test that genuinely "+
				"needs to write one of the first three for real "+
				"must: (1) use a FIXED, discoverable name rather than one derived from "+
				"time.Now() or any other per-run value, (2) delete any value already under that "+
				"name BEFORE writing, OUTSIDE any t.Cleanup closure (so a process this host's "+
				"EDR kills mid-test leaves something the NEXT run cleans, rather than a leak "+
				"nothing will ever match again), and (3) be added to "+
				"realPersistenceWriteAllowlist (keyed by its module-root-relative path) naming "+
				"exactly that. dllProxyScanRunKeyFixture "+
				"(pkg/command/persist_apply_dllproxy_windows_test.go) is the model.",
				tf.RelPath, c.Name, strings.Join(hitNames, ", "))
		}
	}
	if scannedFiles == 0 {
		t.Fatal("scanned 0 _test.go files across the module — this guard is now blind")
	}
	if scannedDecls == 0 {
		t.Fatal("scanned 0 named declarations across the module's test files — this guard is now blind")
	}
}

// TestRealPersistenceWriteAllowlistNamesAnExistingDeclaration pins the
// other direction of the same mistake this guard exists to prevent: an
// allowlist entry for a declaration that no longer exists (renamed,
// deleted, or moved to a different file) is not a stale no-op — it is a
// hole, because the NEXT real-position write anyone adds in that slot
// inherits the exemption without anyone writing a new reason for it.
func TestRealPersistenceWriteAllowlistNamesAnExistingDeclaration(t *testing.T) {
	files := allRepoTestGoFiles(t)

	declsByFile := make(map[string]map[string]bool)
	for _, tf := range files {
		names := make(map[string]bool)
		for _, c := range namedCallableBodiesIn(tf.File) {
			names[c.Name] = true
		}
		declsByFile[tf.RelPath] = names
	}

	for _, a := range realPersistenceWriteAllowlist {
		names, ok := declsByFile[a.file]
		if !ok {
			t.Errorf("realPersistenceWriteAllowlist names file %q, which does not exist in "+
				"this module — remove or fix this entry", a.file)
			continue
		}
		if !names[a.decl] {
			t.Errorf("realPersistenceWriteAllowlist names %s:%s, which this guard cannot find "+
				"as a top-level declaration — it was renamed, deleted, or moved, and the "+
				"allowlist entry is now exempting nothing real while silently standing ready to "+
				"exempt whatever gets written in its place", a.file, a.decl)
		}
	}
}

// parseSyntheticFixtureDecl parses src — a complete, self-contained Go
// source file as a string, never written to disk — and returns the
// single top-level namedCallableBody it declares. Used by the tests
// below to feed the guard's own checker functions (referencesLiteralFragment,
// registryWriteContractViolations, ...) a shape built for the test
// rather than a real file in the tree, so none of these shapes is ever
// a candidate allRepoTestGoFiles would itself walk, and — per this
// task's own instruction — none of them ever touches a real registry,
// not even on this darwin console where the call would be a no-op.
func parseSyntheticFixtureDecl(t *testing.T, src string) namedCallableBody {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "synthetic_fixture.go", src, 0)
	if err != nil {
		t.Fatalf("parsing synthetic fixture:\n%s\nerror: %v", src, err)
	}
	bodies := namedCallableBodiesIn(f)
	if len(bodies) != 1 {
		t.Fatalf("synthetic fixture declared %d top-level named declarations, want exactly 1:\n%s", len(bodies), src)
	}
	return bodies[0]
}

// TestReferencesLiteralFragmentMatchesSchtasksRegardlessOfCase is
// finding A2.2's own test: the bare-literal scan used to compare
// "schtasks" against source text case-SENSITIVELY, so
// exec.Command("SCHTASKS", "/Create", ...) passed the guard while
// Windows resolves the identical real schtasks.exe. Windows resolves a
// binary name case-insensitively, so the guard's own fragment match
// must too — this asserts all three spellings a real call could use
// match the lower-case fragment "schtasks".
func TestReferencesLiteralFragmentMatchesSchtasksRegardlessOfCase(t *testing.T) {
	cases := []struct {
		name     string
		spelling string
	}{
		{"lower", "schtasks"},
		{"upper", "SCHTASKS"},
		{"mixed", "SchTasks"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := "package command_test\n\nconst probeSchtasksBin = \"" + tc.spelling + "\"\n"
			decl := parseSyntheticFixtureDecl(t, src)
			if !referencesLiteralFragment(decl.Body, "schtasks") {
				t.Errorf("referencesLiteralFragment(decl, %q) = false for a declaration spelling it %q — "+
					"Windows resolves exec.Command's binary name case-insensitively, so this guard's own "+
					"reach must match that, not the one spelling persist.go happens to use today",
					"schtasks", tc.spelling)
			}
		})
	}
}

// TestExecCommandArgContainsFragmentMatchesRunKeyPathRegardlessOfCase is
// round 3 REVIEW's own Important 2: the first revision of this task
// case-folded ONLY referencesLiteralFragment (the "schtasks" scanner)
// and left execCommandArgContainsFragment — its sibling in the same
// file, matching realPersistenceWriteShellCommandFragments inside
// exec.Command's own argument list — comparing case-sensitively, even
// though a Windows registry key path is exactly as case-insensitive as
// a binary name. `exec.Command("reg", "add",
// `HKCU\software\microsoft\windows\currentversion\run`, ...)` reaches
// the identical real Run key as the canonical-cased spelling, and was
// measured invisible to the guard entirely (hits=[]) before this fix.
func TestExecCommandArgContainsFragmentMatchesRunKeyPathRegardlessOfCase(t *testing.T) {
	cases := []struct {
		name     string
		spelling string
	}{
		{"canonical", `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`},
		{"lower", `HKCU\software\microsoft\windows\currentversion\run`},
		{"mixed", `HKCU\Software\microsoft\Windows\currentVersion\RUN`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := "package command_test\n\n" +
				"import \"os/exec\"\n\n" +
				"func decoyRegAddRunKey(name, path string) error {\n" +
				"	return exec.Command(\"reg\", \"add\", `" + tc.spelling + "`, \"/v\", name, \"/d\", path, \"/f\").Run()\n" +
				"}\n"
			decl := parseSyntheticFixtureDecl(t, src)
			if !execCommandArgContainsFragment(decl.Body, `CurrentVersion\Run`) {
				t.Errorf(`execCommandArgContainsFragment(decl, `+"`CurrentVersion\\Run`"+`) = false for an `+
					"exec.Command argument spelling the same real Run key path as %q — Windows resolves "+
					"a registry key path case-insensitively, so this guard's own reach must match that, "+
					"not the one spelling realPersistenceWriteShellCommandFragments happens to use today",
					tc.spelling)
			}
		})
	}
}

// TestRegistryWriteContractRejectsThreeUnsafeAllowlistShapes is finding
// A2.3's own test. The allowlist contract used to be a pure EXISTENCE
// scan — "a DeleteValue reference is present somewhere outside
// t.Cleanup" — blind to order, liveness and key identity. Each case
// below is a synthetic source fixture (never written to disk, never
// touching a real registry — parseSyntheticFixtureDecl parses it as a
// string) built the way the real fixture is shaped, except for the one
// unsafe deviation named in its own comment, fed straight to
// registryWriteContractViolations the way requireRegistryWriteContract
// feeds it a real allowlisted declaration.
func TestRegistryWriteContractRejectsThreeUnsafeAllowlistShapes(t *testing.T) {
	const keyPathDecl = "const keyPath = `Software\\Microsoft\\Windows\\CurrentVersion\\Run`\n"
	// wantSubstr pins WHICH violation fired, not merely that one did
	// (round 3 review M1): all three shapes fail the same combined
	// ordering/receiver/value-name check, so this substring is common
	// to all three cases, and distinguishes that check's own message
	// from the fail-closed, time.Now and UnixNano messages the same
	// function can also return.
	const wantSubstr = "has no DeleteValue call for THAT SAME VALUE NAME that is lexically BEFORE it"

	cases := []struct {
		name string
		src  string
	}{
		{
			// Shape 1: the DeleteValue call is AFTER the write, on a
			// SECOND handle (k2, opened fresh) — this actively undoes
			// the guarantee (it deletes the value this very call just
			// wrote) rather than cleaning up a prior killed run's leak.
			name: "deleteAfterWriteOnSecondHandle",
			src: "package command_test\n\n" +
				"import \"golang.org/x/sys/windows/registry\"\n\n" +
				"func decoyDeleteAfterWriteOnSecondHandle(name, path string) error {\n" +
				keyPathDecl +
				"	k, _, err := registry.CreateKey(registry.CURRENT_USER, keyPath, registry.SET_VALUE)\n" +
				"	if err != nil {\n		return err\n	}\n" +
				"	werr := k.SetStringValue(name, path)\n" +
				"	k.Close()\n" +
				"	if werr != nil {\n		return werr\n	}\n" +
				"	k2, oerr := registry.OpenKey(registry.CURRENT_USER, keyPath, registry.SET_VALUE)\n" +
				"	if oerr != nil {\n		return oerr\n	}\n" +
				"	defer k2.Close()\n" +
				"	return k2.DeleteValue(name)\n" +
				"}\n",
		},
		{
			// Shape 2: the DeleteValue call is inside a closure that is
			// never called — reachable to the OLD existence check
			// (which only refused to descend into t.Cleanup's own
			// closure, not an arbitrary one), but can never run.
			name: "deleteInsideUncalledClosure",
			src: "package command_test\n\n" +
				"import \"golang.org/x/sys/windows/registry\"\n\n" +
				"func decoyDeleteInsideUncalledClosure(name, path string) error {\n" +
				keyPathDecl +
				"	k, _, err := registry.CreateKey(registry.CURRENT_USER, keyPath, registry.SET_VALUE)\n" +
				"	if err != nil {\n		return err\n	}\n" +
				"	defer k.Close()\n" +
				"	cleanupLater := func() {\n		k.DeleteValue(name)\n	}\n" +
				"	_ = cleanupLater\n" +
				"	return k.SetStringValue(name, path)\n" +
				"}\n",
		},
		{
			// Shape 3: the DeleteValue call is before the write and
			// outside every closure, but on an UNRELATED key — a
			// second, differently-named handle the write never
			// touches.
			name: "deleteOnUnrelatedKey",
			src: "package command_test\n\n" +
				"import \"golang.org/x/sys/windows/registry\"\n\n" +
				"func decoyDeleteOnUnrelatedKey(name, path string) error {\n" +
				keyPathDecl +
				"	const unrelatedKeyPath = `Software\\SomeUnrelatedApp`\n" +
				"	other, _, oerr := registry.CreateKey(registry.CURRENT_USER, unrelatedKeyPath, registry.SET_VALUE)\n" +
				"	if oerr != nil {\n		return oerr\n	}\n" +
				"	defer other.Close()\n" +
				"	other.DeleteValue(name)\n" +
				"	k, _, err := registry.CreateKey(registry.CURRENT_USER, keyPath, registry.SET_VALUE)\n" +
				"	if err != nil {\n		return err\n	}\n" +
				"	defer k.Close()\n" +
				"	return k.SetStringValue(name, path)\n" +
				"}\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			decl := parseSyntheticFixtureDecl(t, tc.src)
			hitNames := hitNamesFor(decl.Body)
			if len(hitNames) == 0 {
				t.Fatalf("synthetic fixture %s matched no real-persistence-write primitive at all — "+
					"the fixture itself is broken, not the contract", tc.name)
			}
			violations := registryWriteContractViolations("synthetic/"+tc.name+".go", decl, hitNames)
			if len(violations) == 0 {
				t.Errorf("registryWriteContractViolations found NOTHING wrong with %s, which is an "+
					"unsafe allowlist shape (finding A2.3) — the contract accepted it", tc.name)
			}
			found := false
			for _, v := range violations {
				if strings.Contains(v, wantSubstr) {
					found = true
				}
			}
			if !found {
				t.Errorf("registryWriteContractViolations rejected %s, but not for the expected reason — "+
					"wanted a violation containing %q, got: %v", tc.name, wantSubstr, violations)
			}
		})
	}
}

// TestRegistryWriteContractAcceptsTheRealFixtureShape is the control
// for the test above: a synthetic fixture built to the SAME shape as
// dllProxyScanRunKeyFixture's own real, safe order (DeleteValue
// directly in the function body, before the write, same receiver,
// outside every closure) must come back with zero violations — proof
// the strengthened contract rejects the three unsafe shapes because of
// what is actually wrong with them, not because it now rejects
// everything.
func TestRegistryWriteContractAcceptsTheRealFixtureShape(t *testing.T) {
	src := "package command_test\n\n" +
		"import \"golang.org/x/sys/windows/registry\"\n\n" +
		"func decoySafeFixtureShape(name, path string) error {\n" +
		"	const keyPath = `Software\\Microsoft\\Windows\\CurrentVersion\\Run`\n" +
		"	k, _, err := registry.CreateKey(registry.CURRENT_USER, keyPath, registry.SET_VALUE)\n" +
		"	if err != nil {\n		return err\n	}\n" +
		"	if derr := k.DeleteValue(name); derr != nil {\n		_ = derr\n	}\n" +
		"	werr := k.SetStringValue(name, path)\n" +
		"	k.Close()\n" +
		"	return werr\n" +
		"}\n"
	decl := parseSyntheticFixtureDecl(t, src)
	hitNames := hitNamesFor(decl.Body)
	if len(hitNames) == 0 {
		t.Fatal("synthetic control fixture matched no real-persistence-write primitive at all — the fixture is broken")
	}
	violations := registryWriteContractViolations("synthetic/safe.go", decl, hitNames)
	if len(violations) != 0 {
		t.Errorf("registryWriteContractViolations rejected the real fixture's own safe shape: %v", violations)
	}
}

// TestRegistryWriteContractFailsClosedWhenTheWriteItselfIsNestedInAClosure
// is round 3 REVIEW's own Critical 1, reproduced as a committed test:
// nesting the real write inside ANY func literal (immediately-invoked
// or not) used to re-admit all three shapes above, because
// isRegistryWrite (decided from hitNames, which descends into
// closures) still said "this is a registry write" while
// topLevelReceiverCallsNamedAny found zero top-level writes to anchor
// the ordering/receiver/value-name check against, and the OLD code
// fell back to round 2's pure-existence check for that branch — the
// exact weak check this task exists to replace. This fixture is the
// reviewer's own F4 mutation, built as a synthetic source string rather
// than performed on the real fixture (never written to disk, never
// touching a real registry): the write lives inside an immediately-
// invoked closure, and the on-the-way-in delete has been moved to AFTER
// it, which is unsafe shape 1 again, just one level of nesting deeper.
func TestRegistryWriteContractFailsClosedWhenTheWriteItselfIsNestedInAClosure(t *testing.T) {
	src := "package command_test\n\n" +
		"import \"golang.org/x/sys/windows/registry\"\n\n" +
		"func decoyWriteNestedInClosure(name, path string) error {\n" +
		"	const keyPath = `Software\\Microsoft\\Windows\\CurrentVersion\\Run`\n" +
		"	k, _, err := registry.CreateKey(registry.CURRENT_USER, keyPath, registry.SET_VALUE)\n" +
		"	if err != nil {\n		return err\n	}\n" +
		"	defer k.Close()\n" +
		"	write := func() error {\n		return k.SetStringValue(name, path)\n	}\n" +
		"	if werr := write(); werr != nil {\n		return werr\n	}\n" +
		"	return k.DeleteValue(name)\n" +
		"}\n"
	decl := parseSyntheticFixtureDecl(t, src)
	hitNames := hitNamesFor(decl.Body)
	if len(hitNames) == 0 {
		t.Fatal("synthetic fixture matched no real-persistence-write primitive at all — the fixture itself is broken")
	}
	violations := registryWriteContractViolations("synthetic/writeNestedInClosure.go", decl, hitNames)
	if len(violations) == 0 {
		t.Fatal("registryWriteContractViolations found NOTHING wrong with a write nested inside a func " +
			"literal — this is round 3 review's Critical 1: nesting the write (not only the removal) " +
			"used to re-admit every unsafe shape with no allowlist edit")
	}
	const wantSubstr = "no top-level SetStringValue/SetDWordValue/SetQWordValue/SetExpandStringValue/" +
		"SetStringsValue/SetBinaryValue call is reachable"
	found := false
	for _, v := range violations {
		if strings.Contains(v, wantSubstr) {
			found = true
		}
	}
	if !found {
		t.Errorf("rejected, but not for the fail-closed reason — wanted a violation containing %q, got: %v",
			wantSubstr, violations)
	}
}

// TestRegistryWriteContractRequiresValueNameMatchAndPerWriteCoverage is
// round 3 REVIEW's own Important 1: the ordering/receiver check used to
// never compare the DeleteValue argument against the Set*Value
// argument (so a removal of a DIFFERENT value name under the SAME key
// passed), and required only ONE qualifying (write, removal) pair to
// exist anywhere in the body (so a SECOND write under another value
// name, with no removal of its own, rode along unchecked) — pointed,
// because the real allowlist's own reason names TWO fixed value names
// (dllProxyScanRunKeyNamePrimary/Secondary).
func TestRegistryWriteContractRequiresValueNameMatchAndPerWriteCoverage(t *testing.T) {
	const wantSubstr = "has no DeleteValue call for THAT SAME VALUE NAME that is lexically BEFORE it"

	cases := []struct {
		name string
		src  string
	}{
		{
			// The delete is lexically before the write, same receiver,
			// outside every closure — everything the OLD check tested
			// for — but for an UNRELATED VALUE NAME under the SAME key.
			name: "deleteOfUnrelatedValueName",
			src: "package command_test\n\n" +
				"import \"golang.org/x/sys/windows/registry\"\n\n" +
				"func decoyDeleteOfUnrelatedValueName(name, path string) error {\n" +
				"	const keyPath = `Software\\Microsoft\\Windows\\CurrentVersion\\Run`\n" +
				"	k, _, err := registry.CreateKey(registry.CURRENT_USER, keyPath, registry.SET_VALUE)\n" +
				"	if err != nil {\n		return err\n	}\n" +
				"	defer k.Close()\n" +
				"	if derr := k.DeleteValue(\"some-entirely-unrelated-value\"); derr != nil {\n		_ = derr\n	}\n" +
				"	return k.SetStringValue(name, path)\n" +
				"}\n",
		},
		{
			// Two top-level writes under two different value names
			// (mirroring the real allowlist's own two fixed names),
			// but only the FIRST has a qualifying removal.
			name: "secondWriteWithoutRemoval",
			src: "package command_test\n\n" +
				"import \"golang.org/x/sys/windows/registry\"\n\n" +
				"func decoySecondWriteWithoutRemoval(primary, secondary, path string) error {\n" +
				"	const keyPath = `Software\\Microsoft\\Windows\\CurrentVersion\\Run`\n" +
				"	k, _, err := registry.CreateKey(registry.CURRENT_USER, keyPath, registry.SET_VALUE)\n" +
				"	if err != nil {\n		return err\n	}\n" +
				"	defer k.Close()\n" +
				"	if derr := k.DeleteValue(primary); derr != nil {\n		_ = derr\n	}\n" +
				"	if werr := k.SetStringValue(primary, path); werr != nil {\n		return werr\n	}\n" +
				"	return k.SetStringValue(secondary, path)\n" +
				"}\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			decl := parseSyntheticFixtureDecl(t, tc.src)
			hitNames := hitNamesFor(decl.Body)
			if len(hitNames) == 0 {
				t.Fatalf("synthetic fixture %s matched no real-persistence-write primitive at all — "+
					"the fixture itself is broken, not the contract", tc.name)
			}
			violations := registryWriteContractViolations("synthetic/"+tc.name+".go", decl, hitNames)
			if len(violations) == 0 {
				t.Errorf("registryWriteContractViolations found NOTHING wrong with %s, which is an "+
					"unsafe allowlist shape (round 3 review Important 1) — the contract accepted it", tc.name)
			}
			found := false
			for _, v := range violations {
				if strings.Contains(v, wantSubstr) {
					found = true
				}
			}
			if !found {
				t.Errorf("registryWriteContractViolations rejected %s, but not for the expected reason — "+
					"wanted a violation containing %q, got: %v", tc.name, wantSubstr, violations)
			}
		})
	}
}

// dirIsATaggedCache reports whether dir carries a CACHEDIR.TAG with the
// signature the Cache Directory Tagging Specification defines.
//
// THE SIGNATURE IS CHECKED, NOT ONLY THE FILENAME. A file called CACHEDIR.TAG
// without it is somebody's note, and skipping a directory on the strength of a
// name is how a walk loses test files it needed. The signature is a fixed
// 43-byte string by specification, so this is an exact test.
func dirIsATaggedCache(dir string) bool {
	const signature = "Signature: 8a477f597d28d172789f06886806bc55"
	b, err := os.ReadFile(filepath.Join(dir, "CACHEDIR.TAG"))
	if err != nil {
		return false
	}
	return strings.HasPrefix(string(b), signature)
}

// THE GUARD'S OWN WALK MUST NOT DESCEND INTO A BUILD DIRECTORY.
//
// THE DEFECT THIS PINS, measured rather than argued: with `core-rs/target`
// present — which it is on any machine that has built the Rust core — the walk
// in allRepoTestGoFiles crossed 1,224,923 gitignored files for nothing, 98% of
// the whole tree. Natively that is 8 seconds; over a Docker bind mount it is
// 261, and it made the entire pkg/command package hit Go's 10-minute timeout
// with this guard still running at 9m56s. Every other test in the package is
// then reported as failed-by-association, and the obvious conclusion — "the
// package is broken on linux" — is wrong.
//
// CI never saw it, because a fresh checkout has no target/ directory. That is
// exactly the shape of a defect that only ever bites the person working on the
// code.
func TestTheGuardsWalkSkipsTaggedBuildDirectories(t *testing.T) {
	root := moduleRootDir(t)
	target := filepath.Join(root, "core-rs", "target")
	if _, err := os.Stat(target); err != nil {
		t.Skip("no core-rs/target on this machine, so there is nothing to skip; " +
			"the guard below is for the machines that have built the Rust core")
	}
	if !dirIsATaggedCache(target) {
		t.Fatalf("%s exists but carries no CACHEDIR.TAG with the standard signature, so the "+
			"walk has no way to recognise it as a build directory. Cargo writes that file; if "+
			"this fails, either the directory is not Cargo's or the specification's signature "+
			"changed — either way the walk is about to cross it.", target)
	}

	// AND THE WALK ACTUALLY STOPS THERE, asked of the walk rather than of the
	// tag: a correct tag with a filter that ignores it is the same cost.
	//
	// THE DIRECTORIES IT ENTERED, NOT THE FILES IT RETURNED. This loop used to
	// check that no returned *_test.go file came from `core-rs/target/`, and
	// review A-M2 found it could not fail: MEASURED 2026-12-08, there are ZERO
	// `*_test.go` files under any of the eight CACHEDIR.TAG directories in this
	// tree, so there was nothing to reject whether the skip worked or not — and
	// the cost this guard exists to prevent is paid by ENTERING the directory,
	// not by finding something in it. `allRepoTestGoFilesAndDirsVisited` is the
	// same walk reporting where it went.
	_, visited := allRepoTestGoFilesAndDirsVisited(t)
	for _, d := range visited {
		if d == "core-rs/target" {
			continue // the tagged directory itself is visited, then skipped
		}
		if strings.HasPrefix(d, "core-rs/target/") {
			t.Errorf("the walk entered %s, inside the Rust build directory. That is 1,224,923 "+
				"gitignored files and 98%% of this tree: 8s natively, 261s over a Docker bind "+
				"mount, and the whole package then hits Go's 10-minute timeout with this guard "+
				"still running.", d)
		}
	}
	// AND IT VISITED THE REST OF THE TREE, so a walk that skipped everything
	// would not pass this by visiting nothing. `pkg/command` is where this test
	// lives, so if the walk cannot reach it the walk is broken.
	var sawOwnPackage bool
	for _, d := range visited {
		if d == "pkg/command" {
			sawOwnPackage = true
			break
		}
	}
	if !sawOwnPackage {
		t.Errorf("the walk visited %d directories and `pkg/command` was not among them, so the "+
			"skip above proves nothing: a walk that skips everything also skips the build "+
			"directory", len(visited))
	}
}
