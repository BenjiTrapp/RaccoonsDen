package main

// Self-skip and import-boundary proofs for Task 17's live Linux round trip
// (controller/persist_live_linux_test.go, //go:build linux). Deliberately
// UNTAGGED — Important 5, review round — so both guards at least COMPILE
// on every platform this repo is developed on (including darwin, where
// the 134-ok baseline runs), not only inside the Docker/Linux arm that
// happens to be the one place the linux-tagged file itself ever compiles.
//
// The two guards differ in what "compiles" buys them, and overstating that
// difference was itself a finding of the review round that added this
// paragraph (Minor 1): TestPersistCommandPackageNotImportedByProductionController
// has no platform dependency at all, so a plain `go test ./controller/...`
// genuinely ASSERTS it, catching a regression, on every platform, full
// stop. TestPersistLiveTestsSelfSkipWithoutRDLive is different: the five
// live tests it checks exist only in a linux build, so on any OTHER
// platform it can only report a named Skip (see its own doc) — a plain
// `go test ./controller/...` on darwin RUNS that guard and gets a Skip
// line to show for it, but does not thereby VERIFY the self-skip property
// itself; that verification only happens on linux. Do not read "both
// guards run in the baseline" as "both guards assert something in every
// baseline" — they do not, and this file's own two doc comments below say
// which is which.

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// TestPersistLiveTestsSelfSkipWithoutRDLive is the dispatch's own
// requirement, verified rather than assumed: with RD_LIVE unset (the normal
// case for every CI run and every plain `go test ./...`), every test named
// below reports Skip, not Pass and not Fail — a "passed because it silently
// skipped" result is exactly what the dispatch calls the worst version of
// this, so this test makes the skip itself loud and checked.
//
// The five names it re-execs for live only in a LINUX build
// (persist_live_linux_test.go's own //go:build linux); on any other
// platform they are not compiled into this binary at all, so there is
// nothing for a re-exec'd `-test.run` to report SKIP for — not a silent
// pass, and not a reason to claim this guard "ran" when it checked nothing.
// That is said here, as a real Skip of ITS OWN naming the reason, rather
// than the re-exec logic below quietly asserting "missing" and "skipped"
// mean the same thing (they do not: a renamed test and a platform that
// never compiled it would otherwise look identical to this check).
func TestPersistLiveTestsSelfSkipWithoutRDLive(t *testing.T) {
	if os.Getenv("RD_LIVE") == "1" {
		t.Skip("this test only means something when RD_LIVE is UNSET; it is itself running under RD_LIVE=1")
	}
	if runtime.GOOS != "linux" {
		t.Skipf("the five live tests this checks (persist_live_linux_test.go) are build-tagged linux and do not exist in a %s binary at all — run on linux (scripts/test/live-test-persist-linux.sh's Docker arm) to actually verify the self-skip", runtime.GOOS)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("locating this test binary: %v", err)
	}
	liveTests := []string{
		"TestLiveLinuxFactsProbe",
		"TestLiveLinuxPersistMACTieBreak",
		"TestLiveLinuxPersistShellProfileFamily",
		"TestLiveLinuxPersistSystemdUnitFamily",
		"TestLiveLinuxPersistDiscoverRecoversWithoutTheLedger",
	}
	pattern := "^(" + strings.Join(liveTests, "|") + ")$"
	cmd := exec.Command(exe, "-test.run="+pattern, "-test.v=true")
	cmd.Env = append(os.Environ(), "RD_LIVE=") // explicit empty, never inherited as "1"
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("running the live tests with RD_LIVE unset: %v (output: %s)", err, out)
	}
	for _, name := range liveTests {
		if !strings.Contains(string(out), "--- SKIP: "+name) {
			t.Errorf("%s did not report SKIP with RD_LIVE unset — output:\n%s", name, out)
		}
		if strings.Contains(string(out), "--- PASS: "+name) {
			t.Errorf("%s reported PASS with RD_LIVE unset — a live test must SKIP, never silently pass, "+
				"when it has not actually run anything", name)
		}
	}
}

// TestPersistCommandPackageNotImportedByProductionController is Ruling
// R67's other hard requirement. Checked at the AST level (Minor 10, review
// round), the same way TestPersistPackageDoesNotImportPkgPersist
// (pkg/command/persist_apply_test.go) checks its own mirror-image
// boundary — a plain substring scan over file bytes would miss an import
// path that is not byte-identical to the literal searched for (a different
// quoting style, an import alias, a path with this one as a sub-path) and
// would also need to hand-filter _test.go files itself; go/parser's own
// import declarations give the exact, unambiguous set, filtered to
// non-test files by ParseDir's own filter argument — unlike the mirror
// test, which intentionally scans every file including its own package's
// tests (pkg/command must never import pkg/persist ANYWHERE, test files
// included), this boundary is different: pkg/command MAY be imported from
// a _test.go file in this package (persist_live_linux_test.go does), but
// never from a non-test .go file, or the production controller binary
// gains a dependency it must not have.
//
// Deliberately NO "can I even find the source directory" precondition
// (Minor 3, review round — an earlier version Skipped here if
// os.Stat("main.go") failed): a controller/main.go rename or split would
// have made that precondition fail quietly, reporting Skip instead of
// Fail and leaving R67's constraint unguarded again with nothing louder
// than a -v-only Skip line to show it. parser.ParseDir below already
// t.Fatals if the "main" package cannot be found in "." at all, which is
// the same fact the removed precondition was trying to anticipate, stated
// as a failure instead of a skip.
func TestPersistCommandPackageNotImportedByProductionController(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi fs.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	pkg, ok := pkgs["main"]
	if !ok {
		t.Fatal("package main not found")
	}
	const forbidden = "internal/sync-mesh/pkg/command"
	for name, file := range pkg.Files {
		for _, imp := range file.Imports {
			path, perr := strconv.Unquote(imp.Path.Value)
			if perr != nil {
				t.Fatalf("%s: unquoting import path %s: %v", name, imp.Path.Value, perr)
			}
			if path == forbidden {
				t.Errorf("%s imports %s — that import must stay test-only (Ruling R67): "+
					"the production controller binary must not gain a dependency on the implant package",
					name, path)
			}
		}
	}
}
