// THE ARTEFACT GATE for the relayalt tag — the one pair_test.go's
// TestTheUntaggedHalfCarriesNoRelayAPIString explicitly defers to ("A separate
// task owns the gate that builds a binary and reads its strings"). That test
// reads the !relayalt files of THIS DIRECTORY, because that is where the hazard
// it names was created. This file asks the whole question: of every file the
// toolchain actually compiles into a rascal, and of the built binary itself.
//
// This file carries no build tag, for the reason pkg/rlymesh/deps_test.go
// records for its own: it shells out to the toolchain with explicit tags, so
// what it measures is the same either way, and leaving it untagged puts it in
// BOTH of ci.yml's test legs — the untagged
// `go test -json -count=1 -race -short -cover ./pkg/...` and the
// `-tags relayalt -short` leg this task added beside it. Before that leg
// existed a relayalt-tagged guard would have been executed by no workflow at
// all; untagged, this one does not depend on that leg surviving.
//
// ── THE FOUR STRINGS, AND WHY EXACTLY THESE FOUR ───────────────────────────
//
// MEASURED on ec10382, darwin/arm64 host and windows/amd64, plain `go build`
// with NO garble, `strings -a <bin> | grep -cF`:
//
//	                                   untagged   -tags relayalt
//	relay.teams.microsoft.com                 0                1
//	authz/visitor                             0                1
//	trap-exp                                  0                1
//	X-Skypetoken                              0                1
//
// So the whole gate below needs no obfuscation to hold: these four are the
// TURN host the transport allocates on, the two credential paths pkg/rlycreds
// fetches from and the header it presents, and all four live only in files the
// relayalt constraint excludes. They are two-sided — absent untagged, present
// tagged — which is what stops the absence half being satisfied by deleting
// the technique.
//
// ── WHAT IS DELIBERATELY NOT ON THE LIST, each with the measurement ────────
//
// "teams.microsoft.com" ALONE IS NOT ON THE LIST, and this is the trap worth
// knowing about: pair_test.go's relayAPIStrings does include it, correctly for
// its own narrow question, and copying that list into an artefact gate would
// make a FALSE claim. MEASURED on the untagged windows/amd64 rascal:
// `strings -a | grep -cF teams.microsoft.com` is 1, not 0 — pkg/lots and
// pkg/teamsc2 are the long-shipped Teams channel and they are in the untagged
// cone. The hostname is only discriminating with the "relay." label on it.
//
// "rlymesh" IS NOT ON THE LIST, and the brief that asked for this file was
// wrong to put it there. MEASURED: 31 occurrences in an untagged rascal, 277
// in a relayalt one; 31 survives `-trimpath -ldflags="-s -w"`, so it is the
// package path and not the checkout directory. It is there BY DESIGN: this
// package has a !relayalt half (addr_off.go, alloc_off.go, creds_off.go,
// mesh_off.go, session_off.go) so that an untagged build still compiles and
// refuses at rlymesh.New, and pkg/node and pkg/transport import the package
// unconditionally to get at that refusal. Asserting its absence would fail on
// a correct tree. `garble -tiny` does remove import paths — that is the claim
// pkg/yggmesh/artefact_test.go makes for yggdrasil-network — but NO run in
// this repository would execute such a test: every ci.yml test leg passes
// -short, its garble job runs no tests at all, and garble is not installed on
// the host these numbers were measured on. So that claim is left UNMADE rather
// than written as a guard that skips everywhere. Making it would take one
// change: install garble in the weekly `garble` job and have it run
// `go test -run Artefact ./pkg/rlymesh/ ./pkg/yggmesh/` without -short. Until
// then, nothing here asserts anything about an obfuscated build.
//
// THE CODENAME IS NOT ON THE LIST. MEASURED: "Gjallarhorn" capitalised is 0 in
// BOTH builds, so an assertion on it would be green no matter what the tag
// did — it would not discriminate, and its only occurrence in Go source is a
// comment in controller/buildapi.go, which is not rascal code. Lowercase
// "gjallarhorn" is present ONCE in both builds (with -trimpath; 2401 times
// without, because this checkout's own directory is named after the feature),
// and that one occurrence is pkg/rlysibling's help text
// "--profile gjallarhorn-burst". pkg/rlysibling is untagged by design —
// delivery lives in the untagged build, and pkg/rlysibling/gating_test.go
// asserts two-sidedly that it must. So "the codename is absent from an
// untagged rascal" is FALSE in the only form that would discriminate, and it
// is not asserted here in either form.
//
// PION IS NOT ON THE LIST AND MUST NOT BE. MEASURED: `go list -deps ./rascal/`
// links 76 pion packages WITHOUT the tag — webrtc, turn, dtls, sctp, ice and
// stun among them — pulled in by go-libp2p's default transports, with no file
// in this tree importing pion. The count is 76 with the tag too. The relayalt
// tag therefore buys a string table and not a dependency: the windows/amd64
// size delta is 219,136 bytes (see scripts/check-profiles.sh §4c). An artefact
// test that claimed pion's absence would be the exact false no-leak the
// Ratatoskr corrections had to retract.
//
// ── COST ───────────────────────────────────────────────────────────────────
//
// The three source-level tests below run in ~3 s measured (0.85 s + 0.81 s +
// 1.28 s): six `go list -deps` calls at ~0.3 s each, then one pass over the
// ~4,500 compiled files — 55 MB, mostly vendor/ and GOROOT — at ~1.2 s, and a
// go/parser pass over this module's own ~600 of them. They are NOT behind
// testing.Short(), which is the point: they are what the -short CI legs
// actually execute. The binary test IS behind testing.Short(), because it
// forks two full rascal links.

package rlymesh

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// techniqueStrings is the gated set. Each entry is a SUBSTRING of the literal
// in the source, chosen short enough to catch a reworded neighbour: the
// declared host is "worldaz.relay.teams.microsoft.com" (alloc.go:23) and the
// paths are "/api/authsvc/v1.0/authz/visitor" and "/trap-exp/tokens"
// (pkg/rlycreds/creds.go:51-52), so a rename that kept the recognisable part
// still trips the guard.
var techniqueStrings = []string{
	"relay.teams.microsoft.com",
	"authz/visitor",
	"trap-exp",
	"X-Skypetoken",
}

// artefactGOOS is every platform the kit builds a rascal for, mirroring
// scripts/check-profiles.sh's matrix. All three are queried because build
// constraints are per-platform: a file excluded on darwin by GOOS can still be
// compiled on windows, and a gate that only asked about the host would not see
// it.
var artefactGOOS = []string{"windows", "linux", "darwin"}

// artefactGo runs the toolchain from the repo root. It SKIPS rather than fails
// when there is no toolchain, so a test binary executed on a host without Go
// does not report an artefact violation it had no way to measure — the same
// choice deps_test.go's goList makes, and for the same reason.
func artefactGo(t *testing.T, goos string, args ...string) string {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not available")
	}
	cmd := exec.Command(goBin, args...)
	cmd.Dir = "../.."
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+goos)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("GOOS=%s go %s: %v\n%s", goos, strings.Join(args, " "), err, out)
	}
	return string(out)
}

// compiledFiles is the exact set of .go files the toolchain would compile into
// a rascal for goos under tags: GoFiles of every package in the dependency
// closure, vendored and standard-library packages included.
//
// GoFiles AND NOT IgnoredGoFiles, and that is the whole precision of this
// approach. It does not evaluate build constraints itself — it asks the
// toolchain which files it would hand the compiler, so there is no second
// implementation of constraint evaluation to drift from the real one.
func compiledFiles(t *testing.T, goos, tags string) []string {
	t.Helper()
	args := []string{"list", "-deps"}
	if tags != "" {
		args = append(args, "-tags", tags)
	}
	args = append(args,
		"-f", `{{$d := .Dir}}{{range .GoFiles}}{{$d}}/{{.}}{{"\n"}}{{end}}`,
		"./rascal/")
	files := strings.Fields(artefactGo(t, goos, args...))
	if len(files) < 500 {
		t.Fatalf("GOOS=%s tags=%q resolved only %d compiled files — the query is wrong, not the tree", goos, tags, len(files))
	}
	return files
}

// compiledFileUnion is compiledFiles for all three platforms, deduplicated.
// Most of the set is platform-independent, so the union is read once rather
// than three times.
func compiledFileUnion(t *testing.T, tags string) []string {
	t.Helper()
	seen := map[string]bool{}
	for _, goos := range artefactGOOS {
		for _, f := range compiledFiles(t, goos, tags) {
			seen[f] = true
		}
	}
	out := make([]string, 0, len(seen))
	for f := range seen {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// TestArtefactUntaggedCompiledFilesCarryNoTechniqueString is the gate
// that runs on a normal push.
//
// IT READS RAW FILE TEXT, comments included, and that is a deliberate choice
// with a known false-positive mode: a comment in an untagged file that NAMES
// the relay host will trip this even though no such literal reaches the
// binary. The bias is towards conservative, because the question "did the
// technique's identifiers leak into the default build" is not worth answering
// with a parser that could disagree with the linker. If this fires on a
// comment in a file of OURS, the fix is to paraphrase it or move the
// explanation into a relayalt-gated file — not to narrow the guard.
// TestArtefactUntaggedBinaryStringTableCarriesNoTechniqueString below is the
// literal-only ground truth and will tell the two cases apart.
//
// IT SCANS THE WHOLE UNION AND REPORTS TWO CASES DIFFERENTLY, because only
// one of them has a fix the reader can apply. The union is ~4,500 files, of
// which ~600 are this module's and the rest are vendor/ and GOROOT.
// "authz/visitor" is 13 characters and "trap-exp" is 8, so a dependency bump
// that introduced either of them anywhere under vendor/ would turn this gate —
// which runs in BOTH of ci.yml's test legs, and is therefore the primary
// expression of the whole artefact claim — red. Telling the person who sees
// that to "move the declaration into a relayalt-gated file" would be advice
// nobody can follow: the file is not ours to edit.
//
// THE WIDE SCAN IS KEPT RATHER THAN NARROWED TO THE MODULE, deliberately. A
// vendored or standard-library file that declared one of the four strings
// really would put it in the untagged image, and the only other gate that
// would notice is scripts/check-profiles.sh §7b, which no workflow runs (that
// file says so at the section). Narrowing the scan to this module's files
// would move the vendored case from "red with the wrong advice" to "green and
// unnoticed", which is the failure mode this whole file exists against. What
// is fixed is the ADVICE, not the coverage:
//
//	hit in a file of ours  -> move the declaration, or paraphrase the comment.
//	hit outside the module -> you cannot edit it; re-measure the BINARY, and
//	                          either retire the entry from techniqueStrings
//	                          with the new count written into this file's
//	                          header, or record a measured exemption.
//
// The second branch is still a failure rather than a log line, because an
// entry that has become ambient in the untagged build has stopped
// discriminating — the header's "untagged 0" measurement for it is then
// false, and a guard whose subject has changed is exactly what wants a human.
// MEASURED at the revision this was written: zero hits of either kind, so
// neither branch is firing in this tree today.
func TestArtefactUntaggedCompiledFilesCarryNoTechniqueString(t *testing.T) {
	root := artefactRepoRoot(t)
	for _, f := range compiledFileUnion(t, "") {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		for _, bad := range techniqueStrings {
			if !strings.Contains(string(src), bad) {
				continue
			}
			if artefactOurs(root, f) {
				t.Errorf("%s is compiled into an UNTAGGED rascal and contains %q.\n"+
					"That string is what the relayalt tag exists to withhold: without the tag it is in every default build's string table, and the four together are the strongest YARA material this technique produces.\n"+
					"THIS FILE IS OURS, so the fix is here: move the declaration into a relayalt-gated file. If this is a comment rather than a literal, paraphrase it or move the explanation to a gated file — see this test's doc for why the guard reads raw text.",
					f, bad)
				continue
			}
			t.Errorf("%s is compiled into an UNTAGGED rascal and contains %q — and that file is NOT ONE OF OURS: it is vendored or from GOROOT, so no edit in this repository can move or paraphrase it. Do not try.\n"+
				"What it means instead is that this string has stopped being ours alone, so the \"untagged 0\" measurement for it in this file's header may no longer hold. Re-measure the image, which is the only thing that settles it: `go test -count=1 -run TestArtefactUntaggedBinaryStringTable ./pkg/rlymesh/` WITHOUT -short, and scripts/check-profiles.sh §7b.\n"+
				"If the untagged binary now carries the string, the entry has stopped discriminating and must be RETIRED from techniqueStrings, with the new measurement written into the header table beside the old one — the same way \"teams.microsoft.com\", the codename and pion were kept off that list. If the binary is still clean, the occurrence is a comment or a declaration the linker prunes: record it here as a measured exemption. Either way the edit is to this test.",
				f, bad)
		}
	}
}

// artefactOurs reports whether f is a file this repository can actually edit:
// inside the module root and not vendored. Both halves of the source gate use
// it — the absence half to decide which remediation to print, the presence
// half to scope itself — so there is one definition of "ours" rather than two
// that can drift.
func artefactOurs(root, f string) bool {
	if !strings.HasPrefix(f, root) {
		return false
	}
	return !strings.Contains(f, string(filepath.Separator)+"vendor"+string(filepath.Separator))
}

// TestArtefactRelayaltCompiledFilesCarryEveryTechniqueString is the other
// half, and it is what stops the test above being satisfied by deletion. A
// tree where the relay transport had been removed, or where the host had been
// renamed to something this file no longer names, would pass the absence half
// perfectly while the gate it is supposed to be had stopped measuring
// anything. Ten guards on this plan have been found green with the hazard they
// named present; a two-sided assertion is the cheapest defence against being
// the eleventh.
//
// IT LOOKS AT STRING LITERALS AND NOT AT RAW TEXT, which is the opposite
// choice from the absence half above, and the asymmetry is deliberate and was
// MEASURED into existence. The first draft of this test read raw text like its
// sibling. Falsifying it — renaming all four constants in the gated files —
// left it GREEN for two of the four, because pkg/rlymesh/creds.go:19 mentions
// worldaz.relay.teams.microsoft.com in a doc comment and
// pkg/rlycreds/creds.go:25 mentions X-Skypetoken in one. A presence half a
// comment can satisfy makes the absence half vacuous exactly when it matters:
// the technique could change shape, this list stop naming it, and both tests
// stay green. So:
//
//	absence half — RAW TEXT, conservative: a comment trips it, and the cost of
//	               a false positive is a paraphrase.
//	presence half — STRING LITERALS ONLY, strict: a comment must not be able to
//	               keep it green.
//
// Scope is this module's own non-vendor files among those compiled, via the
// same artefactOurs predicate the absence half uses to choose its remediation.
// The four strings are ours; a vendored dependency that declared one would be
// a finding of a different kind — the absence half above is the one that
// reports it, and it has its own message for exactly that case.
func TestArtefactRelayaltCompiledFilesCarryEveryTechniqueString(t *testing.T) {
	root := artefactRepoRoot(t)
	var ours []string
	for _, f := range compiledFileUnion(t, "relayalt") {
		if artefactOurs(root, f) {
			ours = append(ours, f)
		}
	}
	if len(ours) < 100 {
		t.Fatalf("only %d of this module's own files resolved under %s — the filter is wrong, not the tree", len(ours), root)
	}

	found := map[string]string{}
	fset := token.NewFileSet()
	for _, f := range ours {
		af, err := parser.ParseFile(fset, f, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", f, err)
		}
		ast.Inspect(af, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			val, err := strconv.Unquote(lit.Value)
			if err != nil {
				val = lit.Value
			}
			for _, s := range techniqueStrings {
				if _, seen := found[s]; !seen && strings.Contains(val, s) {
					found[s] = fset.Position(lit.Pos()).String()
				}
			}
			return true
		})
	}

	for _, s := range techniqueStrings {
		if where, ok := found[s]; ok {
			t.Logf("%-26s declared at %s", s, where)
			continue
		}
		t.Errorf("no STRING LITERAL in a file compiled into a -tags relayalt rascal contains %q.\n"+
			"Either the technique changed shape and this list is now measuring nothing — in which case update techniqueStrings AND re-measure the counts in this file's header — or the relay transport left the tagged build. Both make the absence half of this gate vacuous.\n"+
			"A doc comment naming the string does NOT satisfy this, on purpose: see this test's doc for the falsification that produced that rule.", s)
	}
}

// artefactRepoRoot is the absolute path of the module root, used to tell this
// module's own files from vendored and standard-library ones. The test's
// working directory is the package directory, so the root is two levels up —
// the same relative path artefactGo hands the toolchain.
func artefactRepoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("no go.mod at %s: %v", root, err)
	}
	return root
}

// ── THE NO-LEAK CLAIM, AND WHY IT IS THIS NARROW ONE ──────────────────────
//
// The claim is NOT "an untagged rascal does not reach the relay packages".
// That is false by design and MEASURED false:
// `go list -deps ./rascal/` untagged reaches pkg/rlymesh, pkg/rlysig AND
// pkg/rlysibling, and the imports are direct —
//
//	rascal          -> pkg/rlymesh, pkg/rlysig
//	pkg/node        -> pkg/rlymesh
//	pkg/transport   -> pkg/rlymesh
//	pkg/rlymesh     -> pkg/rlysig
//
// — because that is how the off-switch works. pkg/transport/rly_off.go and the
// five *_off.go files here are the untagged halves that let a default build
// compile and then refuse with ErrNotCompiled; pkg/rlysibling is untagged
// because delivery is meant to exist in a default build, and its own
// gating_test.go asserts exactly that, two-sided.
//
// THE CLAIM THAT IS TRUE AND WORTH GATING is about the two packages that have
// NO untagged half: every Go file in pkg/rlyback and pkg/rlycreds carries
// //go:build relayalt, so untagged there is no package there at all. Those two
// are the ones that hold the technique: pkg/rlycreds fetches the anonymous
// visitor credential from teams.microsoft.com (it owns three of the four
// strings above) and pkg/rlyback is the four signalling backends. MEASURED:
//
//	untagged  rascal cone:  rlymesh, rlysig, rlysibling
//	relayalt  rascal cone:  rlymesh, rlysig, rlysibling, rlyback, rlycreds
//
// Both halves are asserted, and so is the NARROWNESS: the test fails if the
// three packages that are supposed to stay in the untagged cone leave it. That
// third assertion exists so that nobody later reads this file, sees a clean
// two-package no-leak and widens the sentence to the false version — the
// widening would make the test fail, which is the only kind of documentation
// that cannot rot.
func TestArtefactOnlyTheTwoFullyGatedPackagesLeaveTheUntaggedLink(t *testing.T) {
	const prefix = "internal/sync-mesh/pkg/"
	gatedOnly := []string{prefix + "rlyback", prefix + "rlycreds"}
	// Reached either way. pkg/rlysibling is listed for completeness and
	// because its absence would mean delivery had been gated by accident;
	// pkg/rlysibling/gating_test.go owns that property against nocap_lateral,
	// this owns it against relayalt.
	//
	// FALSIFICATION NOTE, measured rather than assumed. Removing the
	// pkg/rlysibling import from pkg/command/rly.go makes this branch fire for
	// all three platforms. The same experiment on rlymesh and rlysig does NOT
	// work: those imports are what the untagged halves (mesh_off.go and
	// friends) are written against, so deleting one breaks the build instead of
	// shrinking the cone, and `go test` reports [build failed] rather than this
	// assertion. For those two entries the branch is therefore structurally
	// true today and would only start discriminating after a refactor that
	// removed the off-halves — which is exactly the refactor whose arrival this
	// branch exists to announce.
	bothWays := []string{prefix + "rlymesh", prefix + "rlysig", prefix + "rlysibling"}

	for _, goos := range artefactGOOS {
		coneFor := func(tags string) map[string]bool {
			out := artefactGo(t, goos, append([]string{"list", "-deps"},
				append(tagArgs(tags), "./rascal/")...)...)
			deps := map[string]bool{}
			for _, p := range strings.Fields(out) {
				deps[p] = true
			}
			if len(deps) < 50 {
				t.Fatalf("GOOS=%s tags=%q resolved only %d packages — the query is wrong, not the graph", goos, tags, len(deps))
			}
			return deps
		}
		off, on := coneFor(""), coneFor("relayalt")

		for _, p := range gatedOnly {
			if off[p] {
				t.Errorf("GOOS=%s: the UNTAGGED rascal reaches %s. Every file in that package is //go:build relayalt, so an untagged build reaching it means something untagged acquired the import — the package would be linked and the tag would be cosmetic (CLAUDE.md pitfall 12)", goos, p)
			}
			if !on[p] {
				t.Errorf("GOOS=%s: the -tags relayalt rascal does NOT reach %s, so the assertion above is vacuous: an empty tree satisfies it. Either the wiring lost the import or the package was removed", goos, p)
			}
		}
		for _, p := range bothWays {
			if !off[p] {
				t.Errorf("GOOS=%s: the untagged rascal no longer reaches %s.\n"+
					"This gate's no-leak claim is deliberately narrow — only pkg/rlyback and pkg/rlycreds leave the untagged link — precisely BECAUSE this package was in it. If the split changed, the claim in this file's doc and in scripts/check-profiles.sh §5b has to change with it; do not widen the sentence without re-measuring.", goos, p)
			}
			if !on[p] {
				t.Errorf("GOOS=%s: the -tags relayalt rascal does not reach %s either — that is a different fault from the one above; the package has left both builds", goos, p)
			}
		}
	}
}

// tagArgs renders the -tags pair, or nothing for the untagged query. `-tags ""`
// is not the same command as no -tags at all in every toolchain version, so the
// untagged query is spelled as the absence of the flag.
func tagArgs(tags string) []string {
	if tags == "" {
		return nil
	}
	return []string{"-tags", tags}
}

// TestArtefactUntaggedBinaryStringTableCarriesNoTechniqueString is the ground
// truth the three tests above are a proxy for: a source grep cannot see a
// literal the compiler folded, a string assembled at runtime from pieces, or
// one that arrives through cgo or an embedded asset. This builds both rascals
// and reads their bytes.
//
// IT IS BEHIND testing.Short() AND THEREFORE RUNS NOWHERE IN CI. Every test
// leg in ci.yml passes -short (the one exception runs a single named test in
// pkg/command), so on a normal push this test skips and the three source-level
// tests above are the entire gate. That is stated rather than hidden: what a
// push proves is "no compiled FILE carries the string", and the step from
// there to "no BYTE of the binary carries it" is verified by a human running
// `go test ./pkg/rlymesh/ -run Artefact` or by scripts/check-profiles.sh §7b,
// which does the same thing on the windows binaries it has already built — and
// which no workflow runs either.
//
// WHAT IT CANNOT SEE, MEASURED. The linker eliminates unreferenced
// declarations, so this test is blind to a leak that has not been wired up
// yet. Falsifying it three ways from the same untagged file
// (pkg/rlymesh/errors.go):
//
//	const probeHost = "worldaz.relay.teams..."   binary test PASSED (pruned)
//	var ProbeHost   = "worldaz.relay.teams..."   binary test PASSED (pruned)
//	the string inside ErrNotCompiled's message   binary test FAILED
//
// The source-level test above caught all three. That is the argument for
// keeping the conservative source scan as the PRIMARY gate rather than merely
// the fast one: a hostname sitting unused in an untagged file is one commit
// away from being referenced, and only the source scan sees it.
//
// MEASURED cost on an 8-core darwin/arm64, go1.27.1, FULLY WARM build cache
// (both images already linked once): 3.57 s for the two links. Cold it is
// minutes — the first pair of links in this worktree was not timed, so that
// figure is an impression and not a measurement, but it is the reason this is
// not in the -short leg: the leg it would join has a 20-minute budget for the
// whole ./pkg/... suite under -race.
func TestArtefactUntaggedBinaryStringTableCarriesNoTechniqueString(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping binary-build test in short mode; the source-level gates in this file are what CI runs")
	}

	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	dir := t.TempDir()

	build := func(tags, name string) string {
		out := filepath.Join(dir, name+ext)
		args := []string{"build"}
		args = append(args, tagArgs(tags)...)
		// -trimpath, because without it the binary embeds absolute source
		// paths and a checkout whose own directory is named after the feature
		// would answer for the directory name rather than for the code. That
		// is not hypothetical: this was measured in a worktree called
		// .worktrees/gjallarhorn-relay-transport, where an untrimmed build
		// matched "gjallarhorn" 2401 times and a trimmed one once.
		args = append(args, "-trimpath", "-ldflags=-s -w", "-o", out, "./rascal")
		artefactGo(t, runtime.GOOS, args...)
		return out
	}

	readAll := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		return string(b)
	}

	plain := readAll(build("", "rascal-plain"))
	tagged := readAll(build("relayalt", "rascal-relayalt"))

	for _, s := range techniqueStrings {
		if strings.Contains(plain, s) {
			t.Errorf("the UNTAGGED rascal binary's bytes contain %q — the tag is not withholding it. If the three source-level tests in this file passed, the literal is reaching the image some way a source grep cannot see: a go:embed asset, a generated file, or assembly", s)
		}
		// The present half, on the binary rather than on the file set: it is
		// the only thing that proves the linker keeps the literal at all, and
		// therefore the only thing that makes the absence above meaningful.
		if !strings.Contains(tagged, s) {
			t.Errorf("the -tags relayalt rascal binary's bytes do NOT contain %q. Either the linker dropped it as dead code — in which case the absence assertion above proves nothing about this string — or the technique no longer uses it", s)
		}
	}
}
