package buildreq

// A REQUIREMENTS TABLE THAT MERELY LOOKS PLAUSIBLE IS WORSE THAN NONE.
//
// It would send an operator to install a compiler they do not need and hide the
// one they do, and nothing would say so — the build would simply fail later, in
// the same way it failed before this package existed.
//
// So these tests do two different jobs:
//
//  1. PIN THE RULES AGAINST THE ENGINE THAT ENFORCES THEM. Three of the rules
//     here are counter-intuitive and would have been wrong if guessed. They are
//     checked against controller/buildengine.go, kitgen/builder.go and
//     build/Dockerfile.kitgen, because the claim being made is "the engine does
//     X" and the only thing that can confirm or refute that is the engine.
//  2. PIN THE ANSWERS a given host gets, including the answer "nothing works".
//
// WHAT JOB 1 CANNOT DO, stated here rather than discovered later: a source check
// cannot see dead code. If someone keeps a refusal string and makes the branch
// unreachable, these tests pass and the table is wrong. The structural check in
// TestShellcodeModeReallyShortCircuitsBeforeTheStrategySwitch is the one
// exception — it asserts an ORDER in the file, which a string match cannot fake.

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
)

// repoFile reads a file from the repository root, two levels up from this
// package. It SKIPS rather than fails when the file is absent, because this
// package must stay usable when vendored away from the tree — but it says so,
// so a skip is never mistaken for a pass.
func repoFile(t *testing.T, rel string) string {
	t.Helper()
	p := filepath.Join("..", "..", rel)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Skipf("cannot read %s (%v) — this test pins a rule against the build "+
			"engine's source and cannot run without it", rel, err)
	}
	return string(b)
}

// RULE 1, AND THE ONE MOST EASILY GOT WRONG: shellcode mode ignores the build
// strategy entirely.
//
// This is a POSITIONAL fact: the `return runShellcodeLoader(...)` sits above the
// strategy switch, so no strategy branch is ever reached. Asserting the order is
// the one check here a string match cannot fake.
//
// THE SWITCH IS ON `buildPathFor(req)` NOW, not on `req.Strategy` directly, and
// this test found that change rather than being told about it. 2026-11-27 added
// a Rust branch to the engine; routing had to move ahead of the strategy,
// because a `language: "rust"` request reaching the Go strategies comes back as
// a GO artefact under a Rust name. The POSITIONAL claim is unchanged — shellcode
// still short-circuits above the switch — so the anchor moved and the rule did
// not. Accepting either spelling would make the guard unable to tell the switch
// being renamed from the switch being removed, so it accepts exactly the one
// that is there.
func TestShellcodeModeReallyShortCircuitsBeforeTheStrategySwitch(t *testing.T) {
	src := repoFile(t, "controller/buildengine.go")

	sc := strings.Index(src, "runShellcodeLoader(ctx")
	sw := strings.Index(src, "switch buildPathFor(req)")
	if sc < 0 {
		t.Fatal("runShellcodeLoader is gone from the build engine")
	}
	if sw < 0 {
		t.Fatal("the engine's strategy switch is no longer `switch buildPathFor(req)`. If it " +
			"went back to `switch req.Strategy`, the language no longer decides the engine and " +
			"a rust request falls through to the Go path; if it was renamed again, point this " +
			"anchor at the new spelling.")
	}
	if sc > sw {
		t.Fatalf("the shellcode short-circuit is now AFTER the strategy switch "+
			"(offsets %d vs %d). Shellcode mode therefore does depend on the "+
			"strategy, and this package's claim that it does not is wrong", sc, sw)
	}

	// So the verdict must say so, for every strategy, identically.
	var seen []string
	for _, s := range Strategies {
		req, _, notes, _ := needs(s, "shellcode", Options{HasShellcode: true})
		if toolList(req) != "nim + x86_64-w64-mingw32-gcc" {
			t.Errorf("%s + shellcode needs %q; the in-tree generator needs nim and "+
				"mingw whatever the strategy", s, toolList(req))
		}
		if !strings.Contains(strings.Join(notes, " "), "IGNORES the build strategy") {
			t.Errorf("%s + shellcode does not tell the operator the strategy is "+
				"irrelevant: %v", s, notes)
		}
		seen = append(seen, toolList(req))
	}
	for _, g := range seen[1:] {
		if g != seen[0] {
			t.Errorf("the strategies disagree about shellcode's requirements: %v", seen)
		}
	}
}

// RULE 2: the docker builder image CARRIES garble, so obfuscation under that
// strategy needs nothing on this host — the opposite of every other strategy.
func TestGarbleUnderDockerNeedsNothingOnThisHostBecauseTheImageHasIt(t *testing.T) {
	df := repoFile(t, "build/Dockerfile.kitgen")
	if !strings.Contains(df, "garble") {
		t.Fatalf("the builder image no longer installs garble, so this package's " +
			"claim that docker + garble needs nothing locally is now wrong")
	}

	// An empty host: nothing at all installed except docker.
	present := map[string]bool{KeyDocker: true}
	opt := Options{Garble: true, GOOS: "windows"}

	var dockerStageless, hostStageless Verdict
	for _, v := range Evaluate(present, opt) {
		if v.Mode == "stageless" && v.Strategy == "docker" {
			dockerStageless = v
		}
		if v.Mode == "stageless" && v.Strategy == "raw-host" {
			hostStageless = v
		}
	}
	if !dockerStageless.Workable {
		t.Errorf("docker + stageless + garble is not workable with only docker "+
			"present, although the image carries garble: missing %v",
			toolList(dockerStageless.Missing))
	}
	if !strings.Contains(strings.Join(dockerStageless.Notes, " "), "builder image") {
		t.Errorf("the verdict does not say where garble comes from: %v",
			dockerStageless.Notes)
	}
	// And the contrast is real: the same request on the host DOES need garble.
	if hostStageless.Workable {
		t.Error("raw-host + garble is workable with nothing installed, which would " +
			"mean the garble requirement is not being applied at all")
	}
	var wantsGarble bool
	for _, m := range hostStageless.Missing {
		if m.Key == KeyGarble {
			wantsGarble = true
			if m.Install == "" {
				t.Error("the garble requirement does not say how to install it")
			}
		}
	}
	if !wantsGarble {
		t.Errorf("raw-host + garble does not ask for garble: %v",
			toolList(hostStageless.Missing))
	}
}

// RULE 3: host-kitgen does NOT need `go` when kitgen is already on PATH.
//
// A table that demanded `go` here would tell an operator with kitgen installed
// to install a compiler they do not need.
func TestHostKitgenWorksWithKitgenOnPathAndNoGoToolchain(t *testing.T) {
	src := repoFile(t, "controller/buildengine.go")
	if !strings.Contains(src, "using kitgen on PATH") {
		t.Fatal("the engine no longer prefers kitgen on PATH, so this package's " +
			"claim that `go` is optional for host-kitgen is now wrong")
	}

	present := map[string]bool{KeyKitgen: true} // no go, no docker, no nim
	var v Verdict
	for _, c := range Evaluate(present, Options{GOOS: "windows"}) {
		if c.Strategy == "host-kitgen" && c.Mode == "stageless" {
			v = c
		}
	}
	if !v.Workable {
		t.Fatalf("host-kitgen + stageless is not workable with kitgen on PATH: "+
			"missing %v — an operator would be told to install a Go toolchain they "+
			"do not need", toolList(v.Missing))
	}
	// And the requirement explains the either/or, so the one line an operator
	// reads is not misleading.
	req, _, _, _ := needs("host-kitgen", "stageless", Options{})
	if len(req) != 1 || req[0].Key != KeyKitgen {
		t.Fatalf("host-kitgen asks for %v", toolList(req))
	}
	if !strings.Contains(req[0].Why, "Either") {
		t.Errorf("the requirement does not state that go is an alternative, not an "+
			"addition: %q", req[0].Why)
	}
}

// THE OTHER DIRECTION OF THE SAME RULE, which the test above did not cover and
// a real host exposed.
//
// MEASURED DEFECT. host-kitgen's requirement is "kitgen on PATH OR `go` to build
// it from the repo". That was written in the requirement's Why text and then
// evaluated as a plain `present[KeyKitgen]`. On the Evasion build station's own
// host — go 1.27.1, nim 2.2.12, mingw 16.2.0, docker 29.5.2, no kitgen — the
// grid therefore reported host-kitgen as unavailable, and nim-loader with it,
// which is the most capable artefact that host can produce.
//
// Correctly documented and wrongly evaluated is the precise failure this package
// exists to prevent, and it happened here. The one-sided test is why: it only
// ever asserted the kitgen-present direction.
func TestHostKitgenAlsoWorksWithGoAndNoKitgen(t *testing.T) {
	present := map[string]bool{KeyGo: true} // no kitgen at all
	var v Verdict
	for _, c := range Evaluate(present, Options{GOOS: "windows"}) {
		if c.Strategy == "host-kitgen" && c.Mode == "stageless" {
			v = c
		}
	}
	if !v.Workable {
		t.Fatalf("host-kitgen + stageless is not workable with `go` present and no "+
			"kitgen: missing %v — but the strategy builds kitgen from the repo when "+
			"it is absent, so this host can drive it", toolList(v.Missing))
	}

	// And the consequence that actually mattered: nim-loader becomes reachable
	// on such a host as soon as nim and mingw are there.
	full := map[string]bool{KeyGo: true, KeyNim: true, KeyMingw: true}
	var nl Verdict
	for _, c := range Evaluate(full, Options{GOOS: "windows"}) {
		if c.Strategy == "host-kitgen" && c.Mode == "nim-loader" {
			nl = c
		}
	}
	if !nl.Workable {
		t.Errorf("nim-loader is not workable with go + nim + mingw and no kitgen: "+
			"missing %v, blocked %q — that is the most capable artefact such a host "+
			"can build, and it was hidden", toolList(nl.Missing), nl.Blocked)
	}

	// NEITHER tool present: now it IS missing, and the advice names both ways out.
	var none Verdict
	for _, c := range Evaluate(map[string]bool{}, Options{GOOS: "windows"}) {
		if c.Strategy == "host-kitgen" && c.Mode == "stageless" {
			none = c
		}
	}
	if none.Workable {
		t.Error("host-kitgen is workable with neither kitgen nor go")
	}
	if len(none.Missing) != 1 {
		t.Fatalf("host-kitgen reports %d missing tools; the alternative is ONE "+
			"requirement with two ways to satisfy it, not two requirements",
			len(none.Missing))
	}
	if !strings.Contains(none.Missing[0].Install, "or install Go") {
		t.Errorf("the advice does not offer both routes: %q", none.Missing[0].Install)
	}
}

// AN ALTERNATIVE REQUIREMENT IS AN "OR", AND NOTHING ELSE IS.
//
// A second alternative creeping in where a conjunction was meant would silently
// widen the grid — reporting combinations as workable that are not — so every
// AnyOf in the table is checked against the one place it belongs.
func TestOnlyHostKitgenHasAnAlternativeRequirement(t *testing.T) {
	for _, s := range Strategies {
		for _, m := range Modes {
			req, _, _, _ := needs(s, m, Options{GOOS: "windows", Garble: true,
				HasShellcode: true})
			for _, tl := range req {
				if len(tl.AnyOf) == 0 {
					continue
				}
				if tl.Key != KeyKitgen {
					t.Errorf("%s/%s: %s is an alternative requirement (%v). Only "+
						"host-kitgen's kitgen-or-go is; anything else being an OR "+
						"reports combinations as workable that are not",
						s, m, tl.Key, tl.AnyOf)
				}
			}
		}
	}
}

// AN IMPOSSIBLE PAIR IS BLOCKED, NOT MISSING-A-TOOL.
//
// Telling an operator to install nim for `raw-host + nim-loader` would be a
// lie: the engine refuses the pair before any toolchain is consulted. The two
// categories exist so that advice is never wasted.
func TestAnImpossiblePairIsBlockedAndNeverAsksForAnInstall(t *testing.T) {
	src := repoFile(t, "controller/buildengine.go")
	for _, want := range []string{
		"raw-host cannot build nim-loader",
		"docker strategy cannot build nim-loader",
	} {
		if !strings.Contains(src, want) {
			t.Fatalf("the engine no longer refuses with %q, so this package may be "+
				"blocking a pair that now works", want)
		}
	}

	// Everything installed. The pairs must STILL be impossible.
	all := map[string]bool{
		KeyGo: true, KeyGarble: true, KeyNim: true,
		KeyMingw: true, KeyDocker: true, KeyKitgen: true,
	}
	for _, s := range []string{"raw-host", "docker"} {
		var v Verdict
		for _, c := range Evaluate(all, Options{GOOS: "windows"}) {
			if c.Strategy == s && c.Mode == "nim-loader" {
				v = c
			}
		}
		if v.Workable {
			t.Errorf("%s + nim-loader is reported as workable with every tool "+
				"installed, but the engine refuses it outright", s)
		}
		if v.Blocked == "" {
			t.Errorf("%s + nim-loader has no blocking reason, so the operator is left "+
				"to guess why it failed", s)
		}
		if len(v.Missing) != 0 {
			t.Errorf("%s + nim-loader asks the operator to install %v, which would not "+
				"help — the pair is refused before any toolchain is consulted",
				s, toolList(v.Missing))
		}
		// The reason says installing will not help, because an operator reading
		// "needs nim" next to "nim is installed" would reasonably try anyway.
		if !strings.Contains(v.Blocked, "not change it") &&
			!strings.Contains(v.Blocked, "would not help") {
			t.Errorf("%s + nim-loader does not say that installing something cannot "+
				"fix it: %q", s, v.Blocked)
		}
	}
}

// nim-loader IS PINNED BY THE TOOLCHAIN IT ACTUALLY USES.
func TestNimLoaderAsksForNimAndMingwBecauseKitgenLooksThemUp(t *testing.T) {
	src := repoFile(t, "kitgen/builder.go")
	if !strings.Contains(src, `LookPath("nim")`) {
		t.Fatal("kitgen no longer looks up nim, so this requirement may be stale")
	}
	if !strings.Contains(src, "MINGW_GCC") {
		t.Fatal("kitgen no longer honours $MINGW_GCC")
	}

	present := map[string]bool{KeyKitgen: true, KeyGo: true}
	var v Verdict
	for _, c := range Evaluate(present, Options{GOOS: "windows"}) {
		if c.Strategy == "host-kitgen" && c.Mode == "nim-loader" {
			v = c
		}
	}
	if v.Workable {
		t.Fatal("nim-loader is workable with no nim and no mingw")
	}
	got := map[string]bool{}
	for _, m := range v.Missing {
		got[m.Key] = true
	}
	if !got[KeyNim] || !got[KeyMingw] {
		t.Errorf("nim-loader asks for %v, not nim + mingw", toolList(v.Missing))
	}
	// $MINGW_GCC is overridable, and the advice has to say so or an operator
	// with a differently-named cross-compiler will install a second one.
	for _, m := range v.Missing {
		if m.Key == KeyMingw && !strings.Contains(m.Install, "MINGW_GCC") {
			t.Errorf("the mingw advice does not mention the override: %q", m.Install)
		}
	}

	// A non-Windows target blocks it outright, whatever is installed.
	full := map[string]bool{KeyKitgen: true, KeyNim: true, KeyMingw: true, KeyGo: true}
	for _, c := range Evaluate(full, Options{GOOS: "linux"}) {
		if c.Strategy == "host-kitgen" && c.Mode == "nim-loader" {
			if c.Workable {
				t.Error("nim-loader is workable for a linux target, although it " +
					"produces a windows/amd64 PE")
			}
			if !strings.Contains(c.Blocked, "windows") {
				t.Errorf("the block does not name the reason: %q", c.Blocked)
			}
		}
	}
}

// SHELLCODE MODE WITHOUT SHELLCODE IS BLOCKED ON ITS INPUT, NOT ON A TOOLCHAIN.
//
// Offering it with nim and mingw installed and no file attached would send the
// operator into a build that fails on an empty input — and the error would look
// like a toolchain problem.
func TestShellcodeModeWithNoShellcodeIsBlockedOnItsInput(t *testing.T) {
	present := map[string]bool{KeyNim: true, KeyMingw: true, KeyGo: true, KeyKitgen: true}

	var without, with Verdict
	for _, c := range Evaluate(present, Options{GOOS: "windows"}) {
		if c.Strategy == "host-kitgen" && c.Mode == "shellcode" {
			without = c
		}
	}
	for _, c := range Evaluate(present, Options{GOOS: "windows", HasShellcode: true}) {
		if c.Strategy == "host-kitgen" && c.Mode == "shellcode" {
			with = c
		}
	}
	if without.Workable {
		t.Error("shellcode mode is offered with no shellcode supplied")
	}
	if !strings.Contains(without.Blocked, "no shellcode") {
		t.Errorf("the reason does not name the missing input: %q", without.Blocked)
	}
	if !strings.Contains(without.Blocked, "its own input") {
		t.Errorf("the reason does not distinguish an input problem from a toolchain "+
			"problem: %q", without.Blocked)
	}
	if !with.Workable {
		t.Errorf("with nim, mingw and shellcode supplied it is still not workable: "+
			"%+v", with)
	}
}

// WITH NOTHING INSTALLED, NO PLAN IS OFFERED — and it says what to install.
//
// A plan that fails is worse than no plan: the operator spends the time, reads
// a build error, and has learned nothing the preflight could have told them.
func TestWithNothingInstalledNoPlanIsOfferedAndItSaysWhatToGet(t *testing.T) {
	minimal, best, honesty := Plans(map[string]bool{}, Options{GOOS: "windows"})
	if minimal != nil || best != nil {
		t.Fatalf("a plan was offered on a host with no toolchain at all: %+v / %+v",
			minimal, best)
	}
	h := strings.Join(honesty, " ")
	if !strings.Contains(h, "NOTHING CAN BE BUILT") {
		t.Errorf("the refusal is not stated plainly: %v", honesty)
	}
	// It names at least the two cheapest routes out.
	for _, want := range []string{"go would unlock", "docker would unlock"} {
		if !strings.Contains(h, want) {
			t.Errorf("the advice does not mention %q: %v", want, honesty)
		}
	}
}

// WITH ONLY A GO TOOLCHAIN, THE MINIMAL PLAN IS THE ONE THAT NEEDS ONLY GO —
// and nim-loader is not offered at all.
func TestWithOnlyGoTheMinimalPlanIsRawHostAndNimLoaderIsNotOffered(t *testing.T) {
	present := map[string]bool{KeyGo: true}
	minimal, best, _ := Plans(present, Options{GOOS: "windows"})
	if minimal == nil {
		t.Fatal("no minimal plan with a Go toolchain present")
	}
	if minimal.Strategy != "raw-host" {
		t.Errorf("the minimal plan is %s + %s; raw-host needs only `go`",
			minimal.Strategy, minimal.Mode)
	}
	if minimal.Garble {
		t.Error("the minimal plan turns on garble, which is an addition rather than " +
			"a requirement — and garble is not even installed here")
	}
	if !strings.Contains(minimal.Why, "nothing else") {
		t.Errorf("the minimal plan does not say what it needs: %q", minimal.Why)
	}
	if best == nil {
		t.Fatal("no best plan")
	}
	if best.Mode == "nim-loader" {
		t.Error("nim-loader is proposed with neither nim nor mingw installed")
	}
	if best.Mode != "stageless" {
		t.Errorf("the best plan is %q; stageless is the most capable mode that works "+
			"with only a Go toolchain", best.Mode)
	}
	if best.Garble {
		t.Error("the best plan turns on garble, which is not installed")
	}
	if !strings.Contains(best.Why, "Garble is left off") {
		t.Errorf("the best plan does not say why garble is off: %q", best.Why)
	}
}

// WITH THE FULL TOOLCHAIN, THE BEST PLAN IS THE MOST CAPABLE MODE — and it says
// why that ranking is what it is, because the ranking is a judgement.
func TestWithTheFullToolchainTheBestPlanIsNimLoaderAndSaysWhy(t *testing.T) {
	present := map[string]bool{
		KeyGo: true, KeyKitgen: true, KeyNim: true, KeyMingw: true, KeyGarble: true,
	}
	minimal, best, honesty := Plans(present, Options{GOOS: "windows"})
	if best == nil {
		t.Fatal("no best plan with everything installed")
	}
	if best.Mode != "nim-loader" {
		t.Errorf("the best plan is %q with the full toolchain present", best.Mode)
	}
	if best.Strategy == "raw-host" || best.Strategy == "docker" {
		t.Errorf("the best plan pairs nim-loader with %s, which the engine refuses",
			best.Strategy)
	}
	if !best.Garble {
		t.Error("garble is installed and not used by the best plan")
	}
	if !strings.Contains(best.Why, "not a Go binary on disk") {
		t.Errorf("the plan does not say what makes nim-loader the most capable: %q",
			best.Why)
	}
	// The minimal plan is STILL the cheap one — "best" must not overwrite it.
	if minimal == nil || minimal.Mode == "nim-loader" {
		t.Errorf("the minimal plan followed the best one: %+v", minimal)
	}
	// And the caveat travels: presence is not function.
	if !strings.Contains(strings.Join(honesty, " "), "not proof that it works") {
		t.Errorf("the plans do not say that a tool on PATH may still fail: %v", honesty)
	}
}

// "NOTHING CAN BE BUILT" IS A CLAIM ABOUT THE HOST AND MUST BE READ OFF THE
// HOST.
//
// MEASURED DEFECT. The first version inferred it from `minimal == nil && best ==
// nil`, and the plan search excluded shellcode mode. So on a host with only nim
// and mingw installed — where FOUR combinations work, because shellcode ignores
// the strategy entirely — it announced "NOTHING CAN BE BUILT ON THIS HOST RIGHT
// NOW". Flatly false, and exactly the kind of confident wrong answer a preflight
// exists to prevent.
func TestAHostWhereOnlyShellcodeWorksIsNotToldNothingWorks(t *testing.T) {
	present := map[string]bool{KeyNim: true, KeyMingw: true} // no go, kitgen or docker
	opt := Options{GOOS: "windows", HasShellcode: true}

	var workable int
	for _, v := range Evaluate(present, opt) {
		if v.Workable {
			workable++
		}
	}
	if workable == 0 {
		t.Fatal("nim + mingw with shellcode supplied yields no workable pair at all, " +
			"so this test no longer exercises the case it was written for")
	}

	minimal, _, honesty := Plans(present, opt)
	h := strings.Join(honesty, " ")
	if strings.Contains(h, "NOTHING CAN BE BUILT") {
		t.Errorf("%d combination(s) work and the operator is told nothing can be "+
			"built: %v", workable, honesty)
	}
	if minimal == nil {
		t.Fatalf("no plan offered although %d combination(s) work", workable)
	}
	if minimal.Mode != "shellcode" {
		t.Errorf("the plan is %s + %s; shellcode is the only mode this host can "+
			"build", minimal.Strategy, minimal.Mode)
	}
}

// IF ANYTHING WORKS, A PLAN IS OFFERED — AND THE REFUSAL IS NEVER PRINTED.
//
// This is the invariant behind the measured defect: the plan search once
// excluded shellcode mode, so on a host where four combinations worked it
// offered no plan and announced "NOTHING CAN BE BUILT ON THIS HOST RIGHT NOW".
//
// Checking it on one host would only catch that one exclusion. Checked across
// all 64 tool combinations x shellcode, it catches ANY future exclusion — which
// is the class of mistake, not the instance.
func TestEveryWorkableHostGetsAPlanAndIsNeverToldNothingWorks(t *testing.T) {
	keys := []string{KeyGo, KeyGarble, KeyNim, KeyMingw, KeyDocker, KeyKitgen}
	for mask := 0; mask < 1<<len(keys); mask++ {
		present := map[string]bool{}
		for i, k := range keys {
			if mask&(1<<i) != 0 {
				present[k] = true
			}
		}
		for _, sc := range []bool{false, true} {
			for _, goos := range []string{"windows", "linux"} {
				opt := Options{GOOS: goos, HasShellcode: sc}
				var workable int
				for _, v := range Evaluate(present, opt) {
					if v.Workable {
						workable++
					}
				}
				minimal, _, honesty := Plans(present, opt)
				h := strings.Join(honesty, " ")
				saysNothing := strings.Contains(h, "NOTHING CAN BE BUILT")

				if workable > 0 && saysNothing {
					t.Fatalf("tools=%v shellcode=%v goos=%s: %d combination(s) work "+
						"and the operator is told nothing can be built",
						sortedKeys(present), sc, goos, workable)
				}
				if workable > 0 && minimal == nil {
					t.Fatalf("tools=%v shellcode=%v goos=%s: %d combination(s) work "+
						"and no plan is offered", sortedKeys(present), sc, goos, workable)
				}
				if workable == 0 && !saysNothing {
					t.Fatalf("tools=%v shellcode=%v goos=%s: nothing works and the "+
						"refusal is not stated: %v", sortedKeys(present), sc, goos, honesty)
				}
				if workable == 0 && minimal != nil {
					t.Fatalf("tools=%v shellcode=%v goos=%s: nothing works and a plan "+
						"is offered anyway: %+v", sortedKeys(present), sc, goos, minimal)
				}
			}
		}
	}
}

// THE MINIMAL PLAN NEVER NEEDS MORE THAN THE BEST ONE.
//
// That is the whole meaning of the word, and it is the invariant an operator
// relies on when they press the button labelled "minimal". Checked across every
// combination of installed tools rather than on one example.
func TestTheMinimalPlanNeverNeedsMoreThanTheBestOne(t *testing.T) {
	keys := []string{KeyGo, KeyGarble, KeyNim, KeyMingw, KeyDocker, KeyKitgen}
	for mask := 0; mask < 1<<len(keys); mask++ {
		present := map[string]bool{}
		for i, k := range keys {
			if mask&(1<<i) != 0 {
				present[k] = true
			}
		}
		for _, sc := range []bool{false, true} {
			opt := Options{GOOS: "windows", HasShellcode: sc}
			minimal, best, _ := Plans(present, opt)
			if minimal == nil || best == nil {
				continue
			}
			mReq, _, _, _ := needs(minimal.Strategy, minimal.Mode,
				Options{GOOS: "windows", HasShellcode: sc, Garble: minimal.Garble})
			bReq, _, _, _ := needs(best.Strategy, best.Mode,
				Options{GOOS: "windows", HasShellcode: sc, Garble: best.Garble})
			if len(mReq) > len(bReq) {
				t.Errorf("tools=%v shellcode=%v: the MINIMAL plan (%s+%s, %s) needs "+
					"more than the best one (%s+%s, %s)", sortedKeys(present), sc,
					minimal.Strategy, minimal.Mode, toolList(mReq),
					best.Strategy, best.Mode, toolList(bReq))
			}
			// And both are reachable: a plan proposed must be workable.
			for _, pl := range []*Plan{minimal, best} {
				o := opt
				o.Garble = pl.Garble
				var ok bool
				for _, v := range Evaluate(present, o) {
					if v.Strategy == pl.Strategy && v.Mode == pl.Mode && v.Workable {
						ok = true
					}
				}
				if !ok {
					t.Errorf("tools=%v shellcode=%v: the plan %s+%s (garble=%v) is "+
						"proposed but is not workable", sortedKeys(present), sc,
						pl.Strategy, pl.Mode, pl.Garble)
				}
			}
		}
	}
}

func sortedKeys(m map[string]bool) []string {
	var out []string
	for k, v := range m {
		if v {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// THE SAME HOST ALWAYS GETS THE SAME SUGGESTION, so a changed suggestion means
// a changed host rather than a coin toss. Map iteration order makes this a real
// risk, not a hypothetical one.
func TestThePlansAreDeterministic(t *testing.T) {
	present := map[string]bool{
		KeyGo: true, KeyKitgen: true, KeyDocker: true, KeyGarble: true,
	}
	opt := Options{GOOS: "windows"}
	firstMin, firstBest, _ := Plans(present, opt)
	for i := 0; i < 40; i++ {
		m, b, _ := Plans(present, opt)
		if m == nil || b == nil || *m != *firstMin || *b != *firstBest {
			t.Fatalf("run %d produced %+v / %+v, first run gave %+v / %+v",
				i, m, b, firstMin, firstBest)
		}
	}
}

// EVERY VERDICT IS PRODUCED FOR EVERY PAIR, so the UI can grey out what does
// not work rather than omitting it — an omitted option looks like one that does
// not exist.
func TestEveryPairGetsAVerdict(t *testing.T) {
	got := Evaluate(map[string]bool{KeyGo: true}, Options{GOOS: "windows"})
	if len(got) != len(Strategies)*len(Modes) {
		t.Fatalf("%d verdicts for %d strategies x %d modes",
			len(got), len(Strategies), len(Modes))
	}
	seen := map[string]bool{}
	for _, v := range got {
		k := v.Strategy + "/" + v.Mode
		if seen[k] {
			t.Errorf("%s appears twice", k)
		}
		seen[k] = true
		// A verdict that is not workable always says why. There are exactly
		// three reasons, and the third one — "this preflight cannot tell" — is
		// the one this test originally did not know about, which is how the
		// release-download bug got through: with no requirements listed it was
		// reported as workable on a host with nothing installed.
		if !v.Workable && v.Blocked == "" && v.Unchecked == "" && len(v.Missing) == 0 {
			t.Errorf("%s is not workable and gives no reason at all", k)
		}
		// AND THE THREE ARE NOT INTERCHANGEABLE. An unchecked requirement must
		// not be dressed up as a missing tool, because there is nothing to
		// install.
		if v.Unchecked != "" {
			// A pair CAN be both unchecked and short a tool —
			// release-download + nim-loader needs network reach (unverifiable)
			// AND nim + mingw (verifiable), and both are true. What must never
			// happen is either being dressed up as the other, or an unverified
			// requirement counting as satisfied.
			if v.Workable {
				t.Errorf("%s is unchecked and reported as workable", k)
			}
			if !strings.Contains(v.Unchecked, "not a satisfied one") {
				t.Errorf("%s does not say that an unverified requirement is not a "+
					"satisfied one: %q", k, v.Unchecked)
			}
		}
	}
}

// THE TARGET PICKER'S LIST IS THE REQUIREMENTS TABLE, with nothing added.
//
// WHAT THIS USED TO CLAIM: it was called
// TestChoosingRustSwitchesThePreflightToTheRustTargets and compared "the rust
// grid" against "the Go grid", asserting a separation between two tables — one
// of which nothing read. The grid's axis comes from the verdicts and is the
// same for both languages. Corrected after a review on 2026-11-27; the claim
// that survives is the one that was always true and always mattered.
//
// A TRIPLE IN THE PICKER WITH NO ROW IN THE TABLE is a buildable-looking option
// with no verdict behind it, which is this screen's own failure mode one field
// along.
func TestTheTargetPickersListIsTheRequirementsTable(t *testing.T) {
	got := RustTargetTriples()
	if len(got) == 0 {
		t.Fatal("the picker would have no options at all")
	}
	if !slices.Contains(got, TargetLinuxArm64) {
		t.Errorf("%s is missing, and it is the target the lab runs: %v", TargetLinuxArm64, got)
	}
	if len(got) != len(RustTargets) {
		t.Errorf("%d options for %d rows; an option with no row has no verdict and a row with "+
			"no option cannot be chosen", len(got), len(RustTargets))
	}
	for i, tgt := range RustTargets {
		if got[i] != tgt.Triple {
			t.Errorf("option %d is %q, the table's row is %q", i, got[i], tgt.Triple)
		}
	}
	// AND THE CALLER CANNOT MUTATE THE TABLE through the slice it is handed.
	got[0] = "tampered"
	if RustTargetTriples()[0] == "tampered" {
		t.Error("the returned slice aliases the table, so one caller can corrupt it for all")
	}
}

// THE HONESTY PARAGRAPH IS SWEPT, because every one of its claims was wrong at
// least once and three of them only on inputs nobody wrote a case for.
//
// Sibling of TestEveryWorkableHostGetsAPlanAndIsNeverToldNothingWorks, which has
// the same shape and drives only the Go path. This one crosses language, rust
// target and host OS as well, because that is where the lies were:
//
//	2026-12-04, measured at HEAD over these 10752 inputs —
//	  143 paragraphs ended in a bare colon: "…worse than offering none: "
//	    0 named a tool as present AND needed in one sentence
//	 8981 promised "X would unlock Y" while EVERY pair was Blocked or Unchecked
//
// All three are 0 now. The MIDDLE one is the one worth staring at: it was 0
// before this work and hundreds under the first draft of the fix, so that defect
// was introduced by the attempt to remove its neighbour.
//
// The middle one is the sharpest: on a working Go build station where five
// combinations build, a stale `rust_target` in the query made the text list five
// functioning toolchains, deny their effect, and send the operator to install
// Docker. Found by an adversarial review of the fix that introduced it.
func TestTheHonestyParagraphNeverLiesAboutToolsOrEndsMidSentence(t *testing.T) {
	keys := []string{KeyGo, KeyKitgen, KeyGarble, KeyNim, KeyMingw, KeyDocker, KeyCargo}
	langs := []string{"", "go", "rust", "zig"}
	// ALL SEVEN, not a sample: four of the six triples carry their own tool
	// list or host-OS requirement, and the claims this sweep checks are
	// per-target. An earlier version swept four and the comment below cited
	// 10752 inputs, which is the seven-target number — a count asserted rather
	// than computed, found by an adversarial review 2026-12-04.
	targets := append([]string{""}, RustTargetTriples()...)
	hosts := []string{"", "linux", "darwin"}
	dangling := regexp.MustCompile(`:\s*$`)

	for mask := 0; mask < 1<<len(keys); mask++ {
		present := map[string]bool{}
		for i, k := range keys {
			if mask&(1<<i) != 0 {
				present[k] = true
			}
		}
		for _, l := range langs {
			for _, tg := range targets {
				for _, h := range hosts {
					opt := Options{GOOS: "linux", Language: l, RustTarget: tg, HostOS: h}
					where := "present=" + fmt.Sprint(present) + " lang=" + l +
						" target=" + tg + " host=" + h
					_, _, hon := Plans(present, opt)
					joined := strings.Join(hon, " ")

					// A SENTENCE THAT STOPS AT ITS COLON promises the one thing
					// the operator opened the panel for and says nothing.
					for _, line := range hon {
						if dangling.MatchString(strings.TrimSpace(line)) {
							t.Fatalf("%s: a line ends in a bare colon: %q", where, line)
						}
					}

					// A TOOL IS NEVER BOTH HERE AND NEEDED in the same
					// paragraph, because the operator reads the prose and the
					// present=true row side by side.
					for _, k := range keys {
						if present[k] && strings.Contains(joined, "needs "+k) {
							t.Fatalf("%s: %q is present and the text says it is needed: %s",
								where, k, hon[0])
						}
					}

					// AND NOTHING IS OFFERED AS AN UNLOCK when no install can
					// change any verdict. `Verdict.Blocked`'s own doc forbids
					// it: "telling an operator to install nim for `raw-host +
					// nim-loader` would be a lie."
					var fixable bool
					for _, v := range Evaluate(present, opt) {
						if !v.Workable && v.Blocked == "" && v.Unchecked == "" {
							fixable = true
						}
					}
					if !fixable && strings.Contains(joined, "would unlock") {
						t.Fatalf("%s: every pair is Blocked or Unchecked, so no install "+
							"changes anything, and the text still promises an unlock: %s",
							where, hon[0])
					}
				}
			}
		}
	}
}
