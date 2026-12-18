package buildreq

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// The Rust path's preflight. The spec's whole argument for three build paths is
// that (a) costs five host prerequisites per target where Go costs zero, so an
// operator must learn from preflight -- not from a compiler five minutes in --
// that this host cannot build a given target.

func allPresent() map[string]bool {
	return map[string]bool{
		KeyGo: true, KeyGarble: true, KeyNim: true, KeyMingw: true,
		KeyDocker: true, KeyKitgen: true, KeyCargo: true, KeyNasm: true,
		KeyCMake: true, KeyMuslX64: true, KeyMuslArm64: true,
	}
}

func rustVerdict(t *testing.T, present map[string]bool, target, strategy string) Verdict {
	t.Helper()
	return rustVerdictOn(t, present, target, strategy, "darwin")
}

func rustVerdictOn(t *testing.T, present map[string]bool, target, strategy, hostOS string) Verdict {
	t.Helper()
	for _, v := range Evaluate(present, Options{Language: "rust", RustTarget: target, GOOS: "windows", HostOS: hostOS}) {
		if v.Strategy == strategy && v.Mode == "stageless" {
			return v
		}
	}
	t.Fatalf("no verdict for %s/stageless", strategy)
	return Verdict{}
}

func TestRustOnAHostWithNoCargoIsBlocked(t *testing.T) {
	p := allPresent()
	delete(p, KeyCargo)
	v := rustVerdict(t, p, TargetWindowsAmd64, "raw-host")

	if v.Workable {
		t.Error("a Rust build was reported workable on a host with no cargo")
	}
	if len(v.Missing) == 0 {
		t.Fatal("no missing tool reported: an operator cannot act on \"it does not work\"")
	}
	var found bool
	for _, m := range v.Missing {
		if m.Key == KeyCargo {
			found = true
		}
	}
	if !found {
		t.Errorf("cargo is not in Missing (%v): the one thing to install must be named", v.Missing)
	}
}

// TestATargetNoLongerDemandsACrossCompiler replaces
// TestRustTargetWithoutItsCrossCompilerIsBlocked, which asserted the opposite
// and was CORRECT when it was written: BoringSSL could not cross-compile
// without a musl gcc, so a missing one had to block the build.
//
// It is rewritten rather than deleted because the reason it existed is the
// reason it had to change: `boring2` is not a dependency while --tls-mimic is
// deferred, and the 2026-11-19 measurement at the top of rust.go shows both
// musl targets building with cargo and the bundled rust-lld alone. A preflight
// that still blocked on a musl gcc would refuse a build that works.
func TestATargetNoLongerDemandsACrossCompiler(t *testing.T) {
	p := allPresent()
	delete(p, KeyMuslX64)
	delete(p, KeyMuslArm64)
	delete(p, KeyNasm)
	delete(p, KeyCMake)

	for _, triple := range []string{TargetLinuxAmd64, TargetLinuxArm64, TargetWindowsAmd64} {
		v := rustVerdict(t, p, triple, "raw-host")
		if !v.Workable {
			t.Errorf("%s was reported unworkable without the C cross tools: %+v. They were "+
				"BoringSSL's requirements and BoringSSL is not linked; the measured build needs "+
				"cargo and rust-lld only", triple, v.Missing)
		}
		for _, m := range v.Missing {
			if m.Key != KeyCargo {
				t.Errorf("%s still asks for %q, which the measurement removed", triple, m.Key)
			}
		}
	}
}

func TestWindowsArm64IsReportedUnproven(t *testing.T) {
	v := rustVerdict(t, allPresent(), TargetWindowsArm64, "raw-host")

	if v.Workable {
		t.Error("windows/arm64 was reported workable on a host with every known tool present: " +
			"no core has ever been built for it, so \"yes\" is a claim nobody can support")
	}
	if v.Unchecked == "" {
		t.Error("windows/arm64 has no Unchecked reason: an empty requirement list would make it " +
			"look like the cheapest workable plan, which is the exact defect Unchecked was added for")
	}
	if len(v.Missing) > 0 {
		t.Errorf("windows/arm64 names tools to install (%v): that implies installing them would "+
			"fix it, and nobody knows whether it would", v.Missing)
	}
}

// The spec's "no silent downgrade" anti-goal, expressed as the property this
// package actually has: a pair that can never work is Blocked and asks for NO
// install, because telling an operator to install something that cannot help is
// the downgrade in its most harmful form -- it looks like a path forward.
//
// THE FIRST VERSION OF THIS TEST WAS WRONG and its own failure said so. It
// removed cargo and nasm and asserted that EVERY strategy became unworkable,
// which contradicted TestRustUnderDockerNeedsOnlyDocker two tests below:
// docker/stageless is legitimately workable with neither of them, because the
// image carries the toolchain, and that is the entire reason path (b) exists.
func TestAnImpossibleCombinationIsNeverDowngraded(t *testing.T) {
	p := allPresent()

	for _, mode := range []string{"staged", "nim-loader", "shellcode"} {
		for _, v := range Evaluate(p, Options{Language: "rust", RustTarget: TargetWindowsAmd64, GOOS: "windows"}) {
			if v.Mode != mode {
				continue
			}
			if v.Workable {
				t.Errorf("%s/%s reported workable for a Rust core: the staged stub, the nim "+
					"loader and the shellcode wrap are Go-path shapes and do not exist for Rust",
					v.Strategy, v.Mode)
			}
			if v.Blocked == "" {
				t.Errorf("%s/%s is not workable and not Blocked: an operator is left without a "+
					"reason, and a missing reason reads as \"try installing something\"",
					v.Strategy, v.Mode)
			}
			if len(v.Missing) > 0 {
				t.Errorf("%s/%s is Blocked and still names %v to install: installing it cannot "+
					"help, which is the downgrade this anti-goal is about",
					v.Strategy, v.Mode, v.Missing)
			}
		}
	}
}

// And the host paths genuinely refuse when the toolchain is absent, rather than
// quietly becoming one of the paths that would work.
func TestAHostWithoutTheRustToolchainGetsNoHostPath(t *testing.T) {
	p := map[string]bool{KeyDocker: true} // docker only: no cargo, no cross compilers

	for _, v := range Evaluate(p, Options{Language: "rust", RustTarget: TargetWindowsAmd64, GOOS: "windows"}) {
		if v.Mode != "stageless" {
			continue
		}
		switch v.Strategy {
		case "raw-host", "host-kitgen":
			if v.Workable {
				t.Errorf("%s/stageless reported workable with no cargo on the host", v.Strategy)
			}
			if len(v.Missing) == 0 {
				t.Errorf("%s/stageless is unworkable and names nothing to install: the operator "+
					"cannot act on it", v.Strategy)
			}
		case "docker":
			// BLOCKED FOR RUST, and this test asserted the opposite.
			//
			// The sentence it carried — "a host that can build nothing locally
			// must still be offered the containerised path, or the three-path
			// design has no point" — is a fair argument about the DESIGN and was
			// false about the CODE: `controller/buildengine.go` never reads
			// `Strategy` again once `buildPathFor` answers "rust", so
			// `runRustCore` always uses the host's cargo and the host's kitgen.
			// The grid showed a green, clickable cell and the build then said
			// `cargo was not found on $PATH`. Review 2026-11-30.
			if v.Workable {
				t.Error("docker/stageless is workable for Rust again, and the engine still has " +
					"no docker path for it: a strategy the engine IGNORES is worse than one it " +
					"refuses, because the operator cannot tell until the build fails")
			}
			if v.Blocked == "" {
				t.Error("docker/stageless for Rust is not workable and names no reason, which " +
					"leaves an operator guessing why the cell is dead")
			}
		}
	}
}

// The regression guard. Every existing Go verdict must be byte-identical with
// Language unset and with Language: "go", or this change has quietly altered
// the answer for every build this framework already makes.
func TestGoVerdictsAreUnchangedByTheLanguageField(t *testing.T) {
	p := allPresent()
	base := Evaluate(p, Options{GOOS: "windows"})
	withGo := Evaluate(p, Options{GOOS: "windows", Language: "go"})

	if len(base) != len(withGo) {
		t.Fatalf("verdict count changed: %d vs %d", len(base), len(withGo))
	}
	for i := range base {
		a, b := base[i], withGo[i]
		if a.Strategy != b.Strategy || a.Mode != b.Mode || a.Workable != b.Workable ||
			a.Blocked != b.Blocked || a.Unchecked != b.Unchecked || len(a.Missing) != len(b.Missing) {
			t.Errorf("%s/%s differs between Language unset and Language=go:\n unset %+v\n go    %+v",
				a.Strategy, a.Mode, a, b)
		}
	}
}

// Rust needs no nim and no garble, and saying otherwise would send an operator
// to install something irrelevant.
func TestRustDoesNotRequireGoToolchainExtras(t *testing.T) {
	p := allPresent()
	delete(p, KeyNim)
	delete(p, KeyGarble)
	v := rustVerdict(t, p, TargetDarwinArm64, "raw-host")

	for _, m := range v.Missing {
		if m.Key == KeyNim || m.Key == KeyGarble {
			t.Errorf("a Rust build asks for %s: it is a Go-path tool and has nothing to do "+
				"with cargo", m.Key)
		}
	}
}

// Docker is the whole point of path (b): the image carries the prerequisites, so
// a host with none of them can still build a Rust core.
func TestRustUnderDockerNeedsOnlyDocker(t *testing.T) {
	p := map[string]bool{KeyDocker: true}
	v := rustVerdict(t, p, TargetLinuxAmd64, "docker")

	for _, m := range v.Missing {
		if m.Key != KeyDocker {
			t.Errorf("a dockerised Rust build asks for %s on the HOST: the build happens in the "+
				"container, which is why this path exists", m.Key)
		}
	}
	// AND IT IS BLOCKED, which is what this test is really for now.
	//
	// It asserted `!v.Workable` as a failure. The engine has no docker path for
	// Rust — `runRustCore` always builds with the host's cargo — so the honest
	// verdict is a block that names that, and the requirement list staying free
	// of host Rust tools (asserted above) is still the right shape for the day
	// a containerised Rust build exists.
	if v.Workable {
		t.Errorf("docker/stageless for Rust is workable again while the engine ignores the "+
			"strategy: %+v", v)
	}
	if !strings.Contains(v.Blocked, "host's cargo") {
		t.Errorf("the block does not say WHY — that the Rust branch always builds with the "+
			"host's cargo and kitgen: %q", v.Blocked)
	}
}

func TestEveryRustTargetIsKnown(t *testing.T) {
	if len(RustTargets) != 6 {
		t.Errorf("RustTargets has %d entries, want the operator's six {darwin,windows,linux} x "+
			"{amd64,arm64}", len(RustTargets))
	}
	for _, tt := range RustTargets {
		if tt.Triple == "" || tt.Why == "" {
			t.Errorf("%+v: a target with no triple or no reason cannot be acted on", tt)
		}
	}
}

func TestAnUnknownRustTargetIsRefused(t *testing.T) {
	v := rustVerdict(t, allPresent(), "sparc64-sun-solaris", "raw-host")
	if v.Workable {
		t.Error("an unknown Rust target was reported workable")
	}
	if v.Blocked == "" {
		t.Error("an unknown Rust target has no Blocked reason: installing something cannot fix a " +
			"target this framework does not support, so it is blocked rather than missing")
	}
}

// Important 5: anything other than "", "go" or "rust" silently got the Go
// verdicts, and RustTarget set with Language empty was ignored. Both are the
// quiet substitution the requirements forbid: an operator who typed "Rust" or
// "rs" would be shown a plan for a language they did not ask for.
func TestAnUnknownLanguageIsRefusedRatherThanTreatedAsGo(t *testing.T) {
	for _, lang := range []string{"Rust", "rs", "rustc", "golang", "c"} {
		for _, v := range Evaluate(allPresent(), Options{Language: lang, GOOS: "windows"}) {
			if v.Workable {
				t.Errorf("Language=%q / %s/%s reported workable: an unrecognised language must "+
					"not quietly become the Go path", lang, v.Strategy, v.Mode)
			}
			if v.Blocked == "" {
				t.Errorf("Language=%q / %s/%s is not workable and gives no reason", lang, v.Strategy, v.Mode)
			}
		}
	}
}

func TestARustTargetWithoutLanguageRustIsRefused(t *testing.T) {
	for _, v := range Evaluate(allPresent(), Options{RustTarget: TargetLinuxAmd64, GOOS: "linux"}) {
		if v.Workable && v.Blocked == "" {
			t.Errorf("%s/%s reported workable with a RustTarget set and Language empty: the two "+
				"must be set together or the target is silently ignored", v.Strategy, v.Mode)
			break
		}
	}
}

// Important 9: a verdict of Workable that fails minutes in is the thing this
// package exists to prevent. Two cases it could not see.
func TestADarwinTargetIsNotWorkableOnANonDarwinHost(t *testing.T) {
	v := rustVerdictOn(t, allPresent(), TargetDarwinArm64, "raw-host", "linux")
	if v.Workable {
		t.Error("aarch64-apple-darwin reported workable on a Linux host: the Apple SDK is not " +
			"redistributable, so this build cannot happen there and the operator learns it from " +
			"a compiler instead of from preflight")
	}
	if v.Blocked == "" && v.Unchecked == "" {
		t.Error("no reason given for refusing a darwin target on a Linux host")
	}
}

func TestTheRustToolchainTargetCannotBeCheckedAndSaysSo(t *testing.T) {
	v := rustVerdict(t, allPresent(), TargetWindowsAmd64, "raw-host")
	var said bool
	for _, n := range v.Notes {
		if strings.Contains(n, "rustup target") {
			said = true
		}
	}
	if !said {
		t.Error("nothing says that `rustup target add <triple>` is unverifiable from a presence " +
			"map: cargo being on PATH does not mean this target's std is installed, and the " +
			"build fails at link time rather than in preflight")
	}
}

// A malleable-C2 network profile turns --gatekeeper and --obfs on (rascal/main.go),
// and a peer that cannot send the 56-byte knock frame, or cannot wrap its stream
// in the obfuscation layer, never completes a connection on such a profile. It
// does not fail loudly: the listener hands an unknowing dialer to the cover
// website, and the dial ends as an opaque timeout in the field.
//
// So the preflight carries the core's capability. These tests inject cores that
// lack a feature, because the shipped core has both and a test that only ran
// against it could never go red.

func withRustWire(t *testing.T, w rustCoreWire) {
	t.Helper()
	old := shippedRustWire
	shippedRustWire = w
	t.Cleanup(func() { shippedRustWire = old })
}

func TestAGatekeeperProfileWithoutKnockSupportIsRefusedWithAReason(t *testing.T) {
	withRustWire(t, rustCoreWire{knock: false, obfs: true})

	for _, v := range Evaluate(allPresent(), Options{Language: "rust", RustTarget: TargetLinuxAmd64,
		GOOS: "linux", Gatekeeper: true}) {
		if v.Mode != "stageless" {
			continue // the other modes are refused earlier, for a reason of their own
		}
		if v.Workable {
			t.Errorf("%s/%s reported workable for a gatekeeper profile on a core with no knock "+
				"frame: the dial would end as an opaque timeout in the field", v.Strategy, v.Mode)
		}
		if v.Blocked == "" {
			t.Errorf("%s/%s is not workable and has no Blocked reason: an operator would read the "+
				"absence of a reason as \"try installing something\"", v.Strategy, v.Mode)
			continue
		}
		if !strings.Contains(v.Blocked, "knock") {
			t.Errorf("%s/%s is blocked for %q, which does not name the missing knock frame: the "+
				"reason is the whole point of refusing here", v.Strategy, v.Mode, v.Blocked)
		}
		if len(v.Missing) > 0 {
			t.Errorf("%s/%s is blocked on a missing feature and still names %v to install: "+
				"installing a tool cannot give the core a knock frame", v.Strategy, v.Mode, v.Missing)
		}
	}
}

func TestAnObfsProfileWithoutObfsSupportIsRefusedWithAReason(t *testing.T) {
	withRustWire(t, rustCoreWire{knock: true, obfs: false})

	for _, v := range Evaluate(allPresent(), Options{Language: "rust", RustTarget: TargetLinuxAmd64,
		GOOS: "linux", Obfs: true}) {
		if v.Mode != "stageless" {
			continue
		}
		if v.Workable || !strings.Contains(v.Blocked, "obfs") {
			t.Errorf("%s/%s: workable=%v blocked=%q; a profile asking for wire obfuscation from a "+
				"core without it must be refused naming obfs", v.Strategy, v.Mode, v.Workable, v.Blocked)
		}
	}
}

// The refusal must be scoped to what was asked for. A core without knock is
// still a perfectly good core for a profile that never asks for one, and the Go
// core never lacks either.
func TestAMissingWireFeatureOnlyBlocksTheProfileThatNeedsIt(t *testing.T) {
	withRustWire(t, rustCoreWire{knock: false, obfs: false})

	plain := rustVerdict(t, allPresent(), TargetLinuxAmd64, "raw-host")
	if !plain.Workable {
		t.Errorf("a profile with no gatekeeper and no obfs was refused (%q): the missing features "+
			"were not asked for", plain.Blocked)
	}
	for _, v := range Evaluate(allPresent(), Options{Language: "go", GOOS: "linux", Gatekeeper: true, Obfs: true}) {
		if v.Mode == "stageless" && v.Strategy == "raw-host" && !v.Workable {
			t.Errorf("the Go core was refused a gatekeeper+obfs profile (%q): the Rust core's "+
				"capabilities say nothing about it", v.Blocked)
		}
	}
}

// With the shipped core, such a profile is allowed -- and the one thing the core
// does not do for a listener is said rather than left to be discovered.
func TestTheShippedRustCoreIsOfferedAGatekeeperObfsProfileAndIsToldWhatIsMissing(t *testing.T) {
	var found bool
	for _, v := range Evaluate(allPresent(), Options{Language: "rust", RustTarget: TargetLinuxAmd64,
		GOOS: "linux", Gatekeeper: true, Obfs: true}) {
		if v.Strategy != "raw-host" || v.Mode != "stageless" {
			continue
		}
		found = true
		if !v.Workable {
			t.Errorf("the shipped Rust core was refused a gatekeeper+obfs profile (%q): it builds "+
				"and checks the knock frame and wraps the obfs stream", v.Blocked)
		}
		var said bool
		for _, n := range v.Notes {
			if strings.Contains(n, "cover site") {
				said = true
			}
		}
		if !said {
			t.Error("nothing says the Rust core does not hand a failed probe to the cover site: a " +
				"Rust listener on a gatekeeper profile answers a prober differently from a web " +
				"server, and an operator choosing it must be told")
		}
	}
	if !found {
		t.Fatal("no raw-host/stageless verdict")
	}
}

// rustHasTopLevelItem reports whether Rust source declares an item that STARTS
// with prefix, at column 0, in code that is compiled into every build.
//
// It exists because a plain substring search is satisfied by text that is not
// code: a commented-out declaration, a doc line, a string literal, a longer name
// that shares the prefix, an item nested in a `mod tests` or hidden behind
// `#[cfg(...)]`. Each of those would leave the preflight claiming a core has a
// wire feature it does not.
//
//   - block and line comments (including `///` and `//!`) are removed first;
//   - the line must begin with prefix at column 0, which excludes anything inside
//     an inline module (rustfmt indents those) and anything in a string that is
//     merely indented;
//   - prefix must be followed by `(` or `<` when it names a function, so
//     `pub fn verify_knock_v2(` does not satisfy `pub fn verify_knock`;
//   - any `#[cfg` among the attributes directly above the item refuses it, an
//     attribute spread over several lines being read as one.
//
// Known limit: a column-0 line inside a multi-line string literal would still
// match. Nothing in the crate does that, and the crate's own tests would not pass
// with the item absent.
func rustHasTopLevelItem(src, prefix string) bool {
	src = blockComment.ReplaceAllString(src, "")
	var raw []string
	for _, l := range strings.Split(src, "\n") {
		if i := strings.Index(l, "//"); i >= 0 {
			l = l[:i]
		}
		raw = append(raw, strings.TrimRight(l, " \t\r"))
	}
	// An attribute may span lines (`#[cfg(\n    test\n)]`), and its tail (`)]`)
	// does not start with `#[`, which would end the walk up from the item below
	// before it reached the `#[cfg`. Join each attribute into one line first.
	var lines []string
	for i := 0; i < len(raw); i++ {
		l := raw[i]
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "#[") || strings.HasPrefix(t, "#![") {
			depth := strings.Count(t, "[") - strings.Count(t, "]")
			for depth > 0 && i+1 < len(raw) {
				i++
				next := strings.TrimSpace(raw[i])
				depth += strings.Count(next, "[") - strings.Count(next, "]")
				l += " " + next
			}
		}
		lines = append(lines, l)
	}
	for i, l := range lines {
		if !strings.HasPrefix(l, prefix) {
			continue
		}
		rest := l[len(prefix):]
		if strings.HasPrefix(prefix, "pub fn ") && !strings.HasPrefix(rest, "(") && !strings.HasPrefix(rest, "<") {
			continue
		}
		gated := false
		for j := i - 1; j >= 0; j-- {
			a := strings.TrimSpace(lines[j])
			if a == "" {
				continue // a comment that was removed, or a blank line
			}
			if !strings.HasPrefix(a, "#[") {
				break
			}
			if strings.HasPrefix(a, "#[cfg") {
				gated = true
			}
		}
		if !gated {
			return true
		}
	}
	return false
}

var blockComment = regexp.MustCompile(`(?s)/\*.*?\*/`)

// The scan above is itself a guard, so it gets the evasions it was written to
// stop. Each case here is an item that LOOKS declared and is not.
func TestTheRustSourceScanIsNotSatisfiedByText(t *testing.T) {
	const want = "pub fn verify_knock"
	for _, c := range []struct {
		name, src string
		ok        bool
	}{
		{"a real declaration", "pub fn verify_knock(\n    key: &K,\n) {}\n", true},
		{"a generic one", "pub fn verify_knock<T>(x: T) {}\n", true},
		{"with an attribute that is not a cfg", "#[inline]\npub fn verify_knock(x: u8) {}\n", true},
		{"a line comment", "// pub fn verify_knock(x: u8) {}\n", false},
		{"a doc comment", "/// pub fn verify_knock(x: u8) {}\nfn other() {}\n", false},
		{"an inner doc comment", "//! pub fn verify_knock(x: u8) {}\n", false},
		{"a block comment", "/*\npub fn verify_knock(x: u8) {}\n*/\n", false},
		{"a string literal", "const S: &str = \"pub fn verify_knock(x: u8) {}\";\n", false},
		{"a longer name", "pub fn verify_knock_v2(x: u8) {}\n", false},
		{"a name that only starts the same", "pub fn verify_knock_unused(x: u8) {}\n", false},
		{"under cfg(test)", "#[cfg(test)]\npub fn verify_knock(x: u8) {}\n", false},
		{"under a feature cfg", "#[cfg(feature = \"x\")]\n#[inline]\npub fn verify_knock(x: u8) {}\n", false},
		{"inside a test module", "#[cfg(test)]\nmod tests {\n    pub fn verify_knock(x: u8) {}\n}\n", false},
		{"inside any inline module", "mod inner {\n    pub fn verify_knock(x: u8) {}\n}\n", false},
		{"a multi-line cfg(test)", "#[cfg(\n    test\n)]\npub fn verify_knock(x: u8) {}\n", false},
		{"a multi-line cfg with several conditions", "#[cfg(all(\n    test,\n    feature = \"x\",\n))]\npub fn verify_knock(x: u8) {}\n", false},
		{"a multi-line cfg above another attribute", "#[cfg(\n    test\n)]\n#[inline]\npub fn verify_knock(x: u8) {}\n", false},
		{"a multi-line attribute that is not a cfg", "#[allow(\n    clippy::too_many_arguments\n)]\npub fn verify_knock(x: u8) {}\n", true},
		{"a cfg that governs the previous item only", "#[cfg(test)]\nfn t() {}\npub fn verify_knock(x: u8) {}\n", true},
	} {
		if got := rustHasTopLevelItem(c.src, want); got != c.ok {
			t.Errorf("%s: scan says %v, want %v. A scan that passes text that is not compiled code lets the "+
				"preflight claim a wire feature the core does not have", c.name, got, c.ok)
		}
	}
}

// The capability declaration is a claim about code in another language, which
// no Go compiler checks. Without this it is a constant a person edits to make a
// warning go away. The test reads the Rust source for the entry points the claim
// is about and for the line that compiles the module into the crate; it cannot
// prove they are right (the vectors do that), only that a "true" is not declared
// over an implementation that is absent, commented out, or not built.
//
// This is the only check from the Go side, and Go's suite is the one that runs
// here, so it has to be strict.
func TestTheShippedRustCoreOnlyClaimsWhatItsSourceDeclares(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "core-rs", "src", "stealth.rs"))
	lib, libErr := os.ReadFile(filepath.Join("..", "..", "core-rs", "src", "lib.rs"))
	if err != nil || libErr != nil {
		if shippedRustWire.knock || shippedRustWire.obfs {
			t.Fatalf("the Rust core is declared to support knock/obfs but core-rs/src/stealth.rs or "+
				"lib.rs cannot be read (%v, %v): the declaration is unbacked", err, libErr)
		}
		return
	}
	text := string(src)
	for _, c := range []struct {
		claimed bool
		what    string
		fns     []string
	}{
		{shippedRustWire.knock, "knock", []string{"pub fn knock_frame", "pub fn verify_knock"}},
		{shippedRustWire.obfs, "obfs", []string{"pub fn obfs_stream"}},
	} {
		if !c.claimed {
			continue
		}
		if !rustHasTopLevelItem(string(lib), "pub mod stealth;") {
			t.Errorf("the Rust core is declared to support %s but core-rs/src/lib.rs has no top-level "+
				"`pub mod stealth;`: the file exists and is not compiled into the crate", c.what)
		}
		for _, fn := range c.fns {
			if !rustHasTopLevelItem(text, fn) {
				t.Errorf("the Rust core is declared to support %s but core-rs/src/stealth.rs has no "+
					"compiled top-level `%s(`: a gatekeeper profile would be offered for a core that "+
					"cannot complete it", c.what, fn)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Task 13: the rows rewritten against what was MEASURED, 2026-11-19.
//
// Two measurements moved this table, and both contradict what it said:
//
//  1. THE TOOLCHAIN-EMBED GATE FAILED. Verbatim from the parent plan's ledger:
//     "kitgen = 590 MiB vs the 250 MB budget; criteria 1-4 pass". So there is
//     still no embedded Rust toolchain, toolCargo()'s text stands, and the
//     fallback -- host toolchain or a prebuilt batch -- is the path.
//
//  2. THE BORINGSSL TOOLS ARE NOT NEEDED, because `boring2` is not a
//     dependency: `--tls-mimic` (p9) is deferred, so the core is pure Rust plus
//     `ring`. Measured on darwin/arm64: `cd core-rs && cargo build --release
//     --target aarch64-unknown-linux-musl` succeeds with NO cross compiler, no
//     nasm, no CMake and no BINDGEN_EXTRA_CLANG_ARGS -- 16.3 s, a 5.38 MiB
//     static ELF that runs on linux/arm64 and joins a Go mesh. x86_64 musl
//     likewise, 6.25 MiB. The only host requirement beyond cargo is the
//     bundled `rust-lld`, which the toolchain already ships.
//
// A preflight that demands five tools nobody needs is not merely untidy: an
// operator reads it as the cost of the Rust path and picks Docker to avoid a
// cost that does not exist.
// ---------------------------------------------------------------------------

func TestTheRustPreflightNeedsNothingBeyondCargoWhileTlsMimicIsAbsent(t *testing.T) {
	for _, triple := range []string{TargetLinuxAmd64, TargetLinuxArm64, TargetWindowsAmd64} {
		for _, strategy := range []string{"raw-host", "host-kitgen"} {
			req, blocked, notes, _ := rustNeeds(strategy, "stageless", triple, "darwin")
			if blocked != "" {
				t.Fatalf("%s/%s is blocked: %s", triple, strategy, blocked)
			}
			var keys []string
			for _, r := range req {
				keys = append(keys, r.Key)
			}
			// CARGO TO BUILD IT AND KITGEN TO STAMP IT, and nothing else.
			//
			// THE SUBJECT OF THIS TEST IS THE C TOOLCHAIN: `boring2` is not a
			// dependency while --tls-mimic is deferred, so nasm, CMake and the
			// musl cross compilers are not needed, and demanding them makes an
			// operator pay a cost that does not exist. That property is
			// unchanged.
			//
			// IT ASSERTED "cargo alone" AND THAT WAS NEVER TRUE. `runRustCore`
			// runs cargo and then `kitgen corecfg append`, because an unstamped
			// core carries no operator key and refuses to start — so kitgen was
			// always required and this table never said so. An operator on a
			// host without it was told the strategy was WORKABLE, waited out a
			// full cargo release build, and then got `build kitgen: …`. Review
			// 2026-11-30; the engine now resolves both tools before either runs.
			//
			// The requirement is an EITHER (kitgen on PATH, or `go` to build it
			// once), which is why the key is KeyKitgen with AnyOf.
			want := []string{KeyCargo, KeyKitgen}
			sort.Strings(keys)
			sorted := append([]string(nil), want...)
			sort.Strings(sorted)
			if len(keys) != len(sorted) || keys[0] != sorted[0] || keys[1] != sorted[1] {
				t.Errorf("%s/%s requires %v; want exactly %v — cargo to build it and kitgen to "+
					"stamp it. No C toolchain: `boring2` is not a dependency, so nasm, CMake "+
					"and the musl cross compilers are not needed, and demanding them makes an "+
					"operator pay a cost that does not exist",
					triple, strategy, keys, sorted)
			}
			// AND THE STAMP REQUIREMENT IS AN ALTERNATIVE, not an AND: an
			// operator with kitgen on PATH must not be told to install Go.
			for _, r := range req {
				if r.Key == KeyKitgen && len(r.AnyOf) == 0 {
					t.Errorf("%s/%s demands kitgen outright; it is satisfied by kitgen OR go, "+
						"and the Go branch has said so since before this table existed",
						triple, strategy)
				}
			}
			// And the reason has to be IN the notes, or the next reader
			// reinstates the tools from the comment block above.
			joined := strings.Join(notes, " | ")
			if !strings.Contains(joined, "tls-mimic") && !strings.Contains(joined, "TLS") {
				t.Errorf("%s/%s says nothing about why the BoringSSL tools are absent: %q",
					triple, strategy, joined)
			}
		}
	}
}

func TestATlsMimicProfileIsBlockedForTheRustCore(t *testing.T) {
	// p9 is deferred, so NO TLS-parity claim may be made for a Rust core. The
	// failure this prevents is the quiet kind: a profile that demands a
	// ClientHello the core cannot produce ends as a handshake that does not
	// complete, with nothing naming the cause.
	gap := rustWireGap(Options{TLSMimic: true}, shippedRustWire)
	if gap == "" {
		t.Fatal("a --tls-mimic profile was not blocked for the Rust core, which would promise a " +
			"JA4 the core cannot produce")
	}
	for _, want := range []string{"tls-mimic", "Installing anything will not change it"} {
		if !strings.Contains(gap, want) {
			t.Errorf("the block does not contain %q: %s", want, gap)
		}
	}
}

func TestTheShippedRustWireDoesNotClaimTlsMimicWithoutBoring2(t *testing.T) {
	// The same discipline TestTheShippedRustCoreOnlyClaimsWhatItsSourceDeclares
	// applies to knock and obfs: a "true" here must be backed by code. For
	// tls-mimic the backing is a DEPENDENCY, because the ClientHello comes from
	// BoringSSL rather than from our own source.
	raw, err := os.ReadFile(filepath.Join("..", "..", "core-rs", "Cargo.toml"))
	if err != nil {
		t.Fatalf("reading the crate's manifest: %v", err)
	}
	hasBoring := strings.Contains(string(raw), "boring2")
	if !hasBoring && shippedRustWire.tlsMimic {
		t.Error("shippedRustWire claims tls-mimic while core-rs/Cargo.toml has no boring2 " +
			"dependency: the claim would promise a ClientHello nothing can produce")
	}
	if hasBoring && !shippedRustWire.tlsMimic {
		t.Log("boring2 is now a dependency; shippedRustWire.tlsMimic may be set once the JA4 is " +
			"measured against the committed table (docs/RUST_CORE_SPIKE.md)")
	}
}

func TestTheEmbedGateVerdictIsRecordedWhereTheClaimIsMade(t *testing.T) {
	// toolCargo() says there is no embedded Rust toolchain. That sentence is
	// only honest while the gate's verdict says so, and a reader must be able
	// to find the verdict from the claim rather than taking it on faith.
	raw, err := os.ReadFile("rust.go")
	if err != nil {
		t.Fatalf("reading rust.go: %v", err)
	}
	src := string(raw)
	for _, want := range []string{"590 MiB", "250 MB", "criteria 1-4 pass"} {
		if !strings.Contains(src, want) {
			t.Errorf("rust.go does not carry %q from the embed gate's verdict; without it the "+
				"\"no embedded toolchain\" claim is a stale sentence rather than a measurement",
				want)
		}
	}
}

func TestHostKitgenNeedsNoRustToolBeyondCargoAndSaysWhichCriterionFailed(t *testing.T) {
	// The plan's test, INVERTED deliberately: it expected the embedded path to
	// need nothing at all. The gate failed on size, so cargo is still a host
	// requirement, and the note has to say that rather than leave an operator
	// wondering why the embedded path never arrived.
	req, blocked, notes, _ := rustNeeds("host-kitgen", "stageless", TargetLinuxArm64, "darwin")
	if blocked != "" {
		t.Fatalf("host-kitgen is blocked: %s", blocked)
	}
	// CARGO AND THE STAMP, and no RUST tool beyond cargo — which is what this
	// test is named for. It asserted `len(req) != 1`, and that was never true:
	// `runRustCore` runs cargo and then `kitgen corecfg append`, so kitgen was
	// always required and this table did not list it. Second place the belief
	// was encoded; review 2026-11-30 found the cost, which is a refusal arriving
	// after a full cargo release build instead of before it.
	var keys []string
	for _, r := range req {
		keys = append(keys, r.Key)
	}
	sort.Strings(keys)
	if len(keys) != 2 || keys[0] != KeyCargo || keys[1] != KeyKitgen {
		t.Errorf("host-kitgen requires %v; it needs cargo to build and kitgen to stamp, and no "+
			"RUST tool beyond cargo — no embedded toolchain, no C toolchain", keys)
	}
	joined := strings.Join(notes, " | ")
	if !strings.Contains(joined, "590 MiB") {
		t.Errorf("the notes do not say why kitgen does not carry the toolchain: %q", joined)
	}
}

// RENAMED FROM TestDockerRemainsOfferedAndSaysWhatItIsFor, because it is not
// offered: the engine has no docker path for Rust.
//
// The old test asserted `blocked == ""` and one docker requirement. That was
// true of this table and false of the pipeline — `controller/buildengine.go`
// never reads `Strategy` again once `buildPathFor` answers "rust", so
// `runRustCore` always uses the host's cargo. The grid showed a green,
// clickable cell. FOURTH place this belief was encoded in tests, which is why
// nobody noticed. Review 2026-11-30.
//
// What survives is the half that was always worth asserting: the refusal says
// WHAT the strategy is for, so a reader who saw the old preflight is told what
// happened to it rather than meeting a dead cell.
func TestDockerIsRefusedForRustAndSaysWhatItWouldHaveBeenFor(t *testing.T) {
	req, blocked, notes, _ := rustNeeds("docker", "stageless", TargetLinuxArm64, "linux")
	if blocked == "" {
		t.Fatalf("docker is offered for Rust again while the engine ignores the strategy")
	}
	if !strings.Contains(blocked, "not implemented") {
		t.Errorf("the refusal does not say the containerised Rust build is absent: %q", blocked)
	}
	if len(req) != 0 {
		t.Errorf("a blocked strategy still asks for %+v; a requirement list under a refusal "+
			"tells an operator to install something that would not help", req)
	}
	// It stops being the ANSWER to "five tools" -- there are not five any
	// more -- and it does not stop existing.
	//
	// The assertion is about the CLAIM rather than the words: the note is
	// allowed to mention the five tools in order to say they are gone, which is
	// what a reader who saw the old preflight needs to be told. A first version
	// of this test banned the phrase outright and failed the corrected note.
	joined := strings.Join(notes, " | ")
	if strings.Contains(joined, "cannot or will not install five tools") {
		t.Errorf("docker still advertises itself as the escape from five tools, which were "+
			"measured away: %q", joined)
	}
	if strings.Contains(joined, "five tools") && !strings.Contains(joined, "no longer") {
		t.Errorf("docker mentions five tools without saying they are gone: %q", joined)
	}
	if joined == "" {
		t.Error("docker says nothing about what it is for")
	}
}

func TestTheAppleTargetsStillRequireADarwinHost(t *testing.T) {
	// Embedding a toolchain was never going to change this, and the gate's
	// failure does not either: the SDK is not redistributable.
	for _, triple := range []string{TargetDarwinArm64, TargetDarwinAmd64} {
		_, blocked, _, _ := rustNeeds("raw-host", "stageless", triple, "linux")
		if blocked == "" {
			t.Errorf("%s is not blocked on a linux host", triple)
		} else if !strings.Contains(blocked, "not redistributable") {
			t.Errorf("%s is blocked without the reason: %s", triple, blocked)
		}
	}
}

func TestTheMeasuredCrossBuildIsRecordedWithItsHost(t *testing.T) {
	// Every measurement in this repository names its host, because there is no
	// CI and a number without a host is a number nobody can check.
	raw, err := os.ReadFile("rust.go")
	if err != nil {
		t.Fatalf("reading rust.go: %v", err)
	}
	src := string(raw)
	for _, want := range []string{"darwin/arm64", "rust-lld", "5.38 MiB"} {
		if !strings.Contains(src, want) {
			t.Errorf("rust.go does not carry %q from the 2026-11-19 cross-build measurement", want)
		}
	}
}

// THE RUST PATH'S ADVICE IS THE RUST PATH'S, and this is the reader for it.
//
// `unlockAdvice` took `opt` from its first version and never read it, so a Rust
// query got the Go path's list. MEASURED 2026-12-04 against the lab's operator
// image — kitgen at /usr/local/bin/kitgen and nothing else — where
// `preflight?language=rust` returned 0/16 workable (correct) and then named go,
// nim, mingw, docker and garble, none of which unlock a Rust build, while
// `cargo` was never mentioned.
//
// The build-time refusal was right the whole time. This is the half an operator
// reads BEFORE pressing Execute, which is where they decide what to install.
func TestTheRustAdviceNamesCargoAndNotTheGoPathsTools(t *testing.T) {
	present := map[string]bool{KeyKitgen: true} // exactly what fld-a-op carries
	opt := Options{GOOS: "linux", Language: "rust", RustTarget: TargetLinuxArm64}

	// THE ADVICE IS ASSERTED DIRECTLY, not through the whole paragraph.
	//
	// The first version of this test checked `strings.Contains(joined,
	// "cargo")` over the honesty lines, and an adversarial review showed it
	// certified three different broken versions: deleting the cargo clause,
	// returning "" for Rust, and replacing the advice with nasm/cmake/musl-cross
	// — the phantom tools rust.go documents as NOT requirements. All three
	// passed, because `whyNothingWorks`'s own sentence says "needs cargo" and
	// the two functions alibied each other. A guard that passes on the defect it
	// guards is worse than none, so it now calls the function under test.
	adv := unlockAdvice(present, opt)
	if !strings.Contains(adv, KeyCargo+" would unlock") {
		t.Errorf("the Rust advice does not name cargo as the unlock, and cargo is the "+
			"only tool that opens this path: %q", adv)
	}
	if !strings.Contains(adv, "rustup target add") {
		t.Errorf("the advice names cargo without the per-target half; a present cargo "+
			"says nothing about which targets it can build, and the failure arrives at "+
			"link time: %q", adv)
	}
	for _, phantom := range []string{"nasm", "cmake", "musl"} {
		if strings.Contains(adv, phantom) {
			t.Errorf("the advice names %q, which rust.go records as NOT a requirement "+
				"since boring2 left the tree: %q", phantom, adv)
		}
	}
	// THE GO PATH'S ITEMS ARE CHECKED BY THEIR DESCRIPTIONS, NOT THEIR TOOL
	// NAMES, and that is not a style choice. An earlier version forbade the
	// substring "go would unlock" and failed on the CORRECT text, because
	// "car-go would unlock" contains it. A check that fires on the right answer
	// gets deleted, so it is written in a form that cannot.
	for _, w := range []string{
		"the raw-host strategy, and building kitgen from the repo",
		"nim-loader and shellcode modes",
		"the docker strategy, which needs nothing else installed here",
		"compile-time obfuscation outside the docker strategy",
	} {
		if strings.Contains(adv, w) {
			t.Errorf("the Rust advice carries the Go path's item %q, which unlocks "+
				"nothing here: %q", w, adv)
		}
	}

	// AND THE PARAGRAPH AROUND IT DOES NOT CONTRADICT THE ROW BESIDE IT: kitgen
	// is present and reported present=true in the same response.
	_, _, honesty := Plans(present, opt)
	joined := strings.Join(honesty, " ")
	if strings.Contains(joined, "none of them is present") {
		t.Errorf("it claims no toolchain is present while kitgen is: %s", joined)
	}
	if strings.Contains(joined, "needs "+KeyKitgen) {
		t.Errorf("it names kitgen as needed while kitgen is present: %s", joined)
	}
}

// AN UNKNOWN LANGUAGE IS OFFERED NOTHING, because `needs` refuses it outright
// and no install changes a refusal. It fell into the Go arm and collected the
// longest install list in the package — five commands for a request the
// framework will not accept at all.
func TestAnUnknownLanguageIsNotHandedTheGoPathsInstallList(t *testing.T) {
	for _, lang := range []string{"zig", "Rust", "RUST", "golang"} {
		opt := Options{GOOS: "linux", Language: lang}
		if adv := unlockAdvice(map[string]bool{KeyKitgen: true}, opt); adv != "" {
			t.Errorf("language %q is refused by needs(), and the advice still offers "+
				"%q", lang, adv)
		}
	}
}

// THE GO PATH NAMES THE TOOLS THAT WOULD ACTUALLY CHANGE A VERDICT, which is
// not the same as naming all six.
//
// THIS TEST ASSERTED THE LIE FIRST. Written as "the Go advice still names go,
// nim, mingw, docker and garble", it passed against the hand-written list and
// then went red when the list learned to filter — and the filter was right: on
// a Linux target with no shellcode, `nim-loader` is Blocked ("produces a
// windows/amd64 PE") and `shellcode` is Blocked ("no shellcode has been
// supplied"), so installing nim or mingw opens NOTHING, and garble is not in
// any Missing set unless the request asked for it. The old advice told a bare
// Linux host to install three tools that could not help.
//
// So it is pinned both ways: the three that do open something, and the three
// that only open something once the request changes.
func TestTheGoAdviceNamesOnlyToolsThatWouldChangeAVerdict(t *testing.T) {
	// A LINUX TARGET, NO SHELLCODE: only the rascal modes are reachable.
	_, _, honesty := Plans(map[string]bool{}, Options{GOOS: "linux"})
	joined := strings.Join(honesty, " ")
	for _, w := range []string{
		"the raw-host strategy, and building kitgen from the repo",
		"the host-kitgen strategy without a Go toolchain",
		"the docker strategy, which needs nothing else installed here",
	} {
		if !strings.Contains(joined, w) {
			t.Errorf("the advice lost an item that genuinely opens a combination here "+
				"(%q): %s", w, joined)
		}
	}
	for _, w := range []string{
		"nim-loader and shellcode modes",
		"compile-time obfuscation outside the docker strategy",
	} {
		if strings.Contains(joined, w) {
			t.Errorf("the advice offers %q on a linux target with no shellcode, where "+
				"both of those modes are Blocked and no install changes them: %s", w, joined)
		}
	}
	// On a host with NOTHING, the absence clause is correct and must be said.
	if !strings.Contains(joined, "missing a tool") {
		t.Errorf("with no tools at all the reason is that something is missing, and it "+
			"must be said: %s", joined)
	}

	// CHANGE THE REQUEST AND THE SAME FUNCTION OFFERS THEM, which is what makes
	// the filter a derivation rather than a shorter hard-coded list.
	_, _, honesty = Plans(map[string]bool{}, Options{GOOS: "windows", HasShellcode: true, Garble: true})
	joined = strings.Join(honesty, " ")
	for _, w := range []string{
		"nim-loader and shellcode modes",
		"compile-time obfuscation outside the docker strategy",
	} {
		if !strings.Contains(joined, w) {
			t.Errorf("on windows/amd64 with shellcode and garble asked for, %q DOES open "+
				"something and must be offered: %s", w, joined)
		}
	}
}
