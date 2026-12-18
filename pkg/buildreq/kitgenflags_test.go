package buildreq

import (
	"strings"
	"testing"
)

// The help text these tests read is kitgen's own shape: two spaces for the flag
// column, continuation lines indented to the description column, and prose that
// names other flags.
const kitgenHelpSample = `
Usage: kitgen generate [flags]
Flags:
  --os <os>          Target OS: linux, windows, darwin          (required)
  --arch <arch>      Target architecture: amd64, arm64, 386, arm (required)
  --capset <name>    Capability profile: full|standard|minimal|sleeper   (default full)
  --mutate[=<goal>]  Post-build metadata pass. TWO GOALS, AND THEY DISAGREE:
                     =fingerprint (default, and what bare --mutate means)
  --junk-code        Permutation + IAT camouflage. Injects control-flow junk
                     functions. Use --iat-camouflage off to decline.
  --profile <v>      Bake a malleable-C2 profile (see pkg/evasion).
`

// THE DEFECT, reproduced as a unit: the argv the controller assembled carried
// --transport, the binary that ran did not declare it, and nothing compared the
// two before exec.
func TestUnsupportedKitgenFlagsNamesTheFlagTheBinaryLacks(t *testing.T) {
	argv := []string{"generate", "--os", "linux", "--arch", "amd64", "--transport", "rly+tcp"}
	missing := UnsupportedKitgenFlags(kitgenHelpSample, argv)
	if len(missing) != 1 || missing[0] != "--transport" {
		t.Fatalf("UnsupportedKitgenFlags = %v, want exactly [--transport]: the stale binary "+
			"declares no --transport, so this is the flag that killed the build", missing)
	}
}

// And the other direction, which matters more: a help text that DOES declare the
// flags must not produce a refusal. A gate with false positives is a gate an
// operator routes around, and it would break every build on a healthy host.
func TestUnsupportedKitgenFlagsAcceptsAnUpToDateBinary(t *testing.T) {
	argv := []string{"generate", "--os", "windows", "--arch", "amd64",
		"--capset", "minimal", "--profile", "stealth", "--junk-code", "--mutate=conform"}
	if missing := UnsupportedKitgenFlags(kitgenHelpSample, argv); len(missing) != 0 {
		t.Errorf("UnsupportedKitgenFlags = %v on a binary that declares all of them", missing)
	}
}

// `--mutate=conform` is the controller's spelling (buildengine.go: kitgenArgs
// appends it as ONE argv entry); the help declares `--mutate[=<goal>]`. Pinned
// separately because a check that compared the raw strings would refuse every
// conform build on a perfectly current kitgen.
func TestTheGoalIsCutOffBeforeTheFlagIsLookedUp(t *testing.T) {
	if missing := UnsupportedKitgenFlags(kitgenHelpSample, []string{"--mutate=conform"}); len(missing) != 0 {
		t.Errorf("--mutate=conform reported as unsupported (%v) against a help text that "+
			"declares --mutate[=<goal>]", missing)
	}
}

// A MENTION IS NOT A DECLARATION. This is the assertion that stops the fix from
// being cosmetic: --iat-camouflage appears in --junk-code's description and
// --mutate in its own continuation line, and a scan for every `--word` would
// call both supported. The build would then die on the unknown flag anyway.
func TestProseMentionsDoNotCountAsDeclaredFlags(t *testing.T) {
	declared := DeclaredKitgenFlags(kitgenHelpSample)
	if declared["--iat-camouflage"] {
		t.Error("--iat-camouflage is only NAMED in --junk-code's description, never declared; " +
			"counting it means passing a flag the binary cannot parse")
	}
	for _, want := range []string{"--os", "--arch", "--capset", "--mutate", "--junk-code", "--profile"} {
		if !declared[want] {
			t.Errorf("%s is declared in the flag column but was not recognised", want)
		}
	}
	if len(declared) != 6 {
		t.Errorf("DeclaredKitgenFlags found %d flags, want the 6 in the flag column: %v",
			len(declared), declared)
	}
}

// A FAILED PROBE IS NOT A VERDICT. When the help could not be read, the caller
// proceeds as it did before the gate existed. Reporting every flag as missing
// here would turn an unreadable `--help` into a total build outage.
func TestAnEmptyHelpTextAccusesNothing(t *testing.T) {
	for _, help := range []string{"", "\n\n", "kitgen: command not found"} {
		if missing := UnsupportedKitgenFlags(help, []string{"--transport", "rly"}); missing != nil {
			t.Errorf("help %q produced %v; a probe that told us nothing must not refuse a build",
				help, missing)
		}
	}
}

// Values are not flags. A peering URI carries `?key=`, a capability list carries
// commas, an output path carries slashes — none of them is a flag name, and
// checking them would invent refusals kitgen never made.
func TestValuesAreNotCheckedAsFlags(t *testing.T) {
	argv := []string{
		"--os", "linux",
		"--profile", "/tmp/profile.yaml",
		"--capset", "minimal,standard",
		"--junk-code",
	}
	// --ovl-peer is genuinely undeclared by the sample, so it SHOULD be named;
	// its URI value must not be.
	argv = append(argv, "--ovl-peer", "quic://hub.example:443?key=aabb")
	missing := UnsupportedKitgenFlags(kitgenHelpSample, argv)
	if len(missing) != 1 || missing[0] != "--ovl-peer" {
		t.Fatalf("UnsupportedKitgenFlags = %v, want exactly [--ovl-peer]", missing)
	}
}

// THE REAL HELP TEXT, not a sample. The two-space anchor is a claim about
// kitgen's actual formatting, and a sample proves only that the regexp matches
// the sample. If printGenerateUsage ever moves to another layout, this fails
// instead of the gate silently accusing every flag at once.
func TestTheAnchorMatchesKitgensRealUsageSource(t *testing.T) {
	declared := DeclaredKitgenFlags(generateUsageText(t))
	// The flags the controller is known to emit for an overlay/relay build —
	// the ones whose absence produced the measured failure.
	for _, want := range []string{"--os", "--arch", "--key", "--mode", "--profile",
		"--transport", "--ovl-peer", "--ovl-listen", "--ovl-allow",
		"--rly-host", "--rly-lifetime", "--rly-idle", "--rly-signal", "--rly-anytime",
		"--capset", "--caps", "--out", "--mutate", "--garble", "--garble-literals",
		"--junk-code", "--iat-camouflage", "--loader-disguise", "--payload-url", "--key-url", "--argv0"} {
		if !declared[want] {
			t.Errorf("kitgen's own generate usage does not declare %s where this gate can see it — "+
				"either the flag is undocumented (so the gate would refuse every build using it) "+
				"or printGenerateUsage changed its layout", want)
		}
	}
}

// THE DUPLICATE HELP BLOCK, pinned so it cannot come back. printGenerateUsage
// printed --mutate, --garble-literals and --garble TWICE (byte-identical for the
// first two), which is why kitgen's usage dump showed each of them twice. Harmless
// to the parser — DeclaredKitgenFlags is a set — and confusing to the operator
// reading it, which is the only audience a usage text has.
//
// THE FIRST VERSION OF THIS TEST COULD NOT FAIL, and running it against the
// unfixed source proved it: it counted matches in the Go SOURCE, where every line
// starts with a tab and `fmt.Println("`, so the two-space anchor matched nothing
// and an empty set reported no duplicates. It counts the RECONSTRUCTED OUTPUT
// now — the same text the gate parses.
func TestEachGenerateFlagIsDocumentedOnce(t *testing.T) {
	seen := map[string]int{}
	for _, m := range declaredFlag.FindAllStringSubmatch(generateUsageText(t), -1) {
		seen[m[1]]++
	}
	if len(seen) == 0 {
		t.Fatal("no flag declarations found in the reconstructed usage text — the " +
			"reconstruction broke, and this test would pass on anything")
	}
	for flag, n := range seen {
		if n > 1 {
			t.Errorf("printGenerateUsage documents %s %d times; an operator reading the usage "+
				"sees the same flag repeated and cannot tell which description is current", flag, n)
		}
	}
}

// generateUsageText reconstructs what printGenerateUsage PRINTS from the literals
// it prints, because the gate parses the output and not the source: in the source
// every one of those lines starts with a tab and `fmt.Println("`, so the flag
// column's two spaces are not at the start of a line at all.
func generateUsageText(t *testing.T) string {
	t.Helper()
	src := repoFile(t, "kitgen/main.go")
	i := strings.Index(src, "func printGenerateUsage()")
	if i < 0 {
		t.Fatal("printGenerateUsage is gone; the help text this gate parses no longer exists")
	}
	var help strings.Builder
	for _, line := range strings.Split(src[i:], "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "func ") && !strings.Contains(line, "printGenerateUsage") {
			break
		}
		const p = `fmt.Println("`
		if !strings.HasPrefix(line, p) {
			continue
		}
		lit := strings.TrimSuffix(strings.TrimPrefix(line, p), `")`)
		help.WriteString(strings.ReplaceAll(lit, `\"`, `"`) + "\n")
	}
	return help.String()
}

// repoFile lives in buildreq_test.go: it reads a path relative to the repository
// root, which is how this package's existing tests read the code they assert on.
