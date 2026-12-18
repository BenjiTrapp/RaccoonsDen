package texpdf

// The paired detection rule for the LaTeX engine must stay HONEST about this
// tool's own behaviour, and this tool must stay on the right side of it.
//
// The pairing rule in this project is that an offensive capability ships with
// the detection for it. Here the capability is "the console can drive a real
// TeX engine", and the risk is \write18 shell escape — a .tex file in a report
// project contains target-derived text, so a document that can execute
// commands is a document that can execute THEIR commands.
//
// Two things must hold, and neither is safe to assume:
//
//  1. The rule must detect the dangerous invocation. A rule whose flag list
//     has drifted away from the flags that actually enable shell escape is
//     worse than no rule, because it reads as coverage.
//  2. The console's own invocation must NOT match the rule. If this test ever
//     fails that way, the tool has become the thing it detects.

import (
	"os"
	"strings"
	"testing"
)

const latexSigmaPath = "../../detection/sigma/latex_engine_shell_escape.yml"

func readLatexSigma(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(latexSigmaPath)
	if err != nil {
		t.Fatalf("the paired detection rule is missing: %v", err)
	}
	return string(raw)
}

// detectionBlocks returns only the detection logic of every rule in the file.
// The descriptions are prose and deliberately quote the dangerous flags to
// explain them, so matching on the whole document would prove nothing.
func detectionBlocks(doc string) string {
	var b strings.Builder
	for _, part := range strings.Split(doc, "\ndetection:")[1:] {
		for _, stop := range []string{"\nfields:", "\nfalsepositives:", "\nlevel:"} {
			if i := strings.Index(part, stop); i > 0 {
				part = part[:i]
			}
		}
		b.WriteString(part)
	}
	return b.String()
}

// Every flag that enables shell escape must appear in the rule's detection
// logic. This is the list engineArgs must never emit, kept in one place so the
// two cannot drift apart silently.
var shellEscapeFlags = []string{
	"-shell-escape", "--shell-escape", "-enable-write18", "--enable-write18",
}

func TestPairedSigmaRuleCoversEveryShellEscapeFlag(t *testing.T) {
	logic := detectionBlocks(readLatexSigma(t))
	if strings.TrimSpace(logic) == "" {
		t.Fatal("no detection block found in the paired rule")
	}
	for _, flag := range shellEscapeFlags {
		if !strings.Contains(logic, flag) {
			t.Errorf("the rule's detection logic does not match %q — a document "+
				"compiled with it would pass undetected", flag)
		}
	}
	// And the engine names the console can actually drive must be covered, or
	// the rule has coverage for engines nobody uses and none for the ones that
	// are installed.
	for _, cand := range externalEngines {
		if !strings.Contains(logic, cand.bin) {
			t.Errorf("the rule does not mention %q, which DetectEngines() will "+
				"happily select", cand.bin)
		}
	}
}

// The console's own command lines must not trip its own rule.
func TestConsoleInvocationDoesNotTripItsOwnRule(t *testing.T) {
	for _, cand := range externalEngines {
		args, _ := engineArgs(Engine{Name: cand.name, Path: "/usr/bin/" + cand.bin}, "main.tex")
		cmdline := strings.Join(args, " ")
		for _, flag := range shellEscapeFlags {
			// "-no-shell-escape" legitimately CONTAINS "-shell-escape", so the
			// check is on the whole token, not on the substring — a substring
			// check here would fail on correct code and teach whoever hit it to
			// delete the test.
			for _, tok := range args {
				if tok == flag {
					t.Errorf("%s: this console passes %q — it has become what its own "+
						"rule detects (%s)", cand.name, flag, cmdline)
				}
			}
		}
	}
}

// The rule must say what it cannot see. A detection rule that implies total
// coverage of a technique is how a gap becomes invisible, and for shell escape
// the gaps are specific: configuration files that enable it with no flag, and
// the \openout path that needs no process at all.
func TestPairedSigmaRuleDocumentsItsGaps(t *testing.T) {
	doc := readLatexSigma(t)
	for _, want := range []string{"latexmkrc", "openout", "minted"} {
		if !strings.Contains(doc, want) {
			t.Errorf("the rule does not mention %q — either as a gap it cannot "+
				"see or as the false positive it will produce", want)
		}
	}
	if !strings.Contains(doc, "pkg/texpdf/engine.go") {
		t.Error("the rule does not reference the code it is paired with")
	}
}
