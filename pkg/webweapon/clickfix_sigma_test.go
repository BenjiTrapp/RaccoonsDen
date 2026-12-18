package webweapon

// The paired Sigma rule for ClickFix must stay LANGUAGE-AGNOSTIC by construction, not
// by good intentions: if a detection selection ever matched a page string ("Verify you
// are human", "Copied", a step sentence), then shipping the German or French layout
// would silently blind that rule — the offensive feature would break the defensive
// one, which is exactly the failure this project's pairing rule exists to prevent.
//
// This test reads the rule's detection blocks and asserts that none of the lure's own
// wording appears in them, in any supported language.

import (
	"os"
	"strings"
	"testing"
)

const clickFixSigmaPath = "../../detection/sigma/clickfix_clipboard_run.yml"

func TestPairedSigmaRuleIsLanguageAgnostic(t *testing.T) {
	raw, err := os.ReadFile(clickFixSigmaPath)
	if err != nil {
		t.Fatalf("the paired detection rule is missing: %v", err)
	}
	doc := string(raw)

	// Only the detection logic matters — the description is prose and deliberately
	// quotes German and French key names to explain why localisation is irrelevant.
	var blocks strings.Builder
	for _, part := range strings.Split(doc, "\ndetection:")[1:] {
		if i := strings.Index(part, "\nfields:"); i > 0 {
			part = part[:i]
		}
		if i := strings.Index(part, "\nfalsepositives:"); i > 0 {
			part = part[:i]
		}
		blocks.WriteString(part)
	}
	logic := blocks.String()
	if strings.TrimSpace(logic) == "" {
		t.Fatal("no detection block found in the paired rule")
	}

	// Every page string the designer can emit, in every language.
	var strs []string
	for _, code := range LocaleKeys() {
		l := locales[code]
		strs = append(strs, l.StepWinOpen, l.StepWinPaste, l.StepMacOpen, l.StepMacPaste,
			l.StepLinOpen, l.StepLinPaste, l.StepDone, l.Title, l.Heading, l.Note,
			l.Button, l.Copied, l.Verifying, l.Verified)
		strs = append(strs, l.StatusMsgs...)
	}
	for _, th := range func() []Theme {
		out := make([]Theme, 0, len(themes))
		for _, k := range ThemeKeys() {
			out = append(out, ThemeFor(k))
		}
		return out
	}() {
		strs = append(strs, th.Title, th.Heading, th.Button, th.CheckLbl)
	}

	for _, s := range strs {
		s = strings.TrimSpace(stripTags(s))
		// Short fragments ("Verify", "Weiter") would collide with ordinary words; the
		// risk this guards against is a whole sentence or label being used as a
		// selector value.
		if len(s) < 8 {
			continue
		}
		if strings.Contains(logic, s) {
			t.Errorf("the detection logic matches lure wording %q — a localised build would evade it", s)
		}
	}

	// Positive control: the rule must match the things that DO survive translation.
	for _, must := range []string{"explorer.exe", "RunMRU", "powershell"} {
		if !strings.Contains(logic, must) {
			t.Errorf("the detection logic no longer looks for %q", must)
		}
	}
	// And the file must say out loud that localisation does not need its own rule.
	if !strings.Contains(doc, "LOCALISATION DOES NOT HELP THE ATTACKER") {
		t.Error("the rule does not document why localisation needs no variant")
	}
}
