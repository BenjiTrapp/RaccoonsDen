package static

// THE STYLE GUIDE AND THE LINTS MUST NOT DRIFT APART.
//
// docs/UI_STYLEGUIDE.md names, for every rule, the test that enforces it. That
// is the only thing separating a style guide from decoration: a rule nobody can
// check is a rule nobody follows, and a guide that names a test which no longer
// exists is worse than silence — it tells a reader a defect is prevented when it
// is not.
//
// So this test reads the guide and checks three things:
//
//  1. every test it names exists in this package;
//  2. every lint in this package is named by it, so a check can't be added and
//     left undocumented;
//  3. every rule either names an enforcing test or says plainly that it is not
//     enforced.

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

const styleGuidePath = "../docs/UI_STYLEGUIDE.md"

// styleGuideLints are the tests that enforce the guide. Adding a lint means
// adding it here AND to the guide; this list is what makes "undocumented lint"
// a failure rather than an oversight.
var styleGuideLints = []string{
	"TestEveryClassOnScreenIsMatchedByARule",
	"TestEveryStyleHookExemptionHasAReason",
	"TestAButtonShapedLinkDoesNotOverlapTheTextAboveIt",
	"TestNoPaddedButtonIsLaidOutInline",
	"TestNoPaddedButtonIsLaidOutInlineInTheConsole",
	"TestEveryClosableCardIsRegisteredForTheDock",
	"TestEveryCardsCloseControlIsAtTheRightEdgeWithEmptyStats",
	"TestTheMinimiseButtonSitsNextToTheCloseControl",
	"TestNoGreenLiteralsOutsideTheAccentVariables",
	"TestTheSecondaryColourIsDerivedFromTheAccent",
	"TestGreenIsTheDefaultAccent",
	"TestEveryAccentExemptionHasAReason",
	"TestEveryTemplateOnDiskIsInTheLintsIterationSet",
	"TestEveryReferencedMonoTokenIsDeclared",
	"TestNoEmbedDeclaresALiteralMonospaceStack",
	"TestTheLiteralMonoStackDetectorSeesAStackAndIgnoresAToken",
	"TestEveryEmbedUsesTheSameTokenVocabulary",
	"TestEmbedsDeclaringTheSamePropertyAgreeOnItsValue",
	"TestEveryVarReferenceResolvesToAPropertyTheSamePageDeclares",
	"TestKnownUnresolvedVarRefsAreStillUnresolved",
	"TestEverySurfaceTokenMatchesTheConsole",
	"TestTheTokenParityLintFailsOnADivergentValue",
	"TestEveryTopologyThemeRedeclaresTheTokensTheBodyReads",
	"TestEveryEmbedThatDeclaresPrimaryAdoptsTheAccent",
	"TestACorruptPrefsValueLeavesThePageOnItsDefaults",
	"TestAStorageEventForAnotherKeyIsIgnored",
	"TestTopologyThemeClassesStillWinOverTheAccent",
	"TestEveryEmbedDefHasACardAndADockRow",
	"TestEveryEscPromiseIsHonoured",
	"TestNoEmbedDeclaresASansSerifStack",
	"TestTheSansStackDetectorSeesAStackAndIgnoresMono",
	"TestTheJSBodyExtractorSkipsCommentsAndStrings",
}

func readStyleGuide(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(styleGuidePath)
	if err != nil {
		t.Fatalf("cannot read %s: %v — the lints in this package are documented "+
			"there, and without it a reader has no way to know which defects are "+
			"prevented", styleGuidePath, err)
	}
	return string(b)
}

// packageTestNames returns every Test function defined in this package.
func packageTestNames(t *testing.T) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	files, err := filepath.Glob("*_test.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no test files found in this package (%v)", err)
	}
	re := regexp.MustCompile(`(?m)^func (Test\w+)\(`)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			out[m[1]] = true
		}
	}
	return out
}

// EVERY TEST THE GUIDE NAMES EXISTS.
//
// A renamed or deleted test leaves the guide claiming a defect is prevented when
// nothing checks it — and a reader has no way to tell.
func TestTheStyleGuideOnlyNamesTestsThatExist(t *testing.T) {
	guide := readStyleGuide(t)
	have := packageTestNames(t)

	named := regexp.MustCompile(`Test[A-Z]\w+`).FindAllString(guide, -1)
	if len(named) == 0 {
		t.Fatal("the style guide names no tests at all, so none of its rules is " +
			"checkable — which makes it decoration")
	}
	seen := map[string]bool{}
	for _, n := range named {
		if seen[n] {
			continue
		}
		seen[n] = true
		if !have[n] {
			t.Errorf("the style guide names %s, which does not exist in this "+
				"package. The guide now claims a defect is prevented when nothing "+
				"checks it", n)
		}
	}
}

// EVERY LINT IS DOCUMENTED.
//
// The other direction, and the one that rots silently: a check added without a
// guide entry is a rule nobody knows they are following, so the next person
// works around it instead of with it.
func TestEveryStyleLintIsNamedInTheGuide(t *testing.T) {
	guide := readStyleGuide(t)
	have := packageTestNames(t)

	var undocumented, missing []string
	for _, lint := range styleGuideLints {
		if !have[lint] {
			missing = append(missing, lint)
			continue
		}
		if !strings.Contains(guide, lint) {
			undocumented = append(undocumented, lint)
		}
	}
	sort.Strings(undocumented)
	for _, l := range missing {
		t.Errorf("styleGuideLints lists %s, which no longer exists. Either it was "+
			"renamed — update both this list and the guide — or the check is gone "+
			"and the rule it enforced is unprotected", l)
	}
	for _, l := range undocumented {
		t.Errorf("%s enforces a rule the style guide does not mention. An "+
			"unexplained failing test gets worked around; a documented one gets "+
			"followed", l)
	}
}

// EVERY RULE SAYS WHETHER IT IS ENFORCED.
//
// A guide that mixes checked rules with aspirations, without saying which is
// which, teaches a reader to distrust all of them.
func TestEveryStyleRuleSaysWhetherItIsEnforced(t *testing.T) {
	guide := readStyleGuide(t)

	// Each rule is a "## N · …" heading; the section runs to the next "## ".
	headings := regexp.MustCompile(`(?m)^## (\d+) · (.+)$`).FindAllStringSubmatchIndex(guide, -1)
	if len(headings) < 4 {
		t.Fatalf("found %d numbered rules in the guide; it is meant to hold the "+
			"rules that each prevent a defect that reached an operator",
			len(headings))
	}
	for i, h := range headings {
		title := guide[h[4]:h[5]]
		end := len(guide)
		if i+1 < len(headings) {
			end = headings[i+1][0]
		}
		body := guide[h[1]:end]

		enforced := strings.Contains(body, "**Enforced by**")
		notEnforced := strings.Contains(body, "**Not enforced.**") ||
			strings.Contains(body, "unenforced")
		switch {
		case enforced && notEnforced:
			t.Errorf("rule %q says both that it is enforced and that it is not", title)
		case !enforced && !notEnforced:
			t.Errorf("rule %q says neither which test enforces it nor that it is "+
				"unenforced. A reader cannot tell whether following it is checked",
				title)
		}
	}
}

// THE GUIDE CARRIES THE MEASUREMENTS, not just the rules.
//
// "Use inline-block" is an instruction to obey. "Measured: text 1311→1326,
// button 1322→1351, so its border was painted through the line above" is a
// reason to agree with — and a reason can be argued with, which is the point.
func TestTheStyleGuideKeepsTheMeasurementsThatMotivatedTheRules(t *testing.T) {
	guide := readStyleGuide(t)
	for what, want := range map[string]string{
		"the white system button":     "rgb(239,239,239)",
		"the strikethrough overlap":   "1322",
		"the adrift close control":    "753",
		"the masking minimise button": "12 px either way",
		"the too-narrow viewport":     "714 px",
	} {
		if !strings.Contains(guide, want) {
			t.Errorf("the guide no longer carries the measurement for %s (no %q). "+
				"Without it the rule is an instruction to obey rather than a finding "+
				"to agree with", what, want)
		}
	}
	// And it states the thing that makes all of this necessary.
	if !strings.Contains(guide, "produces no warning") &&
		!strings.Contains(guide, "perfectly legal") {
		t.Error("the guide does not say why these defects are invisible — that " +
			"unstyled markup and undefined CSS are both legal and silent")
	}
}
