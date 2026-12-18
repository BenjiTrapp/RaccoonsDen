package main

// A focused guard on ONE selector pair: the writer-identity exclusion in
// detection/sigma/vscode_extension_persistence.yml
// (`expected_writers_named` + `expected_writers_mac_helper`). It sits here
// because kitgen is where this repo's other Sigma corpus checks live
// (sigma_corpus_test.go) and because nothing anywhere in the tree evaluates a
// Sigma selection against sample events — pkg/persist's tests read the rule's
// PROSE (coverage bullets, HONEST SCOPE first sentences) and kitgen's
// detect_test.go exercises the schema validator against a fixture, so an
// exclusion that silently stopped matching the images it was written for would
// have been caught by nothing.
//
// What this test is, and is not. It applies the two modifiers' own documented
// semantics as string operations — `|endswith` is HasSuffix, `|contains` is
// Contains, both case-insensitive, which is the Sigma spec's default — over
// image paths that were MEASURED, not imagined (evidence addenda A7 and A8 of
// docs/superpowers/evidence/2026-11-12-vscode-activation-spike.md). It is NOT a
// backend conversion and says nothing about what a particular SIEM does with
// the same rule; it answers only "do the values in this file match the paths
// they were chosen for, and still miss the paths they must miss".

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v2"
)

const vscodeExtRulePath = "../detection/sigma/vscode_extension_persistence.yml"

// vscodeWriterExclusion reads the two exclusion selectors out of the rule file
// and returns a predicate over an Image path, plus the raw values for the
// pinning assertions below.
func vscodeWriterExclusion(t *testing.T) (excluded func(image string) bool, endswith, contains []string) {
	t.Helper()

	b, err := os.ReadFile(vscodeExtRulePath)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Detection map[string]any `yaml:"detection"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatalf("%s: %v", filepath.Base(vscodeExtRulePath), err)
	}

	// yaml/v2 decodes a nested mapping as map[any]any; a modifier's value is
	// either one scalar or a list of them, and both shapes have shipped in this
	// file (the helper selector was a bare scalar until the VSCodium
	// measurement made it a list).
	values := func(selector, field string) []string {
		sel, ok := doc.Detection[selector].(map[any]any)
		if !ok {
			t.Fatalf("%s: detection has no selector %q as a mapping — if it was renamed, this test and the rule's own prose both need updating",
				filepath.Base(vscodeExtRulePath), selector)
		}
		raw, ok := sel[field]
		if !ok {
			t.Fatalf("%s: selector %q has no %q key", filepath.Base(vscodeExtRulePath), selector, field)
		}
		switch v := raw.(type) {
		case string:
			return []string{v}
		case []any:
			out := make([]string, 0, len(v))
			for _, e := range v {
				s, ok := e.(string)
				if !ok {
					t.Fatalf("%s: %s/%s has a non-string value %v", filepath.Base(vscodeExtRulePath), selector, field, e)
				}
				out = append(out, s)
			}
			return out
		default:
			t.Fatalf("%s: %s/%s is neither a string nor a list", filepath.Base(vscodeExtRulePath), selector, field)
			return nil
		}
	}

	endswith = values("expected_writers_named", "Image|endswith")
	contains = values("expected_writers_mac_helper", "Image|contains")

	excluded = func(image string) bool {
		lower := strings.ToLower(image)
		for _, s := range endswith {
			if strings.HasSuffix(lower, strings.ToLower(s)) {
				return true
			}
		}
		for _, s := range contains {
			if strings.Contains(lower, strings.ToLower(s)) {
				return true
			}
		}
		return false
	}
	return excluded, endswith, contains
}

// TestVSCodeWriterExclusionMatchesTheMeasuredEditorImages holds the exclusion to
// the images it claims to cover, and to the ones it must not.
func TestVSCodeWriterExclusionMatchesTheMeasuredEditorImages(t *testing.T) {
	excluded, _, _ := vscodeWriterExclusion(t)

	for _, tc := range []struct {
		image string
		want  bool
		why   string
	}{
		// MEASURED, A7 (VS Code 1.133.0, traced install): the bundle
		// executable that actually wrote extensions.json, and a helper.
		{"/Applications/Visual Studio Code.app/Contents/MacOS/Code", true,
			"A7's measured writer; '/Code' exists for exactly this"},
		{"/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)", true,
			"A7's helper layout; 'Code Helper' as a |contains exists for exactly this"},

		// MEASURED, A8 (VSCodium 1.143.17232 darwin arm64, shipped artefact).
		{"/Applications/VSCodium.app/Contents/MacOS/VSCodium", true,
			"the GUI process '/codium' never matched — the reason '/VSCodium' was added"},
		{"/Applications/VSCodium.app/Contents/Resources/app/bin/codium", true,
			"the CLI launcher, which is all '/codium' ever covered"},
		{"/Applications/VSCodium.app/Contents/Frameworks/VSCodium Helper.app/Contents/MacOS/VSCodium Helper", true, "A8"},
		{"/Applications/VSCodium.app/Contents/Frameworks/VSCodium Helper (GPU).app/Contents/MacOS/VSCodium Helper (GPU)", true, "A8"},
		{"/Applications/VSCodium.app/Contents/Frameworks/VSCodium Helper (Plugin).app/Contents/MacOS/VSCodium Helper (Plugin)", true, "A8"},
		{"/Applications/VSCodium.app/Contents/Frameworks/VSCodium Helper (Renderer).app/Contents/MacOS/VSCodium Helper (Renderer)", true, "A8"},

		// Linux/Windows launcher shapes the selector carries from documented
		// names (hole (a) says they are not measured; they must still match).
		{"/usr/share/code/code", true, "the '/code' entry"},
		{"C:\\Users\\v\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe", true, "the '\\Code.exe' entry"},

		// MUST NOT be excluded. A dropper is the whole point of the rule.
		{"/bin/bash", false, "a shell writing an extensions tree is the anomaly arms 1-3 exist for"},
		{"/usr/bin/curl", false, "ditto"},
		{"/usr/bin/node", false, "no package-manager exclusion exists, by decision (see falsepositives)"},
		{"/tmp/dropper", false, "ditto"},

		// The REJECTED fix for hole (d), pinned as rejected: a '/code-oss'
		// entry would have excluded nothing on the measured system-Electron
		// build (Arch `code` 1.138.0-2 depends on electron42 and ships no
		// native binary) while handing this image a free bypass of all three
		// arms. If this case starts coming back excluded, someone re-added
		// that entry and hole (d) now contradicts the selector again.
		{"/tmp/code-oss", false, "'/code-oss' is deliberately NOT an entry — see hole (d)"},

		// The permanent limit, pinned as permanent: the OSS build's real image
		// is the shared Electron runtime, and it is NOT excluded because no
		// name can exclude it without excluding every Electron app on the host.
		// This case failing means someone tried to close hole (d) by name.
		{"/usr/lib/electron42/electron", false,
			"excluding the shared Electron runtime would exclude every Electron application on the host"},
	} {
		if got := excluded(tc.image); got != tc.want {
			t.Errorf("excluded(%q) = %v, want %v — %s", tc.image, got, tc.want, tc.why)
		}
	}
}

// TestVSCodeMacHelperExclusionKeepsA7Pinned guards the one value in this pair
// that rests on a traced measurement rather than a file listing. The VSCodium
// round added a SECOND |contains value beside it precisely so that A7's own
// literal would not have to be widened, reshaped or regexed to accommodate a
// product A7 never measured.
func TestVSCodeMacHelperExclusionKeepsA7Pinned(t *testing.T) {
	_, endswith, contains := vscodeWriterExclusion(t)

	var haveCodeHelper, haveVSCodiumHelper bool
	for _, v := range contains {
		switch v {
		case "Code Helper":
			haveCodeHelper = true
		case "VSCodium Helper":
			haveVSCodiumHelper = true
		}
		// ' Helper' alone, or any value that reduces to it, excludes the helper
		// process of every Electron application on the host — a blanket bypass
		// of all three arms, which is why this pair grows by measured literals.
		if strings.TrimSpace(v) == "Helper" {
			t.Errorf("expected_writers_mac_helper carries %q, which excludes EVERY Electron app's helper process", v)
		}
	}
	if !haveCodeHelper {
		t.Error("expected_writers_mac_helper no longer carries the exact literal 'Code Helper' — that value is evidence addendum A7's own measurement for VS Code and must not be widened or replaced to accommodate another product")
	}
	if !haveVSCodiumHelper {
		t.Error("expected_writers_mac_helper no longer carries 'VSCodium Helper' — measured (A8) as the only way to cover VSCodium's four helper images, since the literal 'Code Helper' appears 0 times in that artefact")
	}

	// The separator finding, as a bare string fact: this is WHY '/VSCodium' is
	// its own entry rather than something '/codium' was thought to cover.
	if strings.HasSuffix(strings.ToLower("/Applications/VSCodium.app/Contents/MacOS/VSCodium"), "/codium") {
		t.Error("the premise of the '/VSCodium' entry is wrong: '/codium' would match the bundle executable after all")
	}
	var haveVSCodium bool
	for _, v := range endswith {
		if v == "/VSCodium" {
			haveVSCodium = true
		}
	}
	if !haveVSCodium {
		t.Error("expected_writers_named no longer carries '/VSCodium' — VSCodium's measured GUI process is then excluded by nothing, and arms 1-3 fire on every legitimate extension operation its users perform on macOS")
	}
}
