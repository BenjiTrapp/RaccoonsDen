package main

// The paired YARA rule for loader/sc's `callback_enum` technique is only worth
// shipping if it COMPILES, FIRES on the artefact this tree actually builds, and
// — the property that makes it a technique rule rather than a fourth container
// rule — does NOT fire on an artefact built with a different technique.
//
// Why that last property needs a test of its own: the three sibling rules in
// detection/yara/office_addin_loader.yar key on an export name, the DLL
// characteristic and filesize. All three are properties of the CONTAINER, so
// they fire on every library-format artefact loader/sc emits (dll/xll/cpl)
// whichever technique was compiled in — the file header states that as the
// house position. The fourth rule's only claim to value is attribution: it says
// WHICH of the seven injection techniques is in the binary. A rule that fired
// on both builds would be a container rule wearing a technique's name, and
// nothing in the rule text would reveal that; only a build with a different
// technique can.
//
// WHAT CANNOT RUN THIS, and what that means for a green pipeline:
// scripts/ci-local.sh — and the CI job it mirrors — runs `go test` inside a
// container built from go.mod's Go version. That container has `yara` but
// NEITHER `nim` NOR `mingw-w64`, so the two build tests below cannot produce an
// artefact there and SKIP, silently and legitimately. They skip for a second,
// independent reason as well: CI runs `-race -short`, and a real cross-compile
// is not a -short test (TestShellcodeLoaderBuild excludes itself the same way).
// Either reason alone is enough, so removing one does not make the pipeline
// start checking this. A green `scripts/ci-local.sh test` is therefore NOT
// evidence that this rule fires on anything. The only run that means something
// is a direct one on a build host carrying all three tools:
//
//	go test ./controller/ -run 'TestTheCallbackEnum|TestTheUiOption' -v -count=1
//
// What the container still does catch is a deleted or renamed rule, which is
// why the rule-file checks here are a Fatalf ordered BEFORE the toolchain and
// -short skips: an absent tool is a fact about the host, an absent rule is a
// defect in the repository, and the defect must not be able to hide behind the
// fact. Concretely: the file-exists check (callbackEnumYaraSource) runs first in
// both tests, and the rule-declared check (requireCallbackEnumRuleDeclared) runs
// first in the negative test, which is the one whose assertion a missing rule
// would silently satisfy.

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const callbackEnumYaraPath = "../detection/yara/office_addin_loader.yar"
const callbackEnumRule = "loader_sc_callback_enum_technique"

// callbackEnumYaraSource reads the paired rule file. A missing file is a
// failure, never a skip (see the file comment on the ordering).
func callbackEnumYaraSource(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(callbackEnumYaraPath)
	if err != nil {
		t.Fatalf("the paired YARA rules are missing at %s: %v — loader/sc's callback_enum technique ships with a detection half, so a moved rule file means this test is repointed, not deleted", callbackEnumYaraPath, err)
	}
	return string(b)
}

// requireCallbackEnumRuleDeclared fails unless the rule this file is about is
// actually declared. It exists for the NEGATIVE test: "the rule did not match"
// is true of a rule file that never mentions the rule, so without this guard
// TestTheCallbackEnumRuleDoesNotFireOnAnotherTechnique would pass on an empty
// file while asserting nothing at all.
func requireCallbackEnumRuleDeclared(t *testing.T) {
	t.Helper()
	src := callbackEnumYaraSource(t)
	re := regexp.MustCompile(`(?m)^\s*rule\s+` + regexp.QuoteMeta(callbackEnumRule) + `\b`)
	if !re.MatchString(src) {
		t.Fatalf("%s declares no `rule %s` — a match assertion against a rule that does not exist proves nothing in either direction", callbackEnumYaraPath, callbackEnumRule)
	}
}

// callbackEnumYaraBin returns the `yara` binary, skipping when it is absent.
func callbackEnumYaraBin(t *testing.T) string {
	t.Helper()
	callbackEnumYaraSource(t) // the rule must exist whatever is installed here
	bin, err := exec.LookPath("yara")
	if err != nil {
		t.Skip("yara not on PATH — skipping the paired-rule compile and match checks")
	}
	return bin
}

// callbackEnumYaraScan returns the rule names that matched one file. yara takes
// every leading argument as a RULE file and only the last as the target, so a
// scan is one file per invocation — MEASURED: passing two targets made yara
// parse the first of them as rule source ("syntax error, unexpected
// identifier") instead of scanning it.
func callbackEnumYaraScan(t *testing.T, bin, path string) []string {
	t.Helper()
	out, err := exec.Command(bin, "-w", callbackEnumYaraPath, path).CombinedOutput()
	s := string(out)
	// A compile failure prints a diagnostic and is a defect in the rule file.
	if strings.Contains(s, "error:") || strings.Contains(s, "syntax error") {
		t.Fatalf("the paired YARA rules do not compile: %s", s)
	}
	// yara exits 0 on a completed scan WHETHER OR NOT anything matched — "no
	// match" is exit 0 with no output — so a non-zero exit is always an error
	// and never a verdict, whatever it did or did not print. Fatal on it
	// unconditionally: a scan that failed silently would otherwise return zero
	// hits and be reported below as "the rule did not fire", blaming
	// inject.nim's import for a defect in the scan.
	if err != nil {
		t.Fatalf("yara exited non-zero on %s — always a scan failure, never a 'no match' verdict: %v\n%s", path, err, s)
	}
	var hits []string
	for _, line := range strings.Split(strings.TrimSpace(s), "\n") {
		// Each match line is `<rule name> <scanned path>`; anything else yara
		// printed is not a hit and must not be counted as one.
		f := strings.Fields(line)
		if len(f) < 2 || f[len(f)-1] != path {
			continue
		}
		hits = append(hits, f[0])
	}
	return hits
}

func callbackEnumHasHit(hits []string, want string) bool {
	for _, h := range hits {
		if h == want {
			return true
		}
	}
	return false
}

// buildSCLoaderDLL drives the real loader/sc generator through the controller's
// own driver — the path an operator's build takes — and returns the artefact.
// A `dll` is built because its export (DllRegisterServer) is the one a sibling
// rule names, so the scan below sees both a container hit and the technique
// hit, and because `exe` is not in validSCFormats and so is unreachable from
// this driver at all.
func buildSCLoaderDLL(t *testing.T, technique string) string {
	t.Helper()
	requireLoaderToolchain(t)

	workDir := t.TempDir()
	scPath := filepath.Join(workDir, "shellcode.bin")
	// Inert shellcode (int3; ret) — embedded, never executed.
	if err := os.WriteFile(scPath, []byte{0xCC, 0xC3}, 0o600); err != nil {
		t.Fatal(err)
	}
	req := &buildRequest{
		Mode:          modeShellcodeName,
		ShellcodePath: scPath,
		Format:        "dll",
		Technique:     technique,
	}
	emit, evs := collectEvents()
	out, err := runShellcodeLoader(context.Background(), req, t.TempDir(), emit)
	if err != nil {
		t.Fatalf("dll/%s build failed: %v\nevents: %+v", technique, err, *evs)
	}
	fi, err := os.Stat(out)
	if err != nil {
		t.Fatalf("dll/%s artefact missing (build.sh's OPSEC gate deletes it on a hit): %v", technique, err)
	}
	if fi.Size() == 0 {
		t.Fatalf("dll/%s artefact is empty", technique)
	}
	return out
}

// TestTheCallbackEnumRuleFiresOnTheArtefactWeBuild builds a dll with
// --technique callback_enum and asserts the rule matches it. This is the one
// number the design calls obtainable and required before the rule ships: does
// the rule fire on the artefact we actually produce. Its false-positive rate
// over a corpus of legitimate signed XLLs is UNMEASURED and stays that way —
// this tree ships no PE corpus and the build host is darwin/arm64.
func TestTheCallbackEnumRuleFiresOnTheArtefactWeBuild(t *testing.T) {
	bin := callbackEnumYaraBin(t)
	if testing.Short() {
		t.Skip("skipping the real loader/sc cross-compile in -short mode")
	}
	out := buildSCLoaderDLL(t, "callback_enum")
	hits := callbackEnumYaraScan(t, bin, out)
	if !callbackEnumHasHit(hits, callbackEnumRule) {
		t.Errorf("%s did not match a dll built with --technique callback_enum (hits: %v).\n"+
			"The rule's only selector is the kernel32!EnumUILanguagesW import-table entry, so the\n"+
			"likely causes are: inject.nim resolved the API dynamically instead of through its static\n"+
			"importc (which deletes the IAT entry and the rule with it), or the artefact grew past the\n"+
			"rule's filesize bound", callbackEnumRule, hits)
	}
}

// TestTheCallbackEnumRuleDoesNotFireOnAnotherTechnique builds the same format
// with --technique local_mapping and asserts the rule does NOT match — without
// this the rule could be matching the container, which three sibling rules
// already do, and would attribute nothing.
//
// The import is absent from a local_mapping build because Nim's dead-code
// elimination drops the unreferenced EnumUILanguagesW declaration, which is the
// whole reason a static IAT entry can attribute a technique at all.
func TestTheCallbackEnumRuleDoesNotFireOnAnotherTechnique(t *testing.T) {
	requireCallbackEnumRuleDeclared(t)
	bin := callbackEnumYaraBin(t)
	if testing.Short() {
		t.Skip("skipping the real loader/sc cross-compile in -short mode")
	}
	out := buildSCLoaderDLL(t, "local_mapping")
	hits := callbackEnumYaraScan(t, bin, out)
	if callbackEnumHasHit(hits, callbackEnumRule) {
		t.Errorf("%s matched a dll built with --technique local_mapping (hits: %v).\n"+
			"It then attributes no technique: the sibling rules already fire on every library-format\n"+
			"artefact this generator emits, and a fourth that does the same under a technique's name\n"+
			"tells an analyst something untrue. Narrow the rule back to the import-table selector\n"+
			"rather than relaxing this assertion", callbackEnumRule, hits)
	}
	// The sibling container rules SHOULD still fire here — that is what makes
	// the line above a statement about this rule and not about the scan.
	if len(hits) == 0 {
		t.Errorf("no rule at all matched a loader/sc dll (hits: %v); the sibling rules key on "+
			"DllRegisterServer + the DLL characteristic + filesize and are expected to fire, so an "+
			"empty result means the scan, not the rule, is what this test just proved", hits)
	}
}

// TestTheUiOptionWarnsAboutMultipleInvocation pins the Review Focus 5 warning in
// static/evasion.gohtml: the sc-technique option text must contain "UNMEASURED"
// and "per installed UI language".
//
// Both halves are load-bearing and neither is a tooltip: the kernel32 stack
// frame is the only thing this technique adds and it is UNMEASURED (no native
// x64 host with a stack-walk trail), and the callback fires once per installed
// UI language — once on a single-language install, N on an MUI enterprise image
// — which the loader documents rather than defends, because any run-once guard
// we owned would be our own code deciding whether to call the payload.
func TestTheUiOptionWarnsAboutMultipleInvocation(t *testing.T) {
	src := readSCTechniqueSource(t, scEvasionUIPath)

	// Scope to the injection picker, as uiSCTechniques does: `sc-format` sits
	// immediately above it with options of its own.
	const marker = `id="sc-technique"`
	if n := strings.Count(src, marker); n != 1 {
		t.Fatalf("%s: want exactly 1 occurrence of %s, found %d", scEvasionUIPath, marker, n)
	}
	rest := src[strings.Index(src, marker):]
	end := strings.Index(rest, "</select>")
	if end < 0 {
		t.Fatalf("%s: found %s but no closing </select> after it", scEvasionUIPath, marker)
	}

	re := regexp.MustCompile(`<option value="callback_enum"[^>]*>([^<]*)</option>`)
	m := re.FindStringSubmatch(rest[:end])
	if m == nil {
		t.Fatalf("%s: the sc-technique picker has no callback_enum option — an operator cannot pick a technique the UI does not offer", scEvasionUIPath)
	}
	label := m[1]
	for _, want := range []string{"UNMEASURED", "per installed UI language"} {
		if !strings.Contains(label, want) {
			t.Errorf("the callback_enum option label does not contain %q — it reads as a stronger promise than the technique can keep.\nlabel: %s", want, label)
		}
	}
}
