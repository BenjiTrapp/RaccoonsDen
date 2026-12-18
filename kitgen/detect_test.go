package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

const goodSigma = `title: Example
id: 6f2b9d14-3a7c-4e51-8c0d-2b6a4f9e17c3
status: experimental
description: A well-formed rule.
references:
  - pkg/example.go
author: raccoons-den (paired detection)
date: 2026/09/07
logsource:
  product: macos
  category: file_event
detection:
  sel:
    Image|endswith: '/evil'
  condition: sel
falsepositives:
  - none
level: medium
tags:
  - attack.discovery
`

func TestValidateSigma_Good(t *testing.T) {
	f := filepath.Join(t.TempDir(), "good.yml")
	writeFile(t, f, goodSigma)
	rep := validateSigmaFile(f)
	if len(rep.Errors) != 0 {
		t.Errorf("clean rule should have no errors, got %v", rep.Errors)
	}
	if len(rep.Warnings) != 0 {
		t.Errorf("clean rule should have no warnings, got %v", rep.Warnings)
	}
	if rep.RuleID != "6f2b9d14-3a7c-4e51-8c0d-2b6a4f9e17c3" {
		t.Errorf("RuleID = %q", rep.RuleID)
	}
}

func TestValidateSigma_MissingRequired(t *testing.T) {
	f := filepath.Join(t.TempDir(), "bad.yml")
	// No title, no id, no logsource, detection without condition.
	writeFile(t, f, "description: x\ndetection:\n  sel:\n    a: b\n")
	rep := validateSigmaFile(f)
	wantErr := []string{"title", "id", "logsource", "condition"}
	for _, w := range wantErr {
		found := false
		for _, e := range rep.Errors {
			if strings.Contains(e, w) {
				found = true
			}
		}
		if !found {
			t.Errorf("expected an error mentioning %q, got %v", w, rep.Errors)
		}
	}
}

func TestValidateSigma_TimeframeNotASelection(t *testing.T) {
	// `timeframe` is a Sigma-reserved aggregation key, not a selection — it must
	// NOT trigger the unreferenced-selection warning.
	rep := fileReport{Path: "x", Kind: "sigma"}
	det := map[string]interface{}{
		"sel":       map[string]interface{}{"a": "b"},
		"timeframe": "5m",
		"condition": "sel | count() > 3",
	}
	validateSigmaDetection(&rep, det)
	for _, w := range rep.Warnings {
		if strings.Contains(w, "timeframe") {
			t.Errorf("timeframe must not be flagged as a selection: %v", rep.Warnings)
		}
	}
}

func TestValidateSigma_UnreferencedSelectionWarns(t *testing.T) {
	rep := fileReport{Path: "x", Kind: "sigma"}
	det := map[string]interface{}{
		"sel":       map[string]interface{}{"a": "b"},
		"unused":    map[string]interface{}{"c": "d"},
		"condition": "sel",
	}
	validateSigmaDetection(&rep, det)
	found := false
	for _, w := range rep.Warnings {
		if strings.Contains(w, "unused") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a warning about the unreferenced 'unused' selection, got %v", rep.Warnings)
	}
}

func TestValidateSigma_WildcardConditionSkipsRefCheck(t *testing.T) {
	rep := fileReport{Path: "x", Kind: "sigma"}
	det := map[string]interface{}{
		"sel_a":     map[string]interface{}{"a": "b"},
		"sel_b":     map[string]interface{}{"c": "d"},
		"condition": "1 of sel_*",
	}
	validateSigmaDetection(&rep, det)
	if len(rep.Warnings) != 0 {
		t.Errorf("wildcard condition should skip the ref check, got %v", rep.Warnings)
	}
}

func TestLintYara(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "ok.yar")
	writeFile(t, good, "rule good {\n  meta:\n    author = \"x\"\n  strings:\n    $a = \"z\"\n  condition:\n    $a\n}\n")
	if rep := lintYaraFile(good); len(rep.Errors) != 0 {
		t.Errorf("valid yara should lint clean, got %v", rep.Errors)
	}

	// Unbalanced braces + missing condition.
	bad := filepath.Join(dir, "bad.yar")
	writeFile(t, bad, "rule bad {\n  strings:\n    $a = \"z\"\n")
	rep := lintYaraFile(bad)
	if len(rep.Errors) == 0 {
		t.Error("expected errors for unbalanced/condition-less yara")
	}

	// No rule at all.
	none := filepath.Join(dir, "none.yar")
	writeFile(t, none, "// just a comment\n")
	if rep := lintYaraFile(none); len(rep.Errors) == 0 {
		t.Error("expected an error when no rule is declared")
	}
}

func TestYaraCommentsDoNotBreakBraceCount(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "c.yar")
	// A stray '{' inside a comment must not unbalance the count.
	writeFile(t, f, "/* a { brace in a comment */\nrule r {\n  condition:\n    true\n}\n")
	if rep := lintYaraFile(f); len(rep.Errors) != 0 {
		t.Errorf("comment braces should be stripped, got %v", rep.Errors)
	}
}
