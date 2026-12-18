package scanengine

import (
	"strings"
	"testing"
)

// The rule engine is a SUBSET, and the thing most likely to burn a user is the
// silent failure: a rule that compiles but matches nothing looks identical to a
// rule that found nothing. So the matcher cases below assert positive matches,
// and the error cases assert a compile FAILURE for anything outside the subset.
func TestRuleEngineTextMatching(t *testing.T) {
	src := []byte(`
rule two_strings {
  meta:
    weight = 4.0
  strings:
    $a = "malware"
    $b = "evil" nocase
  condition:
    all of them
}`)
	rs, err := CompileRules(src)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if rs.count() != 1 {
		t.Fatalf("compiled %d rules, want 1", rs.count())
	}

	// Both present (second with different case) -> match.
	got := rs.Match([]byte("contains malware and EVIL bytes"))
	if len(got) != 1 {
		t.Fatalf("all-of-them matched %d rules, want 1: %v", len(got), got)
	}
	if got[0].ID != "rule.two_strings" || got[0].Weight != 4.0 {
		t.Errorf("finding = %+v, want rule.two_strings at weight 4.0", got[0])
	}

	// Only one present -> no match, because the condition is all of them.
	if got := rs.Match([]byte("contains malware only")); len(got) != 0 {
		t.Errorf("all-of-them matched with only one string present: %v", got)
	}
}

func TestRuleEngineHexWideAndCounts(t *testing.T) {
	src := []byte(`
rule hex_wide {
  strings:
    $h = { DE AD ?? EF }
    $w = "cmd.exe" wide
  condition:
    $h and $w
}
rule counted {
  strings:
    $x = "A"
  condition:
    #x > 3
}`)
	rs, err := CompileRules(src)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// Hex with a wildcard byte, and a UTF-16LE "cmd.exe".
	data := []byte{0xDE, 0xAD, 0x00, 0xEF}
	data = append(data, []byte{'c', 0, 'm', 0, 'd', 0, '.', 0, 'e', 0, 'x', 0, 'e', 0}...)
	got := rs.Match(data)
	var ids []string
	for _, f := range got {
		ids = append(ids, f.ID)
	}
	if !contains(ids, "rule.hex_wide") {
		t.Errorf("hex+wide rule did not match; got %v", ids)
	}
	// "A" appears 0 times -> #x > 3 is false.
	if contains(ids, "rule.counted") {
		t.Errorf("count rule matched with zero occurrences: %v", ids)
	}

	// Four A's -> #x > 3 is true.
	got = rs.Match([]byte("AAAA"))
	ids = ids[:0]
	for _, f := range got {
		ids = append(ids, f.ID)
	}
	if !contains(ids, "rule.counted") {
		t.Errorf("count rule did not match four occurrences: %v", ids)
	}
}

func TestRuleEngineOfN(t *testing.T) {
	src := []byte(`
rule two_of_three {
  strings:
    $a = "aaa"
    $b = "bbb"
    $c = "ccc"
  condition:
    2 of them
}`)
	rs, err := CompileRules(src)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if len(rs.Match([]byte("aaa and bbb"))) != 1 {
		t.Error("2 of them did not match with two present")
	}
	if len(rs.Match([]byte("aaa only"))) != 0 {
		t.Error("2 of them matched with one present")
	}
}

// Anything outside the documented subset must be a compile error, not a rule
// that quietly matches nothing.
func TestRuleEngineRejectsUnsupported(t *testing.T) {
	cases := map[string]string{
		"unsupported modifier": `rule r { strings: $a = "x" xor condition: $a }`,
		"no condition":         `rule r { strings: $a = "x" }`,
		"unterminated body":    `rule r { strings: $a = "x" condition: $a`,
		"assign not compare":   `rule r { strings: $a = "x" condition: #a = 1 }`,
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := CompileRules([]byte(src)); err == nil {
				t.Errorf("compiled %q without error, want a compile failure", src)
			}
		})
	}
}

// An empty rule file is not an error and compiles to a set that matches nothing —
// the opposite policy (an empty set matching everything) would flag every file.
func TestRuleEngineEmptyMatchesNothing(t *testing.T) {
	rs, err := CompileRules(nil)
	if err != nil {
		t.Fatalf("compile empty: %v", err)
	}
	if got := rs.Match([]byte("anything at all")); len(got) != 0 {
		t.Errorf("empty rule set matched: %v", got)
	}
	if rs.count() != 0 {
		t.Errorf("empty rule set has %d rules", rs.count())
	}
}

// YARA encoding modifiers are not symmetric: `wide` on its own means wide ONLY,
// and `ascii wide` means both. A bare `wide` that also scanned ASCII would match
// files the rule never intended to see.
func TestRuleEngineWideSemantics(t *testing.T) {
	rs, err := CompileRules([]byte(`
rule wide_only { strings: $a = "abc" wide condition: $a }
rule both { strings: $a = "abc" ascii wide condition: $a }`))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	asciiDoc := []byte("..abc..")
	wideDoc := toWide([]byte("..abc.."))

	ids := matchIDs(rs, asciiDoc)
	if contains(ids, "rule.wide_only") {
		t.Error("a bare `wide` string matched ASCII data")
	}
	if !contains(ids, "rule.both") {
		t.Error("`ascii wide` did not match ASCII data")
	}

	ids = matchIDs(rs, wideDoc)
	if !contains(ids, "rule.wide_only") {
		t.Error("a bare `wide` string did not match wide data")
	}
	if !contains(ids, "rule.both") {
		t.Error("`ascii wide` did not match wide data")
	}
}

// A section keyword inside a quoted literal is DATA. The splitter must not cut
// the rule on it, or the string is silently dropped.
func TestRuleEngineSectionKeywordInsideLiteral(t *testing.T) {
	rs, err := CompileRules([]byte(`
rule r {
  strings:
    $a = "condition: not a header"
  condition:
    $a
}`))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if len(rs.rules) != 1 {
		t.Fatalf("compiled %d rules, want 1", len(rs.rules))
	}
	if got := matchIDs(rs, []byte("here: condition: not a header :end")); !contains(got, "rule.r") {
		t.Errorf("the literal was not scanned; matched %v", got)
	}
}

func matchIDs(rs *ruleSet, data []byte) []string {
	var ids []string
	for _, f := range rs.Match(data) {
		ids = append(ids, f.ID)
	}
	return ids
}

func contains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

// A rule name is used verbatim in a finding ID, so a multi-word name must not
// leak the tags or a brace into the ID.
func TestRuleEngineNamesAreClean(t *testing.T) {
	rs, err := CompileRules([]byte(`rule spaced_name : t1 t2 { strings: $a = "zzz" condition: $a }`))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	got := rs.Match([]byte("zzz"))
	if len(got) != 1 {
		t.Fatalf("matched %d, want 1", len(got))
	}
	if !strings.HasSuffix(got[0].ID, "rule.spaced_name") {
		t.Errorf("finding ID %q does not carry the bare rule name", got[0].ID)
	}
}
