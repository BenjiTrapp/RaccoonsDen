package rules

import (
	"regexp"
	"testing"
)

// The agent compiles patterns with regcomp(3) under REG_EXTENDED, where \d and
// friends have no meaning. A rule typed the way everyone types it, such as
// (\d+\.\d+\.\d+\.\d+), has to be translated or it would be silently dropped.
func TestToPOSIX(t *testing.T) {
	cases := []struct{ in, want string }{
		{`(\d+\.\d+\.\d+\.\d+)`, `([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)`},
		{`\w+@\w+`, `[A-Za-z0-9_]+@[A-Za-z0-9_]+`},
		{`a\sb`, `a[[:space:]]b`},
		{`\D\W\S`, `[^0-9][^A-Za-z0-9_][^[:space:]]`},
		// Inside a bracket expression the shorthand expands to the class body,
		// so we get [0-9.] rather than a nested [[0-9].].
		{`[\d.]+`, `[0-9.]+`},
		{`[\w-]+`, `[A-Za-z0-9_-]+`},
		// Unrelated escapes must survive untouched.
		{`\.\\\+`, `\.\\\+`},
		{`no shorthands here`, `no shorthands here`},
		// Control escapes become the literal byte. POSIX ERE has no \r, and
		// regcomp would read it as the letter r, so [^\r]+ used to stop at the
		// first r in the subject instead of at the line ending.
		{`User-Agent: [^\r]+`, "User-Agent: [^\r]+"},
		{`\r\n\r\n`, "\r\n\r\n"},
		{`a\tb`, "a\tb"},
	}

	for _, tc := range cases {
		got := ToPOSIX(tc.in)
		if got != tc.want {
			t.Errorf("ToPOSIX(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if _, err := regexp.CompilePOSIX(got); err != nil {
			t.Errorf("ToPOSIX(%q) produced an uncompilable regex %q: %v", tc.in, got, err)
		}
	}
}

// Hex escapes turn into raw bytes so binary protocols can be matched. Go's
// regexp rejects lone high bytes as invalid UTF-8, but the agent's regcomp(3)
// is byte oriented and accepts them, so these are checked for translation only.
func TestToPOSIXHexEscapes(t *testing.T) {
	cases := []struct{ in, want string }{
		{`\x00\xff`, "\x00\xff"},
		{`\x41\x42`, "AB"},
		{`\xZZ`, `\xZZ`}, // not valid hex, left alone
		{`\x4`, `\x4`},   // truncated, left alone
	}
	for _, tc := range cases {
		if got := ToPOSIX(tc.in); got != tc.want {
			t.Errorf("ToPOSIX(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// A byte pattern must not be rejected just because Go cannot compile it.
	if err := Validate(Rule{
		Direction: "in", Action: "modify", Pattern: `\xff\xfe`, Replace: "x",
	}); err != nil {
		t.Errorf("a binary pattern was rejected: %v", err)
	}
}

// Malformed input must be passed through rather than crashing the translator.
// It is Validate's job to reject it, with an error the operator can read.
func TestToPOSIXHandlesMalformedInput(t *testing.T) {
	for _, in := range []string{`abc\`, `\`, ``, `[unclosed`, `[\`} {
		got := ToPOSIX(in) // must not panic
		if in == `abc\` && got != `abc\` {
			t.Errorf("ToPOSIX(%q) = %q, want it left alone", in, got)
		}
	}

	if err := Validate(Rule{
		Direction: "in", Action: "modify", Pattern: `abc\`,
	}); err == nil {
		t.Error("a trailing backslash should be reported to the operator, not accepted")
	}
}

func TestValidateRejectsBadRules(t *testing.T) {
	cases := []struct {
		name string
		rule Rule
	}{
		{"unknown direction", Rule{Direction: "sideways", Action: "drop"}},
		{"unknown action", Rule{Direction: "in", Action: "mangle"}},
		{"modify without pattern", Rule{Direction: "in", Action: "modify"}},
		{"delay without duration", Rule{Direction: "in", Action: "delay"}},
		{"absurd delay", Rule{Direction: "in", Action: "delay", DelayMS: 120000}},
		{"broken pattern", Rule{Direction: "in", Action: "modify", Pattern: "a("}},
		{"broken target", Rule{Direction: "in", Action: "drop", Target: "["}},
	}
	for _, tc := range cases {
		if err := Validate(tc.rule); err == nil {
			t.Errorf("%s: expected an error", tc.name)
		}
	}

	ok := Rule{Direction: "in", Action: "modify", Pattern: `(\d+)`, Replace: "x"}
	if err := Validate(ok); err != nil {
		t.Errorf("valid rule rejected: %v", err)
	}
}

// Encode must only emit enabled rules, and must emit them in the binary layout
// the agent's decoder expects.
func TestEncodeSkipsDisabled(t *testing.T) {
	s := NewSet()
	if _, err := s.Upsert(Rule{
		Name: "on", Enabled: true, Direction: "in", Action: "modify",
		Pattern: `(\d+)`, Replace: "N",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Upsert(Rule{
		Name: "off", Enabled: false, Direction: "out", Action: "drop",
	}); err != nil {
		t.Fatal(err)
	}

	payload := s.Encode()
	if len(payload) < 4 {
		t.Fatal("payload too short")
	}
	if count := int(payload[0]) | int(payload[1])<<8; count != 1 {
		t.Errorf("encoded %d rules, want only the enabled one", count)
	}
}

func TestHitsSurviveEdits(t *testing.T) {
	s := NewSet()
	saved, err := s.Upsert(Rule{
		Enabled: true, Direction: "in", Action: "modify", Pattern: "a", Replace: "b",
	})
	if err != nil {
		t.Fatal(err)
	}
	s.RecordHit(saved.ID)
	s.RecordHit(saved.ID)

	saved.Replace = "c"
	if _, err := s.Upsert(saved); err != nil {
		t.Fatal(err)
	}
	if got := s.List()[0].Hits; got != 2 {
		t.Errorf("hits = %d after an edit, want 2", got)
	}
}
