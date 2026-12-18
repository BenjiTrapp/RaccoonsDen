package tui

// Every decoration this package emits must be valid UTF-8.
//
// WHY THIS IS A TEST AND NOT A COMMENT. `Section` used to build its rule with
// `line[:10]` over a literal of `─` characters — and a Go string slices by
// BYTES, while `─` (U+2500) is three of them. Ten bytes is three complete rules
// plus ONE BYTE of a fourth, so every one of the 22 Section call sites across
// five files emitted an incomplete UTF-8 sequence into output an operator reads.
//
// IT WENT UNNOTICED BECAUSE A TERMINAL DRAWS IT ALMOST RIGHT: the broken byte
// shows as one replacement glyph at the end of a rule, which looks like a font
// problem rather than a bug. What found it was a tool DECODING the output —
// scripts/full-live-demo.sh strips ANSI codes with sed, sed stopped at the first
// invalid byte with "RE error: illegal byte sequence", and the console
// transcript was TRUNCATED at the first section heading. Every check that looked
// at anything after it failed, reporting working commands as broken.
//
// THE CLASS, which is why the test covers more than Section: a byte-indexed
// slice of a string that is not known to be ASCII. Peer's `id[:16]` is the
// other one in this file and is safe — a libp2p peer id is base58, so ASCII —
// but it is exercised below so the safety is checked rather than assumed.

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestEveryDecorationIsValidUTF8(t *testing.T) {
	cases := map[string]string{
		"Section":        Section("persist — catalogue-driven host persistence"),
		"Section/short":  Section("x"),
		"Section/empty":  Section(""),
		"Header":         Header("a heading"),
		"Cmd":            Cmd("persist"),
		"Desc":           Desc("a description with an em dash — here"),
		"Table":          Table("label", "value"),
		"Peer/long":      Peer("12D3KooWHHw2sED4nQbkESSMe7VXiXDx946qmoEJ1XyUPWw2FYw3"),
		"Peer/exactly16": Peer("1234567890123456"),
		"Peer/short":     Peer("12D3Koo"),
		"Peer/empty":     Peer(""),
	}
	for name, got := range cases {
		if !utf8.ValidString(got) {
			t.Errorf("%s emits invalid UTF-8: %q\n  A tool that DECODES this output — sed, a "+
				"JSON encoder, a log shipper — stops at the first invalid byte, and everything "+
				"after it is lost silently", name, got)
		}
		if strings.ContainsRune(got, utf8.RuneError) {
			t.Errorf("%s contains U+FFFD, the replacement character: %q. Either a literal has "+
				"been mangled or a multi-byte string was sliced by byte index", name, got)
		}
	}
}

// TestTheSectionRuleIsTenCharacters pins the intent the byte slice got wrong, so
// a future edit cannot quietly restore the old shape.
func TestTheSectionRuleIsTenCharacters(t *testing.T) {
	if n := utf8.RuneCountInString(sectionRule); n != 10 {
		t.Errorf("the section rule is %d characters; it is meant to be 10. The previous version "+
			"took line[:10] of a literal and got 3 characters plus a broken byte", n)
	}
	if len(sectionRule) != 30 {
		t.Errorf("the section rule is %d bytes; ten U+2500 characters are 30. A different byte "+
			"count means the character is no longer the box-drawing rule", len(sectionRule))
	}
	// AND THE HEADING APPEARS BETWEEN TWO OF THEM, which is what the call sites
	// expect visually.
	out := Section("title")
	if n := strings.Count(out, sectionRule); n != 2 {
		t.Errorf("the rule appears %d times in %q; a heading is drawn between two of them", n, out)
	}
}
