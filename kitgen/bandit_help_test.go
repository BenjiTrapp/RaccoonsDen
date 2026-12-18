package main

// Tests for the two pure helpers in bandit.go, both chosen for the same reason:
// each has a quiet fallback that would hide a mistake made somewhere else.

import (
	"strings"
	"testing"

	"internal/sync-mesh/pkg/bandit"
)

// formatExt ends in `return "bin"`, so a format added to pkg/bandit without a
// matching case here does not fail — it silently writes a .bin file. This test
// is driven by bandit.Formats() rather than a hand-written list, so adding a
// format is what makes it fail.
func TestEveryBanditFormatHasItsOwnExtension(t *testing.T) {
	formats := bandit.Formats()
	if len(formats) < 5 {
		t.Fatalf("bandit.Formats() returned %d entries; this test is driving off the "+
			"wrong thing", len(formats))
	}

	seen := map[string]bandit.Format{}
	for _, f := range formats {
		ext := formatExt(string(f))
		if ext == "" {
			t.Errorf("format %q has no extension", f)
			continue
		}
		// FormatRaw is the one that legitimately maps to "bin". Any OTHER format
		// landing there has fallen through the switch.
		if ext == "bin" && f != bandit.FormatRaw {
			t.Errorf("format %q fell through to the %q fallback — it was added to "+
				"pkg/bandit without a case in formatExt, so its output would be written "+
				"as a .bin file", f, ext)
		}
		if prev, dup := seen[ext]; dup {
			t.Errorf("formats %q and %q both use extension %q; two different encodings "+
				"would overwrite each other's output file", prev, f, ext)
		}
		seen[ext] = f
	}

	// An unknown value must still yield something usable rather than an empty
	// filename, which is the fallback's actual job.
	if got := formatExt("no-such-format"); got != "bin" {
		t.Errorf("formatExt(unknown) = %q, want the bin fallback", got)
	}
}

// wrapIndent lays out the usage text. The property that matters is not the
// prettiness: it is that no word is lost or duplicated, because a usage text
// that silently drops a word changes what the tool appears to promise.
func TestWrapIndentKeepsEveryWordAndRespectsTheWidth(t *testing.T) {
	const text = "Generate a Bandit chain and emit the first stage in the requested " +
		"format. The chain state is written next to the output so inspect can read it."
	const width = 40
	const indent = "      "

	got := wrapIndent(text, width, indent)

	if strings.Join(strings.Fields(got), " ") != strings.Join(strings.Fields(text), " ") {
		t.Errorf("wrapping changed the words:\n in: %q\nout: %q", text, got)
	}
	for i, line := range strings.Split(got, "\n") {
		body := strings.TrimPrefix(line, indent)
		if i > 0 && !strings.HasPrefix(line, indent) {
			t.Errorf("continuation line %d is not indented: %q", i, line)
		}
		if len(body) > width {
			// A single word longer than the width cannot be broken, and breaking
			// it would corrupt a flag name — so that case is allowed.
			if fields := strings.Fields(body); len(fields) != 1 {
				t.Errorf("line %d is %d chars, over the %d width: %q", i, len(body), width, body)
			}
		}
	}
}

// Degenerate inputs must not panic or invent content: these are reached by a
// usage string someone shortens later.
func TestWrapIndentOnDegenerateInput(t *testing.T) {
	if got := wrapIndent("", 20, "  "); got != "" {
		t.Errorf("empty input produced %q", got)
	}
	if got := wrapIndent("   ", 20, "  "); got != "" {
		t.Errorf("whitespace-only input produced %q", got)
	}
	// One word wider than the line: kept whole, since splitting a flag name is
	// worse than a long line.
	long := "--a-very-long-flag-name-that-exceeds-the-width"
	if got := wrapIndent(long, 10, "  "); got != long {
		t.Errorf("wrapIndent(%q, 10) = %q, want it kept whole", long, got)
	}
	// Width 0 must terminate rather than loop or drop everything.
	if got := wrapIndent("a b c", 0, ""); strings.Join(strings.Fields(got), " ") != "a b c" {
		t.Errorf("width 0 lost words: %q", got)
	}
}
