package clipboard

import (
	"strings"
	"testing"
)

func TestCollapseWS(t *testing.T) {
	got := collapseWS("a\n\nb\t c   d")
	if got != "a b c d" {
		t.Errorf("collapseWS = %q", got)
	}
}

func TestPreview(t *testing.T) {
	cases := []struct {
		s    Snapshot
		max  int
		want string
	}{
		{Snapshot{Kind: KindText, Text: "hello\nworld"}, 0, "hello world"},
		{Snapshot{Kind: KindText, Text: "abcdef"}, 3, "abc…"},
		{Snapshot{Kind: KindImage, Bytes: 1234}, 0, "[image 1234 bytes]"},
		{Snapshot{Kind: KindEmpty}, 0, "[empty]"},
		{Snapshot{Kind: KindUnsupported}, 0, "[unsupported]"},
	}
	for i, c := range cases {
		if got := preview(c.s, c.max); got != c.want {
			t.Errorf("case %d: preview = %q, want %q", i, got, c.want)
		}
	}
}

func TestItoa(t *testing.T) {
	for _, c := range []struct {
		n    int
		want string
	}{{0, "0"}, {7, "7"}, {1234, "1234"}, {-42, "-42"}} {
		if got := itoa(c.n); got != c.want {
			t.Errorf("itoa(%d) = %q, want %q", c.n, got, c.want)
		}
	}
}

func TestHashTextChanges(t *testing.T) {
	if hashText("a") == hashText("b") {
		t.Error("distinct inputs must hash differently")
	}
	if hashText("same") != hashText("same") {
		t.Error("same input must hash the same")
	}
}

func TestRestGapsNonEmpty(t *testing.T) {
	if len(RestGaps()) == 0 {
		t.Error("RestGaps must not be empty (honesty contract)")
	}
	// Every gap should be a real sentence, not a placeholder.
	for _, g := range RestGaps() {
		if strings.TrimSpace(g) == "" {
			t.Error("empty rest-gap string")
		}
	}
}
