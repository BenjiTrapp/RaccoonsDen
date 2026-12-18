package scanengine

import (
	"strings"
	"testing"
)

func TestHashesMatchKnownVectors(t *testing.T) {
	// sha256("") and md5("") are fixed constants; a hash function that is subtly
	// wrong would key every lookup on the wrong value.
	h := hashAll(nil)
	if h.SHA256 != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Errorf("sha256(empty) = %s, want the empty-string digest", h.SHA256)
	}
	if h.MD5 != "d41d8cd98f00b204e9800998ecf8427e" {
		t.Errorf("md5(empty) = %s, want the empty-string digest", h.MD5)
	}
	if h.SHA1 != "da39a3ee5e6b4b0d3255bfef95601890afd80709" {
		t.Errorf("sha1(empty) = %s, want the empty-string digest", h.SHA1)
	}
}

// The fuzzy hash is not libfuzzy-compatible (that is documented), but it must be
// deterministic, bounded, and sensitive to a small change — otherwise it is not
// a fuzzy hash at all.
func TestFuzzyHashIsDeterministicAndBounded(t *testing.T) {
	data := []byte(strings.Repeat("The quick brown fox. ", 200))
	a := FuzzyHash(data)
	b := FuzzyHash(data)
	if a != b {
		t.Fatalf("fuzzy hash is not deterministic: %q vs %q", a, b)
	}
	if a == "" {
		t.Fatal("fuzzy hash of non-empty input is empty")
	}
	// Format is "bs:h1:h2".
	parts := strings.Split(a, ":")
	if len(parts) != 3 {
		t.Fatalf("fuzzy hash %q is not bs:h1:h2", a)
	}
	// A one-byte change should, for a piecewise hash, usually change the second
	// half; we only assert the hash is not identical to rule out a constant.
	changed := append([]byte(nil), data...)
	changed[len(changed)/2] ^= 0xFF
	if FuzzyHash(changed) == a {
		t.Error("fuzzy hash did not change at all for a modified buffer")
	}
}

func TestFuzzyHashEmpty(t *testing.T) {
	if got := FuzzyHash(nil); got != "" {
		t.Errorf("FuzzyHash(nil) = %q, want empty", got)
	}
}
