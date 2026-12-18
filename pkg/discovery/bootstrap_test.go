package discovery

import (
	"testing"
)

func TestTruncate_Short(t *testing.T) {
	s := "hello"
	if got := truncate(s, 10); got != "hello" {
		t.Errorf("truncate(%q, 10) = %q, want %q", s, got, "hello")
	}
}

func TestTruncate_Exact(t *testing.T) {
	s := "1234567890"
	if got := truncate(s, 10); got != "1234567890" {
		t.Errorf("truncate(%q, 10) = %q, want %q", s, got, "1234567890")
	}
}

func TestTruncate_Long(t *testing.T) {
	s := "/ip4/192.168.1.100/tcp/4001/p2p/12D3KooWAbCdEfGhIjKlMnOpQrStUvWxYz"
	got := truncate(s, 20)
	if len(got) > len(s) {
		t.Errorf("truncated string should not be longer than original")
	}
	if got == s {
		t.Errorf("truncate should shorten a string longer than n")
	}
	if !containsSubstring(got, "...") {
		t.Errorf("truncated string should contain '...', got %q", got)
	}
	prefix := s[:10]
	suffix := s[len(s)-10:]
	if !containsSubstring(got, prefix) {
		t.Errorf("truncated string should start with first n/2 chars, got %q", got)
	}
	if !containsSubstring(got, suffix) {
		t.Errorf("truncated string should end with last n/2 chars, got %q", got)
	}
}

func TestRandInt_InRange(t *testing.T) {
	for i := 0; i < 500; i++ {
		v := randInt(10, 20)
		if v < 10 || v > 20 {
			t.Fatalf("randInt(10,20) = %d, out of range", v)
		}
	}
}

func TestRandInt_SingleValue(t *testing.T) {
	for i := 0; i < 50; i++ {
		v := randInt(42, 42)
		if v != 42 {
			t.Fatalf("randInt(42,42) = %d, want 42", v)
		}
	}
}

func TestRandInt_Distribution(t *testing.T) {
	seen := make(map[int]bool)
	for i := 0; i < 500; i++ {
		seen[randInt(0, 9)] = true
	}
	if len(seen) < 5 {
		t.Fatalf("randInt(0,9) only produced %d distinct values in 500 calls", len(seen))
	}
}

func containsSubstring(s, sub string) bool {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
