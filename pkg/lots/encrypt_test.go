package lots

import "testing"

const testPSK = "lots-shared-secret"

func TestSealer_RoundTrip(t *testing.T) {
	s := NewSealer(testPSK)
	plain := []byte(`{"d":"cmd","i":"c1","p":"whoami"}`)
	tok, err := s.Seal(plain)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	got, err := s.Open(tok)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if string(got) != string(plain) {
		t.Errorf("got %q, want %q", got, plain)
	}
}

func TestSealer_WrongPSK(t *testing.T) {
	tok, _ := NewSealer("key-a").Seal([]byte("secret"))
	if _, err := NewSealer("key-b").Open(tok); err == nil {
		t.Error("expected decryption failure with wrong PSK")
	}
}

func TestSealer_OpenGarbage(t *testing.T) {
	s := NewSealer(testPSK)
	if _, err := s.Open("!!!not-base64!!!"); err == nil {
		t.Error("expected error for non-base64 token")
	}
	if _, err := s.Open("YWJj"); err == nil { // valid base64, too short
		t.Error("expected error for too-short token")
	}
}
