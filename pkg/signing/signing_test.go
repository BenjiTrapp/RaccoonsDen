package signing

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
)

// ---------------------------------------------------------------------------
// Sign + Verify roundtrip
// ---------------------------------------------------------------------------

func TestSignAndVerify_WithCorrectKey(t *testing.T) {
	// The hardcoded public key in signing.go corresponds to a specific
	// private key. We can't sign with the real operator key here, so we
	// test the SignWithKey + Verify contract with a fresh keypair, then
	// test Verify separately against the hardcoded public key.

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	msg := []byte("test message")
	privB64 := base64.StdEncoding.EncodeToString(priv)

	sig, err := SignWithKey(msg, privB64)
	if err != nil {
		t.Fatalf("SignWithKey: %v", err)
	}

	// Manually verify with the generated public key (not the hardcoded one)
	sigBytes, _ := base64.StdEncoding.DecodeString(sig)
	if !ed25519.Verify(pub, msg, sigBytes) {
		t.Error("signature should verify with the correct public key")
	}
}

// ---------------------------------------------------------------------------
// SignWithKey — error cases
// ---------------------------------------------------------------------------

func TestSignWithKey_InvalidEncoding(t *testing.T) {
	_, err := SignWithKey([]byte("msg"), "not-base64!!!")
	if err == nil {
		t.Error("expected error for invalid base64")
	}
}

func TestSignWithKey_WrongKeySize(t *testing.T) {
	// Valid base64 but wrong size
	tooShort := base64.StdEncoding.EncodeToString([]byte("shortkey"))
	_, err := SignWithKey([]byte("msg"), tooShort)
	if err == nil {
		t.Error("expected error for wrong key size")
	}
}

// ---------------------------------------------------------------------------
// Verify — edge cases
// ---------------------------------------------------------------------------

func TestVerify_EmptySignature(t *testing.T) {
	if Verify([]byte("msg"), "") {
		t.Error("empty signature should not verify")
	}
}

func TestVerify_InvalidBase64(t *testing.T) {
	if Verify([]byte("msg"), "not!valid!base64!") {
		t.Error("invalid base64 should not verify")
	}
}

func TestVerify_WrongMessage(t *testing.T) {
	// Sign with a fresh key, then verify with the hardcoded public key.
	// This should fail because the keys don't match.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	privB64 := base64.StdEncoding.EncodeToString(priv)

	sig, err := SignWithKey([]byte("msg"), privB64)
	if err != nil {
		t.Fatalf("SignWithKey: %v", err)
	}

	// Verify against hardcoded public key — should fail
	if Verify([]byte("msg"), sig) {
		t.Error("signature from wrong key should not verify against hardcoded key")
	}
}

// ---------------------------------------------------------------------------
// VerifyRaw — detached raw-signature verification (Module S.6 BOF envelope)
// ---------------------------------------------------------------------------

func TestVerifyRaw_WrongKeyRejected(t *testing.T) {
	// A signature from a fresh key must not verify against the baked operator
	// key. (The positive path needs the real operator private key, which — as
	// noted above — is not available in-tree; it is exercised structurally via
	// pkg/bof's SealSigned/OpenSigned roundtrip.)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	msg := []byte("beacon object file bytes")
	sig := ed25519.Sign(priv, msg)
	if VerifyRaw(msg, sig) {
		t.Error("signature from wrong key should not verify against the baked key")
	}
}

func TestVerifyRaw_WrongSizeRejected(t *testing.T) {
	if VerifyRaw([]byte("msg"), []byte("too-short")) {
		t.Error("a signature of the wrong length must not verify")
	}
	if VerifyRaw([]byte("msg"), nil) {
		t.Error("a nil signature must not verify")
	}
}

// ---------------------------------------------------------------------------
// GetPublicKeyBase64
// ---------------------------------------------------------------------------

// TestDefaultKeyless verifies the security posture: with no key injected via
// -ldflags, the binary is fail-closed — no trusted key, and verification of any
// signature returns false. (The prior burned default key must NOT come back.)
func TestDefaultKeyless(t *testing.T) {
	if GetPublicKeyBase64() != "" {
		t.Errorf("baked publicKeyB64 should be empty by default, got %q", GetPublicKeyBase64())
	}
}

// TestAddOperatorKey exercises dynamic trust-anchor registration (used by
// tooling/tests) and confirms Configured() flips once a key is present.
func TestAddOperatorKey(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if err := AddOperatorKey(base64.StdEncoding.EncodeToString(pub)); err != nil {
		t.Fatalf("AddOperatorKey: %v", err)
	}
	if !Configured() {
		t.Fatal("Configured() should be true after AddOperatorKey")
	}
	msg := []byte("cmd")
	sig := ed25519.Sign(priv, msg)
	if !VerifyRaw(msg, sig) {
		t.Error("a signature from a newly-added operator key should verify")
	}

	// Rejects malformed input.
	if err := AddOperatorKey("not-base64!!!"); err == nil {
		t.Error("AddOperatorKey should reject invalid base64")
	}
	if err := AddOperatorKey(base64.StdEncoding.EncodeToString([]byte("short"))); err == nil {
		t.Error("AddOperatorKey should reject wrong key size")
	}
}

// TestPrivateKeyMatchesConfigured guards the sign-time footgun fix: a private
// key whose derived public key is trusted must match; an unrelated key must
// not; malformed keys must error.
func TestPrivateKeyMatchesConfigured(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if err := AddOperatorKey(base64.StdEncoding.EncodeToString(pub)); err != nil {
		t.Fatalf("AddOperatorKey: %v", err)
	}

	// The matching private key is accepted.
	ok, err := PrivateKeyMatchesConfigured(base64.StdEncoding.EncodeToString(priv))
	if err != nil || !ok {
		t.Errorf("matching private key should validate; ok=%v err=%v", ok, err)
	}

	// An unrelated (never-registered) private key is rejected, not errored.
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	ok, err = PrivateKeyMatchesConfigured(base64.StdEncoding.EncodeToString(otherPriv))
	if err != nil {
		t.Errorf("unrelated key should not error, got %v", err)
	}
	if ok {
		t.Error("unrelated private key must NOT match a trusted public key")
	}

	// Malformed keys error.
	if _, err := PrivateKeyMatchesConfigured("not-base64!!!"); err == nil {
		t.Error("invalid base64 should error")
	}
	if _, err := PrivateKeyMatchesConfigured(base64.StdEncoding.EncodeToString([]byte("short"))); err == nil {
		t.Error("wrong-size key should error")
	}
}
