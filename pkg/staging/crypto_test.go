package staging

import (
	"bytes"
	"errors"
	"testing"

	"internal/sync-mesh/pkg/keyderiv"
)

// TestSealNonceIsRandom asserts Seal is non-deterministic: sealing the same
// payload twice must yield different ciphertexts (fresh random nonce + fresh
// one-time content key each time). Deterministic output would let a network
// observer fingerprint a re-staged payload byte-for-byte.
func TestSealNonceIsRandom(t *testing.T) {
	psk := "psk"
	payload := []byte("the same payload, staged twice")

	pe1, ke1, err := Seal(psk, payload)
	if err != nil {
		t.Fatalf("Seal #1: %v", err)
	}
	pe2, ke2, err := Seal(psk, payload)
	if err != nil {
		t.Fatalf("Seal #2: %v", err)
	}
	if bytes.Equal(pe1, pe2) {
		t.Fatal("two seals of the same payload produced identical payloadEnc (nonce/key reuse)")
	}
	if bytes.Equal(ke1, ke2) {
		t.Fatal("two seals produced identical keyEnc (nonce/content-key reuse)")
	}
	// Nonce prefixes (first 12 bytes) must differ too.
	if bytes.Equal(pe1[:12], pe2[:12]) {
		t.Fatal("payloadEnc nonce prefix repeated across seals")
	}
}

// TestSealBlobLayout pins the on-the-wire framing (nonce || ciphertext || tag).
// The Mode-3 PIC stub's freestanding aes256_gcm_open (stub-src/shellcode/, a
// documented rest-gap) must mirror this exact framing; if the Go side ever
// changes it, this test breaks so the cross-language contract cannot drift
// silently.
func TestSealBlobLayout(t *testing.T) {
	gcm, err := newGCM([32]byte{})
	if err != nil {
		t.Fatalf("newGCM: %v", err)
	}
	ns, tag := gcm.NonceSize(), gcm.Overhead()
	if ns != 12 || tag != 16 {
		t.Fatalf("unexpected GCM params nonce=%d tag=%d (stub contract assumes 12/16)", ns, tag)
	}

	payload := bytes.Repeat([]byte("X"), 1000)
	pe, ke, err := Seal("psk", payload)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if want := ns + len(payload) + tag; len(pe) != want {
		t.Fatalf("payloadEnc len = %d, want nonce+pt+tag = %d", len(pe), want)
	}
	// keyEnc wraps the 32-byte content key.
	if want := ns + contentKeyLen + tag; len(ke) != want {
		t.Fatalf("keyEnc len = %d, want nonce+32+tag = %d", len(ke), want)
	}
}

// TestOpenTamperedPayload asserts a single flipped byte in the payload
// ciphertext is caught by the GCM tag (returns ErrDecrypt, not corrupt bytes).
func TestOpenTamperedPayload(t *testing.T) {
	psk := "psk"
	pe, ke, err := Seal(psk, []byte("authentic payload"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	pe[len(pe)-1] ^= 0xFF // flip a tag byte
	if _, err := Open(psk, pe, ke); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("want ErrDecrypt for tampered payload, got %v", err)
	}
}

// TestOpenTamperedKey asserts tampering with the wrapped one-time key is caught.
func TestOpenTamperedKey(t *testing.T) {
	psk := "psk"
	pe, ke, err := Seal(psk, []byte("authentic payload"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	ke[len(ke)-1] ^= 0xFF
	if _, err := Open(psk, pe, ke); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("want ErrDecrypt for tampered key, got %v", err)
	}
}

// TestOpenTruncatedBlobs exercises the short-blob guard in gcmOpen (blob shorter
// than the nonce) for both the key and the payload.
func TestOpenTruncatedBlobs(t *testing.T) {
	psk := "psk"
	pe, ke, err := Seal(psk, []byte("payload"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if _, err := Open(psk, pe, ke[:5]); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("truncated key: want ErrDecrypt, got %v", err)
	}
	if _, err := Open(psk, pe[:5], ke); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("truncated payload: want ErrDecrypt, got %v", err)
	}
}

// TestSealEmptyPayload round-trips a zero-length payload (edge case: valid GCM
// with an empty plaintext).
func TestSealEmptyPayload(t *testing.T) {
	psk := "psk"
	pe, ke, err := Seal(psk, nil)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	got, err := Open(psk, pe, ke)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("want empty payload, got %d bytes", len(got))
	}
}

// TestStagingKeyDomainSeparation asserts the staging content-key wrap uses the
// "staging" keyderiv domain, so a PSK-derived key from another domain cannot
// unwrap it (domain separation — a leaked LoTS key must not decrypt staging).
func TestStagingKeyDomainSeparation(t *testing.T) {
	psk := "shared-psk"
	stagingKey := keyderiv.Key32(psk, keyDomain)
	lotsKey := keyderiv.Key32(psk, "lots")
	if stagingKey == lotsKey { // [32]byte is comparable
		t.Fatal("staging and lots domains derive the same key — no domain separation")
	}
	// A blob wrapped under the staging key must not open under a wrong-domain key
	// used as a PSK surrogate. We approximate by sealing normally and confirming
	// the wrong PSK (which changes the derived key entirely) fails.
	pe, ke, err := Seal(psk, []byte("x"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if _, err := Open("other-psk", pe, ke); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("want ErrDecrypt across PSKs, got %v", err)
	}
}
