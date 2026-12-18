package opchat

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"

	"internal/sync-mesh/pkg/signing"

	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/nacl/secretbox"
)

// Operator group encryption (H2). Chat CONTENT is sealed to the operator set so
// that rascals — which relay the topic but hold no operator private key — cannot
// decrypt it, closing the "any PSK holder reads operator chat" rest-gap.
//
// Scheme (per chat message):
//  1. a fresh random 32-byte content key K seals the payload with NaCl secretbox;
//  2. K is wrapped to EACH trusted operator's X25519 public key with a NaCl
//     anonymous sealed box (box.SealAnonymous uses a fresh EPHEMERAL sender key
//     per wrap, so a message is forward-secret — a later operator-key compromise
//     does not retro-decrypt captured chat; this also partially addresses M2).
// The wrap map is keyed by recipient KID so a recipient finds its own wrap.
// Rascals are not in the recipient set (no operator key) and cannot open it.
// This inner layer is independent of and nested inside the outer PSK seal, so it
// protects chat content even in no-PSK dev mode (partially addressing L3).

// groupBlob is the wire form of a group-sealed payload (itself base64'd into
// Msg.Enc). C is the secretbox ciphertext (nonce||box); W maps recipient KID to
// the base64 anonymous-sealed content key.
type groupBlob struct {
	C string            `json:"c"`
	W map[string]string `json:"w"`
}

// groupSeal encrypts plaintext to all trusted operators and returns the base64
// blob for Msg.Enc. Errors if there are no operator recipients (keyless build).
func groupSeal(plaintext []byte) (string, error) {
	recipients := signing.GroupRecipients()
	if len(recipients) == 0 {
		return "", errors.New("no operator recipients for group encryption")
	}
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		return "", err
	}
	var nonce [nonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	ct := secretbox.Seal(nonce[:], plaintext, &nonce, &k)

	wraps := make(map[string]string, len(recipients))
	for _, r := range recipients {
		rpub := r.X25519Pub
		wrapped, err := box.SealAnonymous(nil, k[:], &rpub, rand.Reader)
		if err != nil {
			return "", err
		}
		wraps[r.KID] = base64.StdEncoding.EncodeToString(wrapped)
	}
	raw, err := json.Marshal(groupBlob{C: base64.StdEncoding.EncodeToString(ct), W: wraps})
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

// groupOpen decrypts a group-sealed blob for the operator identified by myKID
// holding X25519 keypair (myPub/myPriv). ok is false when the caller is not a
// recipient (e.g. a rascal), the blob is malformed, or authentication fails.
func groupOpen(enc, myKID string, myPub, myPriv [32]byte) ([]byte, bool) {
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return nil, false
	}
	var blob groupBlob
	if err := json.Unmarshal(raw, &blob); err != nil {
		return nil, false
	}
	wrappedB64, ok := blob.W[myKID]
	if !ok {
		return nil, false // not a recipient
	}
	wrapped, err := base64.StdEncoding.DecodeString(wrappedB64)
	if err != nil {
		return nil, false
	}
	kBytes, ok := box.OpenAnonymous(nil, wrapped, &myPub, &myPriv)
	if !ok || len(kBytes) != 32 {
		return nil, false
	}
	var k [32]byte
	copy(k[:], kBytes)

	ct, err := base64.StdEncoding.DecodeString(blob.C)
	if err != nil || len(ct) < nonceSize+secretbox.Overhead {
		return nil, false
	}
	var nonce [nonceSize]byte
	copy(nonce[:], ct[:nonceSize])
	return secretbox.Open(nil, ct[nonceSize:], &nonce, &k)
}
