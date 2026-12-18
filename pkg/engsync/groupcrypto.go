package engsync

// Group-sealing for the engagement-sync plane. Mirrors pkg/opchat/groupcrypto:
// the payload is sealed to the baked operator key SET so that only signed-in
// operators can read it — the rascals that may (in a forced relay hop) carry the
// bytes stay blind. A random 32-byte content key encrypts the body via secretbox;
// that key is then wrapped once per operator with an anonymous X25519 sealed-box
// keyed by the operator's KID. Distinct from opchat's copy so the two planes never
// share a content key, and self-contained (only the exported pkg/signing surface).

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"

	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/nacl/secretbox"

	"internal/sync-mesh/pkg/signing"
)

// groupBlob is the on-wire shape: C is the secretbox ciphertext (nonce-prefixed),
// W maps each recipient KID to its anonymous-box-wrapped copy of the content key.
type groupBlob struct {
	C string            `json:"c"`
	W map[string]string `json:"w"`
}

// groupSeal encrypts plaintext to the current operator key set. Returns a
// base64 string. Errors if no operators are trusted (nothing to seal to).
func groupSeal(plaintext []byte) (string, error) {
	recips := signing.GroupRecipients()
	if len(recips) == 0 {
		return "", errors.New("engsync: no group recipients (no operator keys baked)")
	}

	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		return "", err
	}
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	ct := secretbox.Seal(nonce[:], plaintext, &nonce, &k)

	w := make(map[string]string, len(recips))
	for _, r := range recips {
		rpub := r.X25519Pub
		wrapped, err := box.SealAnonymous(nil, k[:], &rpub, rand.Reader)
		if err != nil {
			return "", err
		}
		w[r.KID] = base64.StdEncoding.EncodeToString(wrapped)
	}

	raw, err := json.Marshal(groupBlob{C: base64.StdEncoding.EncodeToString(ct), W: w})
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

// groupOpen reverses groupSeal for the operator identified by myKID with its
// X25519 keypair. Returns (plaintext, true) on success, (nil, false) otherwise —
// including when this operator is not a recipient.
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
		return nil, false
	}
	wrapped, err := base64.StdEncoding.DecodeString(wrappedB64)
	if err != nil {
		return nil, false
	}
	kSlice, ok := box.OpenAnonymous(nil, wrapped, &myPub, &myPriv)
	if !ok || len(kSlice) != 32 {
		return nil, false
	}
	var k [32]byte
	copy(k[:], kSlice)

	ct, err := base64.StdEncoding.DecodeString(blob.C)
	if err != nil || len(ct) < 24 {
		return nil, false
	}
	var nonce [24]byte
	copy(nonce[:], ct[:24])
	pt, ok := secretbox.Open(nil, ct[24:], &nonce, &k)
	if !ok {
		return nil, false
	}
	return pt, true
}
