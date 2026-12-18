package staging

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"internal/sync-mesh/pkg/keyderiv"
)

// keyDomain is the keyderiv label for staging. It is distinct from the "lots"
// domain (pkg/lots) so a leaked PSK-derived staging key cannot decrypt LoTS
// traffic and vice versa (domain separation).
const keyDomain = "staging"

// contentKeyLen is the size of the random one-time content key (AES-256).
const contentKeyLen = 32

// ErrDecrypt is returned when either the key unwrap or the payload decryption
// fails. It deliberately does not distinguish the two (an attacker probing the
// channel learns nothing about which step failed).
var ErrDecrypt = errors.New("staging: decryption failed")

// Seal encrypts payload for delivery. It generates a random one-time content
// key, encrypts the payload under it (AES-256-GCM), and wraps the content key
// under the PSK-derived key. It returns (payloadEnc, keyEnc): payloadEnc is
// uploaded once and left in place; keyEnc is the one-time key that the agent
// deletes after fetching. Deleting keyEnc makes payloadEnc undecryptable, which
// is what gives the channel one-time-use semantics.
//
// Blob layout for each AES-GCM output: nonce(12) || ciphertext(+tag).
func Seal(psk string, payload []byte) (payloadEnc, keyEnc []byte, err error) {
	var contentKey [contentKeyLen]byte
	if _, err = io.ReadFull(rand.Reader, contentKey[:]); err != nil {
		return nil, nil, fmt.Errorf("staging: content key: %w", err)
	}

	payloadEnc, err = gcmSeal(contentKey, payload)
	if err != nil {
		return nil, nil, err
	}

	pskKey := keyderiv.Key32(psk, keyDomain)
	keyEnc, err = gcmSeal(pskKey, contentKey[:])
	if err != nil {
		return nil, nil, err
	}
	return payloadEnc, keyEnc, nil
}

// Open reverses Seal: it unwraps the content key using the PSK-derived key,
// then decrypts the payload. Any failure returns ErrDecrypt.
func Open(psk string, payloadEnc, keyEnc []byte) ([]byte, error) {
	pskKey := keyderiv.Key32(psk, keyDomain)
	contentKeyBytes, err := gcmOpen(pskKey, keyEnc)
	if err != nil || len(contentKeyBytes) != contentKeyLen {
		return nil, ErrDecrypt
	}
	var contentKey [contentKeyLen]byte
	copy(contentKey[:], contentKeyBytes)

	payload, err := gcmOpen(contentKey, payloadEnc)
	if err != nil {
		return nil, ErrDecrypt
	}
	return payload, nil
}

// gcmSeal encrypts pt with key using AES-256-GCM and prepends a fresh random
// nonce. The returned blob is nonce || ciphertext.
func gcmSeal(key [32]byte, pt []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("staging: nonce: %w", err)
	}
	// Seal appends the ciphertext to nonce, so the nonce prefix is preserved.
	return gcm.Seal(nonce, nonce, pt, nil), nil
}

// gcmOpen reverses gcmSeal. It returns an error on any malformed or
// unauthenticated input.
func gcmOpen(key [32]byte, blob []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(blob) < ns {
		return nil, ErrDecrypt
	}
	nonce, ct := blob[:ns], blob[ns:]
	return gcm.Open(nil, nonce, ct, nil)
}

func newGCM(key [32]byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
