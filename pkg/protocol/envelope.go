package protocol

import (
	"crypto/rand"
	"errors"

	"golang.org/x/crypto/nacl/secretbox"

	"internal/sync-mesh/pkg/keyderiv"
)

const (
	envelopeVersion byte = 1
	nonceSize            = 24
	keySize              = 32
)

type Envelope struct {
	key [keySize]byte
}

func NewEnvelope(psk string) *Envelope {
	if psk == "" {
		return nil
	}
	e := &Envelope{}
	e.key = keyderiv.Key32(psk, "envelope")
	return e
}

func (e *Envelope) Seal(plaintext []byte) ([]byte, error) {
	var nonce [nonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}

	out := make([]byte, 1+nonceSize, 1+nonceSize+len(plaintext)+secretbox.Overhead)
	out[0] = envelopeVersion
	copy(out[1:], nonce[:])

	return secretbox.Seal(out, plaintext, &nonce, &e.key), nil
}

func (e *Envelope) Open(data []byte) ([]byte, error) {
	minLen := 1 + nonceSize + secretbox.Overhead
	if len(data) < minLen {
		return nil, errors.New("envelope: too short")
	}

	if data[0] != envelopeVersion {
		return nil, errors.New("envelope: unsupported version")
	}

	var nonce [nonceSize]byte
	copy(nonce[:], data[1:1+nonceSize])

	plaintext, ok := secretbox.Open(nil, data[1+nonceSize:], &nonce, &e.key)
	if !ok {
		return nil, errors.New("envelope: authentication failed")
	}

	return plaintext, nil
}
