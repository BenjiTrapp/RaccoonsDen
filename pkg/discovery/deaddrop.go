// Dead-drop bootstrap: resilient mesh re-discovery via out-of-band channels.
//
// A dead-drop is a publicly reachable location (paste site, gist, DNS TXT
// record, ...) that holds one or more secretbox-sealed blobs. Each blob
// decrypts to a set of bootstrap multiaddrs. Because the payload is encrypted
// with a key derived from the mesh PSK, publishing a drop in the open never
// reveals operator infrastructure to anyone without the PSK, and only PSK
// holders can forge a valid drop (secretbox provides authenticity).
//
// This eliminates blueprint IOC-R5: agents no longer depend solely on
// compile-time --bootstrap addresses; if the operator infra moves, a fresh
// drop is published and agents re-resolve it.
package discovery

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/nacl/secretbox"

	"internal/sync-mesh/pkg/keyderiv"
)

const (
	dropNonceSize = 24
	dropKeySize   = 32
)

// DeadDrop is a source of encrypted bootstrap payloads.
type DeadDrop interface {
	Name() string
	Fetch(ctx context.Context) ([][]byte, error) // returns candidate ciphertext blobs
}

// dropEnvelope seals/opens dead-drop payloads with a PSK-derived key.
type dropEnvelope struct {
	key [dropKeySize]byte
}

func newDropEnvelope(psk string) *dropEnvelope {
	return &dropEnvelope{key: keyderiv.Key32(psk, "deaddrop")}
}

func (e *dropEnvelope) seal(plaintext []byte) ([]byte, error) {
	var nonce [dropNonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	out := make([]byte, dropNonceSize, dropNonceSize+len(plaintext)+secretbox.Overhead)
	copy(out, nonce[:])
	return secretbox.Seal(out, plaintext, &nonce, &e.key), nil
}

func (e *dropEnvelope) open(data []byte) ([]byte, error) {
	if len(data) < dropNonceSize+secretbox.Overhead {
		return nil, fmt.Errorf("drop payload too short")
	}
	var nonce [dropNonceSize]byte
	copy(nonce[:], data[:dropNonceSize])
	plain, ok := secretbox.Open(nil, data[dropNonceSize:], &nonce, &e.key)
	if !ok {
		return nil, fmt.Errorf("drop decryption failed (wrong PSK?)")
	}
	return plain, nil
}

// dropPayload is the plaintext structure stored inside each sealed blob.
type dropPayload struct {
	Peers []string `json:"peers"`
	TS    int64    `json:"ts"`  // unix seconds when published
	TTL   int64    `json:"ttl"` // seconds; 0 = no expiry
}

// decode opens a sealed blob and returns its peer addresses, rejecting stale
// drops (now beyond TS+TTL) so an old published drop can't resurrect dead infra.
func (e *dropEnvelope) decode(blob []byte, now int64) ([]string, error) {
	plain, err := e.open(blob)
	if err != nil {
		return nil, err
	}
	var p dropPayload
	if err := json.Unmarshal(plain, &p); err != nil {
		return nil, fmt.Errorf("drop payload malformed: %w", err)
	}
	if p.TTL > 0 && now > p.TS+p.TTL {
		return nil, fmt.Errorf("drop expired (%ds past ttl)", now-(p.TS+p.TTL))
	}
	return p.Peers, nil
}

// EncodeDrop seals a set of bootstrap multiaddrs into a base64 blob suitable
// for publishing to a paste site, gist, or DNS TXT record. ttl<=0 means the
// drop never expires. Operator-side helper (used by the controller's
// `deaddrop-encode` command).
func EncodeDrop(psk string, addrs []string, ttl time.Duration) (string, error) {
	if psk == "" {
		return "", fmt.Errorf("deaddrop: PSK required")
	}
	if len(addrs) == 0 {
		return "", fmt.Errorf("deaddrop: no addresses")
	}
	p := dropPayload{Peers: addrs, TS: time.Now().Unix(), TTL: int64(ttl.Seconds())}
	plain, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	sealed, err := newDropEnvelope(psk).seal(plain)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sealed), nil
}

// decodeBase64Blobs splits a text body into whitespace-separated tokens and
// base64-decodes each. Invalid tokens are skipped. Used by the HTTP and static
// providers so a drop file can contain one blob per line.
func decodeBase64Blobs(text string) [][]byte {
	var blobs [][]byte
	for _, tok := range strings.Fields(text) {
		if raw, err := base64.StdEncoding.DecodeString(tok); err == nil && len(raw) > 0 {
			blobs = append(blobs, raw)
		}
	}
	return blobs
}
