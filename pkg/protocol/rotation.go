package protocol

import (
	"encoding/json"
	"errors"
	"sync"
	"time"
)

// PSK rotation over the mesh — Blueprint Sprint 10.2.
//
// SCOPE / HONESTY CONTRACT: this file implements the parts of a live PSK rotation
// that are correct and verifiable IN ISOLATION — the cryptographic notice that
// hands the new PSK only to current members, and the application-layer envelope
// that accepts both the outgoing and incoming key during a grace period so no
// in-flight message is dropped mid-rotation.
//
// It deliberately does NOT wire a "rotate the whole live mesh" button, because a
// full rotation is transport-invasive and cannot be verified here:
//   - the libp2p pnet swarm key is fixed at host creation (pkg/node) and is not
//     hot-swappable without rebuilding the host,
//   - the GossipSub topic and stream protocol IDs are PSK-derived and would need a
//     coordinated re-Join across all peers without orphaning any node,
//   - discovery/DHT/mDNS/LoTS each cache PSK-derived material at init.
// Those constitute a documented INTEGRATION REST-GAP (see docs/THREAT-MODEL.md).
// This primitive is the foundation such a feature would build on, unit-tested on
// its own so the crypto is trustworthy even though the orchestration is unbuilt.

// rotationClockSkew tolerates modest clock drift between operator and peers when
// judging whether a rotation notice's grace window has already elapsed.
const rotationClockSkew = 30 * time.Second

// ErrRotationExpired is returned when a rotation notice's grace window has already
// closed relative to the receiver's clock — a stale/replayed notice must not flip
// a node back onto a retired key.
var ErrRotationExpired = errors.New("rotation: notice grace window has elapsed")

// RotationNotice announces a new mesh PSK to current members. It is sealed under
// the CURRENT (old) envelope key, so only holders of the current PSK can recover
// the new one — the NaCl-secretbox realisation of the blueprint's
// "Box(new_PSK, old_envelope_key)". The carrying command message is additionally
// Ed25519-signed by the operator (see message signing), so a mere member who holds
// the PSK but not the operator key still cannot forge a rotation.
type RotationNotice struct {
	NewPSK       string `json:"npsk"`
	IssuedAtUnix int64  `json:"iat"`
	GraceSeconds int    `json:"grace"`
}

// SealRotationNotice seals a notice announcing newPSK using the envelope key of
// oldPSK. grace is how long both keys remain valid on receivers. issuedAt is passed
// in rather than read from the clock so the timestamp is caller-controlled and the
// function stays deterministic under test.
func SealRotationNotice(oldPSK, newPSK string, issuedAt time.Time, grace time.Duration) ([]byte, error) {
	if oldPSK == "" || newPSK == "" {
		return nil, errors.New("rotation: empty PSK")
	}
	if newPSK == oldPSK {
		return nil, errors.New("rotation: new PSK equals old PSK")
	}
	if grace <= 0 {
		return nil, errors.New("rotation: grace must be positive")
	}
	env := NewEnvelope(oldPSK)
	n := RotationNotice{
		NewPSK:       newPSK,
		IssuedAtUnix: issuedAt.Unix(),
		GraceSeconds: int(grace / time.Second),
	}
	raw, err := json.Marshal(n)
	if err != nil {
		return nil, err
	}
	return env.Seal(raw)
}

// OpenRotationNotice recovers a notice from blob using the CURRENT (old) PSK. A
// wrong PSK or any tampering fails the secretbox authentication. It rejects a
// notice whose grace window has already elapsed (issuedAt + grace + skew < now).
func OpenRotationNotice(oldPSK string, blob []byte, now time.Time) (*RotationNotice, error) {
	env := NewEnvelope(oldPSK)
	if env == nil {
		return nil, errors.New("rotation: empty PSK")
	}
	raw, err := env.Open(blob)
	if err != nil {
		return nil, err
	}
	var n RotationNotice
	if err := json.Unmarshal(raw, &n); err != nil {
		return nil, err
	}
	if n.NewPSK == "" {
		return nil, errors.New("rotation: notice missing new PSK")
	}
	if n.GraceSeconds <= 0 {
		return nil, errors.New("rotation: notice missing grace period")
	}
	deadline := time.Unix(n.IssuedAtUnix, 0).
		Add(time.Duration(n.GraceSeconds)*time.Second + rotationClockSkew)
	if now.After(deadline) {
		return nil, ErrRotationExpired
	}
	return &n, nil
}

// RotatingEnvelope wraps the mesh envelope so that, during a rotation's grace
// period, a receiver Opens under EITHER the incoming (current) or the outgoing
// (previous) key, while Seal always uses the current key. After the grace deadline
// the previous key is dropped. This is the application-layer half of a PSK
// rotation that is verifiable in isolation; the transport-layer reswitch is the
// rest-gap documented at the top of this file.
type RotatingEnvelope struct {
	mu         sync.RWMutex
	current    *Envelope
	previous   *Envelope
	graceUntil time.Time
}

// NewRotatingEnvelope starts with psk as the sole (current) key and no grace key.
func NewRotatingEnvelope(psk string) *RotatingEnvelope {
	return &RotatingEnvelope{current: NewEnvelope(psk)}
}

// Seal always uses the current key.
func (r *RotatingEnvelope) Seal(plaintext []byte) ([]byte, error) {
	r.mu.RLock()
	cur := r.current
	r.mu.RUnlock()
	if cur == nil {
		return nil, errors.New("rotation: no current key")
	}
	return cur.Seal(plaintext)
}

// Open tries the current key first, then — only while now is within the grace
// window — the previous key. Returns an error if neither authenticates.
func (r *RotatingEnvelope) Open(data []byte, now time.Time) ([]byte, error) {
	r.mu.RLock()
	cur, prev, until := r.current, r.previous, r.graceUntil
	r.mu.RUnlock()

	if cur != nil {
		if pt, err := cur.Open(data); err == nil {
			return pt, nil
		}
	}
	if prev != nil && !now.After(until) {
		if pt, err := prev.Open(data); err == nil {
			return pt, nil
		}
	}
	return nil, errors.New("rotation: authentication failed under current or grace key")
}

// Rotate switches to newPSK, keeping the outgoing key valid for Open until
// issuedAt+grace. now/issuedAt are passed in for testability.
func (r *RotatingEnvelope) Rotate(newPSK string, issuedAt time.Time, grace time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.previous = r.current
	r.current = NewEnvelope(newPSK)
	r.graceUntil = issuedAt.Add(grace)
}

// ExpireGrace drops the previous key once the grace window has closed. Safe to
// call repeatedly (e.g. from a ticker).
func (r *RotatingEnvelope) ExpireGrace(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.previous != nil && now.After(r.graceUntil) {
		r.previous = nil
	}
}

// InGrace reports whether a previous key is still being accepted at now.
func (r *RotatingEnvelope) InGrace(now time.Time) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.previous != nil && !now.After(r.graceUntil)
}
