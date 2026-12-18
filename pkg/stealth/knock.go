package stealth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"internal/sync-mesh/pkg/keyderiv"
)

// Knock implements a PSK-derived authentication protocol for active-probing
// resistance. After TLS handshake, the client sends a small auth frame that
// proves knowledge of the PSK without revealing it. If the server doesn't
// see a valid knock within the timeout, the connection is handed to the
// cover website instead of libp2p.
//
// Wire format (56 bytes total):
//   [8 bytes]  timestamp (unix seconds, big-endian)
//   [16 bytes] client nonce (random, unique per knock)
//   [32 bytes] HMAC-SHA256(key=knockKey, message=timestamp||nonce)
//
// The knockKey is derived from the PSK via the shared key schedule:
// keyderiv.Key32(psk, "knock") (argon2id→HKDF, see KnockKey).
// Timestamps are valid within ±KnockWindow (default 30s) to handle clock skew.
//
// The nonce defeats replay: two legitimate knocks in the same second are no
// longer byte-identical, and the verifier rejects any nonce it has already
// accepted within the window (see KnockReplayCache). Without it a passive
// observer could capture one valid frame and replay it verbatim for ~30s.

const (
	knockTSLen    = 8
	knockNonceLen = 16
	knockMACLen   = 32
	KnockSize     = knockTSLen + knockNonceLen + knockMACLen // 56
	KnockWindow   = 30 * time.Second
	KnockTimeout  = 3 * time.Second // max time to wait for knock after TLS
)

// KnockReplayCache remembers recently-accepted knock nonces so a captured frame
// cannot be replayed within the validity window. Entries older than 2×window
// are pruned lazily — past that the timestamp check rejects the frame anyway.
// The zero value is not usable; construct via NewKnockReplayCache. A nil
// *KnockReplayCache disables replay protection (witness always returns false).
//
// KNOWN GAP, pinned by testdata/knock-vectors.json (knock_divergences): the cache
// lets go two windows after RECEIPT, but a frame dated ahead of this clock stays
// fresh until its TIMESTAMP plus a window, so a captured future-dated frame can be
// replayed for up to a second after the cache has forgotten its nonce. The Rust
// verifier holds a nonce until the frame can no longer be fresh; this one does not.
type KnockReplayCache struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

// NewKnockReplayCache creates an empty replay cache.
func NewKnockReplayCache() *KnockReplayCache {
	return &KnockReplayCache{seen: make(map[string]time.Time)}
}

// witness records nonce and reports whether it was already seen within the
// window (i.e. this frame is a replay). Safe on a nil receiver.
func (c *KnockReplayCache) witness(nonce []byte, now time.Time) bool {
	if c == nil {
		return false
	}
	key := string(nonce)
	c.mu.Lock()
	defer c.mu.Unlock()
	cutoff := now.Add(-2 * KnockWindow)
	for k, t := range c.seen {
		if t.Before(cutoff) {
			delete(c.seen, k)
		}
	}
	if _, ok := c.seen[key]; ok {
		return true
	}
	c.seen[key] = now
	return false
}

// KnockKey derives the knock authentication key from a PSK.
func KnockKey(psk string) []byte {
	k := keyderiv.Key32(psk, "knock")
	return k[:]
}

// buildKnockFrame lays out one frame. It takes the timestamp and nonce rather
// than reading a clock and a random source so that the bytes for a given input
// can be pinned by testdata/knock-vectors.json.
func buildKnockFrame(key []byte, ts uint64, nonce [knockNonceLen]byte) [KnockSize]byte {
	var frame [KnockSize]byte
	binary.BigEndian.PutUint64(frame[:knockTSLen], ts)
	copy(frame[knockTSLen:knockTSLen+knockNonceLen], nonce[:])

	mac := hmac.New(sha256.New, key)
	mac.Write(frame[:knockTSLen+knockNonceLen]) // timestamp || nonce
	copy(frame[knockTSLen+knockNonceLen:], mac.Sum(nil))
	return frame
}

// SendKnock writes the authentication frame to a connection.
// Called by the client immediately after TLS handshake completes.
func SendKnock(conn net.Conn, key []byte) error {
	var nonce [knockNonceLen]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return fmt.Errorf("knock nonce: %w", err)
	}
	frame := buildKnockFrame(key, uint64(time.Now().Unix()), nonce)

	conn.SetWriteDeadline(time.Now().Add(KnockTimeout))
	_, err := conn.Write(frame[:])
	conn.SetWriteDeadline(time.Time{}) // clear deadline
	return err
}

// VerifyKnock reads and validates the authentication frame from a connection.
// Returns the bytes read and nil error if valid, or the bytes read and an error.
// The caller MUST use the returned bytes to reconstruct the stream if
// authentication fails (e.g. prepend them for the cover site).
// The replay cache may be nil to disable replay protection (e.g. in unit tests
// that never reuse a frame).
func VerifyKnock(conn net.Conn, key []byte, replay *KnockReplayCache) ([]byte, error) {
	var frame [KnockSize]byte

	conn.SetReadDeadline(time.Now().Add(KnockTimeout))
	n, err := io.ReadFull(conn, frame[:])
	conn.SetReadDeadline(time.Time{}) // clear deadline

	// Keep whatever we managed to read
	read := make([]byte, n)
	copy(read, frame[:n])

	if err != nil {
		return read, fmt.Errorf("knock read: %w", err)
	}

	if err := checkKnock(&frame, key, replay, time.Now()); err != nil {
		return read, err
	}
	return nil, nil
}

// checkKnock decides one complete frame at a given instant. It is VerifyKnock
// without the I/O and the clock, which is what lets the vectors fix the instant.
func checkKnock(frame *[KnockSize]byte, key []byte, replay *KnockReplayCache, now time.Time) error {
	ts := binary.BigEndian.Uint64(frame[:knockTSLen])

	// Verify time window. The timestamp is unsigned on the wire, and the distance
	// is taken in unsigned arithmetic: as a signed difference, a timestamp of
	// 2^63 + now made now-ts wrap to the most negative int64, whose absolute value
	// is itself and not greater than the window, so a frame dated half the
	// number line away read as fresh.
	nowSec := now.Unix()
	windowSec := uint64(KnockWindow / time.Second)

	// A CLOCK BEFORE 1970 IS ITS OWN REFUSAL, with its own sentence. This used
	// to fall into the delta path as `diff = ^uint64(0)`, and the message then
	// reported `delta=4611686018427387904s` — an INVENTED skew of about 146
	// billion years, where the real distance is usually a few seconds (a frame
	// dated 0 is ten seconds from a clock reading -10). The decision was right
	// and the reason was fiction, which is worse than no reason: an operator
	// debugging a refused knock reads that number and learns nothing, where
	// "this host's clock reads before 1970" tells them what to fix.
	//
	// The word "expired" stays because it is how the local diagnostic classifies
	// a freshness refusal, and core-rs answers KnockCause::Expired here too.
	if nowSec < 0 {
		return fmt.Errorf(
			"knock expired: this host's clock reads %ds, before 1970, so no frame can be "+
				"judged fresh against it; window=%ds", nowSec, windowSec)
	}

	var diff uint64
	if uint64(nowSec) >= ts {
		diff = uint64(nowSec) - ts
	} else {
		diff = ts - uint64(nowSec)
	}
	if diff > windowSec {
		return fmt.Errorf("knock expired: delta=%ds, window=%ds", int64(min(diff, 1<<62)), windowSec)
	}

	// Verify HMAC over timestamp || nonce
	mac := hmac.New(sha256.New, key)
	mac.Write(frame[:knockTSLen+knockNonceLen])
	expected := mac.Sum(nil)

	if !hmac.Equal(frame[knockTSLen+knockNonceLen:], expected) {
		return fmt.Errorf("knock HMAC mismatch")
	}

	// Anti-replay: reject a nonce already accepted within the window.
	if replay.witness(frame[knockTSLen:knockTSLen+knockNonceLen], now) {
		return fmt.Errorf("knock replay detected")
	}

	return nil
}

// RandomDelay adds a small random delay (50-200ms) before responding to
// failed knocks. This prevents timing-based oracle attacks that could
// distinguish "no knock" from "bad knock".
func RandomDelay() {
	var buf [1]byte
	rand.Read(buf[:])
	delay := 50*time.Millisecond + time.Duration(buf[0])*150*time.Millisecond/255
	time.Sleep(delay)
}

// PrefixConn wraps a net.Conn and prepends already-read bytes back into
// the read stream. This allows the cover site to receive the complete
// HTTP request even though the gatekeeper already consumed the first
// N bytes for knock verification.
type PrefixConn struct {
	net.Conn
	prefix []byte
	off    int
}

// NewPrefixConn creates a connection that first yields prefix bytes,
// then reads from the underlying connection.
func NewPrefixConn(conn net.Conn, prefix []byte) net.Conn {
	if len(prefix) == 0 {
		return conn
	}
	return &PrefixConn{Conn: conn, prefix: prefix}
}

func (c *PrefixConn) Read(b []byte) (int, error) {
	if c.off < len(c.prefix) {
		n := copy(b, c.prefix[c.off:])
		c.off += n
		return n, nil
	}
	return c.Conn.Read(b)
}
