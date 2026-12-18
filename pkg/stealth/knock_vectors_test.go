package stealth

import (
	"bytes"
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// The conformance vectors for the two things a network profile can demand of a
// peer on the wire: the 56-byte gate frame (--gatekeeper) and the AES-CTR stream
// (--obfs).
//
// A Rust core does both, and it is written by someone who has this file and not
// this conversation. The Go side emits the vectors and both implementations are
// checked against the FILE, never against each other (pkg/corecfg/testdata,
// pkg/command/testdata, pkg/protocol/testdata and core-rs/testdata/keyderiv-vectors.json
// are the precedents).
//
// HOW THE EXPECTATIONS ARE MADE. Frames are built here by code that does not call
// the implementation (independentKnockFrame, referenceCTR), and every verdict is
// declared by hand beside its frame, so the replay test checks the real code
// against intent and a bug in the emitter is not pinned as the contract. Only the
// obfs wire bytes come from the implementation, and they are checked against the
// independent AES-CTR before they are written.
//
// Regenerate with: go test ./pkg/stealth/ -run TestKnockVectorsFileIsCurrent -update
// then refresh the crate's copy with:
//
//	cp pkg/stealth/testdata/knock-vectors.json core-rs/testdata/knock-vectors.json

var updateKnockVectors = flag.Bool("update", false, "rewrite testdata/knock-vectors.json from this implementation")

const knockVectorsPath = "testdata/knock-vectors.json"

const regenerateKnock = "go test ./pkg/stealth/ -run TestKnockVectorsFileIsCurrent -update && " +
	"cp pkg/stealth/testdata/knock-vectors.json core-rs/testdata/knock-vectors.json"

const knockVectorsNote = "Conformance vectors for the connection gate frame (--gatekeeper, pkg/stealth/knock.go) and " +
	"the wire-obfuscation stream (--obfs, pkg/stealth/obfs.go). Emitted by Go and checked against by Go and by core-rs; " +
	"this file is the contract and prose is not.\n\n" +
	"LAYERING THIS FILE DOES NOT DEFINE. In Go the knock is the first thing sent INSIDE the finished TLS session, and the obfs " +
	"IV exchange follows it, also inside TLS (pkg/transport/utls.go: knock, then obfs, client side; the gatekeeper's check, then " +
	"obfs, server side). The file pins bytes, not that order, and not what carries them.\n\n" +
	"WHAT THE FILE PINS, PIECE BY PIECE. frames: the 56 bytes for a given key, timestamp and nonce, big-endian. verdicts: the " +
	"verdict on ONE frame against a fixed clock with a fresh replay cache. cache: the Go replay cache on its own (witness), " +
	"including that a repeat does not extend an entry and that an entry survives exactly two windows. composed: sequences " +
	"through verdict plus cache where Go and a correct port agree. obfs: the full wire transcript in each direction, " +
	"including the IV that travels in the clear ahead of the ciphertext.\n\n" +
	"WHAT THE FILE DELIBERATELY DOES NOT DEFINE. (1) The clock and the randomness: a nonce or IV is any 16 random bytes and " +
	"must be fresh per frame and per connection; a repeated nonce is a replay of yourself. (2) What to do with a refused " +
	"connection: Go hands it to a cover website with the bytes already read put back in front, after a 50-200ms random delay. " +
	"A port that merely closes is distinguishable from a web server, and this file cannot say so. (3) Deadlines: " +
	"knock_timeout_seconds and obfs_handshake_timeout_seconds are listed but nothing here enforces them. (4) A frame longer " +
	"than 56 bytes: Go reads exactly 56 from a stream and leaves the rest, so 'longer' is not a frame property; a verifier " +
	"that is handed a slice must decide, and the Rust one refuses anything but 56. (5) Which side of obfs speaks first: Go's " +
	"client sends its IV, then reads; its server reads, then sends. The transcripts are consistent with that and do not prove " +
	"it; a server that sends first interoperates with Go and shows a prober an IV before it has said anything.\n\n" +
	"WHAT IS COMPOSED AND WHAT MUST NOT BE COPIED FROM GO. The composed section holds only sequences where Go's behaviour is " +
	"the required behaviour. The divergences section holds the two cases where it is not, each with go (what Go does) and " +
	"want (what a conforming implementation must do): (a) Go's replay cache forgets a nonce 2 windows after RECEIPT, but a " +
	"frame dated up to a window in the future stays fresh until its TIMESTAMP plus a window, so a captured future-dated frame can " +
	"be replayed for up to a second after the cache lets go. A composition must hold a nonce until the frame can no longer be " +
	"fresh: timestamp + window_seconds + 1, as well as 2 windows from receipt. (b) Go accepts a server IV equal to the client's, " +
	"which makes both directions use one keystream and leak the XOR of the two plaintexts; a conforming implementation refuses it. " +
	"Whoever composes a verifier from the verdicts and cache sections alone reproduces (a).\n\n" +
	"A NIL REPLAY CACHE IN GO DISABLES REPLAY PROTECTION. That is a Go convenience for unit tests and is not the contract: a " +
	"verifier must always have a cache. Replay is refused after the MAC check, so an unauthenticated sender cannot use it to burn a " +
	"genuine nonce (composed: forged_frame_does_not_burn_the_nonce).\n\n" +
	"One more thing the file records because it was a defect: Go computed the clock skew in signed 64-bit arithmetic, so a frame " +
	"dated 2^63 + now (MAC valid, signed with the PSK) passed the window check. Fixed in Go; the verdicts ts_wraps_the_clock_delta " +
	"pins the fix. Timestamps are unsigned 64-bit on the wire and must be compared without wrapping.\n\n" +
	"A CLOCK BEFORE 1970 AUTHENTICATES NOTHING. Go refuses every frame while its clock reads before the epoch (the skew is taken as " +
	"unbounded), and a conforming implementation must too, rather than compute the true skew: with a clock that has lost its time, " +
	"a frame dated 0 would otherwise pass. The verdicts clock_before_1970_* pin it and the_epoch_itself_is_a_clock pins that only a " +
	"negative clock is refused."

const (
	knockVecNow      = int64(1_800_000_000)
	knockVecPSK      = "knock-vectors-psk"
	knockVecOtherPSK = "knock-vectors-other-psk"
)

type knockConstants struct {
	FrameSize               int    `json:"frame_size"`
	TimestampLen            int    `json:"timestamp_len"`
	NonceLen                int    `json:"nonce_len"`
	MACLen                  int    `json:"mac_len"`
	WindowSeconds           int64  `json:"window_seconds"`
	KnockTimeoutSeconds     int64  `json:"knock_timeout_seconds"`
	ReplayRetentionWindows  int64  `json:"replay_retention_windows"`
	KnockLabel              string `json:"knock_label"`
	ObfsLabel               string `json:"obfs_label"`
	ObfsIVSize              int    `json:"obfs_iv_size"`
	ObfsHandshakeTimeoutSec int64  `json:"obfs_handshake_timeout_seconds"`
}

type knockFrameVector struct {
	Name      string `json:"name"`
	Why       string `json:"why"`
	Key       string `json:"key"`
	Timestamp uint64 `json:"timestamp"`
	NonceHex  string `json:"nonce_hex"`
	FrameHex  string `json:"frame_hex"`
}

type knockStep struct {
	Name     string `json:"name,omitempty"`
	Why      string `json:"why,omitempty"`
	Key      string `json:"key"`
	FrameHex string `json:"frame_hex"`
	NowSecs  int64  `json:"now_secs"`
	NowNanos int    `json:"now_nanos"`
	// Want is "accepted" or "refused"; Cause is the local reason for a refusal
	// and one of malformed, expired, mac, replay. The cause is for whoever runs
	// the mesh and never for anything that leaves the process.
	Want  string `json:"want"`
	Cause string `json:"cause,omitempty"`
	// GoWant and GoCause are set only in divergences: what Go does, which a
	// conforming implementation must NOT copy.
	GoWant  string `json:"go,omitempty"`
	GoCause string `json:"go_cause,omitempty"`
}

type knockVerdictVector struct {
	Name     string `json:"name"`
	Why      string `json:"why"`
	Key      string `json:"key"`
	FrameHex string `json:"frame_hex"`
	NowSecs  int64  `json:"now_secs"`
	NowNanos int    `json:"now_nanos"`
	Want     string `json:"want"`
	Cause    string `json:"cause,omitempty"`
}

type knockSequence struct {
	Name  string      `json:"name"`
	Why   string      `json:"why"`
	Steps []knockStep `json:"steps"`
}

type cacheStep struct {
	NonceHex   string `json:"nonce_hex"`
	NowSecs    int64  `json:"now_secs"`
	NowNanos   int    `json:"now_nanos"`
	WantReplay bool   `json:"want_replay"`
}

type cacheSequence struct {
	Name  string      `json:"name"`
	Why   string      `json:"why"`
	Steps []cacheStep `json:"steps"`
}

type obfsStreamVector struct {
	Name        string `json:"name"`
	Why         string `json:"why"`
	ClientIVHex string `json:"client_iv_hex"`
	ServerIVHex string `json:"server_iv_hex"`
	// PlaintextC2SHex is what the client writes after the handshake, and WireC2SHex
	// is everything the client put on the wire: its IV in the clear, then the
	// ciphertext. Likewise for the server.
	PlaintextC2SHex string `json:"plaintext_client_to_server_hex"`
	WireC2SHex      string `json:"wire_client_to_server_hex"`
	PlaintextS2CHex string `json:"plaintext_server_to_client_hex"`
	WireS2CHex      string `json:"wire_server_to_client_hex"`
}

type obfsDivergence struct {
	Name   string `json:"name"`
	Why    string `json:"why"`
	IVHex  string `json:"iv_hex"`
	GoWant string `json:"go"`
	Want   string `json:"want"`
}

type obfsVectors struct {
	KeyHex      string             `json:"key_hex"`
	Streams     []obfsStreamVector `json:"streams"`
	Divergences []obfsDivergence   `json:"divergences"`
}

type knockVectorFile struct {
	Note             string               `json:"note"`
	Constants        knockConstants       `json:"constants"`
	PSK              string               `json:"psk"`
	KnockKeyHex      string               `json:"knock_key_hex"`
	OtherPSK         string               `json:"other_psk"`
	OtherKnockKeyHex string               `json:"other_knock_key_hex"`
	Frames           []knockFrameVector   `json:"frames"`
	Verdicts         []knockVerdictVector `json:"verdicts"`
	Cache            []cacheSequence      `json:"cache"`
	Composed         []knockSequence      `json:"composed"`
	KnockDivergences []knockSequence      `json:"knock_divergences"`
	Obfs             obfsVectors          `json:"obfs"`
}

func hx(b []byte) string { return hex.EncodeToString(b) }

func seqBytes(start byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

// independentKnockFrame is the frame layout written out again, so the emitter
// does not call the code its output is checked against.
func independentKnockFrame(key []byte, ts uint64, nonce []byte) []byte {
	f := make([]byte, 56)
	binary.BigEndian.PutUint64(f[0:8], ts)
	copy(f[8:24], nonce)
	m := hmac.New(sha256.New, key)
	m.Write(f[:24])
	copy(f[24:], m.Sum(nil))
	return f
}

func flipped(b []byte, i int) []byte {
	c := append([]byte(nil), b...)
	c[i] ^= 0x01
	return c
}

// referenceCTR is AES-CTR with a 128-bit big-endian counter that wraps, written
// out so the obfs vectors are not simply "whatever cipher.NewCTR printed".
func referenceCTR(t *testing.T, key, iv, in []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	ctr := append([]byte(nil), iv...)
	out := make([]byte, len(in))
	ks := make([]byte, aes.BlockSize)
	for off := 0; off < len(in); off += aes.BlockSize {
		block.Encrypt(ks, ctr)
		for i := 0; i < aes.BlockSize && off+i < len(in); i++ {
			out[off+i] = in[off+i] ^ ks[i]
		}
		for i := aes.BlockSize - 1; i >= 0; i-- {
			ctr[i]++
			if ctr[i] != 0 {
				break
			}
		}
	}
	return out
}

type recordConn struct {
	net.Conn
	mu   sync.Mutex
	sent bytes.Buffer
}

func (r *recordConn) Write(b []byte) (int, error) {
	r.mu.Lock()
	r.sent.Write(b)
	r.mu.Unlock()
	return r.Conn.Write(b)
}

func (r *recordConn) wire() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]byte(nil), r.sent.Bytes()...)
}

// obfsTranscript runs the REAL handshake and streams over a pipe with fixed IVs
// and returns what each side put on the wire. It also checks that each side read
// the other's plaintext back, so a pair that encrypts and decrypts garbage cannot
// produce a transcript.
func obfsTranscript(t *testing.T, key []byte, ivC, ivS [obfsIVSize]byte, c2s, s2c []byte) (wireC, wireS []byte) {
	t.Helper()
	cEnd, sEnd := net.Pipe()
	defer cEnd.Close()
	defer sEnd.Close()
	rc := &recordConn{Conn: cEnd}
	rs := &recordConn{Conn: sEnd}

	var srv net.Conn
	var srvErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv, srvErr = wrapObfsServerIV(rs, key, ivS)
	}()
	cli, err := wrapObfsClientIV(rc, key, ivC)
	<-done
	if err != nil || srvErr != nil {
		t.Fatalf("handshake: client=%v server=%v", err, srvErr)
	}

	go func() { _, _ = cli.Write(c2s) }()
	got := make([]byte, len(c2s))
	if _, err := io.ReadFull(srv, got); err != nil || !bytes.Equal(got, c2s) {
		t.Fatalf("the server did not read back what the client wrote (err=%v): a transcript from a "+
			"pair that decrypts garbage would be pinned as the contract", err)
	}
	go func() { _, _ = srv.Write(s2c) }()
	got = make([]byte, len(s2c))
	if _, err := io.ReadFull(cli, got); err != nil || !bytes.Equal(got, s2c) {
		t.Fatalf("the client did not read back what the server wrote (err=%v)", err)
	}
	return rc.wire(), rs.wire()
}

func knockKeys() (main, other []byte) {
	return KnockKey(knockVecPSK), KnockKey(knockVecOtherPSK)
}

func buildKnockVectors(t *testing.T) knockVectorFile {
	t.Helper()
	main, other := knockKeys()
	keys := map[string][]byte{"main": main, "other": other}
	n1 := seqBytes(0x00, 16)
	n2 := seqBytes(0xa0, 16)
	now := uint64(knockVecNow)

	f := knockVectorFile{
		Note: knockVectorsNote,
		Constants: knockConstants{
			FrameSize: 56, TimestampLen: 8, NonceLen: 16, MACLen: 32,
			WindowSeconds: 30, KnockTimeoutSeconds: 3, ReplayRetentionWindows: 2,
			KnockLabel: "knock", ObfsLabel: "obfs", ObfsIVSize: 16, ObfsHandshakeTimeoutSec: 5,
		},
		PSK: knockVecPSK, KnockKeyHex: hx(main),
		OtherPSK: knockVecOtherPSK, OtherKnockKeyHex: hx(other),
	}

	frame := func(name, why, key string, ts uint64, nonce []byte) {
		f.Frames = append(f.Frames, knockFrameVector{Name: name, Why: why, Key: key, Timestamp: ts,
			NonceHex: hx(nonce), FrameHex: hx(independentKnockFrame(keys[key], ts, nonce))})
	}
	frame("typical", "an ordinary frame: the clock, a nonce, the MAC under the knock key", "main", now, n1)
	frame("timestamp_is_big_endian", "eight distinct bytes, so a little-endian or truncated timestamp cannot pass", "main",
		0x0102030405060708, n1)
	frame("all_zero_nonce_and_timestamp", "the zero frame's MAC still depends on the key: an implementation that skips the HMAC over zeros is caught", "main", 0, make([]byte, 16))
	frame("other_key", "the same header under another PSK's knock key: the MAC is keyed, not a hash of the header", "other", now, n1)
	frame("top_bit_set", "a timestamp with the top bit set must stay unsigned in the MAC input", "main", 1<<63|uint64(now), n2)

	verdictAt := func(secs int64, name, why, key string, fr []byte, nanos int, want, cause string) {
		f.Verdicts = append(f.Verdicts, knockVerdictVector{Name: name, Why: why, Key: key, FrameHex: hx(fr),
			NowSecs: secs, NowNanos: nanos, Want: want, Cause: cause})
	}
	verdict := func(name, why, key string, fr []byte, nanos int, want, cause string) {
		verdictAt(knockVecNow, name, why, key, fr, nanos, want, cause)
	}
	at := func(ts int64) []byte { return independentKnockFrame(main, uint64(ts), n1) }

	verdict("valid", "a fresh frame under the right key", "main", at(knockVecNow), 0, "accepted", "")
	verdict("past_edge_is_fresh", "exactly one window behind is still inside: the window is closed", "main", at(knockVecNow-30), 0, "accepted", "")
	verdict("future_edge_is_fresh", "exactly one window ahead is still inside: clock skew runs both ways", "main", at(knockVecNow+30), 0, "accepted", "")
	verdict("one_second_past_the_edge", "31 seconds behind is refused", "main", at(knockVecNow-31), 0, "refused", "expired")
	verdict("one_second_beyond_the_future_edge", "31 seconds ahead is refused as firmly as 31 behind", "main", at(knockVecNow+31), 0, "refused", "expired")
	verdict("past_edge_late_in_the_second", "now is 999999999ns into the second and the frame is 30 whole seconds behind: skew is whole seconds, floored, so this is fresh; rounding the clock up refuses it", "main", at(knockVecNow-30), 999_999_999, "accepted", "")
	verdict("future_edge_late_in_the_second", "same floor on the other side: 30 ahead is fresh at 999999999ns", "main", at(knockVecNow+30), 999_999_999, "accepted", "")
	verdict("beyond_the_past_edge_late_in_the_second", "31 behind stays refused late in the second", "main", at(knockVecNow-31), 999_999_999, "refused", "expired")
	verdict("beyond_the_future_edge_late_in_the_second", "31 ahead stays refused late in the second", "main", at(knockVecNow+31), 999_999_999, "refused", "expired")
	verdict("ts_zero", "the epoch, correctly MAC'd: stale, not a special case", "main", at(0), 0, "refused", "expired")
	verdict("ts_all_ones", "u64::MAX is -1 as a signed number; it must be far in the future, not one second ago", "main",
		independentKnockFrame(main, ^uint64(0), n1), 0, "refused", "expired")
	verdict("ts_top_bit_only", "2^63, the most negative signed timestamp: refused", "main",
		independentKnockFrame(main, 1<<63, n1), 0, "refused", "expired")
	verdict("ts_wraps_the_clock_delta", "2^63 + now, correctly MAC'd: in signed 64-bit arithmetic now minus this wraps to the most negative number, whose absolute value is itself, which is not greater than the window. Go accepted it before this was pinned", "main",
		independentKnockFrame(main, 1<<63|uint64(now), n1), 0, "refused", "expired")
	verdictAt(-10, "clock_before_1970_refuses_the_epoch", "the verifier's clock reads ten seconds before 1970 and the frame is dated 0, correctly MAC'd. Go refuses every frame against such a clock (a clock that has lost its time is not one to authenticate against); the true skew here is only ten seconds, so an implementation that merely computes it accepts", "main",
		at(0), 0, "refused", "expired")
	verdictAt(-5, "clock_before_1970_refuses_a_near_timestamp", "five seconds before 1970 against a frame dated 0: well inside the window by arithmetic, refused all the same", "main",
		at(0), 999_999_999, "refused", "expired")
	verdictAt(-10, "clock_before_1970_refuses_the_wrapped_negative", "now is -10 and the frame is dated 2^64-10, which is -10 as a signed number: the skew is zero in wrapping 64-bit arithmetic. Refused", "main",
		independentKnockFrame(main, ^uint64(0)-9, n1), 0, "refused", "expired")
	verdictAt(0, "the_epoch_itself_is_a_clock", "now is exactly 1970-01-01T00:00:00Z: not before it, so the ordinary window applies and a frame dated 0 is fresh. Only a NEGATIVE clock is refused", "main",
		at(0), 0, "accepted", "")
	verdict("wrong_key", "a frame MAC'd under another PSK: a prober with the right shape and the wrong secret", "main",
		independentKnockFrame(other, now, n1), 0, "refused", "mac")
	verdict("timestamp_changed_after_signing", "one in-window timestamp bit flipped after the MAC: the timestamp is covered", "main",
		flipped(at(knockVecNow), 7), 0, "refused", "mac")
	verdict("nonce_changed_after_signing", "one nonce bit flipped: the nonce is covered, so a replayer cannot mint a new nonce from a captured frame", "main",
		flipped(at(knockVecNow), 8), 0, "refused", "mac")
	verdict("mac_first_byte_changed", "the first MAC byte flipped", "main", flipped(at(knockVecNow), 24), 0, "refused", "mac")
	verdict("mac_last_byte_changed", "the last MAC byte flipped: a comparison that stops early or ignores the tail passes the others and not this", "main", flipped(at(knockVecNow), 55), 0, "refused", "mac")
	zeroMAC := append(at(knockVecNow)[:24:24], make([]byte, 32)...)
	verdict("zero_mac", "a right-shaped, fresh frame with an all-zero MAC", "main", zeroMAC, 0, "refused", "mac")
	verdict("stale_and_forged", "stale AND badly MAC'd: the freshness check comes first, so the local cause is expired. This is the order of a local diagnostic only; nothing outside the process may be able to tell the two apart", "main",
		append(at(knockVecNow - 1000)[:24:24], make([]byte, 32)...), 0, "refused", "expired")
	full := at(knockVecNow)
	verdict("empty", "no bytes at all", "main", nil, 0, "refused", "malformed")
	verdict("one_byte", "one byte", "main", full[:1], 0, "refused", "malformed")
	verdict("one_byte_short", "a valid frame missing its last MAC byte: a short read is never a frame", "main", full[:55], 0, "refused", "malformed")

	cache := func(name, why string, steps ...cacheStep) {
		f.Cache = append(f.Cache, cacheSequence{Name: name, Why: why, Steps: steps})
	}
	cs := func(nonce []byte, secs int64, nanos int, replay bool) cacheStep {
		return cacheStep{NonceHex: hx(nonce), NowSecs: secs, NowNanos: nanos, WantReplay: replay}
	}
	T := knockVecNow
	cache("first_then_repeat", "the second sight of a nonce is a replay; a different nonce is not",
		cs(n1, T, 0, false), cs(n1, T+1, 0, true), cs(n2, T+1, 0, false), cs(n2, T+2, 0, true))
	cache("held_for_exactly_two_windows", "an entry is still held when it is exactly 60s old: pruning is strictly older than the cutoff",
		cs(n1, T, 500, false), cs(n1, T+60, 500, true))
	cache("forgotten_one_nanosecond_later", "one nanosecond past two windows the entry is gone and the nonce reads as new",
		cs(n1, T, 500, false), cs(n1, T+60, 501, false))
	cache("a_repeat_does_not_extend_the_entry", "seeing a nonce again must not refresh it, or a replayer could keep a dead nonce alive for ever",
		cs(n1, T, 0, false), cs(n1, T+50, 0, true), cs(n1, T+61, 0, false))
	cache("other_nonces_are_pruned_by_their_own_age", "pruning one nonce does not touch a younger one",
		cs(n1, T, 0, false), cs(n2, T+40, 0, false), cs(n1, T+61, 0, false), cs(n2, T+61, 0, true))

	good := func(ts int64) []byte { return independentKnockFrame(main, uint64(ts), n1) }
	step := func(name, why, key string, fr []byte, secs int64, nanos int, want, cause string) knockStep {
		return knockStep{Name: name, Why: why, Key: key, FrameHex: hx(fr), NowSecs: secs, NowNanos: nanos, Want: want, Cause: cause}
	}
	f.Composed = []knockSequence{
		{Name: "a_replayed_frame_is_refused", Why: "the same bytes a second time, inside the window: refused as a replay", Steps: []knockStep{
			step("", "", "main", good(T), T, 0, "accepted", ""),
			step("", "", "main", good(T), T+1, 0, "refused", "replay"),
		}},
		{Name: "distinct_nonces_in_one_second_both_pass", Why: "two honest knocks in the same second differ by nonce and must both be accepted: a cache keyed on the timestamp would refuse the second", Steps: []knockStep{
			step("", "", "main", independentKnockFrame(main, uint64(T), n1), T, 0, "accepted", ""),
			step("", "", "main", independentKnockFrame(main, uint64(T), n2), T, 0, "accepted", ""),
		}},
		{Name: "forged_frame_does_not_burn_the_nonce", Why: "a frame with a known nonce and a bad MAC arrives first and is refused; the genuine frame with that nonce must still pass. If the nonce is recorded before the MAC is checked, anyone who has seen a nonce in flight can make the genuine knock fail", Steps: []knockStep{
			step("", "", "main", flipped(good(T), 40), T, 0, "refused", "mac"),
			step("", "", "main", good(T), T, 0, "accepted", ""),
		}},
		{Name: "stale_frame_does_not_burn_the_nonce", Why: "a refused-as-stale frame must leave no trace in the cache", Steps: []knockStep{
			step("", "", "main", good(T-31), T, 0, "refused", "expired"),
			step("", "", "main", good(T), T, 0, "accepted", ""),
		}},
		{Name: "a_replay_after_two_windows_is_stale_not_new", Why: "once the cache has let go, the timestamp check is what still refuses the same frame", Steps: []knockStep{
			step("", "", "main", good(T), T, 0, "accepted", ""),
			step("", "", "main", good(T), T+61, 0, "refused", "expired"),
		}},
	}

	f.KnockDivergences = []knockSequence{
		{Name: "future_dated_frame_replayed_inside_its_window",
			Why: "a frame dated 30s ahead is accepted at T+0.9s. Go's cache forgets the nonce at T+60.9s (two windows after RECEIPT) but the frame stays fresh until its timestamp plus a window: whole second T+60. At T+60.95s the cache has let go and the closed window has not, so Go accepts the same bytes a second time. A conforming implementation holds a nonce until timestamp + window + 1 as well, and refuses",
			Steps: []knockStep{
				step("", "", "main", good(T+30), T, 900_000_000, "accepted", ""),
				{Key: "main", FrameHex: hx(good(T + 30)), NowSecs: T + 60, NowNanos: 950_000_000, Want: "refused", Cause: "replay", GoWant: "accepted"},
			}},
	}

	oKey := ObfsKey(knockVecPSK)
	f.Obfs.KeyHex = hx(oKey)
	stream := func(name, why string, ivC, ivS, c2s, s2c []byte) {
		var c, s [obfsIVSize]byte
		copy(c[:], ivC)
		copy(s[:], ivS)
		wc, ws := obfsTranscript(t, oKey, c, s, c2s, s2c)
		wantC := append(append([]byte(nil), ivC...), referenceCTR(t, oKey, ivC, c2s)...)
		wantS := append(append([]byte(nil), ivS...), referenceCTR(t, oKey, ivS, s2c)...)
		if !bytes.Equal(wc, wantC) || !bytes.Equal(ws, wantS) {
			t.Fatalf("%s: the implementation's wire bytes differ from independent AES-CTR over the IV the "+
				"side sent: the directions, or the counter, are not what the vectors claim", name)
		}
		f.Obfs.Streams = append(f.Obfs.Streams, obfsStreamVector{Name: name, Why: why,
			ClientIVHex: hx(ivC), ServerIVHex: hx(ivS),
			PlaintextC2SHex: hx(c2s), WireC2SHex: hx(wc), PlaintextS2CHex: hx(s2c), WireS2CHex: hx(ws)})
	}
	ivA := seqBytes(0x00, 16)
	ivB := seqBytes(0xf0, 16)
	long := func(start byte, n int) []byte { return seqBytes(start, n) }
	stream("short_messages", "a few bytes each way, the IVs in the clear in front: the client's stream is keyed by the client's IV and the server's by the server's, never the reverse",
		ivA, ivB, []byte("ping from client"), []byte("pong"))
	stream("crosses_block_boundaries", "100 bytes each way: not a multiple of the 16-byte block, so a keystream that restarts per message or per block is caught",
		ivA, ivB, long(0x10, 100), long(0x90, 101))
	allOnes := bytes.Repeat([]byte{0xff}, 16)
	stream("counter_wraps_the_whole_iv", "a client IV of all ones: the 128-bit big-endian counter wraps to zero after the first block, as Go's does. An implementation whose counter is 64 or 32 bits wide, or that errors at the end, diverges here",
		allOnes, ivB, long(0x00, 64), long(0x40, 32))
	carry := append(bytes.Repeat([]byte{0x00}, 8), bytes.Repeat([]byte{0xff}, 8)...)
	stream("counter_carries_across_the_halves", "a server IV whose low 64 bits are all ones: the second block carries into the high half",
		ivA, carry, long(0x20, 48), long(0x60, 64))
	stream("asymmetric_lengths", "one direction carries far more than the other, so a single shared counter cannot match",
		ivA, ivB, long(0x00, 3), long(0x80, 200))

	f.Obfs.Divergences = []obfsDivergence{{
		Name:  "identical_ivs",
		Why:   "a server IV equal to the client's puts both directions on one keystream, so an observer XORs the two wire streams and gets the XOR of the plaintexts. Honest peers draw 128 random bits and never collide; a peer or a middle-box that reflects the client's IV forces it. Go completes the handshake. A conforming implementation refuses",
		IVHex: hx(ivA), GoWant: "accepted", Want: "refused",
	}}
	return f
}

func renderKnockVectors(t *testing.T) []byte {
	t.Helper()
	enc, err := json.MarshalIndent(buildKnockVectors(t), "", "  ")
	if err != nil {
		t.Fatalf("encoding the vectors: %v", err)
	}
	return append(enc, '\n')
}

func TestKnockVectorsFileIsCurrent(t *testing.T) {
	want := renderKnockVectors(t)

	if *updateKnockVectors {
		if err := os.MkdirAll(filepath.Dir(knockVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(knockVectorsPath, want, 0o644); err != nil {
			t.Fatalf("writing the vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes); now copy it for the crate: cp pkg/stealth/testdata/knock-vectors.json core-rs/testdata/knock-vectors.json", knockVectorsPath, len(want))
		return
	}

	have, err := os.ReadFile(knockVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with: %s", knockVectorsPath, err, regenerateKnock)
	}
	if !bytes.Equal(have, want) {
		t.Errorf("%s is stale: it no longer matches what this implementation emits, so a second-language "+
			"peer would be built against a gate frame or a stream layout this one no longer speaks. "+
			"Regenerate with: %s", knockVectorsPath, regenerateKnock)
	}
}

func loadKnockVectors(t *testing.T) knockVectorFile {
	t.Helper()
	raw, err := os.ReadFile(knockVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with: %s", knockVectorsPath, err, regenerateKnock)
	}
	var f knockVectorFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		t.Fatalf("%s does not parse: %v", knockVectorsPath, err)
	}
	return f
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func knockErrCause(err error) string {
	switch {
	case err == nil:
		return ""
	case strings.Contains(err.Error(), "knock read"):
		return "malformed"
	case strings.Contains(err.Error(), "expired"):
		return "expired"
	case strings.Contains(err.Error(), "HMAC"):
		return "mac"
	case strings.Contains(err.Error(), "replay"):
		return "replay"
	}
	return "unclassified: " + err.Error()
}

// runKnockFrame feeds one frame, of any length, to the real verifier.
func runKnockFrame(t *testing.T, key []byte, cache *KnockReplayCache, frame []byte, secs int64, nanos int) error {
	t.Helper()
	if len(frame) != KnockSize {
		// A short stream is the verifier's own read, not a pure check.
		server, client := net.Pipe()
		defer server.Close()
		go func() { _, _ = client.Write(frame); client.Close() }()
		_, err := VerifyKnock(server, key, cache)
		return err
	}
	var fr [KnockSize]byte
	copy(fr[:], frame)
	return checkKnock(&fr, key, cache, time.Unix(secs, int64(nanos)))
}

// TestKnockVectorsAreSatisfiedByThisImplementation replays the COMMITTED file
// against the real verifier, builder and cache, so a bug in the emitter above is
// not pinned as the contract.
func TestKnockVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	f := loadKnockVectors(t)
	keys := map[string][]byte{"main": KnockKey(f.PSK), "other": KnockKey(f.OtherPSK)}
	if hx(keys["main"]) != f.KnockKeyHex || hx(keys["other"]) != f.OtherKnockKeyHex {
		t.Fatal("KnockKey no longer derives the keys the file carries: the peers would not agree on the MAC key")
	}
	if hx(ObfsKey(f.PSK)) != f.Obfs.KeyHex {
		t.Fatal("ObfsKey no longer derives the key the file carries")
	}

	c := f.Constants
	if c.FrameSize != KnockSize || c.TimestampLen != knockTSLen || c.NonceLen != knockNonceLen || c.MACLen != knockMACLen ||
		c.WindowSeconds != int64(KnockWindow/time.Second) || c.KnockTimeoutSeconds != int64(KnockTimeout/time.Second) ||
		c.ObfsIVSize != obfsIVSize || c.ObfsHandshakeTimeoutSec != int64(obfsTimeout/time.Second) {
		t.Errorf("the file's constants %+v differ from the code's", c)
	}

	if len(f.Frames) != 5 || len(f.Verdicts) != 27 || len(f.Cache) != 5 || len(f.Composed) != 5 || len(f.KnockDivergences) != 1 ||
		len(f.Obfs.Streams) != 5 || len(f.Obfs.Divergences) != 1 {
		// EVERY FIELD THE CONDITION CHECKS IS NAMED HERE, and the two different
		// `divergences` are told apart. It checked seven and reported six, so a
		// wrong obfs divergence count failed while the message said nothing
		// about it.
		t.Fatalf("the file is not what the emitter makes (frames=%d verdicts=%d cache=%d composed=%d "+
			"knock_divergences=%d streams=%d obfs_divergences=%d); it makes 5/27/5/5/1/5/1, and a "+
			"replay of a section that quietly lost rows passes", len(f.Frames), len(f.Verdicts),
			len(f.Cache), len(f.Composed), len(f.KnockDivergences), len(f.Obfs.Streams),
			len(f.Obfs.Divergences))
	}

	for _, v := range f.Frames {
		var nonce [knockNonceLen]byte
		copy(nonce[:], mustHex(t, v.NonceHex))
		got := buildKnockFrame(keys[v.Key], v.Timestamp, nonce)
		if hx(got[:]) != v.FrameHex {
			t.Errorf("frame %s: builds %s, file has %s: the peer would send a frame the other side refuses",
				v.Name, hx(got[:]), v.FrameHex)
		}
	}

	for _, v := range f.Verdicts {
		err := runKnockFrame(t, keys[v.Key], NewKnockReplayCache(), mustHex(t, v.FrameHex), v.NowSecs, v.NowNanos)
		checkKnockOutcome(t, "verdict "+v.Name, err, v.Want, v.Cause)
	}

	for _, s := range f.Cache {
		cache := NewKnockReplayCache()
		for i, st := range s.Steps {
			got := cache.witness(mustHex(t, st.NonceHex), time.Unix(st.NowSecs, int64(st.NowNanos)))
			if got != st.WantReplay {
				t.Errorf("cache %s step %d: replay=%v, file says %v", s.Name, i, got, st.WantReplay)
			}
		}
	}

	for _, s := range f.Composed {
		cache := NewKnockReplayCache()
		for i, st := range s.Steps {
			err := runKnockFrame(t, keys[st.Key], cache, mustHex(t, st.FrameHex), st.NowSecs, st.NowNanos)
			checkKnockOutcome(t, fmt.Sprintf("composed %s step %d", s.Name, i), err, st.Want, st.Cause)
		}
	}

	// A divergence step records what Go does (go) beside what is required (want).
	// Go's own behaviour is asserted here so the file cannot claim a weakness that
	// no longer exists, or hide one that has appeared.
	for _, s := range f.KnockDivergences {
		cache := NewKnockReplayCache()
		diverged := false
		for i, st := range s.Steps {
			err := runKnockFrame(t, keys[st.Key], cache, mustHex(t, st.FrameHex), st.NowSecs, st.NowNanos)
			wantGo := st.Want
			if st.GoWant != "" {
				wantGo = st.GoWant
				diverged = true
			}
			if (err == nil) != (wantGo == "accepted") {
				t.Errorf("divergence %s step %d: Go returned %v, the file says Go %s", s.Name, i, err, wantGo)
			}
		}
		if !diverged {
			t.Errorf("divergence %s has no step on which Go differs from the requirement: it shows nothing", s.Name)
		}
	}

	oKey := mustHex(t, f.Obfs.KeyHex)
	for _, v := range f.Obfs.Streams {
		var ivC, ivS [obfsIVSize]byte
		copy(ivC[:], mustHex(t, v.ClientIVHex))
		copy(ivS[:], mustHex(t, v.ServerIVHex))
		wc, ws := obfsTranscript(t, oKey, ivC, ivS, mustHex(t, v.PlaintextC2SHex), mustHex(t, v.PlaintextS2CHex))
		if hx(wc) != v.WireC2SHex {
			t.Errorf("obfs %s: the client puts %s on the wire, the file has %s", v.Name, hx(wc), v.WireC2SHex)
		}
		if hx(ws) != v.WireS2CHex {
			t.Errorf("obfs %s: the server puts %s on the wire, the file has %s", v.Name, hx(ws), v.WireS2CHex)
		}
	}
	for _, d := range f.Obfs.Divergences {
		var iv [obfsIVSize]byte
		copy(iv[:], mustHex(t, d.IVHex))
		wc, _ := obfsTranscript(t, oKey, iv, iv, []byte("x"), []byte("y")) // fatal if Go refuses
		if d.GoWant != "accepted" || len(wc) != obfsIVSize+1 {
			t.Errorf("obfs divergence %s: the file says Go %s, but Go completed the handshake", d.Name, d.GoWant)
		}
	}
}

func checkKnockOutcome(t *testing.T, what string, err error, want, wantCause string) {
	t.Helper()
	switch want {
	case "accepted":
		if err != nil {
			t.Errorf("%s: refused (%v), the file says accepted", what, err)
		}
	case "refused":
		if err == nil {
			t.Errorf("%s: accepted, the file says refused (%s)", what, wantCause)
		} else if got := knockErrCause(err); got != wantCause {
			t.Errorf("%s: refused as %q (%v), the file says %q", what, got, err, wantCause)
		}
	default:
		t.Errorf("%s: unknown want %q", what, want)
	}
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.

// The overflow the vectors pin, stated directly: the verdict file covers one
// timestamp, this covers the class.
func TestKnockWindowCheckDoesNotWrap(t *testing.T) {
	key := KnockKey("wrap")
	now := time.Unix(knockVecNow, 0)
	for _, ts := range []uint64{0, 1 << 62, 1 << 63, 1<<63 + uint64(knockVecNow), 1<<63 + uint64(knockVecNow) + 1,
		1<<63 + uint64(knockVecNow) - 1, ^uint64(0), ^uint64(0) - 5} {
		var nonce [knockNonceLen]byte
		fr := buildKnockFrame(key, ts, nonce)
		err := checkKnock(&fr, key, NewKnockReplayCache(), now)
		if err == nil || !strings.Contains(err.Error(), "expired") {
			t.Errorf("timestamp %#x passed the freshness window (%v): the skew was computed in a width that wraps, "+
				"so a frame far from the clock is treated as near it", ts, err)
		}
	}
}

// A CLOCK BEFORE 1970 MUST NOT BE REPORTED AS A SKEW.
//
// The pre-epoch branch used to set `diff = ^uint64(0)` and fall into the shared
// message, which then read `delta=4611686018427387904s` — about 146 billion
// years, where the real distance is a few seconds (a frame dated 0 is ten
// seconds from a clock reading -10). The decision (refuse) was right and the
// reason was FICTION, which is worse than no reason: an operator debugging a
// refused knock reads that number and learns nothing about the actual fault,
// which is that this host's clock is unset.
//
// core-rs got this right already — its verifier answers KnockCause::Expired
// with no invented text — so this is the reference catching up with its port.
func TestAClockBefore1970IsNotReportedAsASkew(t *testing.T) {
	key := KnockKey(knockVecPSK)
	var nonce [knockNonceLen]byte
	// Dated the epoch, correctly MAC'd: ten seconds from a clock reading -10,
	// so arithmetic alone would call it fresh.
	fr := buildKnockFrame(key, 0, nonce)

	err := checkKnock(&fr, key, NewKnockReplayCache(), time.Unix(-10, 0))
	if err == nil {
		t.Fatal("a frame was accepted against a clock that reads before 1970")
	}
	msg := err.Error()

	if strings.Contains(msg, "4611686018427387904") {
		t.Errorf("the refusal invents a skew of ~146 billion years: %s", msg)
	}
	if !strings.Contains(msg, "before 1970") {
		t.Errorf("the refusal does not name the actual fault, so it cannot be acted on: %s", msg)
	}
	// The local diagnostic classifies freshness refusals by this word, and the
	// vectors pin cause=expired for exactly these rows.
	if !strings.Contains(msg, "expired") {
		t.Errorf("the refusal no longer classifies as a freshness failure, which the vectors "+
			"pin as cause=expired: %s", msg)
	}
}
