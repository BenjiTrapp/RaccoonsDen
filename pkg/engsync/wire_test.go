package engsync

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"testing"
	"time"

	"internal/sync-mesh/pkg/signing"
)

// TestFrameRoundtrip: writeFrame then readFrame returns the same bytes, and
// several frames written back-to-back on one stream read out in order (the
// length prefix delimits them — the property dial/handleStream rely on).
func TestFrameRoundtrip(t *testing.T) {
	var buf bytes.Buffer
	payloads := [][]byte{
		[]byte(`{"t":"hello"}`),
		[]byte(""), // zero-length frame is legal
		bytes.Repeat([]byte("x"), 4096),
	}
	for _, p := range payloads {
		if err := writeFrame(&buf, p); err != nil {
			t.Fatalf("writeFrame: %v", err)
		}
	}
	br := bufio.NewReader(&buf)
	for i, want := range payloads {
		got, err := readFrame(br)
		if err != nil {
			t.Fatalf("readFrame #%d: %v", i, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("frame #%d = %q, want %q", i, got, want)
		}
	}
	if _, err := readFrame(br); err != io.EOF {
		t.Fatalf("after draining frames, want io.EOF, got %v", err)
	}
}

// TestReadFrameRejectsOversize: a length prefix above maxFrame is refused
// BEFORE any allocation — the guard against a hostile peer announcing a huge
// frame to exhaust memory.
func TestReadFrameRejectsOversize(t *testing.T) {
	var buf bytes.Buffer
	var hdr [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(hdr[:], uint64(maxFrame)+1)
	buf.Write(hdr[:n])
	buf.Write([]byte("payload never reached"))

	if _, err := readFrame(bufio.NewReader(&buf)); err == nil {
		t.Fatal("readFrame accepted a frame larger than maxFrame")
	}
}

// TestReadFrameTruncated: a length prefix that promises more bytes than follow
// is a read error, not a silent short frame.
func TestReadFrameTruncated(t *testing.T) {
	var buf bytes.Buffer
	var hdr [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(hdr[:], 32) // claim 32 bytes...
	buf.Write(hdr[:n])
	buf.Write([]byte("only-ten!!")) // ...but supply 10

	if _, err := readFrame(bufio.NewReader(&buf)); err != io.ErrUnexpectedEOF {
		t.Fatalf("truncated frame: want io.ErrUnexpectedEOF, got %v", err)
	}
}

// TestWireConversationConverges replays the exact dial↔handleStream frame
// exchange between two trusted operators over in-memory buffers (no libp2p):
// A frames its hello, B reads+integrates+replies, A reads+integrates B's reply.
// Afterwards each side has recorded the other's head faithfully — the one
// round-trip convergence dial/handleStream implement.
func TestWireConversationConverges(t *testing.T) {
	aPriv, aKID := newTrustedOperator(t)
	bPriv, bKID := newTrustedOperator(t)

	a := syncerWithKey(aPriv)
	a.SetLocal("op-atlas", "active", "alice", []string{"10.0.0.0/24"})
	b := syncerWithKey(bPriv)
	b.SetLocal("op-vega", "active", "bob", nil)

	// A → wire (dial side writes its hello frame).
	var ab bytes.Buffer
	envA, err := a.buildHello()
	if err != nil {
		t.Fatalf("A buildHello: %v", err)
	}
	if err := writeFrame(&ab, mustJSON(envA)); err != nil {
		t.Fatalf("A writeFrame: %v", err)
	}

	// B (handleStream side): read A's frame, integrate, reply with its own head.
	var ba bytes.Buffer
	reqB, err := readFrame(bufio.NewReader(&ab))
	if err != nil {
		t.Fatalf("B readFrame: %v", err)
	}
	var peerEnv envelope
	if err := json.Unmarshal(reqB, &peerEnv); err != nil {
		t.Fatalf("B unmarshal: %v", err)
	}
	b.integrate(&peerEnv, "peerA")
	envB, err := b.buildHello()
	if err != nil {
		t.Fatalf("B buildHello: %v", err)
	}
	if err := writeFrame(&ba, mustJSON(envB)); err != nil {
		t.Fatalf("B writeFrame: %v", err)
	}

	// A (dial side): read B's reply frame and integrate.
	respB, err := readFrame(bufio.NewReader(&ba))
	if err != nil {
		t.Fatalf("A readFrame reply: %v", err)
	}
	var peerEnv2 envelope
	if err := json.Unmarshal(respB, &peerEnv2); err != nil {
		t.Fatalf("A unmarshal reply: %v", err)
	}
	a.integrate(&peerEnv2, "peerB")

	// Each side recorded the other's head.
	if e, ok := b.remote[aKID]; !ok || e.Head.Name != "op-atlas" || e.Head.OwnerKID != aKID {
		t.Fatalf("B did not record A's head: %+v ok=%v", e.Head, ok)
	}
	if e, ok := a.remote[bKID]; !ok || e.Head.Name != "op-vega" || e.Head.OwnerKID != bKID {
		t.Fatalf("A did not record B's head: %+v ok=%v", e.Head, ok)
	}
	// From A's view B is on a different engagement (disjoint sessions).
	if st := a.SnapshotStatus(); !st.Mismatch || st.InSync != 0 {
		t.Fatalf("A expected mismatch/0-in-sync vs a different engagement, got %+v", st)
	}
}

// TestIntegrateRejectsStale: an otherwise-valid, correctly-signed hello whose
// timestamp is outside the skew window is dropped (replay guard). Both edges.
func TestIntegrateRejectsStale(t *testing.T) {
	aPriv, _ := newTrustedOperator(t)
	bPriv, _ := newTrustedOperator(t)
	a := syncerWithKey(aPriv)
	a.SetLocal("op-X", "active", "alice", nil)

	past := mustHello(t, a)
	past.TS = nowUnix() - int64((pastSkew+time.Minute)/time.Second)
	resign(t, past, aPriv)

	future := mustHello(t, a)
	future.TS = nowUnix() + int64((futureSkew+time.Minute)/time.Second)
	resign(t, future, aPriv)

	b := syncerWithKey(bPriv)
	b.integrate(past, "peerA")
	b.integrate(future, "peerA")
	if len(b.remote) != 0 {
		t.Fatalf("stale/future-dated hellos were accepted: %d recorded", len(b.remote))
	}
}

// TestIntegrateRejectsMalformed: envelopes missing required fields or of the
// wrong type never reach signature verification — they are dropped up front.
func TestIntegrateRejectsMalformed(t *testing.T) {
	bPriv, _ := newTrustedOperator(t)
	b := syncerWithKey(bPriv)

	bad := []*envelope{
		{Type: "not-hello", KID: "x", Enc: "e", Sig: "s", TS: nowUnix()},
		{Type: "hello", KID: "", Enc: "e", Sig: "s", TS: nowUnix()},
		{Type: "hello", KID: "x", Enc: "", Sig: "s", TS: nowUnix()},
		{Type: "hello", KID: "x", Enc: "e", Sig: "", TS: nowUnix()},
	}
	for i, env := range bad {
		b.integrate(env, "peer")
		if len(b.remote) != 0 {
			t.Fatalf("malformed envelope #%d was accepted", i)
		}
	}
}

// TestBuildHelloRequiresSignInAndLocal: buildHello fails closed when the
// operator is not signed in, or has no local engagement to advertise.
func TestBuildHelloRequiresSignInAndLocal(t *testing.T) {
	// Not signed in.
	noKey := &Syncer{keyFn: func() string { return "" }, remote: map[string]remoteEntry{}}
	noKey.SetLocal("op-X", "active", "alice", nil)
	if _, err := noKey.buildHello(); err == nil {
		t.Fatal("buildHello succeeded while not signed in")
	}

	// Signed in but no local head.
	priv, _ := newTrustedOperator(t)
	noLocal := syncerWithKey(priv)
	if _, err := noLocal.buildHello(); err == nil {
		t.Fatal("buildHello succeeded with no local engagement")
	}
}

// TestPruneRemoteDropsStale: pruneRemote evicts entries older than remoteTTL
// and keeps fresh ones.
func TestPruneRemoteDropsStale(t *testing.T) {
	priv, _ := newTrustedOperator(t)
	s := syncerWithKey(priv)
	now := nowUnix()
	s.mu.Lock()
	s.remote["fresh"] = remoteEntry{SenderKID: "fresh", LastSeen: now}
	s.remote["stale"] = remoteEntry{SenderKID: "stale", LastSeen: now - int64(remoteTTL/time.Second) - 5}
	s.mu.Unlock()

	s.pruneRemote()

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.remote["stale"]; ok {
		t.Error("pruneRemote kept a stale entry")
	}
	if _, ok := s.remote["fresh"]; !ok {
		t.Error("pruneRemote dropped a fresh entry")
	}
}

// TestProtocolIDDeterministic: the derived protocol id is stable and non-empty
// (it is the mesh-membership gate — must be identical across calls/instances).
func TestProtocolIDDeterministic(t *testing.T) {
	s1 := &Syncer{}
	s2 := &Syncer{}
	if s1.ProtocolID() == "" {
		t.Fatal("empty protocol id")
	}
	if s1.ProtocolID() != s2.ProtocolID() {
		t.Fatalf("protocol id not deterministic: %q vs %q", s1.ProtocolID(), s2.ProtocolID())
	}
}

// resign recomputes the Ed25519 signature over an envelope whose signed fields
// were mutated in a test, so the ONLY reason integrate can reject it is the
// field under test (e.g. the timestamp) — not a now-broken signature.
func resign(t *testing.T, env *envelope, priv string) {
	t.Helper()
	sig, err := signing.SignWithKey(env.signable(), priv)
	if err != nil {
		t.Fatalf("resign: %v", err)
	}
	env.Sig = sig
}
