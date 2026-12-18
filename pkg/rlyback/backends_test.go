//go:build relayalt

package rlyback

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/secretbox"

	"github.com/libp2p/go-libp2p/core/network"

	"internal/sync-mesh/pkg/keyderiv"
	"internal/sync-mesh/pkg/lots"
	"internal/sync-mesh/pkg/polling"
	"internal/sync-mesh/pkg/rlysig"
	"internal/sync-mesh/pkg/teamsc2"
)

// The fixtures below are pkg/rlysig's signal_test.go's, duplicated rather than
// shared because a test file cannot be imported. They are the only duplication
// the split caused, they are fixtures and not behaviour, and the one that would
// matter if it drifted — longestAddr, which has to be exactly MaxAddrLen
// characters — is checked against the cap by longestSealed below rather than
// trusted.
const (
	testPSK  = "correct horse battery staple"
	otherPSK = "a different engagement's psk"

	// Two base58btc ed25519 peer IDs, the shape a libp2p identity actually has.
	testPeerID  = "12D3KooWGRYbjhhAQw6rTmEcSrMbqHHDvrdCCDVdtmSLqNvDmNkW"
	otherPeerID = "12D3KooWLNYkBpkJLPaFcVtsaUjQp8vLtKcaRDgKgRJdsjcjVduT"

	// testAddr is the shape the relay actually allocates: the TURN server's own
	// public address and the port it allocated for this peer. It names
	// Microsoft's relay, never the host running the agent.
	testAddr = "52.114.237.110:53916"

	// longestAddr is MaxAddrLen characters — the cap, not an address anyone
	// dials. A bracketed IPv6 host:port reaches 47, so the remaining nine
	// characters are reached with a scope zone, which net.SplitHostPort reads
	// as part of the host.
	longestAddr = "[2001:0db8:85a3:0000:0000:8a2e:0370:7334%vlan1234]:65535"
)

// mustSeal fails the test rather than returning, so every assertion below is
// about a backend's behaviour and not about a seal that silently did nothing.
func mustSeal(t *testing.T, f rlysig.Frame, psk string) string {
	t.Helper()
	s, err := rlysig.SealFrame(f, psk)
	if err != nil {
		t.Fatalf("SealFrame(%+v): %v", f, err)
	}
	return s
}

// checkErrorHygiene holds for every error a backend returns: it may be logged,
// so it must carry a package prefix (so the source is obvious in a mixed log),
// must not name the module path (which is build-identifying), and must never
// contain a PSK.
//
// EITHER prefix is accepted, and that is a consequence of the split rather than
// laxity. One backend's error surface is produced in two packages now: its own
// Publish and Await wrap in "rlyback: ", while the shared guards that judge a
// record and a PSK (rlysig.CheckRecord, rlysig.CheckPSK, rlysig.Await) wrap in
// "rlysig: " because that is honestly where those checks are made. A test that
// demanded one prefix would be demanding a lie about where the error came from.
func checkErrorHygiene(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	msg := err.Error()
	if !strings.HasPrefix(msg, "rlyback: ") && !strings.HasPrefix(msg, "rlysig: ") {
		t.Errorf("error lacks a package prefix: %q", msg)
	}
	if strings.Contains(msg, "internal/sync-mesh") {
		t.Errorf("error leaks the module path: %q", msg)
	}
	for _, psk := range []string{testPSK, otherPSK} {
		if strings.Contains(msg, psk) {
			t.Errorf("error contains a PSK: %q", msg)
		}
	}
}

// testProtoID is the shape node.DeriveProtocolID(psk, "rly-sig", …) yields. It
// is recomputed here rather than called there because this package must not
// import pkg/node — that import closes a cycle — so the derived string is
// passed in by the wiring, and what these tests check is that the mesh backend
// carries it through to the opener untouched rather than deriving anything.
var testProtoID = "/" + keyderiv.IDHex(testPSK, "proto:rly-sig", 16) + "/1.0.0"

// Two rendezvous labels: the one a frame is published at and a second one
// belonging to a different peer. The replant guard is the comparison between
// them.
var (
	labelA = rlysig.Label(testPSK, testPeerID)
	labelB = rlysig.Label(testPSK, otherPeerID)
)

// testRdv is the PARTNER'S rendezvous — the second label a Publish carries,
// which says whom the record is for rather than where it is written.
//
// It is labelA because labelA is what testPeerID derives, and testPeerID is
// the one peer the mesh harness's resolver knows: so the mesh backend resolves
// this rendezvous to the peer its opener checks for, and the three dead-drop
// backends ignore the argument entirely. See rlysig.Signaler.Publish for why
// the two labels are not the same thing.
var testRdv = labelA

// settle is how long a test waits for something that must happen, and ignore
// is how long it waits to be sure something does not. Both are generous enough
// for -race and neither is a sleep in the success path: the waits end as soon
// as the value arrives.
const (
	settle = 2 * time.Second
	ignore = 150 * time.Millisecond
)

// harness is one backend plus the two things a test needs that the Signaler
// interface deliberately does not expose: a way to put a value where a label is
// read without going through Publish (what a replant does, and the only way to
// seed the inbound-only backend), and a way to release one read on the cadence
// the backend was given.
type harness struct {
	name string
	sig  rlysig.Signaler

	// plant writes value at label behind Publish's back.
	plant func(t *testing.T, label, value string)

	// tick releases exactly one read on the given cadence. It is nil for a
	// push-driven channel, which has no cadence to release — see
	// TestBackendsAddNoNewTimer for what that costs in assertion strength.
	tick func()

	// publishes is false for teamslog, which is inbound only.
	publishes bool
}

// put is round-trip-or-plant: a publishing backend goes through its own
// Publish, so the test exercises the real write path, and the inbound-only one
// is planted.
func (h harness) put(t *testing.T, label, value string) {
	t.Helper()
	if h.publishes {
		if err := h.sig.Publish(context.Background(), label, testRdv, value); err != nil {
			t.Fatalf("%s: Publish: %v", h.name, err)
		}
		return
	}
	h.plant(t, label, value)
}

// release ticks a cadence-driven backend and is a no-op for a push-driven one.
func (h harness) release() {
	if h.tick != nil {
		h.tick()
	}
}

var harnesses = []func(*testing.T) harness{
	newMeshHarness,
	newLotsHarness,
	newPollingHarness,
	newTeamsLogHarness,
}

// The two types Stream exists to accept, asserted at compile time because that
// is the only way to show it.
//
// network.Stream is the one these signatures exist to carry, and it is NOT a
// net.Conn: it embeds MuxedStream (go-libp2p/core/network/mux.go:58-110), which
// has Read, Write, Close and the deadline setters but no LocalAddr and no
// RemoteAddr. An earlier revision took net.Conn, so the mesh wiring
// host.SetStreamHandler(protocol.ID(protoID), func(s network.Stream) {
// sig.Handle(s) }) would not have compiled; this line is what would fail if
// Stream ever drifted back to a surface a libp2p stream does not have.
//
// net.Conn is the second, and it is what makes net.Pipe usable in every test
// below. libp2p is imported HERE ONLY, in the test binary: the package itself
// never names it, which is the point of Stream being structural.
var (
	_ Stream = (network.Stream)(nil)
	_ Stream = (net.Conn)(nil)
)

// ---------------------------------------------------------------------------
// mesh: a real net.Conn pair, with the partner's registered handler looped back
// onto the publisher so one process can observe both ends.
// ---------------------------------------------------------------------------

func newMeshHarness(t *testing.T) harness {
	t.Helper()
	var sig *MeshSignaler
	open := func(ctx context.Context, peerID, protoID string) (Stream, error) {
		if peerID != testPeerID {
			return nil, fmt.Errorf("opener asked for peer %q", peerID)
		}
		if protoID != testProtoID {
			return nil, fmt.Errorf("opener asked for protocol %q", protoID)
		}
		ours, theirs := net.Pipe()
		go sig.Handle(theirs) // the partner's stream handler, looped back to us
		return ours, nil
	}
	sig = NewMeshSignaler(testPSK, testProtoID, open, testPeerFor)
	return harness{
		name:      "mesh",
		sig:       sig,
		publishes: true,
		plant: func(t *testing.T, label, value string) {
			t.Helper()
			feedMeshHandler(t, sig, rlysig.EncodeRecord(label, value)+"\n")
		},
	}
}

// testPeerFor is the wiring's rendezvous resolution, as these tests need it:
// one known peer, resolved forward. The real one searches libp2p's peerstore
// and lives in the rascal (rlyRdvPeers), because the peerstore is libp2p's and
// this package may not import it.
func testPeerFor(rdv string) (string, error) {
	if rdv == rlysig.Label(testPSK, testPeerID) {
		return testPeerID, nil
	}
	return "", fmt.Errorf("rlyback-test: no known peer derives %q", rdv)
}

// feedMeshHandler drives one inbound stream into the handler and returns once
// the handler has finished with it, so a planted record is in the inbox before
// the test looks for it.
func feedMeshHandler(t *testing.T, sig *MeshSignaler, raw string) {
	t.Helper()
	ours, theirs := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		sig.Handle(theirs)
	}()
	if _, err := io.WriteString(ours, raw); err != nil {
		t.Fatalf("mesh: write inbound record: %v", err)
	}
	ours.Close()
	<-done
}

// ---------------------------------------------------------------------------
// lots: the real lots.Channel over a fake trusted site. Only the SaaS is faked
// — the marker framing and the secretbox envelope are pkg/lots' own.
// ---------------------------------------------------------------------------

type fakeSaaS struct {
	mu    sync.Mutex
	posts []string
}

func (f *fakeSaaS) Name() string { return "fake-saas" }

func (f *fakeSaaS) Post(_ context.Context, content string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.posts = append(f.posts, content)
	return nil
}

func (f *fakeSaaS) Read(_ context.Context) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.posts...), nil
}

func (f *fakeSaaS) contents() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.posts...)
}

func newLotsHarness(t *testing.T) harness {
	t.Helper()
	be := &fakeSaaS{}
	cadence := make(chan time.Time, 4)
	sig := NewLotsSignaler(testPSK, be, cadence)
	// The planting channel is built exactly the way the signaler builds its own
	// — same backend, same derived signaling key — so a plant is indistinguish-
	// able from a partner's post and the replant below is a real replant rather
	// than a value the channel would have rejected anyway.
	planter := lots.NewChannel(be, lotsSignalPSK(testPSK))
	return harness{
		name:      "lots",
		sig:       sig,
		publishes: true,
		tick:      func() { cadence <- time.Now() },
		plant: func(t *testing.T, label, value string) {
			t.Helper()
			if err := planter.Send(context.Background(), []byte(rlysig.EncodeRecord(label, value))); err != nil {
				t.Fatalf("lots: plant: %v", err)
			}
		},
	}
}

// ---------------------------------------------------------------------------
// polling: the existing task/result frames, which reach this backend as the
// payload strings the agent's poll loop already received and submits.
// ---------------------------------------------------------------------------

func newPollingHarness(t *testing.T) harness {
	t.Helper()
	feed := make(chan string, 8)
	// Loopback submit: in a deployment the published record goes up to the
	// controller in a result frame and comes back down to the partner in a task
	// frame. Looping the two directions together is what makes one process able
	// to observe a round trip; nothing in the backend can tell the difference.
	submit := func(_ context.Context, payload string) error {
		select {
		case feed <- payload:
			return nil
		default:
			return errors.New("test feed is full")
		}
	}
	sig := NewPollingSignaler(testPSK, feed, submit)
	return harness{
		name:      "polling",
		sig:       sig,
		publishes: true,
		plant: func(t *testing.T, label, value string) {
			t.Helper()
			select {
			case feed <- rlysig.EncodeRecord(label, value):
			default:
				t.Fatalf("polling: plant: feed is full")
			}
		},
	}
}

// ---------------------------------------------------------------------------
// teamslog: the local-log poll. The fake drains like the real Reader does —
// Poll returns only what it has not returned before.
// ---------------------------------------------------------------------------

func newTeamsLogHarness(t *testing.T) harness {
	t.Helper()
	var mu sync.Mutex
	var queued []teamsc2.Command
	n := 0
	poll := func(_ context.Context) ([]teamsc2.Command, error) {
		mu.Lock()
		defer mu.Unlock()
		out := queued
		queued = nil
		return out, nil
	}
	cadence := make(chan time.Time, 4)
	sig := NewTeamsLogSignaler(testPSK, poll, cadence)
	return harness{
		name:      "teamslog",
		sig:       sig,
		publishes: false,
		tick:      func() { cadence <- time.Now() },
		plant: func(t *testing.T, label, value string) {
			t.Helper()
			mu.Lock()
			defer mu.Unlock()
			n++
			queued = append(queued, teamsc2.Command{
				OpID:  "12D3KooWoperator",
				CmdID: fmt.Sprintf("corr-%d", n),
				Cmd:   rlysig.EncodeRecord(label, value),
			})
		},
	}
}

// ---------------------------------------------------------------------------
// The behaviour every backend shares.
// ---------------------------------------------------------------------------

func TestEachBackendRoundTripsAFrame(t *testing.T) {
	for _, build := range harnesses {
		h := build(t)
		t.Run(h.name, func(t *testing.T) {
			sealed := mustSeal(t, freshFrameAt(labelA), testPSK)

			h.put(t, labelA, sealed)
			h.release()

			got, err := h.sig.Await(context.Background(), labelA, settle)
			if err != nil {
				t.Fatalf("Await: %v", err)
			}
			if got != sealed {
				t.Errorf("Await returned %q, want the published frame %q", got, sealed)
			}
			// The value has to survive as the exact string that was sealed, or
			// the caller's OpenFrame fails on a frame that was never corrupted.
			f, err := rlysig.OpenFrame(got, testPSK, rlysig.DefaultMaxAge)
			if err != nil {
				t.Fatalf("OpenFrame on the awaited value: %v", err)
			}
			if f.Addr != testAddr {
				t.Errorf("address came back as %q, want %q", f.Addr, testAddr)
			}
			if h.sig.Name() != h.name {
				t.Errorf("Name() = %q, want %q", h.sig.Name(), h.name)
			}
			if strings.Contains(h.sig.Name(), labelA) || strings.Contains(h.sig.Name(), testPSK) {
				t.Errorf("Name() is not a fixed non-secret word: %q", h.sig.Name())
			}
		})
	}
}

func TestTeamsLogPublishIsRefused(t *testing.T) {
	var polled int
	poll := func(context.Context) ([]teamsc2.Command, error) {
		polled++
		return nil, nil
	}
	sig := NewTeamsLogSignaler(testPSK, poll, make(chan time.Time))

	err := sig.Publish(context.Background(), labelA, testRdv, mustSeal(t, freshFrameAt(labelA), testPSK))
	if err == nil {
		t.Fatal("Publish succeeded on an inbound-only channel")
	}
	if !errors.Is(err, ErrInboundOnly) {
		t.Errorf("error is not ErrInboundOnly: %v", err)
	}
	checkErrorHygiene(t, err)
	// A misconfiguration has to read as one. "inbound" is the word that tells an
	// operator the channel direction is the problem, not the frame.
	if !strings.Contains(err.Error(), "inbound") {
		t.Errorf("error does not say the channel is inbound only: %q", err)
	}
	if polled != 0 {
		t.Errorf("a refused Publish read the log %d times", polled)
	}
}

// TestTeamsLogSaysWhenItAteACommand covers the one hazard this backend cannot
// remove: it consumes what the poll hands it, and pkg/teamsc2's Reader hands
// each message out once, so a log shared with the command path loses a command
// to every Await window. The shim CommandPoll documents as the required wiring
// is what avoids it; what is asserted here is that the wiring it forbids is
// loud rather than silent.
func TestTeamsLogSaysWhenItAteACommand(t *testing.T) {
	var mu sync.Mutex
	queued := []teamsc2.Command{
		{OpID: "12D3KooWoperator", CmdID: "corr-1", Cmd: "whoami"},
		{OpID: "12D3KooWoperator", CmdID: "corr-2", Cmd: "cat /etc/passwd"},
	}
	poll := func(context.Context) ([]teamsc2.Command, error) {
		mu.Lock()
		defer mu.Unlock()
		out := queued
		queued = nil
		return out, nil
	}
	cadence := make(chan time.Time, 2)
	sig := NewTeamsLogSignaler(testPSK, poll, cadence)
	cadence <- time.Now()

	got, err := sig.Await(context.Background(), labelA, 300*time.Millisecond)
	if err == nil {
		t.Fatalf("Await returned %q from a poll that held no records", got)
	}
	checkErrorHygiene(t, err)
	if !strings.Contains(err.Error(), "consumed 2 message(s)") {
		t.Errorf("the error does not report the two operator commands this backend ate: %v", err)
	}

	// Falsification: the same backend, given records instead of commands, says
	// nothing about consuming anything — so the report above is about those
	// payloads and not a sentence every timeout carries. It also pins the count
	// to this wait: the previous wait's two are not reported again.
	mu.Lock()
	queued = []teamsc2.Command{{OpID: "12D3KooWoperator", CmdID: "corr-3", Cmd: rlysig.EncodeRecord(labelB, mustSeal(t, freshFrameAt(labelB), testPSK))}}
	mu.Unlock()
	cadence <- time.Now()
	if _, err := sig.Await(context.Background(), labelA, 300*time.Millisecond); err == nil {
		t.Fatal("Await returned a frame published at another label")
	} else if strings.Contains(err.Error(), "consumed") {
		t.Errorf("a poll of records was reported as eating a command: %v", err)
	}
}

func TestLotsSignalerDoesNotUseTheBeaconChannel(t *testing.T) {
	be := &fakeSaaS{}
	sig := NewLotsSignaler(testPSK, be, make(chan time.Time))
	sealed := mustSeal(t, freshFrameAt(labelA), testPSK)
	if err := sig.Publish(context.Background(), labelA, testRdv, sealed); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	posts := be.contents()
	if len(posts) != 1 {
		t.Fatalf("got %d posts, want 1", len(posts))
	}

	beaconOpen, beaconClose := keyderiv.Marker(testPSK, "lots-marker")
	signalOpen, signalClose := keyderiv.Marker(lotsSignalPSK(testPSK), "lots-marker")
	if signalOpen == beaconOpen || signalClose == beaconClose {
		t.Errorf("signaling marker %s equals the beacon's %s", signalOpen, beaconOpen)
	}
	if strings.Contains(posts[0], beaconOpen) {
		t.Errorf("post carries the beacon marker %s: %q", beaconOpen, posts[0])
	}
	if !strings.Contains(posts[0], signalOpen) {
		t.Errorf("post does not carry the signaling marker %s: %q", signalOpen, posts[0])
	}

	// The marker is the visible half. The half that matters is that the agent
	// beacon's and the operator's read loops — Channel.Recv on the LoTS key,
	// which returns every payload that decrypts under it with no type
	// discrimination — never see a signaling frame at all.
	beacon := lots.NewChannel(be, testPSK)
	seen, err := beacon.Recv(context.Background())
	if err != nil {
		t.Fatalf("beacon Recv: %v", err)
	}
	if len(seen) != 0 {
		t.Errorf("the beacon channel read %d signaling payloads, want 0", len(seen))
	}
}

func TestAwaitIgnoresAForeignLabel(t *testing.T) {
	for _, build := range harnesses {
		h := build(t)
		t.Run(h.name, func(t *testing.T) {
			sealed := mustSeal(t, freshFrameAt(labelB), testPSK)
			h.plant(t, labelB, sealed)
			h.release()

			if got, err := h.sig.Await(context.Background(), labelA, ignore); err == nil {
				t.Fatalf("Await at one label returned another label's frame: %q", got)
			} else {
				checkErrorHygiene(t, err)
			}

			// Falsification: the frame was there all along and is still there —
			// the first Await skipped it rather than consuming or rejecting it,
			// which is what makes the miss attributable to the label.
			h.release()
			got, err := h.sig.Await(context.Background(), labelB, settle)
			if err != nil {
				t.Fatalf("Await at the label the frame belongs to: %v", err)
			}
			if got != sealed {
				t.Errorf("Await returned %q, want %q", got, sealed)
			}
		})
	}
}

// TestAwaitRejectsAReplantedFrame is the enforcement point for the one check
// OpenFrame documents and cannot make. A frame sealed for one rendezvous and
// moved to another opens cleanly — same PSK, fresh, valid address — so without
// the label comparison the caller dials a different peer's allocation.
func TestAwaitRejectsAReplantedFrame(t *testing.T) {
	for _, build := range harnesses {
		h := build(t)
		t.Run(h.name, func(t *testing.T) {
			// Sealed for labelA. Nothing about it is forged or stale.
			sealed := mustSeal(t, freshFrameAt(labelA), testPSK)
			if f, err := rlysig.OpenFrame(sealed, testPSK, rlysig.DefaultMaxAge); err != nil {
				t.Fatalf("the frame being replanted does not even open: %v", err)
			} else if f.Label != labelA {
				t.Fatalf("frame carries label %q, want %q", f.Label, labelA)
			}

			// Planted where labelB is read.
			h.plant(t, labelB, sealed)
			h.release()

			if got, err := h.sig.Await(context.Background(), labelB, ignore); err == nil {
				t.Fatalf("Await accepted a frame sealed for another rendezvous: %q", got)
			} else {
				checkErrorHygiene(t, err)
			}

			// Falsification: the same frame at its own label is accepted. The
			// rejection above is therefore about where the frame was found, not
			// about the frame.
			h.plant(t, labelA, sealed)
			h.release()
			got, err := h.sig.Await(context.Background(), labelA, settle)
			if err != nil {
				t.Fatalf("Await at the frame's own label: %v", err)
			}
			if got != sealed {
				t.Errorf("Await returned %q, want %q", got, sealed)
			}
		})
	}
}

func TestAwaitSkipsStaleAndTakesTheFresh(t *testing.T) {
	for _, build := range harnesses {
		h := build(t)
		t.Run(h.name, func(t *testing.T) {
			// A previous pairing's address, left in the drop. The relay
			// allocation it names is long gone; dialing it is the failure the
			// freshness window exists to prevent.
			old := freshFrameAt(labelA)
			old.Issued = time.Now().Add(-10 * time.Minute)
			old.Nonce = 1
			stale := mustSeal(t, old, testPSK)
			if _, err := rlysig.OpenFrame(stale, testPSK, rlysig.DefaultMaxAge); !errors.Is(err, rlysig.ErrStale) {
				t.Fatalf("the frame meant to be stale is not: %v", err)
			}

			fresh := freshFrameAt(labelA)
			fresh.Nonce = 2
			sealed := mustSeal(t, fresh, testPSK)

			h.plant(t, labelA, stale)
			h.plant(t, labelA, sealed)
			h.release()
			h.release()

			got, err := h.sig.Await(context.Background(), labelA, settle)
			if err != nil {
				t.Fatalf("Await: %v", err)
			}
			if got == stale {
				t.Fatal("Await returned the previous pairing's stale frame")
			}
			if got != sealed {
				t.Fatalf("Await returned %q, want the fresh frame %q", got, sealed)
			}
		})
	}
}

// TestAwaitIgnoresAForeignPayload covers the common path rather than the
// exception: most of what sits on a shared channel is not a frame at all.
func TestAwaitIgnoresAForeignPayload(t *testing.T) {
	for _, build := range harnesses {
		h := build(t)
		t.Run(h.name, func(t *testing.T) {
			// Somebody else's content at a label we happen to share: a frame
			// under a different engagement's PSK.
			foreign := mustSeal(t, freshFrameAt(labelA), otherPSK)
			h.plant(t, labelA, foreign)
			h.release()

			if got, err := h.sig.Await(context.Background(), labelA, ignore); err == nil {
				t.Fatalf("Await returned another deployment's frame: %q", got)
			} else {
				checkErrorHygiene(t, err)
			}

			// Falsification: our own frame at the same label still arrives, so
			// the foreign one was skipped and not treated as a poisoned label.
			sealed := mustSeal(t, freshFrameAt(labelA), testPSK)
			h.plant(t, labelA, sealed)
			h.release()
			if got, err := h.sig.Await(context.Background(), labelA, settle); err != nil {
				t.Fatalf("Await after a foreign payload: %v", err)
			} else if got != sealed {
				t.Errorf("Await returned %q, want %q", got, sealed)
			}
		})
	}
}

func TestAwaitHonoursItsContext(t *testing.T) {
	for _, build := range harnesses {
		h := build(t)
		t.Run(h.name, func(t *testing.T) {
			before := goroutines()

			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			start := time.Now()
			got, err := h.sig.Await(ctx, labelA, time.Hour)
			elapsed := time.Since(start)

			if err == nil {
				t.Fatalf("Await on a cancelled context returned %q", got)
			}
			if got != "" {
				t.Errorf("Await returned both a value %q and an error %v", got, err)
			}
			if elapsed > time.Second {
				t.Errorf("Await took %v to honour a cancelled context", elapsed)
			}
			if !errors.Is(err, context.Canceled) {
				t.Errorf("error does not carry context.Canceled: %v", err)
			}
			checkErrorHygiene(t, err)
			assertNoNewGoroutines(t, before)
		})
	}
}

// TestBackendsAddNoNewTimer is two assertions of unequal strength, and the
// difference is worth naming.
//
// For the two cadence-driven backends it is a real behavioural test: the value
// is in the channel, the cadence is withheld, and nothing is read. A backend
// with a ticker of its own would read anyway and the test would fail.
//
// For mesh and polling there is no cadence to withhold — they are push-driven,
// and a backend that woke on a timer would still find exactly what the inbox or
// the feed holds. So for those two the property is only enforced by the source
// check below and the goroutine count, neither of which is as strong.
func TestBackendsAddNoNewTimer(t *testing.T) {
	for _, build := range harnesses {
		h := build(t)
		if h.tick == nil {
			continue
		}
		t.Run(h.name, func(t *testing.T) {
			sealed := mustSeal(t, freshFrameAt(labelA), testPSK)
			h.plant(t, labelA, sealed)

			// No tick: the frame is readable on the channel and the backend must
			// not go looking for it on a cadence of its own invention.
			if got, err := h.sig.Await(context.Background(), labelA, 300*time.Millisecond); err == nil {
				t.Fatalf("Await read the channel without a tick: %q", got)
			}

			// Falsification: one tick and the same frame arrives, so the miss
			// above was the withheld cadence and not an unreadable channel.
			h.tick()
			if got, err := h.sig.Await(context.Background(), labelA, settle); err != nil {
				t.Fatalf("Await after one tick: %v", err)
			} else if got != sealed {
				t.Errorf("Await returned %q, want %q", got, sealed)
			}
		})
	}
}

// TestNoBackendStartsATickerOrLogs is a source check, not a runtime one: it
// reads the four backend files and the shared machinery they call and asserts
// they contain no ticker construction and no logger. It is here because the two
// properties it covers are absolute (no backend may ever start its own cadence,
// and a skipped foreign payload must produce no log line) and a runtime test
// can only sample them — for the two push-driven backends it cannot even do
// that.
//
// backends.go is read across the package boundary because the Await loop every
// backend runs is there, and a ticker introduced into it would be a cadence in
// all four of them at once. A relative path is the honest way to say "this
// property spans the two packages"; a copy of the check in pkg/rlysig would
// assert it for a file whose only callers are here.
func TestNoBackendStartsATickerOrLogs(t *testing.T) {
	files := []string{
		filepath.Join("..", "rlysig", "backends.go"),
		"mesh.go", "lots.go", "polling.go", "teamslog.go",
	}
	banned := []string{"time.NewTicker", "time.Tick(", "time.AfterFunc", "pkg/logger", "logger."}
	for _, name := range files {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		for _, b := range banned {
			if strings.Contains(string(src), b) {
				t.Errorf("%s contains %q", name, b)
			}
		}
	}
}

func TestPublishRefusesAValueTooBigForTheChannel(t *testing.T) {
	oversize := strings.Repeat("A", rlysig.MaxSealedLen+1)
	for _, build := range harnesses {
		h := build(t)
		if !h.publishes {
			continue
		}
		t.Run(h.name, func(t *testing.T) {
			err := h.sig.Publish(context.Background(), labelA, testRdv, oversize)
			if err == nil {
				t.Fatal("Publish accepted a value longer than a channel carries whole")
			}
			checkErrorHygiene(t, err)

			// Nothing may have reached the channel: a value that cannot be
			// carried whole must be refused at the publisher, where the mistake
			// is fixable, rather than cut on the way out.
			h.release()
			if got, err := h.sig.Await(context.Background(), labelA, ignore); err == nil {
				t.Errorf("a refused Publish still put %q on the channel", got)
			}
		})
	}
}

func TestPublishRefusesAMalformedLabel(t *testing.T) {
	sealed := mustSeal(t, freshFrameAt(labelA), testPSK)
	for _, build := range harnesses {
		h := build(t)
		if !h.publishes {
			continue
		}
		t.Run(h.name, func(t *testing.T) {
			for _, label := range []string{"", "short", strings.ToUpper(labelA), labelA + "0"} {
				err := h.sig.Publish(context.Background(), label, testRdv, sealed)
				if err == nil {
					t.Errorf("Publish accepted label %q", label)
					continue
				}
				checkErrorHygiene(t, err)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Single-piece capacity. MaxSealedLen is the design's figure for what every one
// of these channels carries whole; nothing in the tree had measured it. One
// assertion per backend turns the assumption into a measurement.
// ---------------------------------------------------------------------------

// longestSealed is a frame at the very top of the budget: MaxAddrLen address,
// MaxSealedLen sealed. Measuring anywhere below the cap would leave the top of
// the budget — the only part that can fail — untested.
func longestSealed(t *testing.T, label string) string {
	t.Helper()
	s := mustSeal(t, rlysig.Frame{Label: label, Addr: longestAddr, Issued: time.Now(), Nonce: 11}, testPSK)
	if len(s) != rlysig.MaxSealedLen {
		t.Fatalf("the frame meant to be at the cap is %d characters, want %d", len(s), rlysig.MaxSealedLen)
	}
	return s
}

func TestMeshCarriesAWholeFrame(t *testing.T) {
	h := newMeshHarness(t)
	sealed := longestSealed(t, labelA)
	rec := rlysig.EncodeRecord(labelA, sealed)
	t.Logf("mesh: one stream record of %d bytes carries a %d-character frame (cap %d)",
		len(rec)+1, len(sealed), rlysig.MaxRecordLen)
	if len(rec) > rlysig.MaxRecordLen {
		t.Fatalf("record of %d bytes exceeds the %d a stream record carries", len(rec), rlysig.MaxRecordLen)
	}

	if err := h.sig.Publish(context.Background(), labelA, testRdv, sealed); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	got, err := h.sig.Await(context.Background(), labelA, settle)
	if err != nil {
		t.Fatalf("Await: %v", err)
	}
	if got != sealed {
		t.Fatalf("frame came back cut or altered: %d characters, want %d", len(got), len(sealed))
	}

	// Falsification: one character more than the cap does not pass. Without
	// this the capacity assertion would hold for any limit at or above 178.
	sig := h.sig.(*MeshSignaler)
	feedMeshHandler(t, sig, rlysig.EncodeRecord(labelA, sealed+"A")+"\n")
	if got, err := sig.Await(context.Background(), labelA, ignore); err == nil {
		t.Errorf("an oversize record was accepted: %q", got)
	}
}

// THE MESH BACKEND ADDRESSES ITS RECORD BY THE RENDEZVOUS IT IS PUBLISHING
// FOR, which is the second label and never the first.
//
// The first label is where the value is written, and on this channel there is
// nowhere to write: the record is handed to one peer over a stream. The only
// thing in the call that says which peer is the partner's rendezvous, and a
// backend that dialled the peer behind the FIRST label would dial whoever
// publishes — which for every real caller is the publishing node itself
// (pkg/rlymesh/mesh.go:971 publishes at Config.SelfLabel).
func TestMeshDialsThePeerTheRendezvousBelongsTo(t *testing.T) {
	var asked []string
	var dialled []string
	var sig *MeshSignaler
	open := func(ctx context.Context, peerID, protoID string) (Stream, error) {
		dialled = append(dialled, peerID)
		ours, theirs := net.Pipe()
		go sig.Handle(theirs)
		return ours, nil
	}
	peerFor := func(rdv string) (string, error) {
		asked = append(asked, rdv)
		return testPeerFor(rdv)
	}
	sig = NewMeshSignaler(testPSK, testProtoID, open, peerFor)

	// labelB is this node's own rendezvous here — the one it writes at — and
	// labelA is the partner's.
	sealed := mustSeal(t, freshFrameAt(labelB), testPSK)
	if err := sig.Publish(context.Background(), labelB, labelA, sealed); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if len(asked) != 1 || asked[0] != labelA {
		t.Errorf("the backend resolved %v, want exactly the partner's rendezvous [%s]", asked, labelA)
	}
	if len(dialled) != 1 || dialled[0] != testPeerID {
		t.Errorf("the backend dialled %v, want exactly [%s]", dialled, testPeerID)
	}

	// A rendezvous the resolver does not know is a refused publish and no
	// stream at all, because a stream to the wrong peer is a record delivered
	// to somebody who was not party to the pairing.
	err := sig.Publish(context.Background(), labelB, rlysig.Label(testPSK, "12D3KooWnobodyknowsthisone"), sealed)
	if err == nil {
		t.Fatal("Publish succeeded for a rendezvous the resolver does not know")
	}
	checkErrorHygiene(t, err)
	if len(dialled) != 1 {
		t.Errorf("an unresolvable rendezvous opened %d extra stream(s)", len(dialled)-1)
	}

	// And with no resolver wired at all it refuses rather than dialling
	// something: a nil resolver is a wiring that forgot the mapping, and the
	// error has to say so rather than report a partner that never answered.
	bare := NewMeshSignaler(testPSK, testProtoID, open, nil)
	if err := bare.Publish(context.Background(), labelB, labelA, sealed); err == nil {
		t.Error("a mesh backend with no resolver published")
	} else {
		checkErrorHygiene(t, err)
	}
}

// narrowestTrustedSiteMessage is the shortest single message any shipped LoTS
// backend carries, and what the LoTS capacity measurement is asserted against.
//
// The figure is Notion's. Of the trusted sites pkg/lots ships — Slack, Google
// Sheets, Microsoft Graph (OneDrive files and chat messages), Dropbox, S3, a CDN
// and Notion — Notion is the only one whose documented rest-gap names a
// per-message size cap at all: "Notion caps a rich_text run at 2000 characters,
// so a single message must stay under that" (pkg/lots/notion.go:17-21), and
// Post does send the content as one rich_text run (notion.go:47-59). Every
// other shipped site's single-item limit is an order of magnitude larger — a
// Slack message, a Sheets cell, a Graph chat message, a file body — so Notion is
// the binding constraint on any deployment that might select it, and the only
// one worth encoding.
//
// Asserting against it is what makes the LoTS measurement an assertion at all.
// Channel.Send is one Seal plus one backend.Post by construction
// (pkg/lots/transport.go:112-123) — there is no chunking path at any payload
// size — so "exactly one post" below is true for a megabyte and distinguishes
// nothing. What can actually fail is the expansion: 160 characters of frame
// become 313 characters of message, and a later change to the record framing or
// to the LoTS envelope that pushed that past 2000 would silently break the
// single-piece property on a real Notion deployment. This is the line that
// would notice.
const narrowestTrustedSiteMessage = 2000

func TestLotsCarriesAWholeFrame(t *testing.T) {
	be := &fakeSaaS{}
	cadence := make(chan time.Time, 2)
	sig := NewLotsSignaler(testPSK, be, cadence)
	sealed := longestSealed(t, labelA)

	if err := sig.Publish(context.Background(), labelA, testRdv, sealed); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	posts := be.contents()
	if len(posts) != 1 {
		t.Fatalf("a %d-character frame became %d posts, want 1", len(sealed), len(posts))
	}
	t.Logf("lots: one SaaS message of %d characters (marker-framed, secretbox, base64) carries a %d-character frame, against the %d-character narrowest shipped trusted site",
		len(posts[0]), len(sealed), narrowestTrustedSiteMessage)
	if len(posts[0]) > narrowestTrustedSiteMessage {
		t.Errorf("one message is %d characters, over the %d the narrowest shipped trusted site (Notion — see narrowestTrustedSiteMessage) carries in one piece, so this channel no longer carries a frame whole everywhere it can be configured",
			len(posts[0]), narrowestTrustedSiteMessage)
	}

	cadence <- time.Now()
	got, err := sig.Await(context.Background(), labelA, settle)
	if err != nil {
		t.Fatalf("Await: %v", err)
	}
	if got != sealed {
		t.Fatalf("frame came back cut or altered: %d characters, want %d", len(got), len(sealed))
	}
}

// TestPollingCarriesAWholeFrame puts the record through the real polling server
// and reads what it actually put on the wire, so the measured figure is the task
// frame's, not this test's idea of it.
func TestPollingCarriesAWholeFrame(t *testing.T) {
	srv := polling.NewServer(polling.ServerConfig{
		Addr:      "127.0.0.1:0",
		PSK:       testPSK,
		Endpoints: []string{"/api/v1/sync"},
	}, nil)
	if err := srv.Start(); err != nil {
		t.Fatalf("start polling server: %v", err)
	}
	defer srv.Stop()

	sealed := longestSealed(t, labelA)
	rec := rlysig.EncodeRecord(labelA, sealed)
	srv.QueueCommand("agent-1", "corr-1", rec)

	url := "http://" + srv.ListenAddr() + "/api/v1/sync?id=agent-1"
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	defer resp.Body.Close()
	var body struct {
		Tasks []struct {
			ID   string `json:"id"`
			Data string `json:"data"`
		} `json:"tasks"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode poll response: %v", err)
	}
	if len(body.Tasks) != 1 {
		t.Fatalf("a %d-character record became %d task frames, want 1", len(rec), len(body.Tasks))
	}
	t.Logf("polling: one task frame's data field of %d characters carries a %d-character record holding a %d-character frame",
		len(body.Tasks[0].Data), len(rec), len(sealed))

	payload := openPollingTask(t, body.Tasks[0].Data)
	if payload != rec {
		t.Fatalf("the record came back from the task frame cut or altered: %q", payload)
	}

	// And the backend reads that payload — the exact string the agent's poll
	// loop hands it — back to a whole frame.
	feed := make(chan string, 1)
	sig := NewPollingSignaler(testPSK, feed, nil)
	feed <- payload
	got, err := sig.Await(context.Background(), labelA, settle)
	if err != nil {
		t.Fatalf("Await: %v", err)
	}
	if got != sealed {
		t.Fatalf("frame came back cut or altered: %d characters, want %d", len(got), len(sealed))
	}
}

// openPollingTask mirrors pkg/polling's agent-side decrypt (polling.go:102-129,
// 865-878), because the envelope is unexported there. A mirror that drifted from
// the original fails loudly here — secretbox would not authenticate — so it
// cannot turn into a quiet false pass.
func openPollingTask(t *testing.T, data string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		t.Fatalf("task data is not base64: %v", err)
	}
	if len(raw) < 24+secretbox.Overhead {
		t.Fatalf("task data is %d bytes, too short for the polling envelope", len(raw))
	}
	key := keyderiv.Key32(testPSK, "polling")
	var nonce [24]byte
	copy(nonce[:], raw[:24])
	plain, ok := secretbox.Open(nil, raw[24:], &nonce, &key)
	if !ok {
		t.Fatal("the polling envelope did not authenticate — this mirror has drifted from pkg/polling")
	}
	var cmd struct {
		CmdID   string `json:"cmd_id"`
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(plain, &cmd); err != nil {
		t.Fatalf("task payload is not the task frame's JSON: %v", err)
	}
	return cmd.Payload
}

// TestTeamsLogCarriesAWholeFrame runs the real pkg/teamsc2 Reader over a real
// log file holding a real Teams message, so the measured figure is the
// aria-label attribute's own.
func TestTeamsLogCarriesAWholeFrame(t *testing.T) {
	logPath := fakeTeamsLog(t)

	sealed := longestSealed(t, labelA)
	rec := rlysig.EncodeRecord(labelA, sealed)
	attr, err := teamsc2.EncodeCommand(teamsc2.Command{OpID: "12D3KooWoperator", CmdID: "corr-1", Cmd: rec}, testPSK)
	if err != nil {
		t.Fatalf("seal the Teams command: %v", err)
	}
	t.Logf("teamslog: one aria-label attribute of %d characters carries a %d-character record holding a %d-character frame",
		len(attr), len(rec), len(sealed))
	if !regexp.MustCompile(`^[A-Za-z0-9+/=]+$`).MatchString(attr) {
		t.Errorf("the attribute is not one unbroken base64 run, so the reader cannot extract it whole: %q", attr)
	}

	html := teamsc2.BuildMessageHTML("Sharing the deck from this morning.", attr)
	if strings.Count(html, attr) != 1 {
		t.Fatalf("the message does not carry the attribute whole: %q", html)
	}
	if err := os.WriteFile(logPath, []byte("2026-11-05T09:12:44 inbound "+html+"\n"), 0o600); err != nil {
		t.Fatalf("write log line: %v", err)
	}

	reader, err := teamsc2.NewReader(testPSK, time.Second)
	if err != nil {
		t.Fatalf("build the Teams reader: %v", err)
	}
	cadence := make(chan time.Time, 2)
	sig := NewTeamsLogSignaler(testPSK, reader.Poll, cadence)
	cadence <- time.Now()
	got, err := sig.Await(context.Background(), labelA, settle)
	if err != nil {
		t.Fatalf("Await: %v", err)
	}
	if got != sealed {
		t.Fatalf("frame came back cut or altered: %d characters, want %d", len(got), len(sealed))
	}
}

// fakeTeamsLog creates an empty log file where this platform's Teams keeps one
// and points the environment at it, so pkg/teamsc2's own path resolution and
// extraction run for real. It returns the file to write message HTML into.
func fakeTeamsLog(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	var rel string
	switch runtime.GOOS {
	case "windows":
		t.Setenv("LOCALAPPDATA", root)
		rel = filepath.Join("Packages", "MSTeams_8wekyb3d8bbwe", "LocalCache", "Microsoft", "MSTeams", "Logs", "MSTeams_test.log")
	case "darwin":
		t.Setenv("HOME", root)
		rel = filepath.Join("Library", "Application Support", "Microsoft", "Teams", "logs", "MSTeams_test.log")
	default:
		t.Setenv("HOME", root)
		rel = filepath.Join(".config", "Microsoft", "Microsoft Teams", "IndexedDB", "https_teams.microsoft.com_0.indexeddb.leveldb", "test.log")
	}
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("make the log directory: %v", err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatalf("create the log file: %v", err)
	}
	return path
}

// ---------------------------------------------------------------------------
// shared helpers
// ---------------------------------------------------------------------------

// freshFrameAt is freshFrame with the label the test is about.
func freshFrameAt(label string) rlysig.Frame {
	return rlysig.Frame{Label: label, Addr: testAddr, Issued: time.Now(), Nonce: 7}
}

func goroutines() int { return runtime.NumGoroutine() }

// assertNoNewGoroutines allows the count to settle: the test fakes run a
// handler goroutine per inbound stream, and those end on their own.
func assertNoNewGoroutines(t *testing.T, before int) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		now := runtime.NumGoroutine()
		if now <= before {
			return
		}
		if time.Now().After(deadline) {
			t.Errorf("goroutine count went from %d to %d and stayed there", before, now)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}
