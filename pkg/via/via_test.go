package via

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/capmod"
)

func TestHeaderRoundTrip(t *testing.T) {
	cases := []struct {
		target string
		hops   []string
	}{
		{"dc01.corp.local:389", nil},
		{"10.0.0.5:636", []string{"12D3KooWhop1"}},
		{"[fe80::1]:389", []string{"hopA", "hopB", "hopC"}},
	}
	for _, c := range cases {
		var buf bytes.Buffer
		if err := writeHeader(&buf, c.target, c.hops); err != nil {
			t.Fatalf("writeHeader(%q): %v", c.target, err)
		}
		gotTarget, gotHops, err := readHeader(bufio.NewReader(&buf))
		if err != nil {
			t.Fatalf("readHeader: %v", err)
		}
		if gotTarget != c.target {
			t.Errorf("target = %q want %q", gotTarget, c.target)
		}
		if strings.Join(gotHops, ",") != strings.Join(c.hops, ",") {
			t.Errorf("hops = %v want %v", gotHops, c.hops)
		}
	}
}

// A reader that carries extra payload after the header must leave that payload
// intact for the bridge (buffered-reader correctness).
func TestHeaderLeavesPayload(t *testing.T) {
	var buf bytes.Buffer
	_ = writeHeader(&buf, "host:389", nil)
	buf.WriteString("PAYLOAD-BYTES")
	br := bufio.NewReader(&buf)
	if _, _, err := readHeader(br); err != nil {
		t.Fatal(err)
	}
	rest, _ := io.ReadAll(br)
	if string(rest) != "PAYLOAD-BYTES" {
		t.Errorf("payload after header corrupted: %q", rest)
	}
}

func TestReadHeaderRejectsTooManyHops(t *testing.T) {
	var buf bytes.Buffer
	hops := make([]string, maxHops+1)
	for i := range hops {
		hops[i] = "h"
	}
	// writeHeader itself has no hop cap; readHeader must reject.
	_ = writeHeader(&buf, "host:389", hops)
	if _, _, err := readHeader(bufio.NewReader(&buf)); err == nil {
		t.Error("expected too-many-hops rejection")
	}
}

func TestWriteHeaderRejectsLongTarget(t *testing.T) {
	long := strings.Repeat("a", maxTargetLen+1)
	if err := writeHeader(&bytes.Buffer{}, long, nil); err == nil {
		t.Error("expected long-target rejection")
	}
}

func TestParseHops(t *testing.T) {
	// A couple of real-ish base58 peer IDs would be needed for the happy path;
	// peer.Decode validates, so use a known-valid one.
	const validID = "12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN"

	if hops, err := ParseHops(validID); err != nil || len(hops) != 1 {
		t.Fatalf("single valid id: hops=%v err=%v", hops, err)
	}
	if hops, err := ParseHops(" " + validID + " , " + validID + " "); err != nil || len(hops) != 2 {
		t.Fatalf("csv with spaces: hops=%v err=%v", hops, err)
	}
	if _, err := ParseHops(""); err == nil {
		t.Error("empty should error")
	}
	if _, err := ParseHops("not-a-peer-id"); err == nil {
		t.Error("invalid id should error")
	}
}

func TestDialGuards(t *testing.T) {
	ctx := context.Background()
	if _, err := Dial(ctx, nil, nil, "host:389"); err == nil {
		t.Error("nil node should error")
	}
}

// bridge copies bidirectionally between two connections until one closes.
func TestBridge(t *testing.T) {
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	// bridge glues a2<->b1; data written to a1 should arrive at b2 and vice versa.
	go bridge(a2, b1)

	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := a1.Write([]byte("ping")); err != nil {
			t.Errorf("write a1: %v", err)
			return
		}
		got := make([]byte, 4)
		if _, err := io.ReadFull(b2, got); err != nil {
			t.Errorf("read b2: %v", err)
			return
		}
		if string(got) != "ping" {
			t.Errorf("got %q want ping", got)
		}
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("bridge timed out")
	}
	_ = a1.Close()
	_ = b2.Close()
}

// TestViaAddrAndStreamConnAddrs covers the net.Addr adapter surface used when a
// libp2p stream is presented as a net.Conn to the ldap/smb/winrm transports.
// These are trivial but real: SetDeadline consumers and error messages read them.
func TestViaAddrAndStreamConnAddrs(t *testing.T) {
	var a viaAddr = "libp2p-via"
	if a.Network() != "libp2p-via" {
		t.Errorf("Network() = %q, want libp2p-via", a.Network())
	}
	if a.String() != "libp2p-via" {
		t.Errorf("String() = %q, want libp2p-via", a.String())
	}

	// streamConn embeds a nil Stream here; we only exercise the addr overrides,
	// which do not touch the embedded stream.
	sc := &streamConn{}
	if got := sc.LocalAddr().String(); got != "libp2p-via" {
		t.Errorf("LocalAddr() = %q, want libp2p-via", got)
	}
	if got := sc.RemoteAddr().Network(); got != "libp2p-via" {
		t.Errorf("RemoteAddr().Network() = %q, want libp2p-via", got)
	}
}

// A failed exit-hop dial used to be reported as one opaque status byte, so the
// operator could not tell a port that refuses from a NAME that will not resolve on
// the forward peer — the latter being the common case, because the rascal resolves
// over DoH by default and a public resolver cannot see internal/container names.
// The forwarder now appends a short classified reason; these tests pin the
// classification and the no-leak rule.
func TestDialFailReason_Classification(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"dns", errors.New("dial tcp: lookup fld-a-r2 on 1.1.1.1:443: no such host"), "name did not resolve"},
		{"refused", errors.New("dial tcp 10.0.0.5:445: connect: connection refused"), "connection refused"},
		{"timeout", errors.New("dial tcp 10.0.0.5:445: i/o timeout"), "no route / timed out"},
		{"unreachable", errors.New("dial tcp 10.0.0.5:445: connect: network is unreachable"), "no route / timed out"},
		{"other", errors.New("some unexpected transport failure"), "dial failed"},
	}
	for _, c := range cases {
		got := dialFailReason(c.err)
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: dialFailReason = %q, want it to contain %q", c.name, got, c.want)
		}
	}
	if dialFailReason(nil) != "" {
		t.Error("a nil error must produce no reason")
	}
}

// The reason is a hint, not a leak: the raw dial error (which can carry the
// resolver's address and other host detail) must never be passed through.
func TestDialFailReason_DoesNotLeakTheRawError(t *testing.T) {
	err := errors.New("dial tcp: lookup secret-internal-host.corp.local on 10.9.8.7:53: no such host")
	got := dialFailReason(err)
	for _, leak := range []string{"secret-internal-host", "10.9.8.7", "corp.local"} {
		if strings.Contains(got, leak) {
			t.Errorf("reason %q leaked %q from the raw error", got, leak)
		}
	}
}

func TestReadReasonTrailer(t *testing.T) {
	if got := readReasonTrailer(strings.NewReader("connection refused")); got != "connection refused" {
		t.Errorf("readReasonTrailer = %q", got)
	}
	// No trailer (an older forward peer) must read back as empty, so the caller
	// falls back to the original message instead of erroring.
	if got := readReasonTrailer(strings.NewReader("")); got != "" {
		t.Errorf("empty trailer = %q, want empty", got)
	}
	// Over-long input is truncated, never unbounded.
	long := strings.Repeat("x", maxReasonTrailer*3)
	if got := readReasonTrailer(strings.NewReader(long)); len(got) > maxReasonTrailer {
		t.Errorf("trailer not bounded: got %d bytes, cap %d", len(got), maxReasonTrailer)
	}
}

// mesh.dial's contract (pkg/capmod) states the longest chain it accepts so that
// a module need not know this package. If the two caps differed, a chain the
// module is allowed to ask for would be refused here only at the dial, after the
// operator's command had already started.
func TestMaxHopsMatchesTheModuleContract(t *testing.T) {
	if maxHops != capmod.MaxDialHops {
		t.Errorf("via.maxHops = %d, capmod.MaxDialHops = %d: a chain the module may request is one the agent refuses (or the reverse)", maxHops, capmod.MaxDialHops)
	}
}
