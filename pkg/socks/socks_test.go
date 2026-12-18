package socks

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCryptoRandInt_Bounds(t *testing.T) {
	// [min, max): every draw must be in range.
	for i := 0; i < 2000; i++ {
		v := cryptoRandInt(padMinBytes, padMaxBytes)
		if v < padMinBytes || v >= padMaxBytes {
			t.Fatalf("cryptoRandInt(%d,%d) = %d, out of [%d,%d)", padMinBytes, padMaxBytes, v, padMinBytes, padMaxBytes)
		}
	}
	// Degenerate ranges clamp to min rather than panicking on a zero/negative modulus.
	if got := cryptoRandInt(5, 5); got != 5 {
		t.Fatalf("cryptoRandInt(5,5) = %d, want 5", got)
	}
	if got := cryptoRandInt(10, 3); got != 10 {
		t.Fatalf("cryptoRandInt(10,3) = %d, want 10 (max<=min clamps to min)", got)
	}
}

func TestProxyConfigDefaults_FillsZeroValues(t *testing.T) {
	var c ProxyConfig
	c.defaults()
	if c.Port != 1080 {
		t.Errorf("Port default = %d, want 1080", c.Port)
	}
	if c.BindAddr != "127.0.0.1" {
		t.Errorf("BindAddr default = %q, want 127.0.0.1", c.BindAddr)
	}
	if c.RotateInterval != defaultRotateInterval {
		t.Errorf("RotateInterval default = %v, want %v", c.RotateInterval, defaultRotateInterval)
	}
	if c.RotateBytes != defaultRotateBytes {
		t.Errorf("RotateBytes default = %d, want %d", c.RotateBytes, defaultRotateBytes)
	}
}

func TestProxyConfigDefaults_PreservesSetValues(t *testing.T) {
	c := ProxyConfig{
		Port:           9999,
		BindAddr:       "0.0.0.0",
		RotateInterval: 5 * time.Second,
		RotateBytes:    1234,
	}
	c.defaults()
	if c.Port != 9999 || c.BindAddr != "0.0.0.0" || c.RotateInterval != 5*time.Second || c.RotateBytes != 1234 {
		t.Errorf("defaults() clobbered an explicitly-set value: %+v", c)
	}
}

// rw adapts a reader and a writer into a single io.ReadWriter for relay().
type rw struct {
	io.Reader
	io.Writer
}

func TestRelay_PlainBidirectionalRoundTrip(t *testing.T) {
	const fromA = "hello-from-A"
	const fromB = "hi-B"

	var toA, toB strings.Builder
	a := rw{Reader: strings.NewReader(fromA), Writer: &toA}
	b := rw{Reader: strings.NewReader(fromB), Writer: &toB}

	// relay copies b.Reader -> a.Writer and a.Reader -> b.Writer, blocking until
	// both source readers hit EOF.
	total := relay(a, b)

	if toB.String() != fromA {
		t.Errorf("A's data did not reach B: got %q, want %q", toB.String(), fromA)
	}
	if toA.String() != fromB {
		t.Errorf("B's data did not reach A: got %q, want %q", toA.String(), fromB)
	}
	if want := int64(len(fromA) + len(fromB)); total != want {
		t.Errorf("relay reported %d bytes, want %d", total, want)
	}
}

func TestJitterSleep_NoOpOnNonPositiveRange(t *testing.T) {
	// max<=min must return immediately without sleeping or panicking.
	start := time.Now()
	jitterSleep(10*time.Millisecond, 10*time.Millisecond)
	jitterSleep(20*time.Millisecond, 5*time.Millisecond)
	if elapsed := time.Since(start); elapsed > 2*time.Millisecond {
		t.Errorf("jitterSleep with non-positive range slept %v, expected ~0", elapsed)
	}
}

func TestJitterSleep_BoundedForPositiveRange(t *testing.T) {
	start := time.Now()
	jitterSleep(0, 15*time.Millisecond)
	// Upper bound generous to avoid CI flakiness; the point is it returns and
	// does not exceed max by a wide margin.
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Errorf("jitterSleep(0,15ms) took %v, unexpectedly long", elapsed)
	}
}

// TestPaddedStream_FramesOnWireButStripsOnRead is the regression test for the
// padding defect: bytes on the wire must be padded (larger than, and not equal
// to, the plaintext) yet Read must recover the exact plaintext.
func TestPaddedStream_FramesOnWireButStripsOnRead(t *testing.T) {
	var wire bytes.Buffer
	msg := []byte("payload-bytes-that-must-survive")

	if _, err := newPaddedStream(&wire).Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}

	// The wire form is framed + padded: strictly larger than the plaintext, and
	// the header's payload-length field must equal len(msg).
	if wire.Len() <= len(msg) {
		t.Fatalf("wire not padded: %d bytes for a %d-byte payload", wire.Len(), len(msg))
	}
	if got := binary.BigEndian.Uint16(wire.Bytes()[0:2]); int(got) != len(msg) {
		t.Fatalf("frame payload-len header = %d, want %d", got, len(msg))
	}

	// Reading back through a paddedStream recovers the plaintext exactly.
	out := make([]byte, 256)
	n, err := newPaddedStream(&wire).Read(out)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(out[:n]) != string(msg) {
		t.Fatalf("deframed = %q, want %q", out[:n], msg)
	}
}

// TestPaddedStream_RelayRoundTripTransparent drives the full relay path with
// padding enabled over a simulated mesh stream (net.Pipe) and asserts the
// plaintext arrives byte-for-byte — the end-to-end proof that padding no longer
// corrupts proxied traffic.
func TestPaddedStream_RelayRoundTripTransparent(t *testing.T) {
	entryWire, exitWire := net.Pipe()
	defer entryWire.Close()
	defer exitWire.Close()

	entry := newPaddedStream(entryWire) // origin frames plaintext onto the stream
	exit := newPaddedStream(exitWire)   // exit deframes back to plaintext

	// Larger than one relay buffer and not frame-aligned, to exercise reassembly.
	payload := bytes.Repeat([]byte("The quick brown fox jumps. "), 2000)

	writeErr := make(chan error, 1)
	go func() {
		defer entryWire.Close() // EOF to the reader once all frames are written
		for off := 0; off < len(payload); off += 4096 {
			end := off + 4096
			if end > len(payload) {
				end = len(payload)
			}
			if _, err := entry.Write(payload[off:end]); err != nil {
				writeErr <- err
				return
			}
		}
		writeErr <- nil
	}()

	got := make([]byte, 0, len(payload))
	buf := make([]byte, 8192)
	for {
		n, err := exit.Read(buf)
		got = append(got, buf[:n]...)
		if err != nil {
			break
		}
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("writer: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("round-trip corrupted traffic: got %d bytes, want %d", len(got), len(payload))
	}
}

// Tests for the fixed-target (port-forward) mode. It exists because a SOCKS5
// proxy is useless to a client that cannot speak SOCKS, and the one that matters
// is mstsc.exe — Windows' own RDP client has no proxy setting at all. FreeRDP
// has /proxy:socks5://…, so the SOCKS path already served xfreerdp; "use RDP
// against this target" must not depend on which client the operator has.

func TestFixedTargetPayloadMatchesTheExitWireFormat(t *testing.T) {
	cases := []struct {
		host string
		port int
		want []byte
	}{
		// IPv4 → atyp 0x01
		{"10.0.0.5", 3389, []byte{0x01, 10, 0, 0, 5, 0x0D, 0x3D}},
		{"127.0.0.1", 1, []byte{0x01, 127, 0, 0, 1, 0x00, 0x01}},
		{"255.255.255.255", 65535, []byte{0x01, 255, 255, 255, 255, 0xFF, 0xFF}},
		// Hostname → atyp 0x03, length-prefixed, NOT resolved here
		{"dc01.corp.local", 3389, append([]byte{0x03, 15}, append([]byte("dc01.corp.local"), 0x0D, 0x3D)...)},
	}
	for _, c := range cases {
		got, err := FixedTargetPayload(c.host, c.port)
		if err != nil {
			t.Errorf("FixedTargetPayload(%q,%d): %v", c.host, c.port, err)
			continue
		}
		if !bytes.Equal(got, c.want) {
			t.Errorf("FixedTargetPayload(%q,%d) = %v, want %v", c.host, c.port, got, c.want)
		}
	}

	// IPv6 → atyp 0x04 and sixteen bytes.
	got, err := FixedTargetPayload("2001:db8::1", 3389)
	if err != nil {
		t.Fatalf("IPv6: %v", err)
	}
	if got[0] != 0x04 || len(got) != 1+16+2 {
		t.Errorf("IPv6 payload = %v (atyp %#x, %d bytes), want atyp 0x04 and 19 bytes",
			got, got[0], len(got))
	}
}

// A HOSTNAME MUST NOT BE RESOLVED LOCALLY. The SOCKS path says so explicitly
// ("Domain — NEVER resolved locally (OpSec: no DNS leak)"), and a forward that
// resolved it on the operator's machine would both leak the query and risk
// pointing at a different host than the name means on the target network.
func TestForwardDoesNotResolveHostnamesLocally(t *testing.T) {
	// A name that cannot resolve anywhere must still encode successfully: that is
	// only possible if nothing tried to look it up.
	got, err := FixedTargetPayload("this-host-does-not-exist.invalid", 3389)
	if err != nil {
		t.Fatalf("an unresolvable name was refused, which means it was looked up: %v", err)
	}
	if got[0] != 0x03 {
		t.Fatalf("atyp = %#x, want 0x03 (domain) so the EXIT resolves it", got[0])
	}
	if !bytes.Contains(got, []byte("this-host-does-not-exist.invalid")) {
		t.Error("the name is not carried verbatim, so something rewrote it")
	}

	// AND A NAME THAT DOES RESOLVE must still go out as a name. The case above
	// only proves that an UNRESOLVABLE name is not resolved — a falsification run
	// that added net.LookupIP left it green, because the lookup failed and the
	// code fell through to the domain path anyway.
	//
	// "localhost" closes most of that gap but not all of it: on this machine it
	// resolves to [::1 127.0.0.1], v6 FIRST, so a leak that only handles IPv4
	// (ips[0].To4() != nil) also falls through and survives. That shape is caught
	// by TestForwardNeverContactsTheResolver instead, which watches the resolver
	// rather than the output.
	local, err := FixedTargetPayload("localhost", 3389)
	if err != nil {
		t.Fatalf("localhost: %v", err)
	}
	if local[0] != 0x03 {
		t.Errorf("FixedTargetPayload(\"localhost\") used atyp %#x — the name was "+
			"resolved HERE, which leaks the query and may point at a different host "+
			"than the name means on the target network", local[0])
	}
	if !bytes.Contains(local, []byte("localhost")) {
		t.Error("the resolvable name was replaced by an address")
	}
}

func TestFixedTargetPayloadRefusesNonsense(t *testing.T) {
	for _, c := range []struct {
		host string
		port int
		why  string
	}{
		{"10.0.0.5", 0, "port"},
		{"10.0.0.5", -1, "port"},
		{"10.0.0.5", 70000, "port"},
		{"", 3389, "host"},
		{strings.Repeat("a", 256), 3389, "too long"},
	} {
		if _, err := FixedTargetPayload(c.host, c.port); err == nil {
			t.Errorf("FixedTargetPayload(%.20q,%d) was accepted; a forward that listens "+
				"on a bad target is a dead port with no reason given", c.host, c.port)
		} else if !strings.Contains(err.Error(), c.why) {
			t.Errorf("refusal for %.20q:%d says %q, want it to mention %q",
				c.host, c.port, err, c.why)
		}
	}
}

// Start must refuse a bad forward target rather than opening a listener that
// fails on first use — the operator would see a port that accepts and then
// hangs up, with nothing said.
func TestStartRefusesABadForwardTargetUpFront(t *testing.T) {
	cfg := ProxyConfig{
		ExitPeer:    "12D3KooWRvdXkwJ2E5FxSQQrY1JyBNstCqQytMueRoXCYnda1ksy",
		ForwardHost: "10.0.0.5",
		ForwardPort: 99999,
	}
	if _, err := Start(nil, cfg); err == nil {
		t.Fatal("Start accepted an out-of-range forward port")
	} else if !strings.Contains(err.Error(), "port") {
		t.Errorf("err = %v, want the port named", err)
	}
}

// And the SOCKS mode must be untouched: a config without a forward target has
// no fixed target, so handleClient still performs the handshake.
func TestNoForwardTargetLeavesSocksModeAlone(t *testing.T) {
	if _, err := FixedTargetPayload("", 0); err == nil {
		t.Error("an empty forward target encoded successfully; Start uses exactly this " +
			"to decide the mode, so it must not succeed")
	}
}

// A forward target must never be resolved on the operator's machine, and this
// test watches the RESOLVER instead of the encoded output — because the output
// cannot see every leak.
//
// WHY THE OUTPUT IS NOT ENOUGH. TestForwardDoesNotResolveHostnamesLocally feeds
// in names and checks that atyp stays 0x03. A falsification run inserted a real
// leak (net.LookupIP, taking the first IPv4) and that test stayed green: the
// names available to it resolve v6-first here, so the leaky branch was never
// entered. The test was passing for a reason unrelated to the property.
//
// net.DefaultResolver.Dial is only consulted by the pure-Go resolver, and
// PreferGo forces it even on macOS where cgo would otherwise answer. A name that
// is not in /etc/hosts must therefore go through this hook — measured at 8 dials
// for dc01.corp.local — so zero dials is proof that nothing looked it up.
func TestForwardNeverContactsTheResolver(t *testing.T) {
	var dials atomic.Int32
	// Only the two fields are saved and restored: net.Resolver carries a mutex,
	// so copying the struct is a vet error and a real hazard.
	savedPreferGo, savedDial := net.DefaultResolver.PreferGo, net.DefaultResolver.Dial
	net.DefaultResolver.PreferGo = true
	net.DefaultResolver.Dial = func(ctx context.Context, nw, addr string) (net.Conn, error) {
		dials.Add(1)
		return nil, fmt.Errorf("the resolver must not be used for a forward target")
	}
	t.Cleanup(func() {
		net.DefaultResolver.PreferGo, net.DefaultResolver.Dial = savedPreferGo, savedDial
	})

	// Not in /etc/hosts, so any resolution attempt has to dial.
	const name = "dc01.corp.local"
	got, err := FixedTargetPayload(name, 3389)
	n := dials.Load()
	if err != nil {
		t.Fatalf("FixedTargetPayload(%q): %v", name, err)
	}
	if n != 0 {
		t.Errorf("the resolver was dialled %d times while encoding a forward target: "+
			"that leaks the query to the operator's own DNS and risks pointing at a "+
			"different host than the name means on the target network", n)
	}
	if got[0] != 0x03 {
		t.Errorf("atyp = %#x, want 0x03 so the EXIT resolves the name", got[0])
	}
}
