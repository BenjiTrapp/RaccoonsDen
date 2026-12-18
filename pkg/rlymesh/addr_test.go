//go:build relayalt

package rlymesh

import (
	"crypto/rand"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"

	"internal/sync-mesh/pkg/yggmesh"
)

// testPSK is the one PSK these tests register under. Registration is
// process-global and cannot be undone, so every test that needs the protocol in
// the table goes through mustBeRegistered with this PSK.
const testPSK = "a"

// mustBeRegistered puts the flag protocol in the multiaddr table. Register
// refuses every call after the first by design, so a test that is not the first
// to call it accepts ErrAlreadyRegistered — which is also what the second pass
// of -count=2 sees, and what any caller that may legitimately run twice does.
func mustBeRegistered(t *testing.T) {
	t.Helper()
	if err := Register(testPSK); err != nil && !errors.Is(err, ErrAlreadyRegistered) {
		t.Fatalf("Register(%q): %v", testPSK, err)
	}
}

func relayed(t *testing.T) *net.UDPAddr {
	t.Helper()
	return &net.UDPAddr{IP: net.IPv4(52, 113, 194, 132), Port: 54321}
}

func TestProtocolNameIsPSKDerived(t *testing.T) {
	if ProtocolName("a") != ProtocolName("a") {
		t.Error("the same PSK produced two different names")
	}
	if ProtocolName("a") == ProtocolName("b") {
		t.Error("two different PSKs produced the same name")
	}
	if got := ProtocolName(""); got != "rly" {
		t.Errorf("ProtocolName(%q) = %q, want %q", "", got, "rly")
	}
	// A derived name that still spelled out the technology would defeat the
	// derivation: the point is that no fixed string identifies this transport
	// across a fleet.
	for _, psk := range []string{"a", "b", "hunter2", "correct horse"} {
		name := ProtocolName(psk)
		if strings.Contains(name, "rly") || strings.Contains(name, "relay") {
			t.Errorf("ProtocolName(%q) = %q names the transport", psk, name)
		}
	}
}

// ProtocolCode must sit in the multicodec private-use range, which no assigned
// code can occupy, and must not be the sibling transport's code. The table check
// tolerates our own registration so this is stable under -count and -shuffle,
// where Register may already have run.
func TestProtocolCodeDoesNotCollide(t *testing.T) {
	if ProtocolCode < 0x300000 || ProtocolCode > 0x3FFFFF {
		t.Errorf("ProtocolCode 0x%X is outside the multicodec private-use range 0x300000-0x3FFFFF", ProtocolCode)
	}
	if ProtocolCode == yggmesh.ProtocolCode {
		t.Errorf("ProtocolCode 0x%X is the sibling transport's code", ProtocolCode)
	}
	regMu.Lock()
	ours := regName
	regMu.Unlock()
	if p := ma.ProtocolWithCode(ProtocolCode); p.Code != 0 && (ours == "" || p.Name != ours) {
		t.Errorf("ProtocolCode 0x%X is already taken by %q", ProtocolCode, p.Name)
	}
}

func TestRegisterIsIdempotentlyGuarded(t *testing.T) {
	mustBeRegistered(t)

	// A second call is a second startup path believing it owns registration.
	// Nothing can be unregistered from the table, so the refusal has to be an
	// error — and never a panic, which would take the agent down at init.
	if err := Register(testPSK); err == nil {
		t.Error("a second Register with the same PSK returned nil")
	} else if !strings.HasPrefix(err.Error(), "rlymesh: ") {
		t.Errorf("error lacks the package prefix: %q", err)
	}
	if err := Register("b"); err == nil {
		t.Error("a second Register with a different PSK returned nil")
	}

	// Neither refusal disturbed the first registration.
	if p := ma.ProtocolWithName(ProtocolName(testPSK)); p.Code != ProtocolCode {
		t.Errorf("the registered name %q has code 0x%X, want 0x%X", ProtocolName(testPSK), p.Code, ProtocolCode)
	}
	if p := ma.ProtocolWithName(ProtocolName("b")); p.Code != 0 {
		t.Errorf("the refused PSK's name %q was registered anyway", ProtocolName("b"))
	}
}

// The sentinel's whole purpose: a caller that may legitimately run twice — a
// second libp2p host in one process, the second pass of a test binary — must be
// able to tell a benign repeat from a registration that genuinely failed,
// without probing go-multiaddr's globals to find out which it was.
func TestRegisterRepeatIsDistinctFromAFailure(t *testing.T) {
	mustBeRegistered(t)

	err := Register(testPSK)
	if err == nil {
		t.Fatal("a second Register returned nil")
	}
	if !errors.Is(err, ErrAlreadyRegistered) {
		t.Errorf("the second call's error is not ErrAlreadyRegistered: %q", err)
	}
	// Inspectable is not enough; a caller that logs it should see which name is
	// in the table.
	if !strings.Contains(err.Error(), ProtocolName(testPSK)) {
		t.Errorf("error does not name the registered protocol: %q", err)
	}

	// The other direction. A caller treating ErrAlreadyRegistered as success
	// would run on with no protocol in the table if a real failure matched it.
	regMu.Lock()
	failure := registerFlag("udp")
	regMu.Unlock()
	if failure == nil {
		t.Fatal(`registerFlag("udp") returned nil`)
	}
	if errors.Is(failure, ErrAlreadyRegistered) {
		t.Errorf("a collision failure matches ErrAlreadyRegistered: %q", failure)
	}
}

// THE SENTINEL IS PSK-SENSITIVE, and this is the assertion that makes it so.
//
// TestRegisterIsIdempotentlyGuarded above checks only that Register("b") after
// Register(testPSK) returns a non-nil error. That is not enough, and the gap is
// not theoretical: the documented caller pattern is
//
//	if err != nil && !errors.Is(err, ErrAlreadyRegistered) { return err }
//
// so a differing-PSK repeat that matched the sentinel would be read as success
// by exactly the callers the sentinel exists for. What they would then be
// running is the hazard Register's own doc names: the protocol in the table is
// the FIRST caller's name, the second caller believes its own name took
// effect, and the two sides of a dial spell the flag component differently.
//
// So the identity of the error is asserted, not merely its existence: a repeat
// whose derived name differs from the registered one is a startup failure and
// must not match the sentinel.
func TestRegisterUnderADifferentPSKIsNotTheSentinel(t *testing.T) {
	mustBeRegistered(t)

	err := Register("b")
	if err == nil {
		t.Fatal(`Register("b") after Register(testPSK) returned nil`)
	}
	if errors.Is(err, ErrAlreadyRegistered) {
		t.Errorf("a repeat under a DIFFERENT PSK matches ErrAlreadyRegistered, so the documented "+
			"caller pattern reads it as success and runs on with the other PSK's name in the table: %q", err)
	}
	// Both names, because the whole content of the failure is that they
	// differ. An error naming only one of them leaves the operator unable to
	// tell which call site is the one that lost.
	for _, want := range []string{ProtocolName(testPSK), ProtocolName("b")} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not name %q, so it does not say which two names disagree: %q", want, err)
		}
	}
	if !strings.HasPrefix(err.Error(), "rlymesh: ") {
		t.Errorf("error lacks the package prefix: %q", err)
	}
}

// The complement, so the two together pin the sentinel's boundary rather than
// one side of it: a repeat under the SAME PSK still matches, because that is a
// caller legitimately running twice and the protocol it wanted is in the table.
func TestRegisterUnderTheSamePSKIsStillTheSentinel(t *testing.T) {
	mustBeRegistered(t)

	err := Register(testPSK)
	if err == nil {
		t.Fatal("a second Register with the same PSK returned nil")
	}
	if !errors.Is(err, ErrAlreadyRegistered) {
		t.Errorf("a repeat under the SAME PSK no longer matches ErrAlreadyRegistered, so every "+
			"caller that may run twice now fails at startup: %q", err)
	}
}

// A derived name can land on a name go-multiaddr already owns. registerFlag is
// the path Register takes, so driving a known-taken name through it proves the
// collision is reported rather than handed to AddProtocol.
func TestRegisterRejectsATableCollision(t *testing.T) {
	regMu.Lock()
	err := registerFlag("udp")
	regMu.Unlock()
	if err == nil {
		t.Fatal(`registerFlag("udp") returned nil; a name collision must be an error`)
	}
	if !strings.HasPrefix(err.Error(), "rlymesh: ") {
		t.Errorf("error lacks the package prefix: %q", err)
	}
	// The error has to be our own report of the collision, not a wrapped
	// AddProtocol failure: the table must be asked before it is written to,
	// because go-multiaddr's own registration path panics on a duplicate.
	if !strings.Contains(err.Error(), "is already taken") {
		t.Errorf("error did not come from the table check before AddProtocol: %q", err)
	}
	if p := ma.ProtocolWithName("udp"); p.Code != ma.P_UDP {
		t.Errorf("the failed call changed udp's entry: code %d, want %d", p.Code, ma.P_UDP)
	}

	// The same for the code: once our code is taken, a second name must not be
	// able to claim it.
	mustBeRegistered(t)
	probe := ProtocolName("code collision probe")
	regMu.Lock()
	err = registerFlag(probe)
	regMu.Unlock()
	if err == nil {
		t.Fatalf("registerFlag(%q) claimed code 0x%X a second time", probe, ProtocolCode)
	}
	if !strings.Contains(err.Error(), "is already taken") {
		t.Errorf("error did not come from the table check before AddProtocol: %q", err)
	}
	if p := ma.ProtocolWithName(probe); p.Code != 0 {
		t.Errorf("the failed call registered %q anyway", probe)
	}
}

func TestRoundTripRelayedAddress(t *testing.T) {
	mustBeRegistered(t)
	want := relayed(t)

	m, err := Multiaddr(want)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(m.String(), "/"+ProtocolName(testPSK)) {
		t.Errorf("multiaddr %q does not end in the derived flag %q", m, ProtocolName(testPSK))
	}

	// Both wire forms an address travels in: the text one an operator pastes
	// and the byte one libp2p identify exchanges.
	fromText, err := ma.NewMultiaddr(m.String())
	if err != nil {
		t.Fatalf("NewMultiaddr(%q): %v", m, err)
	}
	fromBytes, err := ma.NewMultiaddrBytes(m.Bytes())
	if err != nil {
		t.Fatalf("NewMultiaddrBytes(%x): %v", m.Bytes(), err)
	}
	for _, parsed := range []ma.Multiaddr{m, fromText, fromBytes} {
		got, err := RelayedFromMultiaddr(parsed)
		if err != nil {
			t.Fatalf("RelayedFromMultiaddr(%q): %v", parsed, err)
		}
		if got.String() != want.String() {
			t.Errorf("round trip of %q gave %s, want %s", parsed, got, want)
		}
		if !IsRelayAddr(parsed) {
			t.Errorf("IsRelayAddr(%q) = false", parsed)
		}
	}
}

func TestFullMultiaddrCarriesPeerID(t *testing.T) {
	mustBeRegistered(t)
	priv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	want, err := peer.IDFromPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}

	full, err := FullMultiaddr(relayed(t), want)
	if err != nil {
		t.Fatal(err)
	}
	info, err := peer.AddrInfoFromP2pAddr(full)
	if err != nil {
		t.Fatalf("AddrInfoFromP2pAddr(%q): %v", full, err)
	}
	if info.ID != want {
		t.Errorf("AddrInfo ID = %s, want %s", info.ID, want)
	}
	if len(info.Addrs) != 1 {
		t.Fatalf("AddrInfo carries %d transport addrs, want 1", len(info.Addrs))
	}
	got, err := RelayedFromMultiaddr(info.Addrs[0])
	if err != nil {
		t.Fatal(err)
	}
	if got.String() != relayed(t).String() {
		t.Errorf("relayed address through AddrInfo = %s, want %s", got, relayed(t))
	}
	if _, err := FullMultiaddr(relayed(t), ""); err == nil {
		t.Error("FullMultiaddr accepted an empty peer.ID")
	}
}

func TestIsRelayAddrRejectsTCPAndOvl(t *testing.T) {
	mustBeRegistered(t)
	if err := yggmesh.Register(""); err != nil {
		t.Fatal(err)
	}
	sibling, err := yggmesh.Multiaddr(make([]byte, 32), "")
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := ma.NewMultiaddr("/ip4/52.113.194.132/tcp/443")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []ma.Multiaddr{tcp, sibling, nil} {
		if IsRelayAddr(m) {
			t.Errorf("IsRelayAddr(%q) = true", m)
		}
	}
}

func TestRelayedFromMultiaddrRejectsAForeignAddr(t *testing.T) {
	mustBeRegistered(t)
	// Same components, no flag: the flag is the whole difference between an
	// address this transport owns and any other udp address, so a missing one
	// must not be read as ours.
	plain, err := ma.NewMultiaddr("/ip4/52.113.194.132/udp/54321")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []ma.Multiaddr{plain, nil} {
		if _, err := RelayedFromMultiaddr(m); err == nil {
			t.Errorf("RelayedFromMultiaddr(%q) returned no error", m)
		} else if !strings.HasPrefix(err.Error(), "rlymesh: ") {
			t.Errorf("error lacks the package prefix: %q", err)
		}
	}
	if _, err := Multiaddr(nil); err == nil {
		t.Error("Multiaddr(nil) returned no error")
	}
	if _, err := Multiaddr(&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 54321}); err == nil {
		t.Error("Multiaddr accepted a non-IPv4 relayed address")
	}
	if _, err := Multiaddr(&net.UDPAddr{IP: net.IPv4(52, 113, 194, 132)}); err == nil {
		t.Error("Multiaddr accepted port 0, which is not an address a relay allocated")
	}
}
