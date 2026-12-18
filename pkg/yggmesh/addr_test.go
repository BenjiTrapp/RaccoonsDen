package yggmesh

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

// testPSK is the one PSK these tests register under. Registration is
// process-global and cannot be undone, so every test that registers uses it.
const testPSK = "a"

func newKey(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func mustRegister(t *testing.T) {
	t.Helper()
	if err := Register(testPSK); err != nil {
		t.Fatalf("Register(%q): %v", testPSK, err)
	}
}

func TestProtocolName_DeterministicPerPSK(t *testing.T) {
	if ProtocolName("a") != ProtocolName("a") {
		t.Fatal("same PSK produced different names")
	}
}

func TestProtocolName_DiffersAcrossPSKs(t *testing.T) {
	if ProtocolName("a") == ProtocolName("b") {
		t.Fatal("different PSKs produced the same name")
	}
}

func TestProtocolName_FallsBackWithoutPSK(t *testing.T) {
	if got := ProtocolName(""); got != "ovl" {
		t.Fatalf("ProtocolName(\"\") = %q, want \"ovl\"", got)
	}
}

func TestProtocolName_NeverLeaksTheWordYgg(t *testing.T) {
	for _, psk := range []string{"", "a", "b", "hunter2", "correct horse"} {
		if name := ProtocolName(psk); strings.Contains(name, "ygg") {
			t.Fatalf("ProtocolName(%q) = %q contains \"ygg\"", psk, name)
		}
	}
}

// ProtocolCode must not be in the multiaddr table before we register it, and
// must sit in the multicodec private-use range, which no assigned code can
// occupy. The table check tolerates our own registration so the test is stable
// under -count and -shuffle, where Register may already have run.
func TestProtocolCode_DoesNotCollide(t *testing.T) {
	if ProtocolCode < 0x300000 || ProtocolCode > 0x3FFFFF {
		t.Fatalf("ProtocolCode 0x%X is outside the multicodec private-use range 0x300000-0x3FFFFF", ProtocolCode)
	}
	regMu.Lock()
	ours := registeredName
	regMu.Unlock()
	if p := ma.ProtocolWithCode(ProtocolCode); p.Code != 0 && (ours == "" || p.Name != ours) {
		t.Fatalf("ProtocolCode 0x%X is already taken by %q", ProtocolCode, p.Name)
	}
	for _, p := range ma.Protocols {
		if p.Code == ProtocolCode && (ours == "" || p.Name != ours) {
			t.Fatalf("ProtocolCode 0x%X collides with %q", ProtocolCode, p.Name)
		}
	}
}

func TestRegister_IsIdempotent(t *testing.T) {
	mustRegister(t)
	mustRegister(t)
	p := ma.ProtocolWithName(ProtocolName(testPSK))
	if p.Code != ProtocolCode {
		t.Fatalf("registered protocol has code %d, want %d", p.Code, ProtocolCode)
	}
}

func TestRegister_RejectsASecondDifferentPSK(t *testing.T) {
	mustRegister(t)
	if err := Register("b"); err == nil {
		t.Fatal("Register with a different PSK returned nil")
	}
	// The failed call must not have disturbed the first registration.
	mustRegister(t)
	if ma.ProtocolWithName(ProtocolName("b")).Code != 0 {
		t.Fatal("the rejected PSK's name was registered anyway")
	}
}

func TestMultiaddr_RoundTrips(t *testing.T) {
	mustRegister(t)
	key := newKey(t)

	m, err := Multiaddr(key, testPSK)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ma.NewMultiaddr(m.String())
	if err != nil {
		t.Fatalf("NewMultiaddr(%q): %v", m.String(), err)
	}
	got, err := KeyFromMultiaddr(parsed)
	if err != nil {
		t.Fatal(err)
	}
	if !key.Equal(got) {
		t.Fatalf("key changed in the round trip: %x -> %x", key, got)
	}
}

func TestMultiaddr_UsesTheDerivedName(t *testing.T) {
	mustRegister(t)
	m, err := Multiaddr(newKey(t), testPSK)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(m.String(), "/"+ProtocolName(testPSK)+"/") {
		t.Fatalf("multiaddr %q does not start with the derived name %q", m, ProtocolName(testPSK))
	}
}

func TestMultiaddr_RejectsBadInput(t *testing.T) {
	mustRegister(t)
	if _, err := Multiaddr(ed25519.PublicKey(make([]byte, 31)), testPSK); err == nil {
		t.Error("a 31-byte key was accepted")
	}
	if _, err := Multiaddr(newKey(t), "b"); err == nil {
		t.Error("a PSK other than the registered one was accepted")
	}
	if _, err := ma.NewMultiaddr("/" + ProtocolName(testPSK) + "/abcd"); err == nil {
		t.Error("a short hex payload parsed")
	}
}

func TestKeyFromMultiaddr_RejectsAddrsWithoutOurProtocol(t *testing.T) {
	mustRegister(t)
	m, err := ma.NewMultiaddr("/ip4/127.0.0.1/tcp/4001")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := KeyFromMultiaddr(m); err == nil {
		t.Fatal("KeyFromMultiaddr accepted a multiaddr with no mesh component")
	}
}

func TestKeyFromMultiaddr_RejectsNil(t *testing.T) {
	_, err := KeyFromMultiaddr(nil)
	if err == nil {
		t.Fatal("KeyFromMultiaddr(nil) returned no error; expected an ovl: error, not a panic")
	}
	if s := err.Error(); len(s) < 5 || s[:4] != "ovl:" {
		t.Fatalf("error does not carry the ovl: prefix: %q", s)
	}
}

func TestPeerID_MatchesLibp2pDerivation(t *testing.T) {
	priv, pub, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	want, err := peer.IDFromPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := pub.Raw()
	if err != nil {
		t.Fatal(err)
	}
	got, err := PeerID(ed25519.PublicKey(raw))
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("PeerID = %s, libp2p derives %s", got, want)
	}
}

func TestPeerID_RejectsAShortKey(t *testing.T) {
	if _, err := PeerID(ed25519.PublicKey(make([]byte, 5))); err == nil {
		t.Fatal("a 5-byte key produced a peer.ID")
	}
}

func TestFullMultiaddr_IsAddrInfoParseable(t *testing.T) {
	mustRegister(t)
	key := newKey(t)

	full, err := FullMultiaddr(key, testPSK)
	if err != nil {
		t.Fatal(err)
	}
	info, err := peer.AddrInfoFromP2pAddr(full)
	if err != nil {
		t.Fatalf("AddrInfoFromP2pAddr(%s): %v", full, err)
	}
	want, err := PeerID(key)
	if err != nil {
		t.Fatal(err)
	}
	if info.ID != want {
		t.Fatalf("AddrInfo ID = %s, want %s", info.ID, want)
	}
	if len(info.Addrs) != 1 {
		t.Fatalf("AddrInfo carries %d transport addrs, want 1", len(info.Addrs))
	}
	got, err := KeyFromMultiaddr(info.Addrs[0])
	if err != nil {
		t.Fatal(err)
	}
	if !key.Equal(got) {
		t.Fatal("transport addr in AddrInfo does not carry the key")
	}
}
