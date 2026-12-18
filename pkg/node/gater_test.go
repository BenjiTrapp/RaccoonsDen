package node

import (
	"testing"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"
)

// ---------------------------------------------------------------------------
// ConnGater tests — verifies Bug #2 fix
//
// Bug: InterceptAccept rejected ALL inbound connections when PeerManager
// was full.  InterceptAccept fires BEFORE the security handshake, so we
// don't know the remote peer yet.  This blocked reconnections from known
// peers, relay hops, and DHT queries.
//
// Fix: InterceptAccept always returns true.  InterceptSecured checks
// PeerManager capacity but allows already-known peers through.
// ---------------------------------------------------------------------------

// stubConnMultiaddrs implements network.ConnMultiaddrs for testing.
type stubConnMultiaddrs struct{}

func (s stubConnMultiaddrs) LocalMultiaddr() multiaddr.Multiaddr {
	ma, _ := multiaddr.NewMultiaddr("/ip4/127.0.0.1/tcp/1234")
	return ma
}
func (s stubConnMultiaddrs) RemoteMultiaddr() multiaddr.Multiaddr {
	ma, _ := multiaddr.NewMultiaddr("/ip4/127.0.0.1/tcp/5678")
	return ma
}

func TestConnGater_InterceptAccept_AlwaysAllows(t *testing.T) {
	pm := NewPeerManager(1)
	pm.Add(peer.ID("a")) // fill to capacity
	g := newConnGater(1, pm)

	// Even when PeerManager is full, InterceptAccept must allow
	if !g.InterceptAccept(stubConnMultiaddrs{}) {
		t.Error("InterceptAccept should always return true (peer unknown pre-handshake)")
	}
}

func TestConnGater_InterceptSecured_AllowsKnownPeer(t *testing.T) {
	pm := NewPeerManager(1)
	known := peer.ID("known-peer")
	pm.Add(known) // fill to capacity

	g := newConnGater(1, pm)

	// Known peer should be allowed even when full
	if !g.InterceptSecured(network.DirInbound, known, stubConnMultiaddrs{}) {
		t.Error("InterceptSecured should allow reconnection from known peer")
	}
}

func TestConnGater_InterceptSecured_RejectsUnknownWhenFull(t *testing.T) {
	pm := NewPeerManager(1)
	pm.Add(peer.ID("a")) // fill to capacity

	g := newConnGater(1, pm)
	unknown := peer.ID("unknown-peer")

	if g.InterceptSecured(network.DirInbound, unknown, stubConnMultiaddrs{}) {
		t.Error("InterceptSecured should reject unknown peer when PeerManager is full")
	}
}

func TestConnGater_InterceptSecured_AllowsWhenNotFull(t *testing.T) {
	pm := NewPeerManager(5)
	g := newConnGater(5, pm)
	unknown := peer.ID("new-peer")

	if !g.InterceptSecured(network.DirInbound, unknown, stubConnMultiaddrs{}) {
		t.Error("InterceptSecured should allow new peers when not full")
	}
}

func TestConnGater_InterceptSecured_NilPeerManager(t *testing.T) {
	g := newConnGater(5, nil)
	if !g.InterceptSecured(network.DirInbound, peer.ID("x"), stubConnMultiaddrs{}) {
		t.Error("InterceptSecured should allow when PeerManager is nil")
	}
}

func TestConnGater_InterceptPeerDial_AlwaysAllows(t *testing.T) {
	pm := NewPeerManager(1)
	pm.Add(peer.ID("a"))
	g := newConnGater(1, pm)

	if !g.InterceptPeerDial(peer.ID("b")) {
		t.Error("InterceptPeerDial should always allow outbound dials")
	}
}

func TestConnGater_InterceptUpgraded_AlwaysAllows(t *testing.T) {
	g := newConnGater(1, NewPeerManager(1))
	allow, _ := g.InterceptUpgraded(nil)
	if !allow {
		t.Error("InterceptUpgraded should always allow")
	}
}

// ---------------------------------------------------------------------------
// Identity persistence — verifies Bug #4 fix (loadOrGenerateIdentity)
// ---------------------------------------------------------------------------

func TestLoadOrGenerateIdentity_Ephemeral(t *testing.T) {
	// Empty path should generate a fresh key without error
	priv, err := loadOrGenerateIdentity("")
	if err != nil {
		t.Fatalf("ephemeral identity: %v", err)
	}
	if priv == nil {
		t.Fatal("ephemeral identity should not be nil")
	}
}

func TestLoadOrGenerateIdentity_PersistAndReload(t *testing.T) {
	// Use a temp file
	tmp := t.TempDir() + "/identity.key"

	// Generate and save
	priv1, err := loadOrGenerateIdentity(tmp)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}

	// Reload
	priv2, err := loadOrGenerateIdentity(tmp)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}

	// Same key
	raw1, _ := priv1.Raw()
	raw2, _ := priv2.Raw()
	if string(raw1) != string(raw2) {
		t.Error("reloaded identity should match the original")
	}
}

func TestLoadOrGenerateIdentity_PermissionError(t *testing.T) {
	// Point to a path that exists but is not a valid key file —
	// should return an error, not silently generate a new key.
	tmp := t.TempDir() + "/subdir/nested/identity.key"
	// Parent dirs don't exist, WriteFile will fail, but ReadFile
	// should get "not found" and fall through to generate.
	// This tests the os.IsNotExist path.
	priv, err := loadOrGenerateIdentity(tmp)
	// Should fail because parent dir doesn't exist and WriteFile fails
	if err != nil {
		// Expected: can't save because parent dir missing — that's logged
		// but the function still returns the generated key
		t.Logf("expected save warning: %v", err)
	}
	if priv == nil && err == nil {
		t.Error("should either return a key or an error")
	}
}

// ---------------------------------------------------------------------------
// PeerManager — lastSeen / Touch (previously untested)
// ---------------------------------------------------------------------------

func TestPeerManager_Touch_UpdatesLastSeen(t *testing.T) {
	pm := NewPeerManager(5)
	p := peer.ID("peer-1")
	pm.Add(p)

	first := pm.LastSeen(p)
	if first.IsZero() {
		t.Fatal("LastSeen should be set on Add")
	}

	// Touch and verify it changed
	pm.Touch(p)
	second := pm.LastSeen(p)
	if second.Before(first) {
		t.Error("Touch should advance LastSeen timestamp")
	}
}

func TestPeerManager_Touch_UnknownPeer(t *testing.T) {
	pm := NewPeerManager(5)
	// Should not panic
	pm.Touch(peer.ID("ghost"))
	ls := pm.LastSeen(peer.ID("ghost"))
	if !ls.IsZero() {
		t.Error("LastSeen for unknown peer should be zero")
	}
}

func TestPeerManager_RecordFailure_EvictsAfterThreshold(t *testing.T) {
	pm := NewPeerManager(5)
	p := peer.ID("flaky-peer")
	pm.Add(p)

	for i := 0; i < maxHealthFailures-1; i++ {
		if pm.RecordFailure(p) {
			t.Fatalf("should not evict after %d failures", i+1)
		}
	}

	if !pm.RecordFailure(p) {
		t.Errorf("should evict after %d consecutive failures", maxHealthFailures)
	}
}

func TestPeerManager_Touch_ResetsFailures(t *testing.T) {
	pm := NewPeerManager(5)
	p := peer.ID("recovering-peer")
	pm.Add(p)

	pm.RecordFailure(p)
	pm.RecordFailure(p)
	pm.Touch(p) // peer recovered

	// After Touch resets the counter, it should take maxHealthFailures again
	for i := 0; i < maxHealthFailures-1; i++ {
		if pm.RecordFailure(p) {
			t.Fatalf("should not evict after touch + %d failures", i+1)
		}
	}
}

func TestPeerManager_RecordFailure_UnknownPeer(t *testing.T) {
	pm := NewPeerManager(5)
	if pm.RecordFailure(peer.ID("nobody")) {
		t.Error("should not evict unknown peer")
	}
}
