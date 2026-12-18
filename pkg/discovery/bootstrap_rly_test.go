//go:build relayalt

package discovery

// PLACE 3 AT ITS CALL SITE. node.FilterRlyPeerAddrs existing is not the
// property; BootstrapDiscovery actually applying it is. Both paths that take
// addresses from outside this process are asserted, because they are two
// different lists: the constructor (-bootstrap, startup dead drops) and
// AddAddrs (cascade refresh, peer exchange, partition healing).
//
// It is behind relayalt because a relay address needs rlymesh.Register, which
// answers ErrNotCompiled untagged, and because a relay-only node.NewNode needs
// the relay transport compiled in.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"

	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/rlymesh"
)

const (
	rlyTestPSK = "discovery-test-rly-psk"
	testPeerID = "12D3KooWHErx7z3sek1SLvHYvnmSMR7gLPo7eBKZXJkECrYzsKUz"
)

// registerRly puts the flag protocol in the table. There is no TestMain here on
// purpose: the one in bootstrap_ygg_test.go is behind meshalt, and a second
// would be a duplicate symbol in a build carrying both tags.
//
// A REPEAT UNDER rlyTestPSK IS BENIGN AND ANYTHING ELSE IS FATAL, matched on
// the sentinel with errors.Is and not on a substring of the message:
// rlymesh.Register's differing-name refusal says "is registered as %q and
// cannot also be registered as %q" and contains no "already registered", so a
// substring valve Fatalf'd in exactly the case it was written to tolerate. The
// differing-PSK case is fatal rather than skipped for the reason set out at
// pkg/node/rly_alt_test.go's registerRly: every relay test here registers the
// one constant, so a different name in the table is a test-suite bug, and
// skipping on it would silently delete this file's whole relay coverage.
func registerRly(t *testing.T) {
	t.Helper()
	if err := rlymesh.Register(rlyTestPSK); err != nil && !errors.Is(err, rlymesh.ErrAlreadyRegistered) {
		t.Fatalf("rlymesh.Register: %v", err)
	}
	// The post-condition, asserted rather than tolerated: after a nil or a
	// sentinel return the derived name IS in the table, and every address
	// built below depends on it.
	name := rlymesh.ProtocolName(rlyTestPSK)
	if got := multiaddr.ProtocolWithName(name).Code; got != rlymesh.ProtocolCode {
		t.Fatalf("the table gives %q code 0x%X, want 0x%X: nothing here can build a relay address",
			name, got, rlymesh.ProtocolCode)
	}
}

func rlyAddr(t *testing.T, port int) string {
	t.Helper()
	id, err := peer.Decode(testPeerID)
	if err != nil {
		t.Fatal(err)
	}
	m, err := rlymesh.FullMultiaddr(&net.UDPAddr{IP: net.IPv4(52, 113, 194, 132), Port: port}, id)
	if err != nil {
		t.Fatalf("rlymesh.FullMultiaddr: %v", err)
	}
	return m.String()
}

// A zero *rlymesh.Mesh: it holds no allocation, so the node comes up with no
// relay listen address and nothing here asks the mesh for anything else. See
// pkg/node/rly_alt_test.go's header for the full statement of that stand-in's
// limits.
func startRlyNode(t *testing.T, mode node.TransportMode) *node.Node {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	n, err := node.NewNode(ctx, node.NodeConfig{
		Transport: mode,
		PSK:       rlyTestPSK,
		// A BUILDER, not a mesh: NodeConfig takes a func so that the node can
		// hand it the identity key the session certificate has to carry (see
		// pkg/node/rly.go). The zero *rlymesh.Mesh it answers reports no
		// allocation, which is all this test's node ever asks it.
		RlyMeshFunc: func(context.Context, ed25519.PrivateKey) (*rlymesh.Mesh, error) {
			return &rlymesh.Mesh{}, nil
		},
	})
	if err != nil {
		cancel()
		t.Fatalf("NewNode: %v", err)
	}
	t.Cleanup(func() {
		n.Host().Close()
		cancel()
	})
	return n
}

func TestBootstrapRlyNodeRetainsOnlyRelayAddrs(t *testing.T) {
	registerRly(t)
	n := startRlyNode(t, node.TransportRly)

	rly1 := rlyAddr(t, 54321)
	rly2 := rlyAddr(t, 54322)
	tcp := "/ip4/127.0.0.1/tcp/4001/p2p/" + testPeerID

	b := NewBootstrapDiscovery(n, []string{tcp, rly1})
	if got := b.snapshot(); len(got) != 1 || got[0] != rly1 {
		t.Fatalf("after construction: %v, want [%s]", got, rly1)
	}
	b.AddAddrs([]string{tcp, "/ip4/127.0.0.1/tcp/443/ws", rly2})
	if got := b.snapshot(); len(got) != 2 || got[0] != rly1 || got[1] != rly2 {
		t.Fatalf("after AddAddrs: %v, want [%s %s]", got, rly1, rly2)
	}
	b.Stop()
}

// The bridge keeps both, unfiltered: filtering there would silently remove the
// TCP leg it exists to have.
func TestBootstrapRlyTCPBridgeRetainsEverything(t *testing.T) {
	registerRly(t)
	n := startRlyNode(t, node.TransportRlyTCP)

	in := []string{"/ip4/127.0.0.1/tcp/4001/p2p/" + testPeerID, rlyAddr(t, 54321)}
	b := NewBootstrapDiscovery(n, in)
	if got := b.snapshot(); len(got) != len(in) {
		t.Fatalf("the bridge kept %v, want all of %v", got, in)
	}
	b.Stop()
}
