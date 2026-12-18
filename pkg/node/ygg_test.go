package node

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"

	"internal/sync-mesh/pkg/yggmesh"
)

// yggTestPSK is the one PSK every overlay node in this package's tests uses:
// the multiaddr protocol is registered once per process, under one name.
const yggTestPSK = "node-test-psk"

// Register runs before any test parses a multiaddr, the contract NewNode keeps
// at startup. NewNode's own call is then idempotent.
func TestMain(m *testing.M) {
	if err := yggmesh.Register(yggTestPSK); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

var overlayModes = []TransportMode{TransportYgg, TransportYggTCP}

func newNodeErr(t *testing.T, cfg NodeConfig) error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	n, err := NewNode(ctx, cfg)
	if err == nil {
		n.Host().Close()
	}
	return err
}

func testOverlayAddr(t *testing.T, psk string) (string, peer.ID) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := yggmesh.PeerID(pub)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("/%s/%x/p2p/%s", yggmesh.ProtocolName(psk), []byte(pub), id), id
}

// Without a PSK there is no group password and no pnet: the node would be one
// peering away from the public overlay.
func TestNewNode_YggRefusesAnEmptyPSK(t *testing.T) {
	for _, mode := range overlayModes {
		err := newNodeErr(t, NodeConfig{Transport: mode})
		if !errors.Is(err, yggmesh.ErrNoPSK) {
			t.Errorf("mode %s: err = %v, want ErrNoPSK", transportNames[mode], err)
		}
	}
}

func TestNewNode_YggRefusesTLSMimic(t *testing.T) {
	for _, mode := range overlayModes {
		err := newNodeErr(t, NodeConfig{Transport: mode, PSK: yggTestPSK, TLSSni: "www.example.com"})
		if !errors.Is(err, errOverlayTLSMimic) {
			t.Errorf("mode %s: err = %v, want errOverlayTLSMimic", transportNames[mode], err)
			continue
		}
		if msg := err.Error(); !strings.Contains(msg, "wss://") || !strings.Contains(msg, "?sni=") {
			t.Errorf("error %q does not name the wss:// / tls://?sni= peering alternative", msg)
		}
	}
}

func TestNewNode_YggRefusesDHTDiscovery(t *testing.T) {
	for _, d := range []DiscoveryMode{DiscoveryDHT, DiscoveryBoth} {
		err := newNodeErr(t, NodeConfig{Transport: TransportYgg, PSK: yggTestPSK, Discovery: d})
		if !errors.Is(err, errOverlayDiscovery) {
			t.Errorf("discovery %d: err = %v, want errOverlayDiscovery", d, err)
		}
	}
}

// The bridge keeps its TCP leg, and the DHT can run over it.
func TestNewNode_YggTCPDoesNotRefuseDHTDiscovery(t *testing.T) {
	err := newNodeErr(t, NodeConfig{Transport: TransportYggTCP, PSK: yggTestPSK, Discovery: DiscoveryDHT})
	if errors.Is(err, errOverlayDiscovery) {
		t.Errorf("ovl+tcp refused DHT discovery: %v", err)
	}
}

// The -transport string parse is the rascal's; a typed mode can still be out
// of range, and transportNames would panic on it.
func TestNewNode_RejectsAnOutOfRangeTransportMode(t *testing.T) {
	err := newNodeErr(t, NodeConfig{Transport: TransportYggTCP + 1, PSK: yggTestPSK})
	if err == nil {
		t.Fatal("NewNode accepted an out-of-range transport mode")
	}
}

// NewNode registers the overlay protocol itself; a second, different PSK in
// the same process is refused by Register, which proves the call is made.
func TestNewNode_RegistersTheOverlayProtocol(t *testing.T) {
	err := newNodeErr(t, NodeConfig{Transport: TransportYgg, PSK: "a-different-psk"})
	if err == nil || !strings.Contains(err.Error(), "already registered") {
		t.Fatalf("err = %v, want Register's different-PSK refusal", err)
	}
}

func TestConnGater_OverlayOnlyRefusesNonOverlayDials(t *testing.T) {
	g := newConnGater(5, NewPeerManager(5))
	g.overlayOnly = true

	ovl, id := testOverlayAddr(t, yggTestPSK)
	ovlComponent := strings.SplitN(ovl, "/p2p/", 2)[0]
	for _, s := range []string{
		"/ip4/127.0.0.1/tcp/4001",
		"/ip4/127.0.0.1/tcp/443/ws",
		"/ip4/127.0.0.1/tcp/4001/p2p/" + id.String() + "/p2p-circuit",
		// The overlay component present, but not leading: a TCP dial.
		"/ip4/127.0.0.1/tcp/4001" + ovlComponent,
	} {
		a, err := multiaddr.NewMultiaddr(s)
		if err != nil {
			t.Fatalf("fixture %s: %v", s, err)
		}
		if g.InterceptAddrDial(id, a) {
			t.Errorf("overlay-only gater allowed a dial to %s", s)
		}
	}
	for _, s := range []string{
		ovl,
		ovlComponent,
		// A circuit whose relay leg is reached over the overlay.
		ovl + "/p2p-circuit",
	} {
		a, err := multiaddr.NewMultiaddr(s)
		if err != nil {
			t.Fatalf("fixture %s: %v", s, err)
		}
		if !g.InterceptAddrDial(id, a) {
			t.Errorf("overlay-only gater refused %s", s)
		}
	}
}

func TestConnGater_DefaultAllowsEveryDial(t *testing.T) {
	g := newConnGater(5, NewPeerManager(5))
	a, err := multiaddr.NewMultiaddr("/ip4/127.0.0.1/tcp/4001")
	if err != nil {
		t.Fatal(err)
	}
	if !g.InterceptAddrDial("", a) {
		t.Error("default gater refused a TCP dial")
	}
}
