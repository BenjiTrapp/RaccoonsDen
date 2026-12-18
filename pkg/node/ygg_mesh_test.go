//go:build meshalt

package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/record"
	"github.com/libp2p/go-libp2p/core/transport"
	"github.com/multiformats/go-multiaddr"

	"internal/sync-mesh/pkg/logger"
	"internal/sync-mesh/pkg/yggmesh"
)

func freeTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return port
}

// identityFile writes a fresh ed25519 libp2p identity and returns its path and
// public key, so a test knows a node's overlay key before the node exists.
func identityFile(t *testing.T) (string, ed25519.PublicKey) {
	t.Helper()
	priv, pub, err := crypto.GenerateEd25519Key(nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := crypto.MarshalPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id.key")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	pubRaw, err := pub.Raw()
	if err != nil {
		t.Fatal(err)
	}
	return path, ed25519.PublicKey(pubRaw)
}

func startNode(t *testing.T, cfg NodeConfig) *Node {
	t.Helper()
	if cfg.PSK == "" {
		cfg.PSK = yggTestPSK
	}
	ctx, cancel := context.WithCancel(context.Background())
	n, err := NewNode(ctx, cfg)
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

func hasOverlay(a multiaddr.Multiaddr) bool {
	_, err := a.ValueForProtocol(yggmesh.ProtocolCode)
	return err == nil
}

func tcpFullAddr(t *testing.T, n *Node) string {
	t.Helper()
	for _, a := range n.FullAddrs() {
		if strings.HasPrefix(a, "/ip4/127.0.0.1/tcp/") {
			return a
		}
	}
	t.Fatalf("no loopback TCP address in %v", n.FullAddrs())
	return ""
}

func byeMsg(t *testing.T, peers ...string) []byte {
	t.Helper()
	b, err := json.Marshal(handoffMsg{Type: handoffTypeBye, Peers: peers, TS: time.Now().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The node's peer.ID and its overlay address are two encodings of one key.
func TestYggNode_OneKeyTwoNames(t *testing.T) {
	path, pub := identityFile(t)
	n := startNode(t, NodeConfig{Transport: TransportYgg, IdentityPath: path})

	addr, ok := n.YggAddr()
	if !ok {
		t.Fatal("YggAddr() reported no overlay address")
	}
	m, err := multiaddr.NewMultiaddr(addr)
	if err != nil {
		t.Fatal(err)
	}
	key, err := yggmesh.KeyFromMultiaddr(m)
	if err != nil {
		t.Fatal(err)
	}
	if !key.Equal(pub) {
		t.Errorf("overlay key %x, want the identity key %x", key, pub)
	}
	if !strings.HasSuffix(addr, "/p2p/"+n.ID().String()) {
		t.Errorf("YggAddr() = %s, want it to end in /p2p/%s", addr, n.ID())
	}
	for _, a := range n.Addrs() {
		if !hasOverlay(a) {
			t.Errorf("ovl node listens on a non-overlay address %s", a)
		}
	}
}

func TestYggNode_RefusesToDialATCPAddress(t *testing.T) {
	tcpNode := startNode(t, NodeConfig{})
	n := startNode(t, NodeConfig{Transport: TransportYgg})

	tcp, err := multiaddr.NewMultiaddr("/ip4/127.0.0.1/tcp/4001")
	if err != nil {
		t.Fatal(err)
	}
	sw, ok := n.Host().Network().(interface {
		TransportForDialing(multiaddr.Multiaddr) transport.Transport
	})
	if !ok {
		t.Fatal("network does not expose TransportForDialing")
	}
	if tr := sw.TransportForDialing(tcp); tr != nil {
		t.Errorf("ovl node has a transport for %s: %T", tcp, tr)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = n.Host().Connect(ctx, peer.AddrInfo{ID: tcpNode.ID(), Addrs: tcpNode.Addrs()})
	if err == nil {
		t.Fatal("ovl node dialled a TCP address")
	}
	if c := n.Host().Network().ConnsToPeer(tcpNode.ID()); len(c) != 0 {
		t.Errorf("ovl node holds %d connection(s) to the TCP node", len(c))
	}
}

func TestYggNode_DropsATCPAddressFromPeerExchange(t *testing.T) {
	tcpNode := startNode(t, NodeConfig{})
	n := startNode(t, NodeConfig{Transport: TransportYgg})
	tcp := tcpFullAddr(t, tcpNode)

	var got []string
	r := NewResilienceGossip(n, "test-control", func(p []string) { got = append(got, p...) })
	r.handle(byeMsg(t, tcp))
	if len(got) != 0 {
		t.Errorf("peer exchange passed on %v", got)
	}

	// The same address offered by any other intake (dead drop, -bootstrap)
	// goes through Connect, which must refuse it before the peerstore.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := n.Connect(ctx, tcp); err == nil {
		t.Error("Connect accepted a TCP address on an ovl node")
	}
	if addrs := n.Host().Peerstore().Addrs(tcpNode.ID()); len(addrs) != 0 {
		t.Errorf("TCP address entered the peerstore: %v", addrs)
	}
}

func TestYggNode_FiltersAMixedDropPayload(t *testing.T) {
	tcpNode := startNode(t, NodeConfig{})
	n := startNode(t, NodeConfig{Transport: TransportYgg})
	tcp := tcpFullAddr(t, tcpNode)
	ovl, _ := testOverlayAddr(t, yggTestPSK)
	buried := "/ip4/127.0.0.1/tcp/4001" + ovl // overlay component, not leading

	got := n.FilterPeerAddrs([]string{tcp, buried, ovl})
	if len(got) != 1 || got[0] != ovl {
		t.Errorf("FilterPeerAddrs = %v, want [%s]", got, ovl)
	}

	var exchanged []string
	r := NewResilienceGossip(n, "test-control", func(p []string) { exchanged = append(exchanged, p...) })
	r.handle(byeMsg(t, tcp, ovl))
	if len(exchanged) != 1 || exchanged[0] != ovl {
		t.Errorf("peer exchange passed on %v, want [%s]", exchanged, ovl)
	}
}

// An overlay address under another deployment's protocol name does not parse
// here. go-multiaddr's string parser quotes its whole input in the error, so
// the address must be dropped without that error reaching a log or a caller.
func TestYggNode_IgnoresAnUnparseableAddressQuietly(t *testing.T) {
	n := startNode(t, NodeConfig{Transport: TransportYgg})
	bad, id := testOverlayAddr(t, "another-deployment")
	key := strings.Split(bad, "/")[2]

	var buf bytes.Buffer
	logger.SetOutput(&buf)
	logger.SetLevel(logger.LevelDebug)
	t.Cleanup(func() {
		logger.SetOutput(os.Stderr)
		logger.SetLevel(logger.LevelInfo)
	})

	if got := n.FilterPeerAddrs([]string{bad}); len(got) != 0 {
		t.Errorf("FilterPeerAddrs kept %v", got)
	}
	called := false
	r := NewResilienceGossip(n, "test-control", func([]string) { called = true })
	r.handle(byeMsg(t, bad))
	if called {
		t.Error("peer exchange passed on an unparseable address")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := n.Connect(ctx, bad)
	if err == nil {
		t.Fatal("Connect accepted an unparseable address")
	}
	if strings.Contains(err.Error(), key) || strings.Contains(err.Error(), id.String()) {
		t.Errorf("Connect's error echoes the address: %v", err)
	}
	if out := buf.String(); strings.Contains(out, key) || strings.Contains(out, id.String()) {
		t.Errorf("the address reached the log:\n%s", out)
	}

	// ovl+tcp does not filter, but its Connect must not carry the address
	// out inside the parse error either. pkg/discovery's bootstrap test
	// covers the caller that logs Connect's errors.
	bridge := startNode(t, NodeConfig{Transport: TransportYggTCP})
	err = bridge.Connect(ctx, bad)
	if err == nil {
		t.Fatal("ovl+tcp Connect accepted an unparseable address")
	}
	if strings.Contains(err.Error(), key) || strings.Contains(err.Error(), id.String()) {
		t.Errorf("ovl+tcp Connect's error echoes the address: %v", err)
	}
	if errors.Unwrap(err) != nil {
		t.Errorf("ovl+tcp Connect's parse error wraps another error: %v", err)
	}
}

func TestYggTCPNode_KeepsBothRoads(t *testing.T) {
	tcpNode := startNode(t, NodeConfig{})
	n := startNode(t, NodeConfig{Transport: TransportYggTCP})

	var ovl, tcp bool
	for _, a := range n.Addrs() {
		if hasOverlay(a) {
			ovl = true
		}
		if _, err := a.ValueForProtocol(multiaddr.P_TCP); err == nil {
			tcp = true
		}
	}
	if !ovl || !tcp {
		t.Fatalf("ovl+tcp node addrs %v: overlay=%v tcp=%v, want both", n.Addrs(), ovl, tcp)
	}
	if _, ok := n.YggAddr(); !ok {
		t.Error("YggAddr() reported no overlay address")
	}

	tcpAddr := tcpFullAddr(t, tcpNode)
	if got := n.FilterPeerAddrs([]string{tcpAddr}); len(got) != 1 {
		t.Errorf("ovl+tcp filtered a TCP address: %v", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := n.Connect(ctx, tcpAddr); err != nil {
		t.Fatalf("ovl+tcp node could not dial TCP: %v", err)
	}
}

// A peering remote is an articulation point: pinned as a bridge at startup and
// dialled over the overlay without being told its address.
func TestYggNode_PinsItsPeeringsAsBridges(t *testing.T) {
	port := strconv.Itoa(freeTCPPort(t))
	path, pub := identityFile(t)
	a := startNode(t, NodeConfig{Transport: TransportYgg, IdentityPath: path,
		YggListen: []string{"tls://127.0.0.1:" + port}})
	b := startNode(t, NodeConfig{Transport: TransportYgg,
		YggPeers: []string{"tls://127.0.0.1:" + port + "?key=" + hex.EncodeToString(pub)}})

	if !b.IsBridge(a.ID()) {
		t.Fatalf("peering remote %s is not pinned as a bridge (bridges: %v)", a.ID(), b.Bridges())
	}

	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if conns := b.Host().Network().ConnsToPeer(a.ID()); len(conns) > 0 {
			if !hasOverlay(conns[0].RemoteMultiaddr()) {
				t.Errorf("connection to the peering remote is over %s", conns[0].RemoteMultiaddr())
			}
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("ovl node never connected to its peering remote")
}

// Every way into an ovl node's peerstore drops a non-overlay address,
// a signed record included: one that mixes the two keeps its overlay
// addresses only, and is stored whole only when it has nothing to drop.
func TestOverlayPeerstore_KeepsOverlayAddressesOnly(t *testing.T) {
	ps, err := newOverlayPeerstore()
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()

	priv, _, err := crypto.GenerateEd25519Key(nil)
	if err != nil {
		t.Fatal(err)
	}
	id, err := peer.IDFromPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	ovl, err := overlayAddrOf(id, yggTestPSK)
	if err != nil {
		t.Fatal(err)
	}
	tcp := multiaddr.StringCast("/ip4/127.0.0.1/tcp/4001")
	only := func(what string, want ...multiaddr.Multiaddr) {
		t.Helper()
		if got := ps.Addrs(id); len(got) != len(want) || (len(want) == 1 && !got[0].Equal(want[0])) {
			t.Errorf("%s: peerstore holds %v, want %v", what, got, want)
		}
	}

	ps.AddAddr(id, tcp, time.Hour)
	ps.SetAddr(id, tcp, time.Hour)
	ps.SetAddrs(id, []multiaddr.Multiaddr{tcp}, time.Hour)
	only("AddAddr/SetAddr/SetAddrs of a TCP address")
	ps.AddAddrs(id, []multiaddr.Multiaddr{tcp, ovl}, time.Hour)
	only("AddAddrs of a mixed set", ovl)
	ps.ClearAddrs(id)

	seal := func(addrs ...multiaddr.Multiaddr) *record.Envelope {
		t.Helper()
		env, err := record.Seal(peer.PeerRecordFromAddrInfo(peer.AddrInfo{ID: id, Addrs: addrs}), priv)
		if err != nil {
			t.Fatal(err)
		}
		return env
	}
	if _, err := ps.ConsumePeerRecord(seal(tcp, ovl), time.Hour); err != nil {
		t.Fatal(err)
	}
	only("a mixed signed record", ovl)
	if ps.GetPeerRecord(id) != nil {
		t.Error("a signed record carrying a TCP address was stored")
	}
	if ok, err := ps.ConsumePeerRecord(seal(ovl), time.Hour); err != nil || !ok {
		t.Fatalf("overlay-only record: accepted=%v err=%v", ok, err)
	}
	if ps.GetPeerRecord(id) == nil {
		t.Error("an overlay-only signed record was not stored")
	}
}
