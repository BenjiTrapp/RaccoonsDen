//go:build meshalt

package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/net/upgrader"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	ma "github.com/multiformats/go-multiaddr"

	"internal/sync-mesh/pkg/yggmesh"
)

const yggTestPSK = "transport-test-psk"

// Register runs once, before any test parses a multiaddr: the contract the
// transport documents, and the one pkg/node keeps at startup.
func TestMain(m *testing.M) {
	if err := yggmesh.Register(yggTestPSK); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

func yggPriv(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func yggAddrOf(t *testing.T, key ed25519.PublicKey) ma.Multiaddr {
	t.Helper()
	a, err := yggmesh.Multiaddr(key, yggTestPSK)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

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

func startMesh(t *testing.T, cfg yggmesh.Config) *yggmesh.Mesh {
	t.Helper()
	if cfg.PrivKey == nil {
		cfg.PrivKey = yggPriv(t)
	}
	cfg.PSK = yggTestPSK
	m, err := yggmesh.New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("yggmesh.New: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}

func TestYggTransport_Protocols(t *testing.T) {
	protos := (&YggTransport{}).Protocols()
	if len(protos) != 1 || protos[0] != yggmesh.ProtocolCode {
		t.Errorf("Protocols() = %v, want [%d]", protos, yggmesh.ProtocolCode)
	}
}

func TestYggTransport_Proxy(t *testing.T) {
	if (&YggTransport{}).Proxy() {
		t.Error("Proxy() should return false")
	}
}

func TestYggTransport_CanDial_Ygg(t *testing.T) {
	key := yggPriv(t).Public().(ed25519.PublicKey)
	tr := &YggTransport{}
	if a := yggAddrOf(t, key); !tr.CanDial(a) {
		t.Errorf("CanDial(%s) = false, want true", a)
	}
	full, err := yggmesh.FullMultiaddr(key, yggTestPSK)
	if err != nil {
		t.Fatal(err)
	}
	if !tr.CanDial(full) {
		t.Errorf("CanDial(%s) = false, want true", full)
	}
}

func TestYggTransport_CanDial_TCP(t *testing.T) {
	addr, _ := ma.NewMultiaddr("/ip4/127.0.0.1/tcp/4001")
	if (&YggTransport{}).CanDial(addr) {
		t.Errorf("CanDial(%s) = true, want false", addr)
	}
}

func TestYggTransport_CanDial_QUIC(t *testing.T) {
	addr, _ := ma.NewMultiaddr("/ip4/127.0.0.1/udp/4001/quic-v1")
	if (&YggTransport{}).CanDial(addr) {
		t.Errorf("CanDial(%s) = true, want false", addr)
	}
}

// The key is checked before the resource manager or the mesh is touched: the
// transport here has neither, so reaching either would panic.
func TestYggTransport_DialRejectsAMalformedKey(t *testing.T) {
	addr, _ := ma.NewMultiaddr("/ip4/127.0.0.1/tcp/4001")
	c, err := (&YggTransport{}).Dial(context.Background(), addr, "")
	if err == nil {
		t.Fatal("Dial accepted an address that carries no key")
	}
	if c != nil {
		t.Error("Dial returned a connection alongside its error")
	}
}

func listenTransport(t *testing.T, m *yggmesh.Mesh) *YggTransport {
	t.Helper()
	rcmgr := &network.NullResourceManager{}
	u, err := upgrader.New(nil, nil, nil, rcmgr, nil)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := NewYggTransportConstructor(m)(u, rcmgr)
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func TestYggListener_AddrIsTheLocalYggMultiaddr(t *testing.T) {
	m := startMesh(t, yggmesh.Config{})
	tr := listenTransport(t, m)
	local := yggAddrOf(t, m.PublicKey())

	ln, err := tr.Listen(local)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()
	if !ln.Multiaddr().Equal(local) {
		t.Errorf("Multiaddr() = %s, want %s", ln.Multiaddr(), local)
	}
	if ln.Addr().String() != local.String() {
		t.Errorf("Addr() = %s, want %s", ln.Addr(), local)
	}
}

func TestYggTransport_ListenRefusesAnotherNodesKey(t *testing.T) {
	m := startMesh(t, yggmesh.Config{})
	tr := listenTransport(t, m)
	other := yggAddrOf(t, yggPriv(t).Public().(ed25519.PublicKey))
	if ln, err := tr.Listen(other); err == nil {
		ln.Close()
		t.Fatal("Listen accepted an address holding another node's key")
	}
}

func TestNewYggTransportConstructor_RefusesANilMesh(t *testing.T) {
	tr, err := NewYggTransportConstructor(nil)(nil, nil)
	if err == nil || tr != nil {
		t.Fatalf("got (%v, %v), want (nil, error)", tr, err)
	}
}

// meshPair is A listening on loopback and B peering to it.
func meshPair(t *testing.T) (a, b *yggmesh.Mesh, aPriv, bPriv ed25519.PrivateKey) {
	t.Helper()
	aPriv, bPriv = yggPriv(t), yggPriv(t)
	port := strconv.Itoa(freeTCPPort(t))
	a = startMesh(t, yggmesh.Config{PrivKey: aPriv, Listen: []string{"tls://127.0.0.1:" + port}})
	pin := hex.EncodeToString(aPriv.Public().(ed25519.PublicKey))
	b = startMesh(t, yggmesh.Config{PrivKey: bPriv, Peers: []string{"tls://127.0.0.1:" + port + "?key=" + pin}})
	return a, b, aPriv, bPriv
}

// meshHost is a libp2p host whose only transport is the overlay, with the
// same key as its mesh node (as pkg/node wires it) and pnet under psk.
func meshHost(t *testing.T, m *yggmesh.Mesh, priv ed25519.PrivateKey, psk string) host.Host {
	t.Helper()
	id, err := crypto.UnmarshalEd25519PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pnetKey := sha256.Sum256([]byte(psk))
	h, err := libp2p.New(
		libp2p.Identity(id),
		libp2p.NoTransports,
		libp2p.Transport(NewYggTransportConstructor(m)),
		libp2p.ListenAddrs(yggAddrOf(t, m.PublicKey())),
		libp2p.Security(noise.ID, noise.New),
		libp2p.PrivateNetwork(pnetKey[:]),
		libp2p.DisableRelay(),
	)
	if err != nil {
		t.Fatalf("libp2p.New: %v", err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return h
}

func connect(ctx context.Context, from, to host.Host, addr ma.Multiaddr) error {
	return from.Connect(ctx, peer.AddrInfo{ID: to.ID(), Addrs: []ma.Multiaddr{addr}})
}

// The whole point of the transport: a libp2p connection over the overlay
// is upgraded the way one over TCP is, pnet and Noise included. Matching
// PSKs connect; a mismatched pnet PSK, over the same working overlay route,
// does not. Closing the hosts leaves the meshes running: the transport does
// not own them.
func TestYggTransport_UpgradesThroughPnetAndNoise(t *testing.T) {
	a, b, aPriv, bPriv := meshPair(t)
	bAddr := yggAddrOf(t, b.PublicKey())

	hA, hB := meshHost(t, a, aPriv, "same"), meshHost(t, b, bPriv, "same")
	if hB.ID() != mustPeerID(t, b.PublicKey()) {
		t.Fatalf("host ID %s is not the mesh key's peer ID", hB.ID())
	}

	// The overlay route comes up asynchronously; retry until it carries.
	var err error
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err = connect(ctx, hA, hB, bAddr)
		cancel()
		if err == nil {
			break
		}
		hA.Network().Peerstore().RemovePeer(hB.ID())
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("matching PSKs did not connect: %v", err)
	}
	conns := hA.Network().ConnsToPeer(hB.ID())
	if len(conns) == 0 {
		t.Fatal("no connection to B after Connect")
	}
	c := conns[0]
	if _, err := c.RemoteMultiaddr().ValueForProtocol(yggmesh.ProtocolCode); err != nil {
		t.Errorf("connection did not use the overlay: remote %s", c.RemoteMultiaddr())
	}
	if got := c.ConnState().Security; got != noise.ID {
		t.Errorf("security = %q, want %q", got, noise.ID)
	}
	if c.ConnState().StreamMultiplexer == "" {
		t.Error("no stream multiplexer negotiated")
	}

	_ = hA.Close()
	_ = hB.Close()

	hA2, hB2 := meshHost(t, a, aPriv, "one"), meshHost(t, b, bPriv, "another")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// The overlay route was just shown to carry a connection, so the refusal
	// is the upgrade's: either Noise reads pnet's garbage and fails, or it
	// waits for a handshake message that never parses and the dial times out.
	if err := connect(ctx, hA2, hB2, bAddr); err == nil {
		t.Fatal("a mismatched pnet PSK connected: the upgrader's pnet is not in the path")
	}
	_ = hA2.Close()
	_ = hB2.Close()

	// The control after the fact: fresh hosts on the same meshes, with
	// matching PSKs, connect again, so neither the meshes nor a second
	// listener on them were what refused the mismatched pair.
	hA3, hB3 := meshHost(t, a, aPriv, "same"), meshHost(t, b, bPriv, "same")
	ctx3, cancel3 := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel3()
	if err := connect(ctx3, hA3, hB3, bAddr); err != nil {
		t.Fatalf("matching PSKs did not reconnect over the same meshes: %v", err)
	}
}

func mustPeerID(t *testing.T, key ed25519.PublicKey) peer.ID {
	t.Helper()
	id, err := yggmesh.PeerID(key)
	if err != nil {
		t.Fatal(err)
	}
	return id
}
