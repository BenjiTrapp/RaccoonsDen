//go:build meshalt

package discovery

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/yggmesh"
)

const ovlTestPSK = "discovery-test-psk"

// Register before any test parses a multiaddr; NewNode's call is then
// idempotent.
func TestMain(m *testing.M) {
	if err := yggmesh.Register(ovlTestPSK); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// overlayAddr returns a full overlay multiaddr under psk's protocol name, and
// fragments of it that must not appear in a log: the protocol name, both ends
// of the key, and the tail of the peer ID. Fragments, because truncate() keeps
// both ends of a string and cuts its middle.
func overlayAddr(t *testing.T, psk string) (addr string, fragments []string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := yggmesh.PeerID(pub)
	if err != nil {
		t.Fatal(err)
	}
	key := fmt.Sprintf("%x", []byte(pub))
	ids := id.String()
	fragments = []string{"/" + yggmesh.ProtocolName(psk) + "/", key[:16], key[len(key)-16:], ids[len(ids)-16:]}
	return fmt.Sprintf("/%s/%s/p2p/%s", yggmesh.ProtocolName(psk), key, id), fragments
}

func startOvlNode(t *testing.T, mode node.TransportMode) *node.Node {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	n, err := node.NewNode(ctx, node.NodeConfig{Transport: mode, PSK: ovlTestPSK})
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

// An ovl node retains no non-overlay bootstrap address, whoever hands it one:
// the constructor (-bootstrap, startup dead drops) or AddAddrs (cascade
// refresh, peer exchange, partition healing).
func TestBootstrap_OvlNodeRetainsOnlyOverlayAddrs(t *testing.T) {
	n := startOvlNode(t, node.TransportYgg)
	bad, _ := overlayAddr(t, "another-deployment")
	ovl1, _ := overlayAddr(t, ovlTestPSK)
	ovl2, _ := overlayAddr(t, ovlTestPSK)
	tcp := "/ip4/127.0.0.1/tcp/4001/p2p/12D3KooWHErx7z3sek1SLvHYvnmSMR7gLPo7eBKZXJkECrYzsKUz"

	b := NewBootstrapDiscovery(n, []string{tcp, bad, ovl1})
	if got := b.snapshot(); len(got) != 1 || got[0] != ovl1 {
		t.Fatalf("after construction: %v, want [%s]", got, ovl1)
	}
	b.AddAddrs([]string{tcp, bad, "/ip4/127.0.0.1/tcp/4001" + strings.SplitN(ovl2, "/p2p/", 2)[0], ovl2})
	if got := b.snapshot(); len(got) != 2 || got[0] != ovl1 || got[1] != ovl2 {
		t.Fatalf("after AddAddrs: %v, want [%s %s]", got, ovl1, ovl2)
	}
	b.Stop()
}

// The connect-failure line logs the failure, not the input; and in either
// overlay mode the failure itself carries no address.
func TestBootstrap_DoesNotLogAnUnparseableAddress(t *testing.T) {
	for _, mode := range []node.TransportMode{node.TransportYgg, node.TransportYggTCP} {
		n := startOvlNode(t, mode)
		bad, fragments := overlayAddr(t, "another-deployment")
		buf := captureLog(t)

		b := NewBootstrapDiscovery(n, nil)
		b.connectAddrs([]string{bad}) // the caller that logs, reached directly
		b.AddAddrs([]string{bad})
		b.Stop()

		out := buf.String()
		if !strings.Contains(out, "Bootstrap peer") {
			t.Errorf("mode %d: no connect-failure line logged:\n%s", mode, out)
		}
		for _, f := range fragments {
			if strings.Contains(out, f) {
				t.Errorf("mode %d: %q of the address reached the log:\n%s", mode, f, out)
			}
		}
	}
}
