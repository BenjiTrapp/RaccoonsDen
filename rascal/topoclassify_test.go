//go:build meshalt

package main

// HOW THIS NODE REACHES A PEER, AND WHY THAT IS A DECISION.
//
// The console draws a peer reached over the overlay as the world tree and
// everything else as the raccoon, from the `overlay` flag in the topology
// payload. topoClassify is what sets it, and "overlay" is defined as REACHED
// ONLY OVER THE OVERLAY — so a bridge, which holds an overlay address and an
// IP address at once, comes out as a plain rascal. That answers the question
// an operator actually has: is there a route to this peer that does not go
// through the overlay?
//
// MEASURED ON A LIVE FIVE-NODE MESH. An operator running -transport ovl+tcp,
// two victims bootstrapped over TCP and two peered over the overlay: the two
// overlay-only victims came out as trees, the operator and the TCP victims as
// raccoons. The first version of the loop broke out on the first address that
// yielded an IP, so which of those the BRIDGE became depended on the order
// host.Addrs() happened to return — the drawing was luck. Hence the shuffle
// test below.

import (
	"encoding/hex"
	"math/rand"
	"testing"

	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/yggmesh"
)

// ovlAddr builds an overlay multiaddr for the name this process registered.
// Registration is process-wide and once-only, which is also every rascal's
// situation: one PSK, one name, for its whole life.
func ovlAddr(t *testing.T) string {
	t.Helper()
	if err := yggmesh.Register("topo-classify-test-psk"); err != nil &&
		!node.IsOverlayAddr("/"+yggmesh.ProtocolName("topo-classify-test-psk")+"/"+
			hex.EncodeToString(make([]byte, 32))) {
		t.Skipf("the overlay protocol could not be registered in this process: %v", err)
	}
	return "/" + yggmesh.ProtocolName("topo-classify-test-psk") + "/" +
		hex.EncodeToString(make([]byte, 32))
}

func TestAPeerReachedOnlyOverTheOverlayIsMarkedOverlay(t *testing.T) {
	ip, overlay := topoClassify([]string{ovlAddr(t)})
	if !overlay {
		t.Error("a peer with nothing but an overlay address is not marked overlay")
	}
	if ip != "" {
		t.Errorf("an overlay address yielded the IP %q; it carries a key, not an address", ip)
	}
}

func TestAPeerReachedOverIPIsNotOverlay(t *testing.T) {
	for _, addr := range []string{
		"/ip4/10.0.0.7/tcp/4001",
		"/ip6/fe80::1/tcp/4001",
		"/ip4/10.0.0.7/udp/4001/quic-v1",
	} {
		ip, overlay := topoClassify([]string{addr})
		if overlay {
			t.Errorf("%s was marked overlay", addr)
		}
		if ip == "" {
			t.Errorf("%s yielded no IP", addr)
		}
	}
}

// THE BRIDGE. It holds both kinds at once, and it is a rascal: an IP route to
// it exists. This is the case the live mesh got right by accident before the
// rule was made explicit.
func TestABridgeIsARascalBecauseAnIPRouteToItExists(t *testing.T) {
	both := []string{ovlAddr(t), "/ip4/10.0.0.9/tcp/4001"}

	ip, overlay := topoClassify(both)
	if overlay {
		t.Error("a bridge was marked overlay; it is reachable over IP, which is how " +
			"this console reaches it")
	}
	if ip != "10.0.0.9" {
		t.Errorf("the bridge's IP came out as %q, want 10.0.0.9", ip)
	}
}

// AND THE ORDER MUST NOT MATTER. host.Addrs() gives no ordering guarantee, so a
// classification that depended on it would draw the same node differently from
// one poll to the next.
func TestTheClassificationDoesNotDependOnAddressOrder(t *testing.T) {
	ovl := ovlAddr(t)
	addrs := []string{
		ovl,
		"/ip4/10.0.0.9/tcp/4001",
		"/ip4/10.0.0.9/udp/4001/quic-v1",
		ovl,
	}

	wantIP, wantOverlay := topoClassify(addrs)
	if wantOverlay || wantIP != "10.0.0.9" {
		t.Fatalf("baseline is wrong: ip=%q overlay=%v", wantIP, wantOverlay)
	}

	r := rand.New(rand.NewSource(1))
	for i := 0; i < 50; i++ {
		shuffled := make([]string, len(addrs))
		copy(shuffled, addrs)
		r.Shuffle(len(shuffled), func(a, b int) {
			shuffled[a], shuffled[b] = shuffled[b], shuffled[a]
		})
		ip, overlay := topoClassify(shuffled)
		if ip != wantIP || overlay != wantOverlay {
			t.Fatalf("order changed the answer: %v gave ip=%q overlay=%v, want ip=%q overlay=%v",
				shuffled, ip, overlay, wantIP, wantOverlay)
		}
	}
}

// A peer whose address simply failed to parse is NEITHER. Before the flag
// existed that case was indistinguishable from an overlay peer, and reporting
// it as one would draw a tree for a node nobody knows how to reach.
func TestAnUnparseableAddressIsNotOverlay(t *testing.T) {
	for _, addrs := range [][]string{
		{},
		{""},
		{"not-a-multiaddr"},
		{"/dns4/example.invalid/tcp/443/wss"},
	} {
		ip, overlay := topoClassify(addrs)
		if overlay {
			t.Errorf("%v was marked overlay", addrs)
		}
		if ip != "" {
			t.Errorf("%v yielded the IP %q", addrs, ip)
		}
	}
}
