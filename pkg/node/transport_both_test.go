package node

import (
	"context"
	"strings"
	"testing"
)

// TestTransportBoth_HasTCPAddress verifies that a node started with
// TransportBoth registers a plain TCP transport (in addition to WebSocket) so
// that it can actually listen on the /tcp/ address it advertises.
//
// Before the fix, naming any transport via libp2p.Transport made cfg.Transports
// non-nil and bypassed the DefaultPrivateTransports fallback.  TransportBoth
// then added only WebSocket, leaving the swarm with no TCP transport and unable
// to bind the /tcp/0 address it had asked for.  The address was therefore absent
// from Host().Addrs().
func TestTransportBoth_HasTCPAddress(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	n, err := NewNode(ctx, NodeConfig{
		Transport: TransportBoth,
		PSK:       "defect-2-test-psk",
	})
	if err != nil {
		t.Fatalf("NewNode(TransportBoth): %v", err)
	}
	t.Cleanup(func() { n.Host().Close() })

	addrs := n.Host().Addrs()
	if len(addrs) == 0 {
		t.Fatal("Host().Addrs() is empty")
	}

	hasTCP := false
	for _, a := range addrs {
		s := a.String()
		if strings.Contains(s, "/tcp/") && !strings.Contains(s, "/ws") {
			hasTCP = true
			break
		}
	}
	if !hasTCP {
		t.Errorf("TransportBoth: no plain /tcp/ address in %v; TCP transport was not registered", addrs)
	}
}
