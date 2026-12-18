package discovery

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// TestIntegration_CascadeResilientReresolve exercises the resilient re-resolve
// loop (StartResilient) that the synchronous Resolve unit tests cannot reach: a
// thin mesh (peerCount < minPeers) must trigger a background re-resolve and feed
// the recovered peer into onResolve. Also covers Add/Len.
func TestIntegration_CascadeResilientReresolve(t *testing.T) {
	want := "/ip4/7.7.7.7/tcp/4001/p2p/12D3KooWResilientPeer"
	drop := &memDrop{name: "mem", blobs: [][]byte{sealBlob(t, dropTestPSK, []string{want}, time.Hour)}}

	c := NewCascade(dropTestPSK)
	c.Add(drop)
	if c.Len() != 1 {
		t.Fatalf("Len() = %d, want 1", c.Len())
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	got := make(chan []string, 1)
	// Mesh is permanently thin (0 peers < minPeers 1), so every tick re-resolves.
	c.StartResilient(ctx, 1, time.Millisecond, 0, func() int { return 0 }, func(peers []string) {
		select {
		case got <- peers:
		default:
		}
	})

	select {
	case peers := <-got:
		if len(peers) != 1 || peers[0] != want {
			t.Fatalf("onResolve peers = %v, want [%s]", peers, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("resilient loop never re-resolved a thin mesh")
	}
}

// TestIntegration_CascadeResilientSkipsHealthyMesh verifies the loop stays quiet
// while the mesh is healthy (peerCount >= minPeers) — no drops are hit.
func TestIntegration_CascadeResilientSkipsHealthyMesh(t *testing.T) {
	var fetches atomic.Int64
	drop := &memDrop{name: "counting"}
	countingDrop := &fetchCountingDrop{memDrop: drop, count: &fetches}

	c := NewCascade(dropTestPSK, countingDrop)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	fired := make(chan struct{}, 1)
	// Healthy mesh: peerCount (5) >= minPeers (1) on every tick → skip resolve.
	c.StartResilient(ctx, 1, time.Millisecond, 0, func() int { return 5 }, func([]string) {
		select {
		case fired <- struct{}{}:
		default:
		}
	})

	select {
	case <-fired:
		t.Fatal("onResolve fired for a healthy mesh")
	case <-time.After(150 * time.Millisecond):
		// expected: no resolve
	}
	if n := fetches.Load(); n != 0 {
		t.Fatalf("healthy mesh hit the drop %d time(s), want 0", n)
	}
}

// TestIntegration_CascadeResilientNoDrops verifies StartResilient is a no-op
// (spawns no goroutine, returns immediately) when the cascade is empty.
func TestIntegration_CascadeResilientNoDrops(t *testing.T) {
	c := NewCascade(dropTestPSK)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Must not panic or block; onResolve must never be called.
	c.StartResilient(ctx, 1, time.Millisecond, 0, func() int { return 0 }, func([]string) {
		t.Fatal("onResolve called on an empty cascade")
	})
	time.Sleep(50 * time.Millisecond)
}

// fetchCountingDrop wraps memDrop to count Fetch calls.
type fetchCountingDrop struct {
	*memDrop
	count *atomic.Int64
}

func (d *fetchCountingDrop) Fetch(ctx context.Context) ([][]byte, error) {
	d.count.Add(1)
	return d.memDrop.Fetch(ctx)
}
