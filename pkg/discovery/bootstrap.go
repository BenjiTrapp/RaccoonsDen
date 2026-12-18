package discovery

import (
	"context"
	"crypto/rand"
	"sync"
	"time"

	"internal/sync-mesh/pkg/logger"
	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/safego"
)

type BootstrapDiscovery struct {
	node   *node.Node
	mu     sync.Mutex
	addrs  []string
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewBootstrapDiscovery keeps only the addresses n may dial: on an
// overlay-only node, the overlay ones (see node.FilterPeerAddrs); on a
// relay-only node, the relay ones (node.FilterRlyPeerAddrs). Both filters run
// in sequence — a mode is one or the other, and each is a no-op for the
// other's mode.
func NewBootstrapDiscovery(n *node.Node, bootstrapAddrs []string) *BootstrapDiscovery {
	ctx, cancel := context.WithCancel(n.Context())
	return &BootstrapDiscovery{
		node:   n,
		addrs:  n.FilterRlyPeerAddrs(n.FilterPeerAddrs(bootstrapAddrs)),
		ctx:    ctx,
		cancel: cancel,
	}
}

func (b *BootstrapDiscovery) Start() error {
	if len(b.snapshot()) == 0 {
		return nil
	}

	logger.Info("Bootstrap discovery: %d peer(s) configured", len(b.snapshot()))

	// Initial connect
	b.connectAll()

	// Periodic reconnect for resilience
	b.wg.Add(1)
	safego.GoOnce("bootstrap-reconnect", b.reconnectLoop)

	return nil
}

func (b *BootstrapDiscovery) Stop() {
	b.cancel()
	b.wg.Wait()
}

func (b *BootstrapDiscovery) connectAll() {
	b.connectAddrs(b.snapshot())
}

// connectAddrs attempts a jittered connect to each address.
func (b *BootstrapDiscovery) connectAddrs(addrs []string) {
	for _, addr := range addrs {
		jitter := time.Duration(randInt(200, 1500)) * time.Millisecond
		time.Sleep(jitter)

		ctx, cancel := context.WithTimeout(b.ctx, 15*time.Second)
		if err := b.node.Connect(ctx, addr); err != nil {
			// The failure, never the input: an address that does not
			// parse may have come from a peer.
			logger.Debug("Bootstrap peer connect failed: %v", err)
		} else {
			logger.Info("Bootstrap peer connected: %s", truncate(addr, 60))
		}
		cancel()
	}
}

// snapshot returns a copy of the current address list for lock-free iteration.
func (b *BootstrapDiscovery) snapshot() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]string, len(b.addrs))
	copy(out, b.addrs)
	return out
}

// AddAddrs merges new bootstrap multiaddrs into the list (deduplicated) and
// immediately attempts to connect to the freshly added ones. Thread-safe so the
// dead-drop cascade can feed peers discovered out-of-band at runtime. Like the
// constructor it keeps only the addresses the node may dial.
func (b *BootstrapDiscovery) AddAddrs(addrs []string) {
	addrs = b.node.FilterRlyPeerAddrs(b.node.FilterPeerAddrs(addrs))
	b.mu.Lock()
	seen := make(map[string]bool, len(b.addrs))
	for _, a := range b.addrs {
		seen[a] = true
	}
	var fresh []string
	for _, a := range addrs {
		if a == "" || seen[a] {
			continue
		}
		seen[a] = true
		b.addrs = append(b.addrs, a)
		fresh = append(fresh, a)
	}
	b.mu.Unlock()

	if len(fresh) == 0 {
		return
	}
	logger.Debug("Bootstrap: %d new peer(s) from cascade", len(fresh))
	// Once: retrying is reconnectLoop's job. Under safego.Go this redialled
	// every ~2s for the life of the process.
	safego.GoOnce("bootstrap-add-connect", func() { b.connectAddrs(fresh) })
}

func (b *BootstrapDiscovery) reconnectLoop() {
	defer b.wg.Done()

	for {
		interval := time.Duration(randInt(30, 90)) * time.Second
		select {
		case <-b.ctx.Done():
			return
		case <-time.After(interval):
			for _, addr := range b.snapshot() {
				ctx, cancel := context.WithTimeout(b.ctx, 10*time.Second)
				_ = b.node.Connect(ctx, addr)
				cancel()
			}
		}
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n/2] + "..." + s[len(s)-n/2:]
}

func init() {
	// Ensure crypto/rand is seeded (used by randInt in mdns.go)
	_ = rand.Reader
}
