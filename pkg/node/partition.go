package node

import (
	"context"
	"sync"
	"time"

	"internal/sync-mesh/pkg/logger"
	"internal/sync-mesh/pkg/safego"
)

// PartitionHealer watches for signs that this node has been cut off from the
// wider mesh and, when it sees them, fires a set of pluggable healing actions
// (blueprint Sprint 1.3). Healing itself lives outside node/ — re-resolving the
// dead-drop cascade, re-walking the DHT, reconnecting bootstrap peers — so the
// healer stays dependency-light and unit-testable: callers inject those actions
// as func(ctx) closures.
//
// Detection heuristic (any one triggers a heal):
//   - zero connected peers (fully isolated); or
//   - connected-peer count below minHealthy; or
//   - we have pinned bridge peers but are connected to *none* of them
//     (segment cut — the count alone can look fine while the mesh is split).
//
// The last signal is why bridge pinning (Sprint 1.2) and partition healing are
// paired: bridges are exactly the peers whose loss means "the rest of the mesh
// just became unreachable," even if we still gossip happily inside our island.
type PartitionHealer struct {
	node       *Node
	minHealthy int
	interval   time.Duration

	mu      sync.Mutex
	healers []func(context.Context)
	// consecutive is the number of consecutive checks seen partitioned; healing
	// escalates only after the state persists, so a momentary dip during normal
	// churn doesn't trigger a re-bootstrap burst.
	consecutive int
}

const (
	defaultPartitionInterval = 45 * time.Second
	// partitionConfirmChecks is how many consecutive partitioned observations
	// must accrue before healers fire (debounce against transient churn).
	partitionConfirmChecks = 2
	// healTimeout bounds a single round of healing actions.
	healTimeout = 30 * time.Second
)

// NewPartitionHealer builds a healer. minHealthy is the connected-peer floor
// below which the mesh is considered thin; pass 1 to treat only full isolation
// (plus bridge loss) as a partition.
func NewPartitionHealer(n *Node, minHealthy int) *PartitionHealer {
	if minHealthy < 1 {
		minHealthy = 1
	}
	return &PartitionHealer{
		node:       n,
		minHealthy: minHealthy,
		interval:   defaultPartitionInterval,
	}
}

// AddHealer registers a healing action. Actions run sequentially, in
// registration order, each round a partition is confirmed. A nil fn is ignored.
func (h *PartitionHealer) AddHealer(fn func(context.Context)) {
	if fn == nil {
		return
	}
	h.mu.Lock()
	h.healers = append(h.healers, fn)
	h.mu.Unlock()
}

// Partitioned reports whether the node currently looks cut off from the mesh,
// per the heuristic documented on PartitionHealer.
func (h *PartitionHealer) Partitioned() bool {
	connected := len(h.node.Host().Network().Peers())
	if connected == 0 {
		return true
	}
	if connected < h.minHealthy {
		return true
	}
	// Bridge-loss signal: pinned bridges exist but none are reachable.
	if len(h.node.Bridges()) > 0 && len(h.node.ConnectedBridges()) == 0 {
		return true
	}
	return false
}

// Start launches the detection loop in the background. It returns immediately;
// the loop stops when ctx is cancelled. With no healers registered it still
// runs (and logs), which is harmless but pointless — callers add healers first.
func (h *PartitionHealer) Start(ctx context.Context) {
	safego.Go("partition-healer", func() {
		ticker := time.NewTicker(h.interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				h.check(ctx)
			}
		}
	})
}

func (h *PartitionHealer) check(ctx context.Context) {
	if !h.Partitioned() {
		if h.consecutive > 0 {
			logger.Debug("partition: recovered (%d peer(s))", len(h.node.Host().Network().Peers()))
		}
		h.consecutive = 0
		return
	}
	h.consecutive++
	if h.consecutive < partitionConfirmChecks {
		logger.Debug("partition: suspected (%d/%d checks)", h.consecutive, partitionConfirmChecks)
		return
	}
	logger.Info("partition: confirmed (peers=%d, bridges=%d/%d connected) — healing",
		len(h.node.Host().Network().Peers()), len(h.node.ConnectedBridges()), len(h.node.Bridges()))
	h.heal(ctx)
}

func (h *PartitionHealer) heal(ctx context.Context) {
	h.mu.Lock()
	healers := make([]func(context.Context), len(h.healers))
	copy(healers, h.healers)
	h.mu.Unlock()

	for _, fn := range healers {
		hctx, cancel := context.WithTimeout(ctx, healTimeout)
		func() {
			defer cancel()
			fn(hctx)
		}()
		select {
		case <-ctx.Done():
			return
		default:
		}
	}
}
