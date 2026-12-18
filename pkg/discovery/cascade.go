package discovery

import (
	"context"
	"fmt"
	"time"

	"internal/sync-mesh/pkg/logger"
	"internal/sync-mesh/pkg/safego"
)

// Cascade is an ordered chain of dead-drops tried in turn until one yields a
// fresh, decryptable set of bootstrap peers. Because every payload is sealed
// with the PSK-derived key, a drop that decrypts is authentic; a drop that
// fails (unreachable, malformed, wrong PSK, expired) is skipped and the next is
// tried. This is the resilient bootstrap of blueprint Module B.
type Cascade struct {
	env   *dropEnvelope
	drops []DeadDrop
}

// NewCascade builds a cascade sealed under the given PSK.
func NewCascade(psk string, drops ...DeadDrop) *Cascade {
	return &Cascade{env: newDropEnvelope(psk), drops: drops}
}

// Add appends a drop to the end of the cascade.
func (c *Cascade) Add(d DeadDrop) { c.drops = append(c.drops, d) }

// Len reports the number of configured drops.
func (c *Cascade) Len() int { return len(c.drops) }

// Resolve walks the cascade and returns the peers from the first drop that
// decrypts to a fresh, non-empty set. Each drop is tried after a small jitter
// to avoid a recognizable burst. Returns an error only if no drop resolved.
func (c *Cascade) Resolve(ctx context.Context) ([]string, error) {
	now := time.Now().Unix()
	for _, d := range c.drops {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(dhtRandInt(200, 1200)) * time.Millisecond):
		}

		blobs, err := d.Fetch(ctx)
		if err != nil {
			logger.Debug("cascade: drop %s fetch failed: %v", d.Name(), err)
			continue
		}

		seen := make(map[string]bool)
		var peers []string
		for _, blob := range blobs {
			addrs, err := c.env.decode(blob, now)
			if err != nil {
				logger.Debug("cascade: drop %s blob rejected: %v", d.Name(), err)
				continue
			}
			for _, a := range addrs {
				if a != "" && !seen[a] {
					seen[a] = true
					peers = append(peers, a)
				}
			}
		}
		if len(peers) > 0 {
			logger.Info("cascade: resolved %d peer(s) from %s", len(peers), d.Name())
			return peers, nil
		}
	}
	return nil, fmt.Errorf("cascade: no drop resolved (%d tried)", len(c.drops))
}

// StartResilient runs a background loop that periodically re-resolves the
// cascade and feeds any peers into onResolve. It only re-resolves when the mesh
// is thin — peerCount() below minPeers — so a healthy node stays quiet. The
// interval is jittered between min and max. Returns immediately; the loop stops
// when ctx is cancelled.
func (c *Cascade) StartResilient(ctx context.Context, minPeers int, min, max time.Duration, peerCount func() int, onResolve func([]string)) {
	if c.Len() == 0 {
		return
	}
	safego.Go("deaddrop-cascade", func() {
		for {
			wait := min
			if max > min {
				wait = time.Duration(dhtRandInt(int(min/time.Second), int(max/time.Second))) * time.Second
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}

			if peerCount() >= minPeers {
				continue // mesh healthy, no need to hit the drops
			}
			peers, err := c.Resolve(ctx)
			if err != nil {
				logger.Debug("cascade: periodic resolve failed: %v", err)
				continue
			}
			onResolve(peers)
		}
	})
}
