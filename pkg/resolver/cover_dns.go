package resolver

import (
	"context"
	"crypto/rand"
	"math/big"
	"sync"
	"time"

	"internal/sync-mesh/pkg/logger"
)

// commonCoverDomains are innocuous, high-volume hostnames that an ordinary
// desktop resolves constantly (browser telemetry, OS connectivity checks, OCSP,
// CDNs). Cover-DNS interleaves A/AAAA lookups for these with the real DoH-TXT
// dead-drop lookups so a passive DNS monitor sees ordinary browsing noise rather
// than a lone, periodically-repeated query for the bootstrap domain
// (blueprint 3.3: cover-DNS query diversity). They are deliberately generic and
// carry no framework-identifying value.
var commonCoverDomains = []string{
	"www.google.com",
	"clients2.google.com",
	"www.microsoft.com",
	"www.apple.com",
	"www.cloudflare.com",
	"fonts.googleapis.com",
	"github.com",
	"www.mozilla.org",
	"ocsp.digicert.com",
	"connectivitycheck.gstatic.com",
	"safebrowsing.googleapis.com",
	"login.live.com",
}

// CoverDNSConfig tunes the decoy-lookup cadence. Zero values fall back to
// sensible defaults; MinDelay/MaxDelay bound a per-query crypto-random jitter so
// the emission interval is NOT a fixed, beacon-like period.
type CoverDNSConfig struct {
	Domains  []string      // decoy pool; defaults to commonCoverDomains
	MinDelay time.Duration // minimum gap between decoy lookups (default 30s)
	MaxDelay time.Duration // maximum gap between decoy lookups (default 5m)
}

// CoverDNS periodically issues throwaway DNS lookups through the same DoH
// resolver (and therefore the same uTLS Chrome fingerprint) used for real
// bootstrap TXT lookups, so the dead-drop query does not stand alone on the
// wire. Results are discarded — the traffic itself is the point.
//
// Honesty note: this raises query DIVERSITY, not undetectability. A DNS-analytics
// pipeline that baselines a host's normal resolution set can still flag the
// dead-drop domain (or the decoy cadence) as anomalous; cover-DNS only denies a
// monitor the trivial "one host, one weird repeated query" signal. See the paired
// rest-gap note in the detection docs.
type CoverDNS struct {
	resolver *DoHResolver
	cfg      CoverDNSConfig
	stop     chan struct{}
	stopOnce sync.Once
}

// NewCoverDNS builds a CoverDNS driver over an existing DoH resolver. A nil
// resolver yields a nil driver (callers guard on that), so it is safe to wire
// unconditionally where DoH may be disabled.
func NewCoverDNS(r *DoHResolver, cfg CoverDNSConfig) *CoverDNS {
	if r == nil {
		return nil
	}
	if len(cfg.Domains) == 0 {
		cfg.Domains = commonCoverDomains
	}
	if cfg.MinDelay <= 0 {
		cfg.MinDelay = 30 * time.Second
	}
	if cfg.MaxDelay <= cfg.MinDelay {
		cfg.MaxDelay = cfg.MinDelay + 4*time.Minute
	}
	return &CoverDNS{resolver: r, cfg: cfg, stop: make(chan struct{})}
}

// Start launches the decoy-lookup loop in a goroutine. It returns immediately;
// the loop exits when ctx is cancelled or Stop is called. A nil driver is a
// no-op so callers need not branch.
func (c *CoverDNS) Start(ctx context.Context) {
	if c == nil {
		return
	}
	go c.loop(ctx)
}

func (c *CoverDNS) loop(ctx context.Context) {
	for {
		timer := time.NewTimer(c.nextDelay())
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-c.stop:
			timer.Stop()
			return
		case <-timer.C:
			c.queryOne(ctx)
		}
	}
}

// queryOne issues a single best-effort decoy lookup. Failures are ignored: a
// decoy that fails to resolve is indistinguishable from ordinary DNS churn and
// must never surface an error or retry (that would itself be a tell).
func (c *CoverDNS) queryOne(ctx context.Context) {
	domain := c.pick()
	qctx, cancel := context.WithTimeout(ctx, dnsTimeout)
	defer cancel()
	_, _ = c.resolver.LookupHost(qctx, domain)
	logger.Debug("cover-dns: decoy lookup %s", domain)
}

// Stop halts the decoy loop. Safe to call more than once and on a nil driver.
func (c *CoverDNS) Stop() {
	if c == nil {
		return
	}
	c.stopOnce.Do(func() { close(c.stop) })
}

func (c *CoverDNS) nextDelay() time.Duration {
	return cryptoRandDuration(c.cfg.MinDelay, c.cfg.MaxDelay)
}

func (c *CoverDNS) pick() string {
	return c.cfg.Domains[cryptoRandIntn(len(c.cfg.Domains))]
}

// cryptoRandDuration returns a uniformly-random duration in [min, max] using
// crypto/rand — no math/rand seed to fingerprint, mirroring pkg/protocol/shaper.
func cryptoRandDuration(min, max time.Duration) time.Duration {
	if max <= min {
		return min
	}
	return min + time.Duration(cryptoRandInt64(int64(max-min)+1))
}

// cryptoRandIntn returns a crypto-random int in [0, n). n must be > 0.
func cryptoRandIntn(n int) int {
	if n <= 1 {
		return 0
	}
	return int(cryptoRandInt64(int64(n)))
}

// cryptoRandInt64 returns a crypto-random int64 in [0, n); falls back to 0 on the
// (practically impossible) rand.Int error so a decoy loop never panics.
func cryptoRandInt64(n int64) int64 {
	if n <= 0 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(n))
	if err != nil {
		return 0
	}
	return v.Int64()
}
