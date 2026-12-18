package stealth

import (
	"net"
	"sync/atomic"

	"internal/sync-mesh/pkg/logger"
)

// Gatekeeper validates incoming connections using PSK-derived knock
// authentication. Connections that pass are forwarded to libp2p.
// Connections that fail are silently handed to the CoverSite, making
// the listener indistinguishable from a regular web server.
//
// This eliminates IOC-R3: without the gatekeeper, any prober connecting
// to the listener immediately receives libp2p's /multistream/1.0.0
// protocol negotiation, fingerprinting the node.
type Gatekeeper struct {
	knockKey  []byte
	coverSite *CoverSite
	replay    *KnockReplayCache
	stats     GatekeeperStats
}

// GatekeeperStats tracks authentication outcomes for observability.
type GatekeeperStats struct {
	Accepted atomic.Int64
	Rejected atomic.Int64
	Errors   atomic.Int64
}

// NewGatekeeper creates a gatekeeper with the given PSK and cover site target.
// If coverTarget is empty, a static placeholder page is served.
func NewGatekeeper(psk string, coverTarget string) *Gatekeeper {
	return &Gatekeeper{
		knockKey:  KnockKey(psk),
		coverSite: NewCoverSite(coverTarget),
		replay:    NewKnockReplayCache(),
	}
}

// Authenticate checks a connection for a valid knock. Returns true if
// the connection is authenticated and should proceed to libp2p.
// On failure, the connection is handed to the cover site (in a goroutine)
// with the consumed bytes prepended back, and false is returned —
// the caller should NOT close or use the connection.
func (g *Gatekeeper) Authenticate(conn net.Conn) bool {
	read, err := VerifyKnock(conn, g.knockKey, g.replay)
	if err != nil {
		g.stats.Rejected.Add(1)
		logger.Debug("Gatekeeper: knock failed from %s: %v", conn.RemoteAddr(), err)

		// Add random delay to prevent timing oracle
		RandomDelay()

		// Prepend the consumed bytes so the cover site gets the full HTTP request
		restored := NewPrefixConn(conn, read)
		go g.coverSite.ServeConn(restored)
		return false
	}

	g.stats.Accepted.Add(1)
	logger.Debug("Gatekeeper: authenticated %s", conn.RemoteAddr())
	return true
}

// KnockKey returns the derived knock key (for use by dial-side).
func (g *Gatekeeper) GetKnockKey() []byte {
	return g.knockKey
}

// Stats returns a snapshot of gatekeeper statistics.
func (g *Gatekeeper) Stats() (accepted, rejected, errors int64) {
	return g.stats.Accepted.Load(), g.stats.Rejected.Load(), g.stats.Errors.Load()
}

// CoverSiteActive returns the number of cover connections currently being served.
func (g *Gatekeeper) CoverSiteActive() int {
	return g.coverSite.ActiveConnections()
}
