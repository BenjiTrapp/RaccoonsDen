package discovery

import (
	"context"
	"crypto/rand"
	"time"

	"internal/sync-mesh/pkg/keyderiv"
	"internal/sync-mesh/pkg/logger"
	"internal/sync-mesh/pkg/node"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/p2p/discovery/mdns"
)

// DefaultServiceTag uses a benign-looking service name that won't collide
// with DNS-SD infrastructure.  "_services._dns-sd" is a reserved meta-query
// and must NOT be used as a service registration tag. This static value is
// identical across every deployment (blueprint M11); prefer a PSK-derived tag
// (ServiceTagFromPSK) whenever a PSK is set.
const DefaultServiceTag = "_p2p-mesh._udp.local."

// ServiceTagFromPSK derives a per-deployment mDNS service tag from the PSK so
// LAN observers cannot correlate deployments by a shared "_p2p-mesh" tag. The
// service-name label is a 12-hex-char string, within the RFC 6763 15-char
// limit and still a syntactically valid DNS-SD "_<name>._udp.local." type.
func ServiceTagFromPSK(psk string) string {
	return "_" + keyderiv.IDHex(psk, "mdns", 12) + "._udp.local."
}

type MDNSDiscovery struct {
	node       *node.Node
	service    mdns.Service
	serviceTag string
}

func NewMDNSDiscovery(n *node.Node, serviceTag string) *MDNSDiscovery {
	if serviceTag == "" {
		// PSK-derive the tag when possible so it is not the shared static
		// default (M11); fall back to the static tag only when no PSK is set.
		if psk := n.Config().PSK; psk != "" {
			serviceTag = ServiceTagFromPSK(psk)
		} else {
			serviceTag = DefaultServiceTag
		}
	}
	return &MDNSDiscovery{node: n, serviceTag: serviceTag}
}

func (d *MDNSDiscovery) Start() error {
	s := mdns.NewMdnsService(d.node.Host(), d.serviceTag, d)
	if err := s.Start(); err != nil {
		return err
	}
	d.service = s
	logger.Debugln("mDNS discovery started")
	return nil
}

func (d *MDNSDiscovery) Stop() error {
	if d.service != nil {
		return d.service.Close()
	}
	return nil
}

func (d *MDNSDiscovery) HandlePeerFound(pi peer.AddrInfo) {
	if pi.ID == d.node.ID() {
		return
	}

	// Skip if already connected
	if d.node.PeerManager().Has(pi.ID) {
		return
	}

	// Connection Manager handles limits - just add to peerstore
	// GossipSub will decide which peers to actually mesh with
	d.node.Host().Peerstore().AddAddrs(pi.ID, pi.Addrs, peerstore.PermanentAddrTTL)

	// Dispatch in a goroutine so we never block the mDNS notifier.
	// The jitter inside connectPeer provides OPSEC timing variance.
	go d.connectPeer(pi)
}

func (d *MDNSDiscovery) connectPeer(pi peer.AddrInfo) {
	// OPSEC jitter — randomise connection timing
	jitter := time.Duration(randInt(500, 2000)) * time.Millisecond
	time.Sleep(jitter)

	ctx, cancel := context.WithTimeout(d.node.Context(), 10*time.Second)
	defer cancel()

	if err := d.node.Host().Connect(ctx, pi); err != nil {
		logger.Debug("mDNS: connect %s failed: %v", pi.ID.String()[:12], err)
		return
	}

	if !d.node.PeerManager().Add(pi.ID) {
		logger.Debug("mDNS: peer %s connected but PeerManager full, ghost connection", pi.ID.String()[:12])
	}
}

func randInt(min, max int) int {
	b := make([]byte, 4)
	rand.Read(b)
	n := int(b[0])<<24 | int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	if n < 0 {
		n = -n
	}
	return min + (n % (max - min + 1))
}
