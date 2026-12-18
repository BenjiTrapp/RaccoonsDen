package discovery

import (
	"context"
	"crypto/rand"
	"fmt"
	"sync"
	"time"

	"internal/sync-mesh/pkg/keyderiv"
	"internal/sync-mesh/pkg/logger"
	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/safego"

	dht "github.com/libp2p/go-libp2p-kad-dht"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/core/protocol"
	drouting "github.com/libp2p/go-libp2p/p2p/discovery/routing"
	dutil "github.com/libp2p/go-libp2p/p2p/discovery/util"
	"github.com/multiformats/go-multiaddr"
)

const rendezvousPrefix = "sync"

// defaultRendezvous is the fallback shared across nodes when no PSK is set. It
// is deliberately generic and framework-neutral — the prior value embedded the
// project name ("raccoons-den"), a forensic attribution string advertised to
// the public DHT (blueprint IOC-R1). Set a PSK to get a per-deployment derived
// rendezvous (RendezvousFromPSK) and avoid this shared constant entirely.
const defaultRendezvous = "sync/updates"

// defaultProtocolExt is the fallback DHT protocol extension when no PSK is set.
const defaultProtocolExt = "/sync"

// RendezvousFromPSK derives the DHT rendezvous string from the PSK so it no
// longer embeds the framework name (blueprint IOC-R1). Nodes already share the
// PSK via the private network (pnet), so deriving from it keeps discovery
// working while removing the "raccoons-den" forensic string.
func RendezvousFromPSK(psk string) string {
	return rendezvousPrefix + "/" + keyderiv.IDHex(psk, "rendezvous", 16)
}

// protocolExtFromPSK derives the DHT protocol extension from the PSK so
// deployments with different PSKs cannot be correlated by a shared "/sync"
// extension (blueprint IOC-R2).
func protocolExtFromPSK(psk string) string {
	return "/" + keyderiv.IDHex(psk, "dhtproto", 12)
}

// ProtocolExt is the DHT protocol extension a node with this PSK passes to
// dht.ProtocolExtension: PSK-derived, or defaultProtocolExt when psk is empty.
// SetPSK uses it, and it is exported so the Rust core's vectors are emitted from
// the very value Start hands to the DHT rather than from a second derivation.
func ProtocolExt(psk string) string {
	if psk == "" {
		return defaultProtocolExt
	}
	return protocolExtFromPSK(psk)
}

type DHTDiscovery struct {
	node               *node.Node
	dht                *dht.IpfsDHT
	ctx                context.Context
	cancel             context.CancelFunc
	wg                 sync.WaitGroup
	rendezvous         string
	rendezvousExplicit bool // true if set via --rendezvous (overrides PSK derivation)
	protocolExt        string
	bootstrapPeers     []string
}

func NewDHTDiscovery(n *node.Node, bootstrapPeers ...string) *DHTDiscovery {
	ctx, cancel := context.WithCancel(n.Context())
	return &DHTDiscovery{
		node:           n,
		ctx:            ctx,
		cancel:         cancel,
		rendezvous:     defaultRendezvous,
		protocolExt:    defaultProtocolExt,
		bootstrapPeers: bootstrapPeers,
	}
}

// SetPSK binds the rendezvous string and DHT protocol extension to the PSK
// (blueprint IOC-R1/R2). An explicit --rendezvous set via SetRendezvous is
// preserved; the protocol extension is always PSK-derived when a PSK is given.
func (d *DHTDiscovery) SetPSK(psk string) {
	if psk == "" {
		return
	}
	if !d.rendezvousExplicit {
		d.rendezvous = RendezvousFromPSK(psk)
	}
	d.protocolExt = ProtocolExt(psk)
}

func (d *DHTDiscovery) Start() error {
	kadDHT, err := dht.New(d.node.Host(), dht.Mode(dht.ModeAutoServer), dht.ProtocolExtension(protocol.ID(d.protocolExt)))
	if err != nil {
		return fmt.Errorf("dht init: %w", err)
	}
	d.dht = kadDHT

	if err := kadDHT.Bootstrap(d.ctx); err != nil {
		return fmt.Errorf("dht bootstrap: %w", err)
	}

	if len(d.bootstrapPeers) > 0 {
		d.wg.Add(1)
		safego.GoOnce("dht-bootstrap-connect", d.connectBootstrapPeers)
	}

	d.wg.Add(1)
	safego.GoOnce("dht-advertise", d.advertiseLoop)

	d.wg.Add(1)
	safego.GoOnce("dht-discover", d.discoverLoop)

	logger.Info("DHT discovery started (rendezvous=%s)", d.rendezvous)
	return nil
}

func (d *DHTDiscovery) Stop() {
	d.cancel()
	d.wg.Wait()
	if d.dht != nil {
		d.dht.Close()
	}
}

// Rewalk forces an immediate DHT re-bootstrap and a one-shot rendezvous lookup,
// connecting to any freshly found peers. The periodic advertise/discover loops
// run on a 25-45s cadence; Rewalk is the on-demand kick the partition healer
// (node.PartitionHealer, Sprint 1.3) uses to rejoin the mesh the moment it
// detects it has been cut off, instead of waiting out the next loop tick.
// Safe to call before Start (no-op until the DHT exists) and concurrently.
func (d *DHTDiscovery) Rewalk(ctx context.Context) {
	if d.dht == nil {
		return
	}
	if err := d.dht.Bootstrap(ctx); err != nil {
		logger.Debug("DHT rewalk: bootstrap: %v", err)
	}
	routingDisc := drouting.NewRoutingDiscovery(d.dht)
	peerCh, err := routingDisc.FindPeers(ctx, d.rendezvous)
	if err != nil {
		logger.Debug("DHT rewalk: find peers: %v", err)
		return
	}
	for pi := range peerCh {
		if pi.ID == d.node.ID() || len(pi.Addrs) == 0 || d.node.PeerManager().Has(pi.ID) {
			continue
		}
		d.node.Host().Peerstore().AddAddrs(pi.ID, pi.Addrs, peerstore.PermanentAddrTTL)
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		if err := d.node.Host().Connect(cctx, pi); err != nil {
			logger.Debug("DHT rewalk: connect %s: %v", pi.ID.String()[:12], err)
		} else {
			logger.Info("DHT rewalk: reconnected %s", pi.ID.String()[:12])
		}
		cancel()
	}
}

func (d *DHTDiscovery) SetRendezvous(key string) {
	d.rendezvous = fmt.Sprintf("%s/%s", rendezvousPrefix, key)
	d.rendezvousExplicit = true
}

func (d *DHTDiscovery) connectBootstrapPeers() {
	defer d.wg.Done()
	for _, addrStr := range d.bootstrapPeers {
		ma, err := multiaddr.NewMultiaddr(addrStr)
		if err != nil {
			logger.Debug("DHT: bad bootstrap addr %s: %v", addrStr, err)
			continue
		}
		pi, err := peer.AddrInfoFromP2pAddr(ma)
		if err != nil {
			logger.Debug("DHT: bad bootstrap peer %s: %v", addrStr, err)
			continue
		}

		jitter := time.Duration(dhtRandInt(300, 1500)) * time.Millisecond
		time.Sleep(jitter)

		ctx, cancel := context.WithTimeout(d.ctx, 15*time.Second)
		if err := d.node.Host().Connect(ctx, *pi); err != nil {
			logger.Debug("DHT: bootstrap %s: %v", pi.ID.String()[:12], err)
		} else {
			logger.Debug("DHT: bootstrap connected %s", pi.ID.String()[:12])
		}
		cancel()
	}
}

func (d *DHTDiscovery) advertiseLoop() {
	defer d.wg.Done()
	routingDisc := drouting.NewRoutingDiscovery(d.dht)

	for {
		dutil.Advertise(d.ctx, routingDisc, d.rendezvous)

		jitter := time.Duration(dhtRandInt(25, 45)) * time.Second
		select {
		case <-d.ctx.Done():
			return
		case <-time.After(jitter):
		}
	}
}

func (d *DHTDiscovery) discoverLoop() {
	defer d.wg.Done()
	routingDisc := drouting.NewRoutingDiscovery(d.dht)

	// Wait for bootstrap connections
	select {
	case <-d.ctx.Done():
		return
	case <-time.After(10 * time.Second):
	}

	for {
		peerCh, err := routingDisc.FindPeers(d.ctx, d.rendezvous)
		if err != nil {
			logger.Debug("DHT: find peers: %v", err)
			select {
			case <-d.ctx.Done():
				return
			case <-time.After(30 * time.Second):
			}
			continue
		}

		for pi := range peerCh {
			if pi.ID == d.node.ID() || len(pi.Addrs) == 0 {
				continue
			}
			if d.node.PeerManager().Has(pi.ID) {
				continue
			}

			d.node.Host().Peerstore().AddAddrs(pi.ID, pi.Addrs, peerstore.PermanentAddrTTL)

			// Connect in a goroutine so we don't block the discovery channel
			go func(pi peer.AddrInfo) {
				jitter := time.Duration(dhtRandInt(500, 2000)) * time.Millisecond
				time.Sleep(jitter)

				ctx, cancel := context.WithTimeout(d.ctx, 10*time.Second)
				defer cancel()
				if err := d.node.Host().Connect(ctx, pi); err != nil {
					logger.Debug("DHT: connect %s failed: %v", pi.ID.String()[:12], err)
					return
				}
				if !d.node.PeerManager().Add(pi.ID) {
					logger.Debug("DHT: peer %s connected but PeerManager full", pi.ID.String()[:12])
				} else {
					logger.Debug("DHT: connected %s", pi.ID.String()[:12])
				}
			}(pi)
		}

		// Cover traffic jitter between discovery rounds
		jitter := time.Duration(dhtRandInt(20, 40)) * time.Second
		select {
		case <-d.ctx.Done():
			return
		case <-time.After(jitter):
		}
	}
}

func dhtRandInt(min, max int) int {
	b := make([]byte, 4)
	rand.Read(b)
	n := int(b[0])<<24 | int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	if n < 0 {
		n = -n
	}
	return min + (n % (max - min + 1))
}
