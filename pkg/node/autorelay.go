package node

import (
	"context"
	"strings"
	"sync"
	"time"

	"internal/sync-mesh/pkg/logger"

	"github.com/libp2p/go-libp2p/core/event"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/proto"
	"github.com/multiformats/go-multiaddr"
)

// relayMinInterval bounds how often AutoRelay re-evaluates its relay set. A
// slow cadence keeps reservation traffic sparse (an observer sees far fewer
// circuit-relay control exchanges than the libp2p default).
const relayMinInterval = 30 * time.Second

// relayFinder feeds libp2p's AutoRelay with candidate relay peers drawn from the
// mesh itself, so a NAT'd rascal can reserve a circuit without any static relay
// infrastructure (blueprint Sprint 1.1). It implements the autorelay PeerSource
// contract.
//
// Chicken-and-egg: the PeerSource is a construction-time libp2p.Option but needs
// the running host to enumerate peers. The host is therefore wired in via
// setHost() immediately after libp2p.New; until then peerSource yields nothing
// (AutoRelay simply retries later).
type relayFinder struct {
	mu sync.RWMutex
	h  host.Host
}

func newRelayFinder() *relayFinder { return &relayFinder{} }

// parseAddrInfos turns /p2p/-terminated relay multiaddr strings into AddrInfos,
// merging multiple addrs for the same peer. Invalid entries are skipped (a
// static relay set with one bad line still works with the rest).
func parseAddrInfos(addrs []string) []peer.AddrInfo {
	byID := make(map[peer.ID]*peer.AddrInfo)
	var order []peer.ID
	for _, s := range addrs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		ma, err := multiaddr.NewMultiaddr(s)
		if err != nil {
			logger.Debug("autorelay: skipping invalid static relay %q: %v", s, err)
			continue
		}
		pi, err := peer.AddrInfoFromP2pAddr(ma)
		if err != nil {
			logger.Debug("autorelay: skipping static relay without peer ID %q: %v", s, err)
			continue
		}
		if cur, ok := byID[pi.ID]; ok {
			cur.Addrs = append(cur.Addrs, pi.Addrs...)
		} else {
			cp := *pi
			byID[pi.ID] = &cp
			order = append(order, pi.ID)
		}
	}
	out := make([]peer.AddrInfo, 0, len(order))
	for _, id := range order {
		out = append(out, *byID[id])
	}
	return out
}

func (rf *relayFinder) setHost(h host.Host) {
	rf.mu.Lock()
	rf.h = h
	rf.mu.Unlock()
}

// peerSource satisfies autorelay.PeerSource. It streams up to num peers from the
// peerstore that advertise the circuit-v2 hop protocol (i.e. can relay for us).
// It snapshots candidates synchronously, then feeds them over the channel from a
// goroutine so the caller never blocks; AutoRelay stops reading once satisfied.
func (rf *relayFinder) peerSource(ctx context.Context, num int) <-chan peer.AddrInfo {
	out := make(chan peer.AddrInfo)

	rf.mu.RLock()
	h := rf.h
	rf.mu.RUnlock()
	if h == nil || num <= 0 {
		close(out)
		return out
	}

	self := h.ID()
	var cands []peer.AddrInfo
	for _, p := range h.Peerstore().Peers() {
		if p == self {
			continue
		}
		supp, err := h.Peerstore().SupportsProtocols(p, proto.ProtoIDv2Hop)
		if err != nil || len(supp) == 0 {
			continue // not a relay
		}
		addrs := h.Peerstore().Addrs(p)
		if len(addrs) == 0 {
			continue
		}
		cands = append(cands, peer.AddrInfo{ID: p, Addrs: addrs})
	}

	if len(cands) > 0 {
		logger.Debug("autorelay: offering %d relay candidate(s)", len(cands))
	}

	go func() {
		defer close(out)
		sent := 0
		for _, ai := range cands {
			if sent >= num {
				return
			}
			select {
			case <-ctx.Done():
				return
			case out <- ai:
				sent++
			}
		}
	}()
	return out
}

// Reachability returns this node's latest AutoNAT verdict (Unknown until the
// first probe completes, then Public or Private).
func (n *Node) Reachability() network.Reachability {
	n.reachMu.RLock()
	defer n.reachMu.RUnlock()
	return n.reach
}

// watchReachability consumes AutoNAT reachability-change events and records the
// current verdict. Partition detection and the operator surface read it to tell
// a healthy public node from one that has fallen back to relayed connectivity.
func (n *Node) watchReachability() {
	sub, err := n.host.EventBus().Subscribe(new(event.EvtLocalReachabilityChanged))
	if err != nil {
		logger.Debug("reachability: subscribe failed: %v", err)
		return
	}
	defer sub.Close()

	for {
		select {
		case <-n.ctx.Done():
			return
		case ev, ok := <-sub.Out():
			if !ok {
				return
			}
			e, ok := ev.(event.EvtLocalReachabilityChanged)
			if !ok {
				continue
			}
			n.reachMu.Lock()
			prev := n.reach
			n.reach = e.Reachability
			n.reachMu.Unlock()
			if prev != e.Reachability {
				logger.Info("Reachability changed: %s", reachabilityString(e.Reachability))
			}
		}
	}
}

func reachabilityString(r network.Reachability) string {
	switch r {
	case network.ReachabilityPublic:
		return "public"
	case network.ReachabilityPrivate:
		return "private (relayed)"
	default:
		return "unknown"
	}
}
