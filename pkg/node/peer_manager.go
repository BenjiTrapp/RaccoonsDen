package node

import (
	"sync"
	"time"

	"internal/sync-mesh/pkg/logger"

	"github.com/libp2p/go-libp2p/core/peer"
)

// PeerCallback is called when a peer connects or disconnects
type PeerCallback func(peerID string, connected bool)

type PeerManager struct {
	peers     map[peer.ID]time.Time // connected-at timestamp
	lastSeen  map[peer.ID]time.Time // last message / health-check timestamp
	failCount map[peer.ID]int       // consecutive health-check failures
	maxPeers  int
	callback  PeerCallback
	mu        sync.RWMutex
}

const maxHealthFailures = 3

func NewPeerManager(maxPeers int) *PeerManager {
	return &PeerManager{
		peers:     make(map[peer.ID]time.Time),
		lastSeen:  make(map[peer.ID]time.Time),
		failCount: make(map[peer.ID]int),
		maxPeers:  maxPeers,
	}
}

func (pm *PeerManager) SetCallback(cb PeerCallback) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	pm.callback = cb
}

func (pm *PeerManager) Add(p peer.ID) bool {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	if _, exists := pm.peers[p]; exists {
		return false
	}

	if len(pm.peers) >= pm.maxPeers {
		return false
	}

	now := time.Now()
	pm.peers[p] = now
	pm.lastSeen[p] = now
	logger.Info("Peer connected [%d/%d]: %s", len(pm.peers), pm.maxPeers, p.String())

	if pm.callback != nil {
		go pm.callback(p.String(), true)
	}
	return true
}

func (pm *PeerManager) Remove(p peer.ID) {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	if _, exists := pm.peers[p]; exists {
		delete(pm.peers, p)
		delete(pm.lastSeen, p)
		delete(pm.failCount, p)
		logger.Info("Peer disconnected [%d/%d]: %s", len(pm.peers), pm.maxPeers, p.String())

		if pm.callback != nil {
			go pm.callback(p.String(), false)
		}
	}
}

// Touch updates the lastSeen timestamp for a peer and resets its failure counter.
func (pm *PeerManager) Touch(p peer.ID) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	if _, exists := pm.peers[p]; exists {
		pm.lastSeen[p] = time.Now()
		delete(pm.failCount, p)
	}
}

// RecordFailure increments the consecutive failure counter for a peer.
// Returns true when the peer has exceeded maxHealthFailures and should be evicted.
func (pm *PeerManager) RecordFailure(p peer.ID) bool {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	if _, exists := pm.peers[p]; !exists {
		return false
	}
	pm.failCount[p]++
	return pm.failCount[p] >= maxHealthFailures
}

// LastSeen returns the last-seen timestamp for a peer, or zero if unknown.
func (pm *PeerManager) LastSeen(p peer.ID) time.Time {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	return pm.lastSeen[p]
}

func (pm *PeerManager) Has(p peer.ID) bool {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	_, exists := pm.peers[p]
	return exists
}

func (pm *PeerManager) IsFull() bool {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	return len(pm.peers) >= pm.maxPeers
}

func (pm *PeerManager) Count() int {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	return len(pm.peers)
}

func (pm *PeerManager) List() []peer.ID {
	pm.mu.RLock()
	defer pm.mu.RUnlock()

	peers := make([]peer.ID, 0, len(pm.peers))
	for p := range pm.peers {
		peers = append(peers, p)
	}
	return peers
}

func (pm *PeerManager) ParsePeer(peerID string) (peer.ID, error) {
	return peer.Decode(peerID)
}
