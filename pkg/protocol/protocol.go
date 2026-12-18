package protocol

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"internal/sync-mesh/pkg/logger"
	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/pubsub"
	"internal/sync-mesh/pkg/safego"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	libp2pproto "github.com/libp2p/go-libp2p/core/protocol"
)

// ProtocolID is the no-PSK fallback identifier for the C2 stream protocol.
// When a PSK is configured the actual protocol ID is PSK-derived (see
// node.DeriveProtocolID) so it neither attributes the framework nor correlates
// across deployments; this constant is only the dev/no-PSK default and the
// value asserted by tests.
const ProtocolID = "/app/sync/1.0.0"

const (
	// dedupCacheSize is the replay guard's memory safety cap for flood conditions
	// only — it is NOT a normal eviction bound. The guard evicts by age (the
	// maxMessageAge freshness window), so under normal volume entries expire on
	// time and this cap is never approached (blueprint M3).
	dedupCacheSize   = 4096
	maxMessageAge    = 5 * time.Minute
	streamRWDeadline = 10 * time.Second // read/write deadline on direct streams
)

type CommandHandler interface {
	Handle(msg *Message) error
}

// PongCallback is called when a radar pong is received
type PongCallback func(peerID, payload string)

// TopoCallback is called when a topology response is received (peerID, list of that peer's connections)
type TopoCallback func(peerID string, peers []string)

// RotationCallback is invoked whenever the mesh PSK rotates — both when this node
// initiates the rotation (RotateMeshPSK) and when it applies an inbound notice
// (handleRotation). It lets sibling channels that derive their own keys from the
// PSK (e.g. pkg/opchat's outer seal) follow the SAME rotation with the SAME grace
// window, instead of being pinned to the boot PSK. It carries the new PSK plus the
// notice's issue time and grace so the callee can keep the outgoing key openable
// for the identical window (M2).
type RotationCallback func(newPSK string, issuedAt time.Time, grace time.Duration)

const maxStreamMessage = 2 << 20 // 2 MB

type Protocol struct {
	node             *node.Node
	handler          CommandHandler
	pongCallback     PongCallback
	topoCallback     TopoCallback
	rotationCallback RotationCallback
	privateKey       string
	callbackMu       sync.RWMutex
	seen             *replayGuard
	renv             *RotatingEnvelope // nil in no-PSK dev mode (plaintext wire)
	shaper           *Shaper
	protocolID       string // PSK-derived (or default) libp2p stream protocol ID
	topic            string // PSK-derived (or default) GossipSub topic
	fs               bool   // per-direct-stream forward secrecy (ephemeral X25519 per stream; requires PSK — see fs.go)

	// rotMu guards the raw PSK strings tracked for opening subsequent rotation
	// notices (the RotatingEnvelope keeps the derived keys; we keep the raw PSKs
	// because OpenRotationNotice needs them). previousPSK stays valid only for
	// opening a notice during the grace window.
	rotMu       sync.RWMutex
	currentPSK  string
	previousPSK string
}

func NewProtocol(n *node.Node, handler CommandHandler) *Protocol {
	psk := n.Config().PSK
	p := &Protocol{
		node:       n,
		handler:    handler,
		seen:       newReplayGuard(maxMessageAge, dedupCacheSize),
		protocolID: node.DeriveProtocolID(psk, "sync", ProtocolID),
		topic:      node.DeriveTopic(psk, pubsub.DefaultTopic),
		currentPSK: psk,
		// Forward secrecy needs a PSK: the FS handshake frames ride inside the
		// PSK envelope (authentication) and the session-key salt is PSK-derived.
		// Without a PSK there is no envelope to protect the ephemeral exchange, so
		// FS is disabled and we fall back to the plaintext-wire dev path.
		fs: n.Config().ForwardSecrecy && psk != "",
	}
	if psk != "" {
		p.renv = NewRotatingEnvelope(psk)
	}
	if n.Config().ForwardSecrecy && psk == "" {
		logger.Warn("Forward secrecy (--fs) requested without a PSK — disabled (FS requires --psk / $MESH_PSK)")
	}
	if p.fs {
		logger.Debug("Per-direct-stream forward secrecy enabled (ephemeral X25519 handshake per stream)")
	}

	if psk != "" {
		p.shaper = NewShaper(DefaultShaperConfig(), func(data []byte) {
			sealed, err := p.sealWire(data)
			if err != nil {
				return
			}
			p.rawPublish(sealed)
		})
		p.shaper.Start()
		logger.Debug("Traffic shaper enabled (heartbeat=%v-%v, interval=%v)",
			DefaultShaperConfig().HeartbeatMin, DefaultShaperConfig().HeartbeatMax,
			DefaultShaperConfig().SendInterval)

		// Drop retired grace keys once their window closes (memory hygiene; Open
		// already refuses them past the deadline regardless).
		safego.GoOnce("psk-grace-expiry", p.graceExpiryLoop)
	}

	// Keep direct stream handler for targeted messages
	n.Host().SetStreamHandler(libp2pproto.ID(p.protocolID), p.HandleStream)

	// Subscribe to GossipSub topic and start listening
	safego.GoOnce("pubsub-listener", p.startPubSubListener)

	return p
}

// sealWire encrypts data with the current mesh key. In no-PSK dev mode (renv
// nil) it passes data through unchanged, preserving the plaintext-wire fallback.
func (p *Protocol) sealWire(data []byte) ([]byte, error) {
	if p.renv == nil {
		return data, nil
	}
	return p.renv.Seal(data)
}

// openWire decrypts data with the current mesh key, or — within a rotation grace
// window — the outgoing one. In no-PSK dev mode it passes data through unchanged.
func (p *Protocol) openWire(data []byte) ([]byte, error) {
	if p.renv == nil {
		return data, nil
	}
	out, err := p.renv.Open(data, time.Now())
	if err != nil {
		logger.Debug("openWire: failed to decrypt %d-byte frame: %v", len(data), err)
	}
	return out, err
}

// graceExpiryLoop periodically drops the retired key after a rotation's grace
// window closes. Runs until the node context is cancelled.
func (p *Protocol) graceExpiryLoop() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-p.node.Context().Done():
			return
		case now := <-t.C:
			if p.renv != nil {
				p.renv.ExpireGrace(now)
			}
			p.rotMu.Lock()
			if p.previousPSK != "" && !p.renv.InGrace(now) {
				p.previousPSK = ""
			}
			p.rotMu.Unlock()
		}
	}
}

// startPubSubListener subscribes to the mesh topic and processes incoming
// messages. If the subscription fails for a transient reason it is
// re-established after a short back-off so that the node never silently
// goes deaf.
func (p *Protocol) startPubSubListener() {
	const maxBackoff = 30 * time.Second

	backoff := 1 * time.Second
	for {
		if err := p.runPubSubLoop(); err != nil {
			// Context cancelled → node is shutting down, stop for good.
			if p.node.Context().Err() != nil {
				return
			}
			logger.Warn("GossipSub listener error: %v — resubscribing in %v", err, backoff)
			select {
			case <-time.After(backoff):
			case <-p.node.Context().Done():
				return
			}
			if backoff < maxBackoff {
				backoff *= 2
			}
			continue
		}
		// Clean exit (context cancelled)
		return
	}
}

// runPubSubLoop performs a single subscribe-and-read cycle.  It returns nil
// only when the node context is cancelled (clean shutdown).
func (p *Protocol) runPubSubLoop() error {
	ps := p.node.PubSub()
	if ps == nil {
		return fmt.Errorf("PubSub not initialized")
	}

	sub, err := ps.Join(p.topic)
	if err != nil {
		return fmt.Errorf("failed to join topic: %w", err)
	}

	logger.Debug("Subscribed to GossipSub topic: %s", p.topic)

	for {
		msg, err := sub.Next(p.node.Context())
		if err != nil {
			if p.node.Context().Err() != nil {
				return nil // clean shutdown
			}
			return fmt.Errorf("sub.Next: %w", err)
		}

		// Ignore messages from self
		if msg.ReceivedFrom == p.node.ID() {
			continue
		}

		// Update last-seen timestamp for the peer that forwarded this message
		p.node.PeerManager().Touch(msg.ReceivedFrom)

		p.handlePubSubMessage(msg.Data)
	}
}

func (p *Protocol) isDuplicate(id string) bool {
	return p.seen.seenBefore(id)
}

func (p *Protocol) isExpired(ts int64) bool {
	return isExpiredAt(ts, time.Now())
}

// isExpiredAt is isExpired with the instant passed in, so the freshness window
// can be replayed from a fixed vector (pkg/protocol/testdata/signed-vectors.json).
// The window is symmetric: a timestamp too far in the FUTURE is refused as well
// as one too far in the past, so a signed message cannot be pre-dated and held.
func isExpiredAt(ts int64, now time.Time) bool {
	age := now.Sub(time.Unix(ts, 0))
	return age > maxMessageAge || age < -maxMessageAge
}

// handlePubSubMessage processes a message received via GossipSub
func (p *Protocol) handlePubSubMessage(data []byte) {
	data, err := p.openWire(data)
	if err != nil {
		return
	}

	if p.shaper != nil {
		if IsCoverTraffic(data) {
			return
		}
		var err error
		data, err = UnpadMessage(data)
		if err != nil {
			return
		}
	}

	msg, err := UnmarshalMessage(data)
	if err != nil {
		return
	}

	if p.isDuplicate(msg.ID) {
		return
	}

	if p.isExpired(msg.Timestamp) {
		logger.Debug("Dropped expired message %s (age out of window)", msg.ID)
		return
	}

	// Check if message already visited this node (loop prevention)
	if msg.HasVisited(p.node.ID()) {
		return
	}

	// Handle broadcast messages (ping/pong for radar, topology for graph)
	switch msg.Type {
	case MsgTypePing:
		// Respond to radar ping with pong
		logger.Debug("Radar ping from %s", msg.Source)
		p.sendPong(msg.Source, msg.ID)
		return
	case MsgTypePong:
		// Forward pong to callback
		p.callbackMu.RLock()
		cb := p.pongCallback
		p.callbackMu.RUnlock()
		if cb != nil {
			cb(msg.Source, msg.Payload)
		}
		return
	case MsgTypeTopoReq:
		// Respond with our peer list
		logger.Debug("Topology request from %s", msg.Source)
		p.sendTopologyResponse(msg.Source, msg.ID)
		return
	case MsgTypeTopoRes:
		// Forward topology response to callback
		p.callbackMu.RLock()
		cb := p.topoCallback
		p.callbackMu.RUnlock()
		if cb != nil {
			// Payload is JSON array of peer IDs
			var peers []string
			if err := json.Unmarshal([]byte(msg.Payload), &peers); err == nil {
				cb(msg.Source, peers)
			}
		}
		return
	case MsgTypeRotate:
		// Operator-signed, PSK-sealed live PSK rotation, broadcast to all peers.
		p.handleRotation(msg)
		return
	}

	// Check if message is for this node
	if msg.Target == p.node.ID().String() {
		// Verify signature for command messages
		if msg.Type == MsgTypeCommand {
			if !msg.VerifySignature() {
				logger.Warn("Rejected unsigned/invalid command from %s", msg.Source)
				return
			}
			logger.Info("Signature verified for command from %s", msg.Source)
		}

		logger.Debug("Received %s via GossipSub", msg.Type.String())
		if err := p.handler.Handle(msg); err != nil {
			logger.Debug("Error handling command: %v", err)
		}
	}
	// No need to re-route — GossipSub handles propagation
}

// SetPongCallback sets a callback for radar pong responses
func (p *Protocol) SetPongCallback(cb PongCallback) {
	p.callbackMu.Lock()
	defer p.callbackMu.Unlock()
	p.pongCallback = cb
}

// Broadcast sends a ping to all nodes in the network (for radar)
func (p *Protocol) Broadcast(pingID string) {
	msg := NewMessage(MsgTypePing, p.node.ID().String(), "*", pingID)
	logger.Debug("Broadcasting radar ping: %s", pingID)
	p.publishMessage(msg)
}

// sendPong responds to a radar ping
func (p *Protocol) sendPong(targetID, pingID string) {
	msg := NewMessage(MsgTypePong, p.node.ID().String(), targetID, pingID)
	p.publishMessage(msg)
}

// SetTopoCallback sets a callback for topology responses
func (p *Protocol) SetTopoCallback(cb TopoCallback) {
	p.callbackMu.Lock()
	defer p.callbackMu.Unlock()
	p.topoCallback = cb
}

// SetRotationCallback registers a hook fired on every applied mesh PSK rotation
// (see RotationCallback). Used to keep pkg/opchat's outer seal key in step with
// the wire rotation.
func (p *Protocol) SetRotationCallback(cb RotationCallback) {
	p.callbackMu.Lock()
	defer p.callbackMu.Unlock()
	p.rotationCallback = cb
}

// SetPrivateKey sets the operator's private key for signing commands.
// The key should be a base64-encoded Ed25519 private key.
func (p *Protocol) SetPrivateKey(key string) {
	p.callbackMu.Lock()
	defer p.callbackMu.Unlock()
	p.privateKey = key
}

// HasPrivateKey returns true if a private key has been set.
func (p *Protocol) HasPrivateKey() bool {
	p.callbackMu.RLock()
	defer p.callbackMu.RUnlock()
	return p.privateKey != ""
}

// PrivateKeyB64 returns the currently signed-in operator private key (base64),
// or "" if the node is not signed in. It exists so sibling operator-plane
// channels (e.g. pkg/opchat) can sign their own messages with the same key the
// operator authenticated with — without threading the key through construction,
// so it stays current across sign-in/sign-out. Never logged or sent on the wire.
func (p *Protocol) PrivateKeyB64() string {
	p.callbackMu.RLock()
	defer p.callbackMu.RUnlock()
	return p.privateKey
}

// newMeshPSK generates a fresh random 32-byte mesh PSK, base64-encoded, so the
// operator never has to type a secret on the command line to rotate.
func newMeshPSK() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// RotateMeshPSK is the operator-side entry point for a live PSK rotation. It
// generates a new mesh PSK, broadcasts an operator-signed, PSK-sealed rotation
// notice to the mesh, then rotates this node's own envelope. During the grace
// window every peer accepts BOTH the outgoing and incoming key, so no in-flight
// message is dropped mid-rotation.
//
// SCOPE (honesty contract): this rotates the application-layer wire-encryption
// key only. The pnet swarm key, GossipSub topic, stream protocol ID and DHT
// identifiers stay fixed at host construction — rotating them needs a full mesh
// rebuild and remains a documented rest-gap (see rotation.go). A peer offline for
// the whole broadcast misses the rotation and must be re-provisioned with the new
// PSK. Returns the new PSK so the operator can update $MESH_PSK and re-provision
// cold-start agents.
func (p *Protocol) RotateMeshPSK(grace time.Duration) (string, error) {
	if p.renv == nil {
		return "", errors.New("rotation requires a PSK mesh (start with --psk / $MESH_PSK)")
	}
	if !p.HasPrivateKey() {
		return "", errors.New("not signed in (use 'sign <private_key>' first)")
	}
	if grace <= 0 {
		return "", errors.New("grace must be positive")
	}
	newPSK, err := newMeshPSK()
	if err != nil {
		return "", err
	}
	old := p.currentMeshPSK()
	now := time.Now()
	blob, err := SealRotationNotice(old, newPSK, now, grace)
	if err != nil {
		return "", err
	}
	if err := p.broadcastRotation(blob); err != nil {
		return "", err
	}
	p.applyRotation(newPSK, now, grace)
	return newPSK, nil
}

// broadcastRotation publishes an operator-signed rotation notice. It seals the
// carrying message SYNCHRONOUSLY under the current key and publishes it directly,
// deliberately bypassing the traffic shaper: the shaper drains asynchronously, so
// a shaped rotate message could be sealed under the NEW key after applyRotation
// runs and would then be unreadable by peers still on the outgoing key.
func (p *Protocol) broadcastRotation(blob []byte) error {
	p.callbackMu.RLock()
	privKey := p.privateKey
	p.callbackMu.RUnlock()
	if privKey == "" {
		return errors.New("not signed in")
	}
	msg := NewMessage(MsgTypeRotate, p.node.ID().String(), "*", base64.StdEncoding.EncodeToString(blob))
	if err := msg.SignWithKey(privKey); err != nil {
		return err
	}
	data, err := msg.Marshal()
	if err != nil {
		return err
	}
	// Match the on-wire framing the receiver expects: when the shaper is active,
	// GossipSub messages are length-padded before sealing (see publishMessage), so
	// the receiver un-pads after opening. We pad here too — but seal and publish
	// synchronously rather than enqueueing, so the notice is sealed under the
	// CURRENT key before applyRotation swaps it.
	if p.shaper != nil {
		data = PadMessage(data)
	}
	sealed, err := p.sealWire(data)
	if err != nil {
		return err
	}
	logger.Debug("Broadcasting PSK-rotation notice (%d bytes, sealed under outgoing key)", len(sealed))
	p.rawPublish(sealed)
	return nil
}

// handleRotation applies an inbound rotation notice after verifying it is
// operator-signed and recoverable under our current (or, within grace, previous)
// PSK. Replay/expiry are already screened by the dedup + freshness guards and by
// OpenRotationNotice's own grace check.
func (p *Protocol) handleRotation(msg *Message) {
	if !msg.VerifySignature() {
		logger.Warn("Rejected unsigned/invalid PSK-rotation notice from %s", msg.Source)
		return
	}
	blob, err := base64.StdEncoding.DecodeString(msg.Payload)
	if err != nil {
		return
	}
	p.rotMu.RLock()
	cur, prev := p.currentPSK, p.previousPSK
	p.rotMu.RUnlock()

	notice, err := openRotationWithKeys([]string{cur, prev}, blob, time.Now())
	if err != nil {
		logger.Debug("PSK-rotation notice did not open under current/previous key: %v", err)
		return
	}
	if notice.NewPSK == cur {
		return // already rotated onto this key (idempotent under re-broadcast)
	}
	p.applyRotation(notice.NewPSK, time.Unix(notice.IssuedAtUnix, 0),
		time.Duration(notice.GraceSeconds)*time.Second)
	logger.Info("Applied live mesh PSK rotation from %s (grace %ds)", msg.Source, notice.GraceSeconds)
}

// openRotationWithKeys tries each candidate PSK in order against the sealed
// notice, returning the first that authenticates. Pure — unit-testable without a
// live node.
func openRotationWithKeys(keys []string, blob []byte, now time.Time) (*RotationNotice, error) {
	lastErr := errors.New("no candidate PSK")
	for _, k := range keys {
		if k == "" {
			continue
		}
		n, err := OpenRotationNotice(k, blob, now)
		if err == nil {
			return n, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// applyRotation switches the envelope and the tracked raw PSKs to newPSK, keeping
// the outgoing key openable until issuedAt+grace.
func (p *Protocol) applyRotation(newPSK string, issuedAt time.Time, grace time.Duration) {
	p.rotMu.Lock()
	p.previousPSK = p.currentPSK
	p.currentPSK = newPSK
	p.rotMu.Unlock()
	if p.renv != nil {
		p.renv.Rotate(newPSK, issuedAt, grace)
	}
	// Let sibling PSK-derived channels (opchat's outer seal) follow the same
	// rotation + grace window. Read the callback under callbackMu, then invoke it
	// WITHOUT holding rotMu (it re-derives its own keys; no protocol lock needed).
	p.callbackMu.RLock()
	cb := p.rotationCallback
	p.callbackMu.RUnlock()
	if cb != nil {
		cb(newPSK, issuedAt, grace)
	}
}

// currentMeshPSK returns the PSK the mesh is currently sealing under.
func (p *Protocol) currentMeshPSK() string {
	p.rotMu.RLock()
	defer p.rotMu.RUnlock()
	return p.currentPSK
}

// BroadcastTopology sends a topology request to all nodes
func (p *Protocol) BroadcastTopology(reqID string) {
	msg := NewMessage(MsgTypeTopoReq, p.node.ID().String(), "*", reqID)
	logger.Debug("Broadcasting topology request: %s", reqID)
	p.publishMessage(msg)
}

// sendTopologyResponse responds to a topology request with our peer list
func (p *Protocol) sendTopologyResponse(targetID, reqID string) {
	peers := p.node.PeerManager().List()
	peerIDs := make([]string, len(peers))
	for i, pid := range peers {
		peerIDs[i] = pid.String()
	}
	payload, _ := json.Marshal(peerIDs)
	msg := NewMessage(MsgTypeTopoRes, p.node.ID().String(), targetID, string(payload))
	p.publishMessage(msg)
}

// HandleStream handles direct stream messages
func (p *Protocol) HandleStream(s network.Stream) {
	defer s.Close()

	// Update last-seen for the remote peer
	p.node.PeerManager().Touch(s.Conn().RemotePeer())

	// Set a read deadline so we don't block forever on a dead peer
	if err := s.SetReadDeadline(time.Now().Add(streamRWDeadline)); err != nil {
		return
	}

	data, err := readFramed(s)
	if err != nil {
		return
	}

	data, err = p.openWire(data)
	if err != nil {
		return
	}

	// Per-direct-stream forward secrecy: if the peer opened with an FS handshake
	// frame, complete the ephemeral X25519 exchange and decrypt the following
	// payload frame under the derived session key. A legacy (non-FS) initiator
	// sends a plain marshaled message as its first frame (wireVersion 0x01, which
	// can never match fsMagic), so an FS-enabled responder stays backward
	// compatible by falling through to the ordinary path below.
	if p.fs && isFSHandshake(data) {
		if err = s.SetWriteDeadline(time.Now().Add(streamRWDeadline)); err != nil {
			return
		}
		sess, herr := fsServerHandshake(p.currentMeshPSK(), data, p.writeSealedFrame(s))
		if herr != nil {
			logger.Debug("FS handshake (responder) failed: %v", herr)
			return
		}
		payload, rerr := p.readSealedFrame(s)()
		if rerr != nil {
			return
		}
		data, err = sess.open(payload)
		if err != nil {
			logger.Debug("FS session open failed: %v", err)
			return
		}
	}

	if p.shaper != nil {
		if IsCoverTraffic(data) {
			return
		}
		data, err = UnpadMessage(data)
		if err != nil {
			return
		}
	}

	msg, err := UnmarshalMessage(data)
	if err != nil {
		return
	}

	if p.isDuplicate(msg.ID) {
		return
	}

	if p.isExpired(msg.Timestamp) {
		return
	}

	// Check if message already visited this node
	if msg.HasVisited(p.node.ID()) {
		return
	}

	msg.AddVisited(p.node.ID())

	// Check if message is for this node
	if msg.Target == p.node.ID().String() {
		// Verify signature for command messages
		if msg.Type == MsgTypeCommand {
			if !msg.VerifySignature() {
				logger.Warn("Rejected unsigned/invalid command from %s", msg.Source)
				return
			}
			logger.Info("Signature verified for command from %s", msg.Source)
		}

		logger.Debug("Received %s via Direct stream", msg.Type.String())
		if err := p.handler.Handle(msg); err != nil {
			logger.Debug("Error handling command: %v", err)
		}
		return
	}

	// Forward via GossipSub if not for us
	if msg.TTL > 0 {
		p.publishMessage(msg)
	}
}

func (p *Protocol) Send(msgType MessageType, targetID, payload string) string {
	msg := NewMessage(msgType, p.node.ID().String(), targetID, payload)

	// Sign command messages
	if msgType == MsgTypeCommand {
		p.callbackMu.RLock()
		privKey := p.privateKey
		p.callbackMu.RUnlock()

		if privKey == "" {
			logger.Warn("Cannot send command: not signed in (use 'sign' command)")
			return ""
		}

		if err := msg.SignWithKey(privKey); err != nil {
			logger.Error("Failed to sign command: %v", err)
			return ""
		}
		logger.Debug("Signed command to %s", targetID)
	}

	// Try direct connection first if peer is known
	target, err := peer.Decode(targetID)
	if err != nil {
		logger.Debug("Invalid peer ID: %v", err)
		return ""
	}

	// Self-addressed: the wire would swallow it (see deliverSelf).
	if target == p.node.ID() {
		go p.deliverSelf(msg)
		return msg.ID
	}

	if p.node.PeerManager().Has(target) {
		if err := p.sendDirect(target, msg); err == nil {
			logger.Debug("%s sent directly to %s", msgType.String(), targetID)
			return msg.ID
		}
	}

	// Broadcast via GossipSub
	logger.Debug("Broadcasting %s via GossipSub to %s", msgType.String(), targetID)
	p.publishMessage(msg)
	return msg.ID
}

// deliverSelf runs a SELF-ADDRESSED message through the inbound path instead of
// the wire.
//
// WHY THIS EXISTS. The GossipSub receive loop drops anything the node published
// itself ("Ignore messages from self"), which is right — it is what stops a
// broadcast mesh from looping. But it also meant a message addressed to one's
// OWN peer ID was signed, published and then silently discarded.
//
// That is not a theoretical case: the operator-local commands are exactly this
// shape. `socks` and `forward` run on the operator's own rascal, so the
// controller sends them to the local node's ID — and nothing ever executed or
// answered. The REPL and the web console both report "[cmd:…] command sent" when
// a reply does not arrive in time, so the failure looked like a slow success for
// as long as it existed. It was found by driving `forward start` from the
// console and watching nothing listen on the port it had just confirmed.
//
// The signature is still verified, with the same fail-closed rule a remote
// command gets. That is deliberate: when the local binary has no operator key
// baked in, this says so in the log rather than executing something unverified.
func (p *Protocol) deliverSelf(msg *Message) {
	if msg.Type == MsgTypeCommand && !msg.VerifySignature() {
		logger.Warn("Rejected unsigned/invalid self-addressed command")
		return
	}
	if p.handler == nil {
		logger.Debug("No handler for self-addressed %s", msg.Type.String())
		return
	}
	if err := p.handler.Handle(msg); err != nil {
		logger.Debug("Error handling self-addressed %s: %v", msg.Type.String(), err)
	}
}

// publishMessage publishes a message to the GossipSub topic
func (p *Protocol) publishMessage(msg *Message) {
	data, err := msg.Marshal()
	if err != nil {
		logger.Debug("Failed to marshal message: %v", err)
		return
	}

	if p.shaper != nil {
		padded := PadMessage(data)
		p.shaper.Enqueue(padded)
		return
	}

	data, err = p.sealWire(data)
	if err != nil {
		logger.Debug("Failed to seal message: %v", err)
		return
	}

	p.rawPublish(data)
}

func (p *Protocol) rawPublish(data []byte) {
	ps := p.node.PubSub()
	if ps == nil {
		return
	}
	if err := ps.Publish(p.topic, data); err != nil {
		logger.Debug("Failed to publish message: %v", err)
	}
}

// SendCommand is a convenience wrapper for sending commands
func (p *Protocol) SendCommand(targetID, command string) string {
	return p.Send(MsgTypeCommand, targetID, command)
}

// SendResponse is a convenience wrapper for sending responses
func (p *Protocol) SendResponse(targetID, response string) {
	p.Send(MsgTypeResponse, targetID, response)
}

// SendResponseWithCmdID sends a response that includes the originating command's ID
// for correlation on the operator's side.
func (p *Protocol) SendResponseWithCmdID(targetID, response, cmdID string) {
	msg := NewMessage(MsgTypeResponse, p.node.ID().String(), targetID, response)
	msg.CmdID = cmdID

	// Try direct connection first
	target, err := peer.Decode(targetID)
	if err != nil {
		logger.Debug("Invalid peer ID: %v", err)
		return
	}

	// The answer to a self-addressed command is itself self-addressed, so the
	// return leg needs the same loopback or the round trip still goes nowhere.
	if target == p.node.ID() {
		go p.deliverSelf(msg)
		return
	}

	if p.node.PeerManager().Has(target) {
		if err := p.sendDirect(target, msg); err == nil {
			logger.Debug("Response sent directly to %s (cmd: %s)", targetID, cmdID)
			return
		}
	}

	logger.Debug("Broadcasting response via GossipSub to %s (cmd: %s)", targetID, cmdID)
	p.publishMessage(msg)
}

// sendDirect sends a message directly to a peer via stream
func (p *Protocol) sendDirect(target peer.ID, msg *Message) error {
	ctx, cancel := context.WithTimeout(p.node.Context(), 5*time.Second)
	defer cancel()

	s, err := p.node.Host().NewStream(ctx, target, libp2pproto.ID(p.protocolID))
	if err != nil {
		return err
	}
	defer s.Close()

	// Set a write deadline so we don't block forever on a dead peer
	if err := s.SetWriteDeadline(time.Now().Add(streamRWDeadline)); err != nil {
		return err
	}

	data, err := msg.Marshal()
	if err != nil {
		return err
	}

	if p.shaper != nil {
		data = PadMessage(data)
	}

	// Per-direct-stream forward secrecy: run a fresh ephemeral X25519 handshake
	// and encrypt the payload under the resulting session key BEFORE the PSK
	// envelope. Handshake frames themselves ride inside the same PSK envelope +
	// framing (see writeSealedFrame/readSealedFrame). If the peer is a legacy
	// (non-FS) responder it cannot answer the handshake; the read below times out
	// on streamRWDeadline, sendDirect returns an error, and Send() falls back to
	// GossipSub — a documented, honest degradation.
	if p.fs {
		if err = s.SetReadDeadline(time.Now().Add(streamRWDeadline)); err != nil {
			return err
		}
		sess, herr := fsClientHandshake(p.currentMeshPSK(), p.writeSealedFrame(s), p.readSealedFrame(s))
		if herr != nil {
			return herr
		}
		data = sess.seal(data)
	}

	data, err = p.sealWire(data)
	if err != nil {
		return err
	}

	return writeFramed(s, data)
}

// writeSealedFrame returns a closure that PSK-seals a frame and length-prefixes
// it onto w — the exact framing used for both FS handshake frames and the
// FS-encrypted payload, so the handshake is protected by the mesh envelope.
func (p *Protocol) writeSealedFrame(w io.Writer) func([]byte) error {
	return func(b []byte) error {
		sealed, err := p.sealWire(b)
		if err != nil {
			return err
		}
		return writeFramed(w, sealed)
	}
}

// readSealedFrame returns a closure that reads one length-prefixed frame from r
// and PSK-opens it — the inverse of writeSealedFrame.
func (p *Protocol) readSealedFrame(r io.Reader) func() ([]byte, error) {
	return func() ([]byte, error) {
		raw, err := readFramed(r)
		if err != nil {
			return nil, err
		}
		return p.openWire(raw)
	}
}

func writeFramed(w io.Writer, data []byte) error {
	hdr := make([]byte, 4)
	binary.BigEndian.PutUint32(hdr, uint32(len(data)))
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	_, err := w.Write(data)
	return err
}

func readFramed(r io.Reader) ([]byte, error) {
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr)
	if n > maxStreamMessage {
		return nil, fmt.Errorf("message too large: %d bytes", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}
