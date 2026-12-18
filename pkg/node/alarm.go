package node

import (
	"context"
	"crypto/rand"
	"fmt"
	"time"

	"internal/sync-mesh/pkg/keyderiv"
	"internal/sync-mesh/pkg/logger"
	"internal/sync-mesh/pkg/safego"

	pubsublib "github.com/libp2p/go-libp2p-pubsub"
	"golang.org/x/crypto/nacl/secretbox"
)

// Mesh-native alarm plane.
//
// AlarmGossip is a one-way broadcast channel for burn alarms. Its defining
// property — which neither the command/response path nor opchat provides — is
// that ANY PSK holder can raise an alarm with NO operator private key and NO known
// operator peer id: a burned agent may have no live operator session, yet the
// alarm must still reach every operator. It rides a dedicated PSK-derived
// GossipSub topic (like the graceful-handoff control channel), so every node
// subscribes and relays it and a transitively-connected operator receives it.
//
// Payloads are opaque []byte — the caller (the canary layer) owns their meaning —
// sealed under a PSK-derived key with NaCl secretbox, mirroring the dead-drop
// envelope. Sealing is defence-in-depth on top of the PSK-private swarm: it keeps
// the alarm confidential and authenticated even when it traverses relay circuits,
// and means only PSK holders can forge one. The channel carries no
// framework-identifying content.
type AlarmGossip struct {
	node    *Node
	topic   string
	key     [32]byte
	onAlarm func(payload []byte, from string)
}

const alarmNonceSize = 24

// NewAlarmGossip wires the alarm plane. psk derives BOTH the topic and the seal
// key (domain-separated "mesh-alarm"), so every node on the same PSK shares the
// channel. onAlarm is invoked on the operator side with each received alarm's
// decrypted payload and the sender peer id; it is nil-safe (a pure relay node —
// e.g. a rascal forwarding for others — passes nil and just gossips the topic).
func NewAlarmGossip(n *Node, psk string, onAlarm func(payload []byte, from string)) *AlarmGossip {
	return &AlarmGossip{
		node:    n,
		topic:   DeriveTopic(psk, "mesh-alarm"),
		key:     keyderiv.Key32(psk, "mesh-alarm"),
		onAlarm: onAlarm,
	}
}

// Start joins the alarm topic and consumes alarms in the background until ctx is
// cancelled. Every node calls this so the topic is relayed mesh-wide; only nodes
// with a non-nil onAlarm (operators) act on the contents.
func (a *AlarmGossip) Start(ctx context.Context) error {
	sub, err := a.node.PubSub().Join(a.topic)
	if err != nil {
		return fmt.Errorf("alarm gossip: join %s: %w", a.topic, err)
	}
	safego.Go("alarm-gossip", func() { a.consume(ctx, sub) })
	return nil
}

func (a *AlarmGossip) consume(ctx context.Context, sub *pubsublib.Subscription) {
	self := a.node.ID()
	for {
		msg, err := sub.Next(ctx)
		if err != nil {
			return // context cancelled or subscription closed
		}
		if msg.GetFrom() == self {
			continue // ignore our own alarms
		}
		plain, ok := a.open(msg.GetData())
		if !ok {
			continue // not sealed for our PSK — ignore
		}
		if a.onAlarm != nil {
			a.onAlarm(plain, msg.GetFrom().String())
		}
	}
}

// Raise seals payload and broadcasts it on the alarm topic. It blocks briefly
// (bounded by flush) to give GossipSub a chance to propagate before the caller
// may tear itself down — a tripped agent that also self-scrubs must flush the
// alarm before it exits. A non-nil error means the publish failed (e.g. no PSK /
// pubsub not up); the caller decides whether a link-down alarm is fatal.
func (a *AlarmGossip) Raise(payload []byte, flush time.Duration) error {
	sealed, err := a.seal(payload)
	if err != nil {
		return err
	}
	if err := a.node.PubSub().Publish(a.topic, sealed); err != nil {
		return fmt.Errorf("alarm gossip: publish: %w", err)
	}
	logger.Debug("alarm raised on mesh (%d bytes sealed)", len(sealed))
	if flush > 0 {
		time.Sleep(flush)
	}
	return nil
}

// seal produces nonce||secretbox(payload) — the same on-wire shape as the
// dead-drop envelope.
func (a *AlarmGossip) seal(plaintext []byte) ([]byte, error) {
	var nonce [alarmNonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	out := make([]byte, alarmNonceSize, alarmNonceSize+len(plaintext)+secretbox.Overhead)
	copy(out, nonce[:])
	return secretbox.Seal(out, plaintext, &nonce, &a.key), nil
}

func (a *AlarmGossip) open(data []byte) ([]byte, bool) {
	if len(data) < alarmNonceSize+secretbox.Overhead {
		return nil, false
	}
	var nonce [alarmNonceSize]byte
	copy(nonce[:], data[:alarmNonceSize])
	return secretbox.Open(nil, data[alarmNonceSize:], &nonce, &a.key)
}
