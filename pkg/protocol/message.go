package protocol

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"internal/sync-mesh/pkg/signing"

	"github.com/libp2p/go-libp2p/core/peer"
)

type MessageType string

const (
	MsgTypeCommand  MessageType = "c"
	MsgTypeResponse MessageType = "r"
	MsgTypePing     MessageType = "p"
	MsgTypePong     MessageType = "q"
	MsgTypeTopoReq  MessageType = "t"
	MsgTypeTopoRes  MessageType = "u"
	// MsgTypeRotate carries an operator-signed, PSK-sealed RotationNotice that
	// live-rotates the mesh wire-encryption key (envelope) across all peers. It
	// is broadcast (Target "*") and both Ed25519-signed and secretbox-sealed
	// under the outgoing PSK, so only signed-in operators can issue one and only
	// current members can recover the new key. See rotation.go.
	MsgTypeRotate MessageType = "k"
)

// String returns the human-readable string representation of the message type
func (mt MessageType) String() string {
	return string(mt)
}

type Message struct {
	Type      MessageType `json:"type"`
	ID        string      `json:"id"`
	CmdID     string      `json:"cmd_id,omitempty"` // ID of the originating command (for response correlation)
	Source    string      `json:"source"`
	Target    string      `json:"target"`
	Payload   string      `json:"payload"`
	Timestamp int64       `json:"timestamp"`
	TTL       int         `json:"ttl"`
	Visited   []string    `json:"visited"`
	Signature string      `json:"signature,omitempty"`
}

func NewMessage(msgType MessageType, source, target, payload string) *Message {
	return &Message{
		Type:      msgType,
		ID:        generateID(),
		Source:    source,
		Target:    target,
		Payload:   payload,
		Timestamp: time.Now().Unix(),
		TTL:       10,
		Visited:   []string{source},
	}
}

func (m *Message) AddVisited(nodeID peer.ID) {
	m.Visited = append(m.Visited, nodeID.String())
	m.TTL--
}

func (m *Message) HasVisited(nodeID peer.ID) bool {
	id := nodeID.String()
	for _, v := range m.Visited {
		if v == id {
			return true
		}
	}
	return false
}

func (m *Message) Marshal() ([]byte, error) {
	return marshalBinary(m)
}

func UnmarshalMessage(data []byte) (*Message, error) {
	return unmarshalBinary(data)
}

// SignableContent returns the bytes to be signed.
// This excludes Visited and Signature (they mutate legitimately in transit as
// the message is routed), but DOES cover ID and CmdID.
//
// Binding ID into the signature is a security requirement, not a formality:
// the receiver deduplicates on msg.ID (see Protocol.isDuplicate). If ID were
// unsigned, an attacker who captured a valid signed command could rewrite only
// its ID — the signature would still verify — and thereby slip a fresh,
// un-deduplicated copy past the replay guard for the whole freshness window
// (maxMessageAge). Signing the ID means any ID the attacker has not seen the
// operator sign will fail verification, so the dedup key is now derived from
// signed bytes.
func (m *Message) SignableContent() []byte {
	// Deterministic content: type|id|cmd_id|source|target|payload|timestamp
	content := string(m.Type) + "|" + m.ID + "|" + m.CmdID + "|" + m.Source + "|" + m.Target + "|" + m.Payload + "|" + fmt.Sprintf("%d", m.Timestamp)
	return []byte(content)
}

// SignWithKey signs the message with the given private key.
// The privateKeyB64 should be a base64-encoded Ed25519 private key.
func (m *Message) SignWithKey(privateKeyB64 string) error {
	sig, err := signing.SignWithKey(m.SignableContent(), privateKeyB64)
	if err != nil {
		return err
	}
	m.Signature = sig
	return nil
}

// VerifySignature verifies the message signature.
func (m *Message) VerifySignature() bool {
	if m.Signature == "" {
		return false
	}
	return signing.Verify(m.SignableContent(), m.Signature)
}

func generateID() string {
	return time.Now().Format("20060102150405") + randStr(6)
}

func randStr(n int) string {
	const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	rand.Read(b)
	for i := range b {
		b[i] = chars[int(b[i])%len(chars)]
	}
	return string(b)
}

// NewCorrelationID returns an opaque, unguessable token for correlating a
// broadcast request with its responses (radar ping/pong, topology req/resp).
//
// OPSEC (blueprint TEIL 1): the payload is broadcast on the wire, so it must not
// carry a framework-identifying prefix. The former `radar-<unixnano>` /
// `topo-<unixnano>` forms were stable, greppable strings that let a mesh observer
// fingerprint the tooling and correlate the same deployment across captures. This
// is 16 bytes of crypto/rand hex — no prefix, no timestamp, nothing to key on.
func NewCorrelationID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}
