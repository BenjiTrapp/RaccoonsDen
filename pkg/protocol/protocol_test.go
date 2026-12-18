package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"

	"internal/sync-mesh/pkg/signing"
)

// testOperatorKey generates a fresh Ed25519 keypair, registers its public half
// as a trusted operator key, and returns the base64 private key for signing.
// No key material is committed — the prior static test vector was the burned
// default operator key (its private half is in git history).
func testOperatorKey(t *testing.T) string {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if err := signing.AddOperatorKey(base64.StdEncoding.EncodeToString(pub)); err != nil {
		t.Fatalf("AddOperatorKey: %v", err)
	}
	return base64.StdEncoding.EncodeToString(priv)
}

func TestProtocolID(t *testing.T) {
	if ProtocolID != "/app/sync/1.0.0" {
		t.Errorf("ProtocolID = %q, want %q", ProtocolID, "/app/sync/1.0.0")
	}
}

func TestMessage_SignAndVerify(t *testing.T) {
	msg := NewMessage(MsgTypeCommand, "src", "tgt", "whoami")

	privKey := testOperatorKey(t)

	if err := msg.SignWithKey(privKey); err != nil {
		t.Fatalf("SignWithKey: %v", err)
	}

	if msg.Signature == "" {
		t.Fatal("Signature should not be empty after signing")
	}

	if !msg.VerifySignature() {
		t.Error("VerifySignature should return true for valid signature")
	}
}

func TestMessage_VerifySignature_Unsigned(t *testing.T) {
	msg := NewMessage(MsgTypeCommand, "src", "tgt", "whoami")
	if msg.VerifySignature() {
		t.Error("VerifySignature should return false for unsigned message")
	}
}

func TestMessage_VerifySignature_Tampered(t *testing.T) {
	msg := NewMessage(MsgTypeCommand, "src", "tgt", "whoami")
	privKey := testOperatorKey(t)
	msg.SignWithKey(privKey)

	msg.Payload = "rm -rf /"
	if msg.VerifySignature() {
		t.Error("VerifySignature should return false after payload tampering")
	}
}

// TestMessage_VerifySignature_IDTampered guards the anti-replay contract: the
// dedup ID is covered by the signature, so rewriting only the ID (to slip a
// fresh copy past the receiver's dedup cache) must invalidate the signature.
func TestMessage_VerifySignature_IDTampered(t *testing.T) {
	msg := NewMessage(MsgTypeCommand, "src", "tgt", "whoami")
	privKey := testOperatorKey(t)
	msg.SignWithKey(privKey)

	msg.ID = "20990101000000zzzzzz" // attacker-chosen fresh dedup ID
	if msg.VerifySignature() {
		t.Error("VerifySignature should return false after ID tampering (replay guard)")
	}
}

func TestMessage_SignWithKey_InvalidKey(t *testing.T) {
	msg := NewMessage(MsgTypeCommand, "src", "tgt", "whoami")
	if err := msg.SignWithKey("not-base64!!!"); err == nil {
		t.Error("SignWithKey should fail with invalid key encoding")
	}
}

func TestMessage_CmdID_Correlation(t *testing.T) {
	cmd := NewMessage(MsgTypeCommand, "operator", "agent", "whoami")
	if cmd.CmdID != "" {
		t.Error("new command message should have empty CmdID")
	}

	resp := NewMessage(MsgTypeResponse, "agent", "operator", "root")
	resp.CmdID = cmd.ID

	if resp.CmdID != cmd.ID {
		t.Errorf("response CmdID = %q, want %q", resp.CmdID, cmd.ID)
	}
}

func TestMessage_TTL_DecreasesOnHop(t *testing.T) {
	msg := NewMessage(MsgTypeCommand, "src", "tgt", "cmd")
	initialTTL := msg.TTL

	for i := 0; i < 5; i++ {
		msg.AddVisited("fake-node")
	}

	if msg.TTL != initialTTL-5 {
		t.Errorf("TTL = %d, want %d after 5 hops", msg.TTL, initialTTL-5)
	}
}

func TestDedupCacheSize(t *testing.T) {
	if dedupCacheSize < 1000 {
		t.Errorf("dedupCacheSize = %d, want >= 1000", dedupCacheSize)
	}
}

func TestMaxMessageAge(t *testing.T) {
	if maxMessageAge < time.Minute {
		t.Errorf("maxMessageAge = %v, want >= 1m", maxMessageAge)
	}
	if maxMessageAge > 10*time.Minute {
		t.Errorf("maxMessageAge = %v, want <= 10m", maxMessageAge)
	}
}

func TestNewMessage_AllTypes(t *testing.T) {
	types := []MessageType{
		MsgTypeCommand,
		MsgTypeResponse,
		MsgTypePing,
		MsgTypePong,
		MsgTypeTopoReq,
		MsgTypeTopoRes,
	}

	for _, mt := range types {
		msg := NewMessage(mt, "src", "tgt", "payload")
		if msg.Type != mt {
			t.Errorf("expected type %s, got %s", mt, msg.Type)
		}
		if msg.ID == "" {
			t.Errorf("message of type %s has empty ID", mt)
		}
	}
}
