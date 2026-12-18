package opchat

import (
	"testing"

	"internal/sync-mesh/pkg/signing"
)

// TestGroupSealOpen_OperatorOnly is the H2 core: a chat body group-sealed to the
// operator set is decryptable by a trusted operator (a member-recipient) and NOT
// by a party lacking any operator private key (a rascal), even though the blob is
// otherwise fully in hand.
func TestGroupSealOpen_OperatorOnly(t *testing.T) {
	priv, kid := newTrustedOperator(t)

	enc, err := groupSeal([]byte("stage the payload on DC01"))
	if err != nil {
		t.Fatalf("groupSeal: %v", err)
	}

	// The operator (recipient) opens it with its own X25519 keys.
	pub, sk, err := signing.OwnX25519(priv)
	if err != nil {
		t.Fatalf("OwnX25519: %v", err)
	}
	pt, ok := groupOpen(enc, kid, pub, sk)
	if !ok {
		t.Fatal("trusted operator could not open group-sealed chat")
	}
	if string(pt) != "stage the payload on DC01" {
		t.Fatalf("plaintext mismatch: %q", pt)
	}

	// A rascal holds no operator private key, so it is not in the wrap map: even
	// with the full blob it cannot derive the content key. Simulate by opening under
	// a fresh (untrusted) keypair / unknown KID.
	other, otherKID := freshEd25519(t)
	opub, osk, err := signing.OwnX25519(other)
	if err != nil {
		t.Fatalf("OwnX25519(other): %v", err)
	}
	if _, ok := groupOpen(enc, otherKID, opub, osk); ok {
		t.Fatal("a non-recipient (untrusted key) decrypted operator chat — H2 broken")
	}
}

// TestDecryptBody_RequiresSignedIn asserts the consume-path helper: a node that is
// not signed in (keyFn returns "") cannot read chat bodies (a rascal relays but
// does not decrypt), while a signed-in operator can.
func TestDecryptBody_RequiresSignedIn(t *testing.T) {
	priv, _ := newTrustedOperator(t)
	enc, err := groupSeal([]byte("secret"))
	if err != nil {
		t.Fatalf("groupSeal: %v", err)
	}
	m := &Msg{Kind: kindChat, Enc: enc}

	rascal := &OpChat{keyFn: func() string { return "" }}
	if _, ok := rascal.decryptBody(m); ok {
		t.Fatal("un-signed-in node (rascal) decrypted a chat body")
	}

	op := &OpChat{keyFn: func() string { return priv }}
	pt, ok := op.decryptBody(m)
	if !ok || pt != "secret" {
		t.Fatalf("signed-in operator failed to decrypt: ok=%v pt=%q", ok, pt)
	}
}
