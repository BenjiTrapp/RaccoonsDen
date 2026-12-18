package protocol

import (
	"bytes"
	"net"
	"testing"

	"golang.org/x/crypto/curve25519"
)

// curve25519Shared is a test-only wrapper computing the raw X25519 secret.
func curve25519Shared(t *testing.T, priv, pub [32]byte) ([]byte, error) {
	t.Helper()
	return curve25519.X25519(priv[:], pub[:])
}

// runFSHandshake drives a full initiator↔responder ephemeral handshake over an
// in-memory net.Pipe using the plain (non-PSK) framing helpers, returning both
// derived sessions. Mirrors the wire ordering in sendDirect/HandleStream: the
// initiator writes its hello first, the responder reads that first frame before
// calling fsServerHandshake.
func runFSHandshake(t *testing.T, psk string) (client, server *fsSession) {
	t.Helper()
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()

	type res struct {
		sess *fsSession
		err  error
	}
	clientCh := make(chan res, 1)

	go func() {
		sess, err := fsClientHandshake(psk,
			func(b []byte) error { return writeFramed(c, b) },
			func() ([]byte, error) { return readFramed(c) },
		)
		clientCh <- res{sess, err}
	}()

	first, err := readFramed(s)
	if err != nil {
		t.Fatalf("responder read first frame: %v", err)
	}
	server, err = fsServerHandshake(psk, first, func(b []byte) error { return writeFramed(s, b) })
	if err != nil {
		t.Fatalf("fsServerHandshake: %v", err)
	}

	cr := <-clientCh
	if cr.err != nil {
		t.Fatalf("fsClientHandshake: %v", cr.err)
	}
	return cr.sess, server
}

func TestFS_Handshake_AgreesOnKey(t *testing.T) {
	client, server := runFSHandshake(t, "mesh-psk")

	// A message sealed by the initiator must open on the responder.
	pt := []byte("command: whoami")
	ct := client.seal(pt)
	got, err := server.open(ct)
	if err != nil {
		t.Fatalf("responder open of initiator frame: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Errorf("initiator→responder mismatch: got %q want %q", got, pt)
	}

	// And the reverse direction (responses ride their own stream, but the
	// session is symmetric by construction).
	resp := []byte("response: NT AUTHORITY\\SYSTEM")
	rct := server.seal(resp)
	rgot, err := client.open(rct)
	if err != nil {
		t.Fatalf("initiator open of responder frame: %v", err)
	}
	if !bytes.Equal(rgot, resp) {
		t.Errorf("responder→initiator mismatch: got %q want %q", rgot, resp)
	}
}

func TestFS_Handshake_EphemeralPerRun(t *testing.T) {
	// Two independent handshakes with the same PSK must yield different session
	// keys — that is the forward-secrecy property (fresh ephemerals each time).
	c1, _ := runFSHandshake(t, "psk")
	c2, _ := runFSHandshake(t, "psk")

	same := []byte("same plaintext")
	if bytes.Equal(c1.seal(same), c2.seal(same)) {
		t.Error("two handshakes produced identical ciphertext — ephemerals not fresh")
	}
}

func TestFS_MultiFrame_NonceAdvances(t *testing.T) {
	client, server := runFSHandshake(t, "psk")

	// Sealing the same plaintext twice must differ (counter advances) and both
	// must open in order on the peer.
	pt := []byte("frame")
	c1 := client.seal(pt)
	c2 := client.seal(pt)
	if bytes.Equal(c1, c2) {
		t.Error("consecutive seals identical — nonce counter did not advance")
	}
	if g, err := server.open(c1); err != nil || !bytes.Equal(g, pt) {
		t.Fatalf("open frame 1: %v", err)
	}
	if g, err := server.open(c2); err != nil || !bytes.Equal(g, pt) {
		t.Fatalf("open frame 2: %v", err)
	}
}

func TestFS_OutOfOrder_Fails(t *testing.T) {
	client, server := runFSHandshake(t, "psk")
	c1 := client.seal([]byte("one"))
	c2 := client.seal([]byte("two"))
	// Delivering frame 2 before frame 1 must fail: the responder expects the
	// deterministic counter to advance monotonically.
	if _, err := server.open(c2); err == nil {
		t.Error("expected out-of-order open to fail (nonce mismatch)")
	}
	_ = c1
}

func TestFS_WrongPSK_KeyMismatch(t *testing.T) {
	// The DH exchange succeeds regardless of PSK, but the session-key salt is
	// PSK-derived, so peers on different PSKs derive different keys and cannot
	// decrypt each other's frames. Build the two sides by hand to isolate this.
	priv1, pub1, err := fsGenEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	priv2, pub2, err := fsGenEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	ss1, err := curve25519Shared(t, priv1, pub2)
	if err != nil {
		t.Fatal(err)
	}
	ss2, err := curve25519Shared(t, priv2, pub1)
	if err != nil {
		t.Fatal(err)
	}
	// Same DH secret on both sides (X25519 is commutative).
	if !bytes.Equal(ss1, ss2) {
		t.Fatal("DH secret mismatch — test setup broken")
	}

	kA, _ := deriveFSSessionKey("psk-A", ss1, pub1[:], pub2[:])
	kB, _ := deriveFSSessionKey("psk-B", ss2, pub1[:], pub2[:])
	if bytes.Equal(kA, kB) {
		t.Error("different PSKs produced the same session key — salt not bound to PSK")
	}

	sA, _ := newFSSession(kA, true)
	sB, _ := newFSSession(kB, false)
	ct := sA.seal([]byte("secret"))
	if _, err := sB.open(ct); err == nil {
		t.Error("expected open to fail across mismatched PSK-derived keys")
	}
}

func TestFS_Tamper_Detected(t *testing.T) {
	client, server := runFSHandshake(t, "psk")
	ct := client.seal([]byte("integrity"))
	ct[len(ct)-1] ^= 0xFF // flip a tag byte
	if _, err := server.open(ct); err == nil {
		t.Error("expected AEAD open to fail on tampered ciphertext")
	}
}

func TestFS_ParseHandshake_Rejects(t *testing.T) {
	_, goodPub, err := fsGenEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	good := fsMarshalHandshake(fsRoleInit, goodPub)

	cases := []struct {
		name  string
		frame []byte
	}{
		{"too short", good[:fsHandshakeLen-1]},
		{"bad magic", func() []byte { f := append([]byte(nil), good...); f[0] = 0x01; return f }()},
		{"bad version", func() []byte { f := append([]byte(nil), good...); f[3] = 0x99; return f }()},
		{"zero key", fsMarshalHandshake(fsRoleInit, [32]byte{})},
	}
	for _, tc := range cases {
		if _, _, err := fsParseHandshake(tc.frame); err == nil {
			t.Errorf("%s: expected parse error", tc.name)
		}
	}

	// A well-formed frame parses and round-trips the role + pubkey.
	role, pub, err := fsParseHandshake(good)
	if err != nil {
		t.Fatalf("valid frame rejected: %v", err)
	}
	if role != fsRoleInit || pub != goodPub {
		t.Error("parsed role/pub mismatch")
	}
}

func TestFS_Magic_NoCollisionWithMessage(t *testing.T) {
	// A marshaled Message begins with wireVersion (0x01); an FS handshake begins
	// with fsMagic (0xF5...). isFSHandshake must never misclassify a real message.
	m := NewMessage(MsgTypeCommand, "src", "dst", "payload")
	data, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if isFSHandshake(data) {
		t.Error("marshaled Message misclassified as FS handshake")
	}
	_, pub, _ := fsGenEphemeral()
	if !isFSHandshake(fsMarshalHandshake(fsRoleInit, pub)) {
		t.Error("FS handshake frame not recognised by isFSHandshake")
	}
}

func TestFS_ServerRejectsWrongRole(t *testing.T) {
	_, pub, _ := fsGenEphemeral()
	// A responder must reject a first frame that claims the responder role.
	bad := fsMarshalHandshake(fsRoleResp, pub)
	if _, err := fsServerHandshake("psk", bad, func([]byte) error { return nil }); err == nil {
		t.Error("expected fsServerHandshake to reject a responder-role first frame")
	}
}
