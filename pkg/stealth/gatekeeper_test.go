package stealth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

// validKnockFrame builds a well-formed knock frame (current timestamp + given
// nonce + correct HMAC) for replay testing.
func validKnockFrame(key, nonce []byte) []byte {
	var frame [KnockSize]byte
	binary.BigEndian.PutUint64(frame[:knockTSLen], uint64(time.Now().Unix()))
	copy(frame[knockTSLen:knockTSLen+knockNonceLen], nonce)
	mac := hmac.New(sha256.New, key)
	mac.Write(frame[:knockTSLen+knockNonceLen])
	copy(frame[knockTSLen+knockNonceLen:], mac.Sum(nil))
	return frame[:]
}

// verifyFrame pushes raw frame bytes through a pipe into VerifyKnock.
func verifyFrame(t *testing.T, key []byte, cache *KnockReplayCache, frame []byte) error {
	t.Helper()
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	go func() { _, _ = client.Write(frame) }()
	_, err := VerifyKnock(server, key, cache)
	return err
}

func TestKnockReplayRejected(t *testing.T) {
	key := KnockKey("replay-secret")
	cache := NewKnockReplayCache()
	frame := validKnockFrame(key, []byte("0123456789abcdef")) // 16-byte nonce

	if err := verifyFrame(t, key, cache, frame); err != nil {
		t.Fatalf("first presentation of a valid knock should be accepted: %v", err)
	}
	err := verifyFrame(t, key, cache, frame)
	if err == nil || !strings.Contains(err.Error(), "replay") {
		t.Fatalf("replayed knock should be rejected as replay, got: %v", err)
	}
}

// TestKnockDistinctNoncesSameSecond ensures the nonce prevents false replay
// rejections: two legitimate knocks in the same second carry different nonces
// and must both be accepted against a shared cache.
func TestKnockDistinctNoncesSameSecond(t *testing.T) {
	key := KnockKey("legit-secret")
	cache := NewKnockReplayCache()
	if err := verifyFrame(t, key, cache, validKnockFrame(key, []byte("aaaaaaaaaaaaaaaa"))); err != nil {
		t.Fatalf("first legit knock rejected: %v", err)
	}
	if err := verifyFrame(t, key, cache, validKnockFrame(key, []byte("bbbbbbbbbbbbbbbb"))); err != nil {
		t.Fatalf("second legit knock (distinct nonce) rejected: %v", err)
	}
}

func TestKnockRoundTrip(t *testing.T) {
	key := KnockKey("test-secret-123")

	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	errCh := make(chan error, 1)
	go func() {
		errCh <- SendKnock(client, key)
	}()

	if _, err := VerifyKnock(server, key, nil); err != nil {
		t.Fatalf("VerifyKnock failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("SendKnock failed: %v", err)
	}
}

func TestKnockWrongKey(t *testing.T) {
	key1 := KnockKey("correct-key")
	key2 := KnockKey("wrong-key")

	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	go SendKnock(client, key2)

	_, err := VerifyKnock(server, key1, nil)
	if err == nil {
		t.Fatal("expected knock verification to fail with wrong key")
	}
	if !strings.Contains(err.Error(), "HMAC mismatch") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestKnockExpired(t *testing.T) {
	key := KnockKey("test-key")

	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	// Manually craft a knock with timestamp = 0 (way outside 30s window)
	go func() {
		var frame [KnockSize]byte
		mac := hmac.New(sha256.New, key)
		mac.Write(frame[:8])
		copy(frame[8:], mac.Sum(nil))
		client.Write(frame[:])
	}()

	_, err := VerifyKnock(server, key, nil)
	if err == nil {
		t.Fatal("expected knock to be rejected as expired")
	}
	if !strings.Contains(err.Error(), "expired") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestKnockTimeout(t *testing.T) {
	key := KnockKey("test-key")

	server, client := net.Pipe()
	defer client.Close()

	// Don't send anything — should timeout
	go func() {
		time.Sleep(5 * time.Second)
		server.Close()
	}()

	_, err := VerifyKnock(server, key, nil)
	if err == nil {
		t.Fatal("expected knock to timeout")
	}
}

func TestKnockKeyDerivation(t *testing.T) {
	k1 := KnockKey("key-a")
	k2 := KnockKey("key-b")
	k3 := KnockKey("key-a")

	if string(k1) == string(k2) {
		t.Fatal("different PSKs should produce different knock keys")
	}
	if string(k1) != string(k3) {
		t.Fatal("same PSK should produce same knock key")
	}
}

func TestCoverSiteStatic(t *testing.T) {
	cs := NewCoverSite("static")

	serverConn, clientConn := net.Pipe()

	go cs.ServeConn(serverConn)

	go func() {
		clientConn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"))
	}()

	buf := make([]byte, 8192)
	var total int
	for {
		n, err := clientConn.Read(buf[total:])
		total += n
		if err != nil {
			break
		}
	}
	clientConn.Close()

	resp := string(buf[:total])
	if !strings.Contains(resp, "200") {
		t.Fatalf("expected 200 response, got: %.200s", resp)
	}
	if !strings.Contains(resp, "Site Under Maintenance") {
		t.Fatal("expected cover page content")
	}
}

func TestCoverSiteRobotsTxt(t *testing.T) {
	cs := NewCoverSite("")

	serverConn, clientConn := net.Pipe()

	go cs.ServeConn(serverConn)

	go func() {
		clientConn.Write([]byte("GET /robots.txt HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"))
	}()

	buf := make([]byte, 4096)
	var total int
	for {
		n, err := clientConn.Read(buf[total:])
		total += n
		if err != nil {
			break
		}
	}
	clientConn.Close()

	resp := string(buf[:total])
	if !strings.Contains(resp, "Disallow") {
		t.Fatal("expected robots.txt content")
	}
}

func TestGatekeeperAccept(t *testing.T) {
	psk := "test-gatekeeper-psk"
	gk := NewGatekeeper(psk, "static")

	server, client := net.Pipe()
	defer client.Close()

	go SendKnock(client, gk.GetKnockKey())

	if !gk.Authenticate(server) {
		t.Fatal("expected authentication to succeed")
	}

	accepted, rejected, _ := gk.Stats()
	if accepted != 1 || rejected != 0 {
		t.Fatalf("unexpected stats: accepted=%d rejected=%d", accepted, rejected)
	}
}

func TestGatekeeperReject(t *testing.T) {
	gk := NewGatekeeper("correct-psk", "static")

	server, client := net.Pipe()

	wrongKey := KnockKey("wrong-psk")
	go SendKnock(client, wrongKey)

	if gk.Authenticate(server) {
		t.Fatal("expected authentication to fail")
	}

	// Wait for cover site to handle the connection
	time.Sleep(300 * time.Millisecond)
	client.Close()

	_, rejected, _ := gk.Stats()
	if rejected != 1 {
		t.Fatalf("expected 1 rejection, got %d", rejected)
	}
}

func TestGatekeeperNoKnock(t *testing.T) {
	gk := NewGatekeeper("my-psk", "static")

	server, client := net.Pipe()

	// Send HTTP probe (not a valid knock)
	go func() {
		client.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	}()

	if gk.Authenticate(server) {
		t.Fatal("expected authentication to fail for HTTP probe")
	}

	time.Sleep(300 * time.Millisecond)
	client.Close()

	_, rejected, _ := gk.Stats()
	if rejected != 1 {
		t.Fatalf("expected 1 rejection, got %d", rejected)
	}
}

func TestRandomDelay(t *testing.T) {
	start := time.Now()
	RandomDelay()
	elapsed := time.Since(start)
	if elapsed < 50*time.Millisecond {
		t.Fatalf("delay too short: %v", elapsed)
	}
}
