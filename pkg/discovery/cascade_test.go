package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// memDrop is an in-memory DeadDrop for testing the cascade ordering/aggregation.
type memDrop struct {
	name  string
	blobs [][]byte
	err   error
}

func (m *memDrop) Name() string { return m.name }
func (m *memDrop) Fetch(_ context.Context) ([][]byte, error) {
	if m.err != nil {
		return nil, m.err
	}
	return m.blobs, nil
}

func sealBlob(t *testing.T, psk string, addrs []string, ttl time.Duration) []byte {
	t.Helper()
	env := newDropEnvelope(psk)
	p := dropPayload{Peers: addrs, TS: time.Now().Unix(), TTL: int64(ttl.Seconds())}
	plain, _ := json.Marshal(p)
	sealed, err := env.seal(plain)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	return sealed
}

func TestCascade_FirstSuccessWins(t *testing.T) {
	good := sealBlob(t, dropTestPSK, []string{"/ip4/2.2.2.2/tcp/1/p2p/x"}, time.Hour)
	c := NewCascade(dropTestPSK,
		&memDrop{name: "fail1", err: errors.New("unreachable")},
		&memDrop{name: "ok", blobs: [][]byte{good}},
		&memDrop{name: "never", blobs: [][]byte{sealBlob(t, dropTestPSK, []string{"/ip4/3.3.3.3/tcp/1/p2p/y"}, time.Hour)}},
	)
	peers, err := c.Resolve(context.Background())
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(peers) != 1 || peers[0] != "/ip4/2.2.2.2/tcp/1/p2p/x" {
		t.Errorf("peers = %v, want the 'ok' drop's peer only", peers)
	}
}

func TestCascade_Dedup(t *testing.T) {
	dup := "/ip4/4.4.4.4/tcp/1/p2p/z"
	b1 := sealBlob(t, dropTestPSK, []string{dup, dup, "/ip4/5.5.5.5/tcp/1/p2p/w"}, time.Hour)
	c := NewCascade(dropTestPSK, &memDrop{name: "dupe", blobs: [][]byte{b1}})
	peers, err := c.Resolve(context.Background())
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(peers) != 2 {
		t.Errorf("expected 2 deduped peers, got %d: %v", len(peers), peers)
	}
}

func TestCascade_SkipsExpiredBlob(t *testing.T) {
	env := newDropEnvelope(dropTestPSK)
	stale := dropPayload{Peers: []string{"/ip4/6.6.6.6/tcp/1/p2p/a"}, TS: time.Now().Unix() - 7200, TTL: 3600}
	plain, _ := json.Marshal(stale)
	staleBlob, _ := env.seal(plain)

	c := NewCascade(dropTestPSK, &memDrop{name: "stale", blobs: [][]byte{staleBlob}})
	if _, err := c.Resolve(context.Background()); err == nil {
		t.Error("expected no resolution when the only blob is expired")
	}
}

func TestCascade_WrongPSKSkips(t *testing.T) {
	blob := sealBlob(t, "other-psk", []string{"/ip4/7.7.7.7/tcp/1/p2p/b"}, time.Hour)
	c := NewCascade(dropTestPSK, &memDrop{name: "foreign", blobs: [][]byte{blob}})
	if _, err := c.Resolve(context.Background()); err == nil {
		t.Error("expected no resolution for blob sealed with a different PSK")
	}
}

func TestCascade_AllFail(t *testing.T) {
	c := NewCascade(dropTestPSK,
		&memDrop{name: "a", err: errors.New("x")},
		&memDrop{name: "b", err: errors.New("y")},
	)
	if _, err := c.Resolve(context.Background()); err == nil {
		t.Error("expected error when every drop fails")
	}
}

func TestCascade_ContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := NewCascade(dropTestPSK, &memDrop{name: "a", blobs: [][]byte{sealBlob(t, dropTestPSK, []string{"/ip4/1.1.1.1/tcp/1/p2p/x"}, time.Hour)}})
	if _, err := c.Resolve(ctx); err == nil {
		t.Error("expected context cancellation error")
	}
}
