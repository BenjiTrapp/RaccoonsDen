package resolver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewCoverDNS_NilResolver(t *testing.T) {
	if NewCoverDNS(nil, CoverDNSConfig{}) != nil {
		t.Fatal("NewCoverDNS(nil, …) = non-nil, want nil so callers can wire unconditionally")
	}
	// nil driver methods must be no-ops, not panics.
	var c *CoverDNS
	c.Start(context.Background())
	c.Stop()
}

func TestNewCoverDNS_Defaults(t *testing.T) {
	c := NewCoverDNS(NewDoHResolver(""), CoverDNSConfig{})
	if len(c.cfg.Domains) == 0 {
		t.Error("default domain pool is empty")
	}
	if c.cfg.MinDelay <= 0 {
		t.Errorf("MinDelay = %v, want > 0", c.cfg.MinDelay)
	}
	if c.cfg.MaxDelay <= c.cfg.MinDelay {
		t.Errorf("MaxDelay %v <= MinDelay %v", c.cfg.MaxDelay, c.cfg.MinDelay)
	}
}

// TestCoverDNS_EmitsDecoyLookups proves the loop actually issues DoH queries:
// the resolver is pointed at a plain-http test server (stdlib client path) that
// counts inbound requests.
func TestCoverDNS_EmitsDecoyLookups(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/dns-message")
	}))
	defer srv.Close()

	c := NewCoverDNS(NewDoHResolver(srv.URL), CoverDNSConfig{
		MinDelay: time.Millisecond,
		MaxDelay: 3 * time.Millisecond,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.Start(ctx)

	deadline := time.After(3 * time.Second)
	for atomic.LoadInt32(&hits) == 0 {
		select {
		case <-deadline:
			t.Fatal("cover-DNS issued no decoy lookups within 3s")
		case <-time.After(5 * time.Millisecond):
		}
	}
	c.Stop()
}

func TestCoverDNS_StopIdempotent(t *testing.T) {
	c := NewCoverDNS(NewDoHResolver(""), CoverDNSConfig{})
	c.Start(context.Background())
	c.Stop()
	c.Stop() // must not panic on double-close
}
