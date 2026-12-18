package bluecheck

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// TestBurnHandlerFiresOnRebuildAction verifies the on-burn handler is invoked
// exactly once on a clean→burned transition when OnBurn=rebuild, receives the
// burned artifact + config, and is NOT re-fired on subsequent checks.
func TestBurnHandlerFiresOnRebuildAction(t *testing.T) {
	present := false
	m, _, _ := newTestMonitor(t, func(w http.ResponseWriter, r *http.Request) {
		if present {
			w.WriteHeader(200)
			w.Write([]byte(`{"data":{"attributes":{"last_analysis_stats":{"malicious":7,"suspicious":2}}}}`))
			return
		}
		w.WriteHeader(404)
	})

	var mu sync.Mutex
	var got []BurnEvent
	m.SetBurnHandler(func(ctx context.Context, ev BurnEvent) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, ev)
		return "rebuild started", nil
	})

	hash := strings.Repeat("d", 64)
	_ = m.UpdateConfig(Config{
		Enabled:         true,
		ManualHashes:    []Artifact{{Hash: hash, Label: "impl-1"}},
		IntervalMinutes: 60,
		OnBurn:          string(OnBurnRebuild),
		RebuildConfig:   "/tmp/spec.json",
	})

	// Clean → no handler call.
	m.CheckNow(context.Background())
	mu.Lock()
	if len(got) != 0 {
		mu.Unlock()
		t.Fatalf("handler fired on clean result: %d", len(got))
	}
	mu.Unlock()

	// Burned → exactly one handler call carrying the right event.
	present = true
	m.CheckNow(context.Background())
	mu.Lock()
	if len(got) != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 burn-handler call, got %d", len(got))
	}
	ev := got[0]
	mu.Unlock()
	if ev.Hash != hash || ev.Label != "impl-1" {
		t.Errorf("event artifact mismatch: %+v", ev)
	}
	if ev.Action != OnBurnRebuild {
		t.Errorf("expected action rebuild, got %q", ev.Action)
	}
	if ev.Malicious != 7 || ev.Suspicious != 2 {
		t.Errorf("event counts mismatch: mal=%d susp=%d", ev.Malicious, ev.Suspicious)
	}
	if ev.Config.RebuildConfig != "/tmp/spec.json" {
		t.Errorf("event config.RebuildConfig=%q", ev.Config.RebuildConfig)
	}

	// Subsequent check must not re-fire (dedupe via Result.Alerted).
	m.CheckNow(context.Background())
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 {
		t.Errorf("burn handler re-fired; expected 1, got %d", len(got))
	}
}

// TestBurnHandlerNotFiredWhenNotify confirms the default action never invokes the
// automation handler (notify-only stays notify-only).
func TestBurnHandlerNotFiredWhenNotify(t *testing.T) {
	m, calls, _ := newTestMonitor(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte(`{"data":{"attributes":{"last_analysis_stats":{"malicious":1}}}}`))
	})

	fired := false
	m.SetBurnHandler(func(ctx context.Context, ev BurnEvent) (string, error) {
		fired = true
		return "", nil
	})

	_ = m.UpdateConfig(Config{
		Enabled:         true,
		ManualHashes:    []Artifact{{Hash: strings.Repeat("e", 64)}},
		IntervalMinutes: 60,
		OnBurn:          string(OnBurnNotify),
		Webhooks:        []Webhook{{Type: "slack", URL: "https://hooks.slack.com/x"}},
	})
	m.CheckNow(context.Background())

	if fired {
		t.Error("burn handler fired under notify action")
	}
	if *calls != 1 {
		t.Errorf("notify webhook should still fire once, got %d", *calls)
	}
}

func TestNormalizeAction(t *testing.T) {
	cases := map[string]OnBurnAction{
		"":         OnBurnNotify,
		"notify":   OnBurnNotify,
		"REBUILD":  OnBurnRebuild,
		" morph ":  OnBurnMorph,
		"nonsense": OnBurnNotify,
	}
	for in, want := range cases {
		if got := NormalizeAction(in); got != want {
			t.Errorf("NormalizeAction(%q)=%q, want %q", in, got, want)
		}
	}
}

func TestOnBurnConfigRoundTrip(t *testing.T) {
	dir := t.TempDir()
	m := New(dir, nil)
	if err := m.UpdateConfig(Config{OnBurn: "MORPH", RebuildConfig: "  eng-acme  "}); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}
	m2 := New(dir, nil)
	c := m2.Config()
	if c.OnBurn != string(OnBurnMorph) {
		t.Errorf("OnBurn not normalized/persisted: %q", c.OnBurn)
	}
	if c.RebuildConfig != "eng-acme" {
		t.Errorf("RebuildConfig not trimmed/persisted: %q", c.RebuildConfig)
	}
	if st := m2.Status(); st.OnBurn != string(OnBurnMorph) {
		t.Errorf("StatusView.OnBurn=%q", st.OnBurn)
	}
}

// TestLookupHash covers the stateless single-hash lookup used by `kitgen preflight`.
func TestLookupHash(t *testing.T) {
	hash := strings.Repeat("a", 64)

	t.Run("present", func(t *testing.T) {
		m, _, _ := newTestMonitor(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
			w.Write([]byte(`{"data":{"attributes":{"last_analysis_stats":{"malicious":9,"suspicious":1},"first_submission_date":1700000000}}}`))
		})
		// LookupHash builds its own client against VTBaseURL, so drive `lookup`
		// directly through the test server to validate mapping without network.
		vt, err := lookup(context.Background(), m.client, m.vtBaseURL, "KEY", hash)
		if err != nil {
			t.Fatalf("lookup: %v", err)
		}
		if vt.status != vtPresent || vt.malicious != 9 {
			t.Fatalf("unexpected vt result %+v", vt)
		}
	})

	t.Run("bad key", func(t *testing.T) {
		if _, err := LookupHash(context.Background(), "", hash); err == nil {
			t.Error("expected error for empty api key")
		}
	})
	t.Run("bad hash", func(t *testing.T) {
		if _, err := LookupHash(context.Background(), "KEY", "xyz"); err == nil {
			t.Error("expected error for non-sha256 input")
		}
	})
}
