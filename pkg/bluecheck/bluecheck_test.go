package bluecheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// newTestMonitor builds a Monitor wired to a fake VT server and a capturing
// notifier. apiKey is injected so no real VT_API_KEY env is needed.
func newTestMonitor(t *testing.T, vtHandler func(w http.ResponseWriter, r *http.Request)) (*Monitor, *int, *[]string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(vtHandler))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	m := New(dir, nil)
	m.vtBaseURL = srv.URL
	m.client = srv.Client()
	m.apiKey = func() string { return "KEY" }

	var mu sync.Mutex
	calls := 0
	var msgs []string
	m.notifier = func(ctx context.Context, wh Webhook, msg string) error {
		mu.Lock()
		defer mu.Unlock()
		calls++
		msgs = append(msgs, msg)
		return nil
	}
	return m, &calls, &msgs
}

func TestConfigRoundTrip(t *testing.T) {
	dir := t.TempDir()
	m := New(dir, nil)
	err := m.UpdateConfig(Config{
		Enabled:         true,
		WatchedDirs:     []string{"/tmp/x", "/tmp/x"}, // dupe should collapse
		ManualHashes:    []Artifact{{Hash: strings.Repeat("a", 64), Label: "impl"}, {Hash: "not-hex"}},
		IntervalMinutes: 30,
		Tier:            TierPro,
		Webhooks:        []Webhook{{Type: "SLACK", URL: "https://hooks.slack.com/x"}, {Type: "irc", URL: "z"}},
	})
	if err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}

	// Reload from disk.
	m2 := New(dir, nil)
	c := m2.Config()
	if !c.Enabled || c.IntervalMinutes != 30 || c.Tier != TierPro {
		t.Errorf("config not persisted: %+v", c)
	}
	if len(c.WatchedDirs) != 1 {
		t.Errorf("expected deduped watched dirs, got %v", c.WatchedDirs)
	}
	if len(c.ManualHashes) != 1 || c.ManualHashes[0].Label != "impl" {
		t.Errorf("expected 1 valid manual hash, got %v", c.ManualHashes)
	}
	if len(c.Webhooks) != 1 || c.Webhooks[0].Type != "slack" {
		t.Errorf("expected only the slack webhook, got %v", c.Webhooks)
	}
	if c.Tier == TierPro && c.RatePerMin != ProRatePerMin {
		t.Errorf("expected pro rate default, got %d", c.RatePerMin)
	}
}

func TestConfigFilePermsAndNoSecret(t *testing.T) {
	dir := t.TempDir()
	m := New(dir, nil)
	t.Setenv(EnvAPIKey, "super-secret-key")
	_ = m.UpdateConfig(Config{Enabled: true, Webhooks: []Webhook{{Type: "slack", URL: "https://hooks.slack.com/tok"}}})

	path := filepath.Join(dir, ConfigFileName)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("expected 0600 config perms, got %o", perm)
	}
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "super-secret-key") {
		t.Errorf("VT_API_KEY must never be written to the config file")
	}
}

func TestMergeMaskedWebhooks(t *testing.T) {
	prev := []Webhook{{Type: "slack", URL: "https://hooks.slack.com/services/T/B/SECRET"}}

	// Re-submitting the masked URL must restore the stored secret.
	got := mergeMaskedWebhooks([]Webhook{{Type: "slack", URL: maskURL(prev[0].URL)}}, prev)
	if len(got) != 1 || got[0].URL != prev[0].URL {
		t.Fatalf("masked round-trip did not restore secret: %+v", got)
	}

	// A freshly typed (unmasked) URL passes through unchanged.
	got = mergeMaskedWebhooks([]Webhook{{Type: "discord", URL: "https://discord.com/api/webhooks/new"}}, prev)
	if len(got) != 1 || got[0].URL != "https://discord.com/api/webhooks/new" {
		t.Fatalf("unmasked URL should pass through: %+v", got)
	}

	// An unresolvable masked URL (no matching prev) is dropped, never persisted broken.
	got = mergeMaskedWebhooks([]Webhook{{Type: "teams", URL: "https://outlook.office.com/…"}}, prev)
	if len(got) != 0 {
		t.Fatalf("unresolvable masked URL should be dropped, got %+v", got)
	}

	// Full UpdateConfig path: save a secret, read back masked, re-save → secret survives.
	dir := t.TempDir()
	m := New(dir, nil)
	if err := m.UpdateConfig(Config{Enabled: true, Webhooks: prev}); err != nil {
		t.Fatal(err)
	}
	masked := m.Status().Webhooks // masked view
	if len(masked) != 1 || strings.Contains(masked[0].URL, "SECRET") {
		t.Fatalf("status webhook not masked: %+v", masked)
	}
	if err := m.UpdateConfig(Config{Enabled: true, Webhooks: []Webhook{{Type: masked[0].Type, URL: masked[0].URL}}}); err != nil {
		t.Fatal(err)
	}
	if got := m.Config().Webhooks; len(got) != 1 || got[0].URL != prev[0].URL {
		t.Fatalf("secret webhook lost on masked re-save: %+v", got)
	}
}

func TestScanAndBurnDetection(t *testing.T) {
	// VT server reports the sample as present (burned).
	m, calls, msgs := newTestMonitor(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte(`{"data":{"attributes":{"last_analysis_stats":{"malicious":7,"suspicious":1},"first_submission_date":1609459200}}}`))
	})

	// A watched dir with one "binary".
	binDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(binDir, "rascal-linux-amd64"), []byte("MZ...payload..."), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.UpdateConfig(Config{Enabled: true, WatchedDirs: []string{binDir}, IntervalMinutes: 60}); err != nil {
		t.Fatal(err)
	}

	st := m.CheckNow(context.Background())
	if st.Summary.Total != 1 || st.Summary.Burned != 1 {
		t.Fatalf("expected 1 burned artifact, got summary %+v", st.Summary)
	}
	if st.Artifacts[0].Status != StatusBurned || st.Artifacts[0].Malicious != 7 {
		t.Errorf("artifact not marked burned correctly: %+v", st.Artifacts[0])
	}
	if *calls != 0 {
		t.Errorf("no webhook configured, but notifier fired %d times", *calls)
	}

	// Configure a webhook and re-run: since the burn was already alerted, it must
	// NOT re-fire (transition already consumed).
	_ = m.UpdateConfig(Config{Enabled: true, WatchedDirs: []string{binDir}, IntervalMinutes: 60, Webhooks: []Webhook{{Type: "slack", URL: "https://hooks.slack.com/x"}}})
	m.CheckNow(context.Background())
	if *calls != 0 {
		t.Errorf("already-alerted burn must not re-notify, got %d calls (%v)", *calls, *msgs)
	}
}

func TestBurnAlertFiresOnceOnTransition(t *testing.T) {
	present := false
	m, calls, _ := newTestMonitor(t, func(w http.ResponseWriter, r *http.Request) {
		if present {
			w.WriteHeader(200)
			w.Write([]byte(`{"data":{"attributes":{"last_analysis_stats":{"malicious":5}}}}`))
			return
		}
		w.WriteHeader(404)
	})

	_ = m.UpdateConfig(Config{
		Enabled:         true,
		ManualHashes:    []Artifact{{Hash: strings.Repeat("b", 64), Label: "impl"}},
		IntervalMinutes: 60,
		Webhooks:        []Webhook{{Type: "slack", URL: "https://hooks.slack.com/x"}},
	})

	// First check: clean (404), no alert.
	st := m.CheckNow(context.Background())
	if st.Summary.Clean != 1 {
		t.Fatalf("expected clean, got %+v", st.Summary)
	}
	if *calls != 0 {
		t.Fatalf("clean result must not alert")
	}

	// Now it appears on VT → exactly one alert on the transition.
	present = true
	m.CheckNow(context.Background())
	if *calls != 1 {
		t.Fatalf("expected exactly 1 alert on burn transition, got %d", *calls)
	}
	// And a subsequent check does not spam.
	m.CheckNow(context.Background())
	if *calls != 1 {
		t.Errorf("burn alert re-fired; expected 1, got %d", *calls)
	}
}

func TestDisabledSkipsAuto_ButCheckNowWorks(t *testing.T) {
	m, _, _ := newTestMonitor(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) })
	_ = m.UpdateConfig(Config{
		Enabled:         false,
		ManualHashes:    []Artifact{{Hash: strings.Repeat("c", 64)}},
		IntervalMinutes: 60,
	})

	// Auto cycle (not forced) must no-op while disabled.
	m.runCycle(context.Background(), false)
	if got := m.Status().Summary.Total; got != 0 {
		t.Errorf("disabled auto cycle should not scan, got %d artifacts", got)
	}

	// CheckNow (forced) works even while disabled.
	st := m.CheckNow(context.Background())
	if st.Summary.Total != 1 || st.Summary.Clean != 1 {
		t.Errorf("forced CheckNow should scan+check even when disabled: %+v", st.Summary)
	}
}
