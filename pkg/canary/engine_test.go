package canary

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/evasion"
)

// fakeResolver satisfies Resolver: it answers the .invalid probe iff intercept is set.
type fakeResolver struct{ intercept bool }

func (f fakeResolver) LookupHost(_ context.Context, _ string) ([]string, error) {
	if f.intercept {
		return []string{"10.0.0.1"}, nil
	}
	return nil, os.ErrNotExist
}

// collectAlarms returns an AlarmFunc that appends every trip to *sink.
func collectAlarms(sink *[]TripEvent) AlarmFunc {
	return func(t TripEvent) error { *sink = append(*sink, t); return nil }
}

func TestEngineDisabledIsNoop(t *testing.T) {
	e := NewEngine(Config{}, func(TripEvent) error { t.Fatal("alarm on disabled config"); return nil }, nil, nil)
	if e.Armed() {
		t.Fatal("zero config must not be armed")
	}
	if got := e.CheckOnce(context.Background()); got != nil {
		t.Fatalf("disabled engine fired %d trips", len(got))
	}
}

func TestEngineOutOfScopeTrips(t *testing.T) {
	cfg := Config{
		BuildID:   "deadbeefcafe",
		SelfCheck: SelfCheck{Enabled: true, OutOfScope: true},
		Keying:    &evasion.KeyingConfig{RequireHostname: "no-such-host-ever-42"},
		Reaction:  Reaction{Notify: true},
	}
	var alarms []TripEvent
	e := NewEngine(cfg, collectAlarms(&alarms), nil, nil)
	fired := e.CheckOnce(context.Background())
	if len(fired) != 1 || fired[0].Reason != ReasonOutOfScope {
		t.Fatalf("want 1 out_of_scope trip, got %+v", fired)
	}
	if len(alarms) != 1 {
		t.Fatalf("alarm not raised: %+v", alarms)
	}
	if alarms[0].Reaction != "notify" {
		t.Fatalf("reaction stamp = %q, want notify", alarms[0].Reaction)
	}
	// Second pass must dedupe — a burned host stays burned, no alarm spam.
	if again := e.CheckOnce(context.Background()); len(again) != 0 {
		t.Fatalf("dedupe failed: refired %+v", again)
	}
}

func TestEngineDoHInterceptionTrips(t *testing.T) {
	cfg := Config{
		BuildID:   "b1",
		SelfCheck: SelfCheck{Enabled: true, DoHSelfCheck: true},
	}
	var alarms []TripEvent
	e := NewEngine(cfg, collectAlarms(&alarms), nil, fakeResolver{intercept: true})
	fired := e.CheckOnce(context.Background())
	if len(fired) != 1 || fired[0].Reason != ReasonDoH {
		t.Fatalf("want 1 doh trip, got %+v", fired)
	}

	// A resolver that correctly NXDOMAINs the .invalid probe must NOT trip.
	e2 := NewEngine(cfg, collectAlarms(&alarms), nil, fakeResolver{intercept: false})
	if fired := e2.CheckOnce(context.Background()); len(fired) != 0 {
		t.Fatalf("clean resolver tripped: %+v", fired)
	}
}

func TestEngineScrubReactionInvokesReact(t *testing.T) {
	cfg := Config{
		BuildID:   "b1",
		SelfCheck: SelfCheck{Enabled: true, DoHSelfCheck: true},
		Reaction:  Reaction{Scrub: true},
	}
	var alarms []TripEvent
	scrubbed := 0
	e := NewEngine(cfg, collectAlarms(&alarms), func(TripEvent) { scrubbed++ }, fakeResolver{intercept: true})
	e.CheckOnce(context.Background())
	if scrubbed != 1 {
		t.Fatalf("scrub react called %d times, want 1", scrubbed)
	}
	if alarms[0].Reaction != "notify+scrub" {
		t.Fatalf("reaction = %q, want notify+scrub", alarms[0].Reaction)
	}
}

func TestEngineNotifyOnlyDoesNotReact(t *testing.T) {
	cfg := Config{
		BuildID:   "b1",
		SelfCheck: SelfCheck{Enabled: true, DoHSelfCheck: true},
		Reaction:  Reaction{Notify: true},
	}
	var alarms []TripEvent
	e := NewEngine(cfg, collectAlarms(&alarms), func(TripEvent) { t.Fatal("react called for notify-only") }, fakeResolver{intercept: true})
	if got := e.CheckOnce(context.Background()); len(got) != 1 {
		t.Fatalf("want 1 trip, got %d", len(got))
	}
}

func TestEngineHoneyfilePlantAndTamper(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "backup.conf")
	cfg := Config{
		BuildID:   "b1",
		Tokens:    []Token{{ID: "h1", Kind: KindHoneyfile, Value: path, Label: "backup creds"}},
		SelfCheck: SelfCheck{Enabled: true, Honeyfiles: true},
		Reaction:  Reaction{Notify: true},
	}
	var alarms []TripEvent
	e := NewEngine(cfg, collectAlarms(&alarms), nil, nil)

	e.plantHoneyfiles()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("honeyfile not planted: %v", err)
	}
	// Clean pass: no tamper yet.
	if fired := e.honeyTrips(); len(fired) != 0 {
		t.Fatalf("untampered honeyfile tripped: %+v", fired)
	}

	// Modify it → must trip. Bump mtime explicitly (same-second writes can collide).
	if err := os.WriteFile(path, []byte("tampered by analyst"), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(path, future, future)
	fired := e.honeyTrips()
	if len(fired) != 1 || fired[0].Reason != ReasonHoneyfile || fired[0].TokenID != "h1" {
		t.Fatalf("tamper not detected: %+v", fired)
	}

	// Cleanup removes what we planted.
	e.Cleanup()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("cleanup left the honeyfile behind: %v", err)
	}
}

func TestEngineHoneyfileEmbedsPassiveToken(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "svc.ini")
	cfg := Config{
		BuildID: "b1",
		Tokens: []Token{
			{ID: "h1", Kind: KindHoneyfile, Value: path},
			{ID: "d1", Kind: KindDNS, Value: "x7y.canary.example.net"},
		},
		SelfCheck: SelfCheck{Enabled: true, Honeyfiles: true},
	}
	e := NewEngine(cfg, func(TripEvent) error { return nil }, nil, nil)
	e.plantHoneyfiles()
	defer e.Cleanup()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "x7y.canary.example.net") {
		t.Fatalf("passive DNS token not embedded as bait: %q", b)
	}
}
