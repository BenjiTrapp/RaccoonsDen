package recon

import (
	"context"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestClassifyNTStatus(t *testing.T) {
	cases := []struct {
		status uint32
		want   Outcome
	}{
		{0x00000000, OutcomeValid},   // success
		{0xC0000234, OutcomeLocked},  // account locked out
		{0xC000006D, OutcomeInvalid}, // logon failure
		{0xC000006A, OutcomeInvalid}, // wrong password
		{0xC0000149, OutcomeInvalid}, // wrong password (core)
		{0xC0000071, OutcomeValid},   // password expired => password is correct
		{0xC0000072, OutcomeValid},   // account disabled => password is correct
		{0xC0000224, OutcomeValid},   // must change => password is correct
		{0xC000006E, OutcomeValid},   // account restriction => creds valid
		{0xC0000022, OutcomeError},   // ACCESS_DENIED (unclassified) => unknown
	}
	for _, c := range cases {
		if got := ClassifyNTStatus(c.status); got != c.want {
			t.Errorf("ClassifyNTStatus(0x%08X) = %v, want %v", c.status, got, c.want)
		}
	}
}

// noJitter disables the delay so the safety tests run instantly.
var noJitter = Jitter{}

func baseConfig() SprayConfig {
	return SprayConfig{
		Targets:  []string{"h1"},
		Users:    []string{"alice", "bob", "carol", "dave", "erin"},
		Password: "Winter2026!",
		Protocol: "smb",
		Jitter:   noJitter,
	}
}

// TestSpray_OneAttemptPerUser asserts every user is tried exactly once per host
// and never more (the defining spray invariant).
func TestSpray_OneAttemptPerUser(t *testing.T) {
	cfg := baseConfig()
	cfg.Targets = []string{"h1", "h2"}

	var mu sync.Mutex
	seen := map[string]int{}
	auth := func(_ context.Context, host, user, _ string) (Outcome, error) {
		mu.Lock()
		seen[host+"/"+user]++
		mu.Unlock()
		return OutcomeInvalid, nil
	}

	rep, err := Spray(context.Background(), cfg, auth)
	if err != nil {
		t.Fatalf("Spray: %v", err)
	}
	if rep.Attempts != len(cfg.Targets)*len(cfg.Users) {
		t.Errorf("attempts = %d, want %d", rep.Attempts, len(cfg.Targets)*len(cfg.Users))
	}
	for k, n := range seen {
		if n != 1 {
			t.Errorf("%s attempted %d times, want exactly 1", k, n)
		}
	}
	if len(seen) != len(cfg.Targets)*len(cfg.Users) {
		t.Errorf("distinct attempts = %d, want %d", len(seen), len(cfg.Targets)*len(cfg.Users))
	}
}

// TestSpray_AbortOnLockout is the critical safety control: the run must stop as
// soon as the lockout budget is hit, leaving remaining accounts untouched.
func TestSpray_AbortOnLockout(t *testing.T) {
	cfg := baseConfig()
	cfg.LockoutSafe = true // abort on the FIRST lockout

	var attempts int
	auth := func(_ context.Context, _, _, _ string) (Outcome, error) {
		attempts++
		return OutcomeLocked, nil
	}

	rep, err := Spray(context.Background(), cfg, auth)
	if err != nil {
		t.Fatalf("Spray: %v", err)
	}
	if !rep.Aborted {
		t.Error("expected Aborted=true after a lockout in LockoutSafe mode")
	}
	if attempts != 1 {
		t.Errorf("attempts = %d, want 1 (must stop after first lockout)", attempts)
	}
	if rep.AbortReason == "" {
		t.Error("expected a non-empty AbortReason")
	}
}

func TestSpray_AbortAfterMaxLockouts(t *testing.T) {
	cfg := baseConfig()
	cfg.Users = []string{"a", "b", "c", "d", "e", "f"}
	cfg.MaxLockouts = 3

	var attempts int
	auth := func(_ context.Context, _, _, _ string) (Outcome, error) {
		attempts++
		return OutcomeLocked, nil // every account locks
	}

	rep, _ := Spray(context.Background(), cfg, auth)
	if !rep.Aborted {
		t.Fatal("expected abort")
	}
	if attempts != 3 {
		t.Errorf("attempts = %d, want 3 (abort at MaxLockouts)", attempts)
	}
	if rep.Lockouts != 3 {
		t.Errorf("lockouts = %d, want 3", rep.Lockouts)
	}
}

// TestSpray_DefaultLockoutBudget: without LockoutSafe the default budget is 2.
func TestSpray_DefaultLockoutBudget(t *testing.T) {
	cfg := baseConfig()
	var attempts int
	auth := func(_ context.Context, _, _, _ string) (Outcome, error) {
		attempts++
		return OutcomeLocked, nil
	}
	rep, _ := Spray(context.Background(), cfg, auth)
	if !rep.Aborted || attempts != 2 {
		t.Errorf("attempts = %d aborted=%v, want 2 attempts + abort", attempts, rep.Aborted)
	}
}

func TestSpray_CollectsValidHits(t *testing.T) {
	cfg := baseConfig()
	auth := func(_ context.Context, _, user, _ string) (Outcome, error) {
		if user == "carol" {
			return OutcomeValid, nil
		}
		return OutcomeInvalid, nil
	}
	rep, err := Spray(context.Background(), cfg, auth)
	if err != nil {
		t.Fatalf("Spray: %v", err)
	}
	if rep.Aborted {
		t.Error("should not abort with no lockouts")
	}
	if len(rep.Valid) != 1 || rep.Valid[0].User != "carol" {
		t.Errorf("valid hits = %+v, want single carol", rep.Valid)
	}
	if !rep.Valid[0].Success {
		t.Error("valid hit should have Success=true")
	}
}

// TestSpray_DryRunNoAuth: dry-run must plan every attempt without calling auth.
func TestSpray_DryRunNoAuth(t *testing.T) {
	cfg := baseConfig()
	cfg.DryRun = true
	rep, err := Spray(context.Background(), cfg, nil) // nil auth must be tolerated
	if err != nil {
		t.Fatalf("Spray dry-run: %v", err)
	}
	if rep.Attempts != 0 {
		t.Errorf("dry-run attempts = %d, want 0", rep.Attempts)
	}
	if len(rep.Results) != len(cfg.Users) {
		t.Errorf("dry-run planned %d, want %d", len(rep.Results), len(cfg.Users))
	}
	for _, r := range rep.Results {
		if r.Attempted {
			t.Errorf("dry-run result %+v marked Attempted", r)
		}
		if r.Outcome != "planned" {
			t.Errorf("dry-run outcome = %q, want planned", r.Outcome)
		}
	}
}

func TestSpray_ContextCancel(t *testing.T) {
	cfg := baseConfig()
	ctx, cancel := context.WithCancel(context.Background())
	var attempts int
	auth := func(_ context.Context, _, _, _ string) (Outcome, error) {
		attempts++
		cancel() // cancel after the first attempt
		return OutcomeInvalid, nil
	}
	rep, _ := Spray(ctx, cfg, auth)
	if !rep.Aborted {
		t.Error("expected abort on context cancel")
	}
	if attempts != 1 {
		t.Errorf("attempts = %d, want 1 before cancel took effect", attempts)
	}
}

func TestSpray_RequiresTargetsAndUsers(t *testing.T) {
	if _, err := Spray(context.Background(), SprayConfig{Users: []string{"a"}}, nil); err == nil {
		t.Error("expected error with no targets")
	}
	if _, err := Spray(context.Background(), SprayConfig{Targets: []string{"h"}}, nil); err == nil {
		t.Error("expected error with no users")
	}
}

func TestSpray_RequiresAuthWhenLive(t *testing.T) {
	cfg := baseConfig()
	if _, err := Spray(context.Background(), cfg, nil); err == nil {
		t.Error("expected error: live spray with nil auth")
	}
}

// TestSprayNote_AdvisoryPolicy: a supplied SAMR-derived policy must surface the
// (unverified) lockout threshold, and threshold==1 must be flagged as extreme
// risk. Without a policy the note must say the threshold was not pre-read.
func TestSprayNote_AdvisoryPolicy(t *testing.T) {
	if note := sprayNote(nil); !strings.Contains(note, "not pre-read") {
		t.Errorf("nil policy note should say not pre-read: %q", note)
	}
	note := sprayNote(&PasswordPolicy{LockoutThresh: 5})
	if !strings.Contains(note, "UNVERIFIED") || !strings.Contains(note, "= 5") {
		t.Errorf("policy note must surface the unverified threshold: %q", note)
	}
	if strings.Contains(note, "EXTREME RISK") {
		t.Errorf("threshold 5 must not be flagged extreme: %q", note)
	}
	if extreme := sprayNote(&PasswordPolicy{LockoutThresh: 1}); !strings.Contains(extreme, "EXTREME RISK") {
		t.Errorf("threshold 1 must be flagged extreme: %q", extreme)
	}
	if none := sprayNote(&PasswordPolicy{LockoutThresh: 0}); !strings.Contains(none, "NO lockout threshold") {
		t.Errorf("threshold 0 must note accounts do not lock: %q", none)
	}
}

// TestSecureShuffle_Permutation: the shuffle must preserve the multiset and not
// mutate the input.
func TestSecureShuffle_Permutation(t *testing.T) {
	in := []string{"a", "b", "c", "d", "e", "f", "g", "h"}
	orig := append([]string(nil), in...)
	got := secureShuffle(in)

	if len(got) != len(in) {
		t.Fatalf("shuffled len = %d, want %d", len(got), len(in))
	}
	// Input untouched.
	for i := range in {
		if in[i] != orig[i] {
			t.Fatalf("secureShuffle mutated its input at %d", i)
		}
	}
	// Same multiset.
	a := append([]string(nil), got...)
	b := append([]string(nil), in...)
	sort.Strings(a)
	sort.Strings(b)
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("shuffle changed the multiset: %v vs %v", a, b)
		}
	}
}

func TestSplitList(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"a,b,c", []string{"a", "b", "c"}},
		{"a, b ,c", []string{"a", "b", "c"}},
		{"a b c", []string{"a", "b", "c"}},
		{"a,a,b", []string{"a", "b"}}, // dedup
		{" , ,", nil},
		{"", nil},
	}
	for _, c := range cases {
		got := SplitList(c.in)
		if len(got) != len(c.want) {
			t.Errorf("SplitList(%q) = %v, want %v", c.in, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("SplitList(%q) = %v, want %v", c.in, got, c.want)
				break
			}
		}
	}
}

// TestSleepJitter_Cancellable: a cancelled context returns promptly.
func TestSleepJitter_Cancellable(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if err := sleepJitter(ctx, Jitter{Min: time.Second, Max: 2 * time.Second}); err == nil {
		t.Error("expected context error")
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Errorf("sleepJitter did not honor cancellation promptly: %v", elapsed)
	}
}
