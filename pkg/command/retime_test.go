package command

import (
	"context"
	"strings"
	"testing"
	"time"
)

// withRetimeHook installs a capturing hook for the duration of a test and
// restores the previous one afterwards (the hook is package-global).
func withRetimeHook(t *testing.T, fn func(TimingUpdate) (string, error)) {
	t.Helper()
	retimeMu.Lock()
	prev := retimeHook
	retimeHook = fn
	retimeMu.Unlock()
	t.Cleanup(func() {
		retimeMu.Lock()
		retimeHook = prev
		retimeMu.Unlock()
	})
}

func TestRetime_ParsesOnlySetFlags(t *testing.T) {
	var got TimingUpdate
	withRetimeHook(t, func(u TimingUpdate) (string, error) { got = u; return "ok", nil })

	out, err := (&RetimeCommand{}).Execute(context.Background(),
		"--poll-min 30s --jitter-sigma 0.9 --jitter-burst on --work-hours 9-17")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out != "ok" {
		t.Fatalf("got %q, want the hook's return", out)
	}
	if got.MinInterval == nil || *got.MinInterval != 30*time.Second {
		t.Errorf("MinInterval = %v, want 30s", got.MinInterval)
	}
	if got.JitterSigma == nil || *got.JitterSigma != 0.9 {
		t.Errorf("JitterSigma = %v, want 0.9", got.JitterSigma)
	}
	if got.Burst == nil || *got.Burst != true {
		t.Errorf("Burst = %v, want true", got.Burst)
	}
	if got.WorkStart == nil || *got.WorkStart != 9 || got.WorkEnd == nil || *got.WorkEnd != 17 {
		t.Errorf("work window = %v-%v, want 9-17", got.WorkStart, got.WorkEnd)
	}
	// Untouched knobs stay nil — the partial-update contract.
	if got.MaxInterval != nil || got.JitterPct != nil || got.JitterMaxMul != nil ||
		got.SleepStart != nil || got.SleepEnd != nil {
		t.Errorf("unset flags leaked into the update: %+v", got)
	}
	if got.Empty() {
		t.Error("Empty() should be false when flags were set")
	}
}

func TestRetime_BareReportsCurrent(t *testing.T) {
	var got TimingUpdate
	called := false
	withRetimeHook(t, func(u TimingUpdate) (string, error) { got = u; called = true; return "current", nil })

	out, err := (&RetimeCommand{}).Execute(context.Background(), "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !called || out != "current" {
		t.Fatalf("hook not invoked for bare retime (out=%q)", out)
	}
	if !got.Empty() {
		t.Errorf("bare retime should yield an empty update, got %+v", got)
	}
}

func TestRetime_NoHookIsHonest(t *testing.T) {
	withRetimeHook(t, nil) // simulate a rascal launched without a polling beacon
	_, err := (&RetimeCommand{}).Execute(context.Background(), "--poll-min 30s")
	if err == nil || !strings.Contains(err.Error(), "no HTTPS-polling beacon") {
		t.Fatalf("want an unavailable-beacon error, got %v", err)
	}
}

func TestRetime_RejectsBadValues(t *testing.T) {
	withRetimeHook(t, func(u TimingUpdate) (string, error) { return "ok", nil })
	cases := []string{
		"--jitter-burst maybe", // not on/off
		"--work-hours 9",       // missing END
		"--work-hours 9-99",    // out of range
		"--poll-min notaduration",
	}
	for _, args := range cases {
		if _, err := (&RetimeCommand{}).Execute(context.Background(), args); err == nil {
			t.Errorf("retime %q: expected an error, got nil", args)
		}
	}
}

func TestParseOnOff(t *testing.T) {
	for _, s := range []string{"on", "ON", "true", "1", "yes"} {
		if b, err := parseOnOff(s); err != nil || !b {
			t.Errorf("parseOnOff(%q) = %v,%v want true,nil", s, b, err)
		}
	}
	for _, s := range []string{"off", "false", "0", "no"} {
		if b, err := parseOnOff(s); err != nil || b {
			t.Errorf("parseOnOff(%q) = %v,%v want false,nil", s, b, err)
		}
	}
	if _, err := parseOnOff("bogus"); err == nil {
		t.Error("parseOnOff(bogus) should error")
	}
}
