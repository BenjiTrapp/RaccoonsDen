package main

// Tests for the operator-facing report strings and the small configuration
// helpers. The theme is the one this tree keeps returning to: a report that
// quietly misdescribes what happened is worse than no report, and a helper that
// silently substitutes a value for the one you asked for is the same fault in a
// different place.

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/polling"
	"internal/sync-mesh/pkg/signing"
)

func sampleTiming() polling.TimingConfig {
	return polling.TimingConfig{
		MinInterval:  15 * time.Second,
		MaxInterval:  90 * time.Second,
		JitterPct:    20,
		JitterSigma:  0.4,
		JitterMaxMul: 3,
		Burst:        true,
		Schedule: polling.HumanSchedule{
			WorkStart: 9, WorkEnd: 17,
			SleepStart: 0, SleepEnd: 0,
		},
	}
}

// `retime` with no arguments is a READ-OUT; `retime <args>` CONFIRMS a change.
// If both rendered the same, an operator reading scrollback could not tell
// whether the cadence they are looking at was just applied or merely reported —
// and would have no reason to re-issue a command that silently did nothing.
func TestBeaconTimingSaysWhetherAnythingChanged(t *testing.T) {
	changed := formatBeaconTiming(sampleTiming(), false)
	readout := formatBeaconTiming(sampleTiming(), true)

	if changed == readout {
		t.Fatal("a read-out and a confirmation render identically; the reply then claims " +
			"a change that may never have happened")
	}
	if !strings.Contains(readout, "unchanged") {
		t.Errorf("read-out %q does not say it is unchanged", readout)
	}
	if strings.Contains(changed, "unchanged") {
		t.Errorf("confirmation %q claims to be unchanged", changed)
	}
	// The numbers themselves must survive into both forms.
	for _, want := range []string{"15s", "1m30s", "20%", "0.4", "burst=on"} {
		for _, s := range []string{changed, readout} {
			if !strings.Contains(s, want) {
				t.Errorf("%q omits %q — the point of the reply is the actual cadence", s, want)
			}
		}
	}
}

// A zero-width window means "disabled", and the reply has to render it as such.
// Printing "0-0" would read as a configured midnight window, which is the kind
// of ambiguity that gets a schedule misread.
func TestBeaconTimingRendersADisabledWindowAsOff(t *testing.T) {
	cfg := sampleTiming()
	got := formatBeaconTiming(cfg, false)
	if !strings.Contains(got, "sleep off") {
		t.Errorf("%q does not render the zero-width sleep window as off", got)
	}
	if !strings.Contains(got, "work 9-17") {
		t.Errorf("%q does not render the configured work window", got)
	}
	if strings.Contains(got, "0-0") {
		t.Errorf("%q prints 0-0, which reads as a configured midnight window", got)
	}

	cfg.Schedule.WorkStart, cfg.Schedule.WorkEnd = 0, 0
	if both := formatBeaconTiming(cfg, false); !strings.Contains(both, "work off") {
		t.Errorf("%q does not render both windows as off", both)
	}
}

// THE SECURITY PROPERTY. Custom beacon headers can carry authorisation material;
// the reply lists their NAMES and must never echo a value. This is asserted
// rather than assumed because the reply travels back to the operator over the
// mesh and lands in scrollback and logs.
func TestBeaconIdentityNeverEchoesHeaderValues(t *testing.T) {
	secret := "Bearer eyJhbGciOiJIUzI1NiJ9.super-secret-token"
	headers := map[string]string{
		"X-Request-Id":  "abc-123",
		"Authorization": secret,
		"Cookie":        "session=deadbeefcafe",
	}
	got := formatBeaconIdentity("Mozilla/5.0 (Windows NT 10.0)", "chrome", headers, false)

	for _, leak := range []string{secret, "super-secret-token", "deadbeefcafe", "abc-123"} {
		if strings.Contains(got, leak) {
			t.Errorf("header VALUE leaked into the reply: %q contains %q", got, leak)
		}
	}
	// The names are the useful part and must be there, sorted so two identical
	// configurations do not produce two different-looking replies.
	if !strings.Contains(got, "3 [Authorization, Cookie, X-Request-Id]") {
		t.Errorf("%q does not list the header names in sorted order", got)
	}
}

func TestBeaconIdentityNamesItsDefaults(t *testing.T) {
	got := formatBeaconIdentity("", "", nil, false)
	// An empty value must read as a default rather than as an empty setting:
	// `UA=""` would look like a deliberately blank user agent.
	for _, want := range []string{"transport default", "chrome (default)", "headers=none"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q omits %q, so an unset field reads as a configured empty one", got, want)
		}
	}
	if strings.Contains(formatBeaconIdentity("", "", nil, true), "identity set") {
		t.Error("a read-out claims the identity was set")
	}
}

// forceRelayStatics exists so --force-relay can pin the bootstrap peers instead
// of waiting for AutoNAT. The case worth pinning is the quiet one: forcing a
// relay with no bootstrap list yields nothing to pin, which is a no-op the
// caller should not mistake for a configured relay.
func TestForceRelayStaticsOnlyActsWhenForcedAndGivenPeers(t *testing.T) {
	if got := forceRelayStatics(false, "/ip4/10.0.0.1/tcp/4001/p2p/Qm"); got != nil {
		t.Errorf("not forced but returned %v; the flag is what enables this", got)
	}
	if got := forceRelayStatics(true, ""); len(got) != 0 {
		t.Errorf("forced with no bootstrap returned %v, want empty — there is nothing to pin", got)
	}
	got := forceRelayStatics(true, "/ip4/10.0.0.1/tcp/4001/p2p/QmA, /ip4/10.0.0.2/tcp/4001/p2p/QmB")
	if len(got) != 2 {
		t.Fatalf("got %d statics %v, want 2", len(got), got)
	}
	if strings.HasPrefix(got[1], " ") {
		t.Errorf("static %q keeps the operator's separator whitespace", got[1])
	}
}

// parseDurOr substitutes a default for anything it cannot parse. That is only
// acceptable because the sole caller's input is BAKED BY kitgen, which validates
// it at build time (kitgen/main.go) — so a typo is refused where somebody is
// watching. This test pins both halves of that arrangement, so a future caller
// that passes operator input straight in has to confront it.
func TestParseDurOrFallsBackSilentlyAndOnlyBakedInputReachesIt(t *testing.T) {
	const def = 7 * time.Second
	if got := parseDurOr("2s", def); got != 2*time.Second {
		t.Errorf("parseDurOr(\"2s\") = %v, want 2s", got)
	}
	if got := parseDurOr("", def); got != def {
		t.Errorf("empty = %v, want the default %v", got, def)
	}
	// The silent part, documented rather than celebrated: "30" has no unit, so
	// time.ParseDuration refuses it and the default wins with nothing said.
	if got := parseDurOr("30", def); got != def {
		t.Errorf("unitless \"30\" = %v, want the default %v", got, def)
	}
	if got := parseDurOr("not-a-duration", def); got != def {
		t.Errorf("garbage = %v, want the default %v", got, def)
	}
}

// The match path of validateOperatorKey, which the keyless test in
// helpers_test.go explicitly leaves open ("the match path needs a baked key").
//
// NOTE: AddOperatorKey mutates PROCESS-GLOBAL trust state and cannot be undone,
// so this test permanently makes signing.Configured() true for whatever runs
// after it in this binary. That is safe only because the keyless test guards its
// own precondition with t.Skip — if a future test asserts the keyless branch
// without that guard, it will fail depending on file order, and this comment is
// where to look.
func TestValidateOperatorKeyMatchAndMismatch(t *testing.T) {
	mine, minePub := newOperatorKeypair(t)
	theirs, _ := newOperatorKeypair(t)

	if err := signing.AddOperatorKey(minePub); err != nil {
		t.Fatalf("AddOperatorKey: %v", err)
	}
	if !signing.Configured() {
		t.Fatal("AddOperatorKey did not configure a trust anchor")
	}

	if msg := validateOperatorKey(mine); msg != "" {
		t.Errorf("the baked key was rejected: %q", msg)
	}

	msg := validateOperatorKey(theirs)
	if msg == "" {
		t.Fatal("a foreign private key was accepted; commands signed with it would be " +
			"rejected by every peer and the operator would not know why")
	}
	// The message has to explain the consequence, not just say "no".
	for _, want := range []string{"does not match", "rejected by every peer"} {
		if !strings.Contains(msg, want) {
			t.Errorf("rejection %q omits %q", msg, want)
		}
	}

	if msg := validateOperatorKey("not-base64!!"); !strings.HasPrefix(msg, "error:") {
		t.Errorf("malformed key input returned %q, want an error", msg)
	}
}

// newOperatorKeypair returns a base64 Ed25519 private key and its public half,
// in the encoding signing uses.
func newOperatorKeypair(t *testing.T) (privB64, pubB64 string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(priv), base64.StdEncoding.EncodeToString(pub)
}
