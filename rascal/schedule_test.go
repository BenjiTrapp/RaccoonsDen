package main

// Tests for the activity-schedule parsing, written because the original was
// wrong in BOTH directions and the failure was invisible:
//
//	"9:00-17:00"  rejected silently  → the window got disabled
//	"9 - 17"      rejected silently  → the window got disabled
//	"9—17"        rejected silently  → the window got disabled (em-dash)
//	"9-17x"       ACCEPTED           → trailing garbage ignored
//	"9-17-20"     ACCEPTED           → trailing garbage ignored
//
// Since main() disabled any window it could not parse, a plausible typo meant
// the rascal beaconed around the clock while the operator believed it was
// confined to working hours. The point of these tests is not coverage; it is
// that this particular silence cannot come back.

import (
	"errors"
	"strings"
	"testing"
)

func TestParseHourWindowAcceptsOnlyWhatItDocuments(t *testing.T) {
	ok := []struct {
		in         string
		start, end int
	}{
		{"9-17", 9, 17},
		{"09-17", 9, 17},  // leading zero
		{"22-6", 22, 6},   // wraps midnight, which is legitimate
		{"0-23", 0, 23},   // the widest real window
		{" 9-17 ", 9, 17}, // outer spaces are the operator's shell, not a typo
		{"9 - 17", 9, 17}, // inner spaces around the dash: now accepted
	}
	for _, c := range ok {
		s, e, err := parseHourWindow(c.in)
		if err != nil {
			t.Errorf("parseHourWindow(%q) = error %v, want %d-%d", c.in, err, c.start, c.end)
			continue
		}
		if s != c.start || e != c.end {
			t.Errorf("parseHourWindow(%q) = %d-%d, want %d-%d", c.in, s, e, c.start, c.end)
		}
	}

	// Each rejection must come with a REASON, because the reason is what the
	// operator sees. A bare false is what hid the bug.
	bad := []struct {
		in, why string
	}{
		{"9:00-17:00", "a plain hour"}, // the single most likely typo
		{"9—17", "want START-END"},     // em-dash from a copy-paste
		{"9to17", "want START-END"},
		{"24-6", "out of range"},
		// Cut at the FIRST dash, so this reads as an empty start rather than a
		// negative hour — accurate, since hours are never negative.
		{"-1-10", "not a plain hour"},
		{"9-24", "out of range"},
		{"9-9", "zero-width"},
		{"abc", "want START-END"},
		{"9-", "not a plain hour"},
		{"-17", "not a plain hour"},
		// THE LENIENCY THAT USED TO PASS. Trailing garbage must now be refused:
		// accepting "9-17x" means accepting that somebody's intent was mangled.
		{"9-17x", "not a plain hour"},
		{"9-17-20", "not a plain hour"},
		{"9x-17", "not a plain hour"},
	}
	for _, c := range bad {
		_, _, err := parseHourWindow(c.in)
		if err == nil {
			t.Errorf("parseHourWindow(%q) was accepted; it must be refused, because a "+
				"window the operator cannot see is wrong is worse than one that errors", c.in)
			continue
		}
		if errors.Is(err, errHourWindowUnset) {
			t.Errorf("parseHourWindow(%q) reported %q — a malformed value must not be "+
				"reported as 'not set', or the caller stays quiet about it", c.in, err)
		}
		if !strings.Contains(err.Error(), c.why) {
			t.Errorf("parseHourWindow(%q) says %q, want it to mention %q so the operator "+
				"learns what shape was expected", c.in, err, c.why)
		}
	}
}

// An empty value is NOT an error: nothing was asked for, so nothing is wrong
// and the caller must not warn. Distinguishing the two is the whole fix.
func TestUnsetWindowIsNotAnError(t *testing.T) {
	for _, in := range []string{"", "   "} {
		_, _, err := parseHourWindow(in)
		if !errors.Is(err, errHourWindowUnset) {
			t.Errorf("parseHourWindow(%q) = %v, want errHourWindowUnset so an unconfigured "+
				"flag produces no warning", in, err)
		}
	}
}

// THE CENTRAL ASSERTION. A malformed window must disable that window AND say so.
// This is the branch main() used to hide: it was an inline `else` that no test
// could reach, which is why the fault survived.
func TestAMalformedWindowIsDisabledAndReported(t *testing.T) {
	sched, warns := applyHourWindows("9-17", "22:00-6:00")

	if sched.WorkStart != 9 || sched.WorkEnd != 17 {
		t.Errorf("work window = %d-%d, want 9-17: a bad SLEEP value must not cost the "+
			"good WORK value", sched.WorkStart, sched.WorkEnd)
	}
	if sched.SleepStart != 0 || sched.SleepEnd != 0 {
		t.Errorf("sleep window = %d-%d, want 0-0 (disabled)", sched.SleepStart, sched.SleepEnd)
	}
	if len(warns) != 1 {
		t.Fatalf("got %d warnings %v, want exactly 1 — the half-configured schedule is "+
			"precisely the state nobody was told about", len(warns), warns)
	}
	for _, want := range []string{"-sleep-hours", "22:00-6:00", "DISABLED", "NOT confined"} {
		if !strings.Contains(warns[0], want) {
			t.Errorf("warning %q omits %q; it has to name the flag, the value it rejected, "+
				"and what the rascal will actually do instead", warns[0], want)
		}
	}
}

// Both good: no warnings, both windows applied.
func TestTwoGoodWindowsWarnAboutNothing(t *testing.T) {
	sched, warns := applyHourWindows("8-18", "23-5")
	if len(warns) != 0 {
		t.Errorf("warnings %v for two valid windows", warns)
	}
	if sched.WorkStart != 8 || sched.WorkEnd != 18 || sched.SleepStart != 23 || sched.SleepEnd != 5 {
		t.Errorf("schedule = work %d-%d sleep %d-%d, want 8-18 / 23-5",
			sched.WorkStart, sched.WorkEnd, sched.SleepStart, sched.SleepEnd)
	}
}

// Nothing configured: the zero windows are intentional and silent. The comment
// in main() notes that polling.NewClient then falls back to its own default
// overnight slowdown, so this path must not be confused with a failure.
func TestNothingConfiguredIsSilent(t *testing.T) {
	sched, warns := applyHourWindows("", "")
	if len(warns) != 0 {
		t.Errorf("warnings %v when no window was requested — an unset flag is not a mistake", warns)
	}
	if sched.WorkStart|sched.WorkEnd|sched.SleepStart|sched.SleepEnd != 0 {
		t.Errorf("expected all windows zeroed, got work %d-%d sleep %d-%d",
			sched.WorkStart, sched.WorkEnd, sched.SleepStart, sched.SleepEnd)
	}
}

// Both malformed must produce TWO warnings, not one. A loop that reported only
// the first would leave the second typo invisible, which is the original bug
// with a smaller blast radius.
func TestBothMalformedAreBothReported(t *testing.T) {
	_, warns := applyHourWindows("9:00-17:00", "nonsense")
	if len(warns) != 2 {
		t.Fatalf("got %d warnings %v, want 2", len(warns), warns)
	}
	var sawWork, sawSleep bool
	for _, w := range warns {
		if strings.Contains(w, "-work-hours") {
			sawWork = true
		}
		if strings.Contains(w, "-sleep-hours") {
			sawSleep = true
		}
	}
	if !sawWork || !sawSleep {
		t.Errorf("warnings %v do not name both flags", warns)
	}
}
