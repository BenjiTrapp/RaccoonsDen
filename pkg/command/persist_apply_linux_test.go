//go:build linux

package command

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"internal/sync-mesh/pkg/persistwire"
)

// TestSystemdApplyReportsAFailedActivationHonestly hides systemctl from PATH
// and checks apply refuses to claim success. This is the half of task 7 the
// darwin/arm64 development session could not execute (see the task report);
// it runs here, in a Linux build, where systemctl's absence can actually be
// simulated.
//
// R28: the unit file on disk is orphaned state with nothing pointing at it
// unless the returned artefact names it too. A non-nil error with a nil or
// empty descriptor is exactly the defect this pins — the ledger's only
// handle on a partially-installed artefact is what apply hands back
// alongside the error, so the descriptor must agree with what the error
// text says was written.
func TestSystemdApplyReportsAFailedActivationHonestly(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir) // no systemctl anywhere on PATH
	home := t.TempDir()
	t.Setenv("HOME", home)

	fam := systemdUnitFamily{}
	arts, err := fam.apply(map[string]string{"payload": "/opt/implant/run", "name": "probe-test"})
	if err == nil {
		t.Fatal("apply reported success with systemctl unavailable")
	}
	if !strings.Contains(err.Error(), "systemctl") {
		t.Errorf("error %q does not name systemctl as the cause", err)
	}
	// apply writes the unit file before trying to activate it; that part
	// succeeded and must stay honestly visible even though the overall call
	// failed — the file is real, orphaned state on the host, not nothing.
	unitPath := filepath.Join(home, ".config", "systemd", "user", "probe-test.service")
	if _, statErr := os.Stat(unitPath); statErr != nil {
		t.Errorf("expected the unit at %s regardless of activation failure: %v", unitPath, statErr)
	}

	if len(arts) == 0 {
		t.Fatal("apply wrote a unit file but returned no artefact for it — " +
			"the ledger's only handle on what is on disk would be empty")
	}
	if _, derr := persistwire.DecodeArtefacts(arts.Encode()); derr != nil {
		t.Errorf("the artefact returned alongside the error does not decode: %v", derr)
	}
	if arts[0].Kind != persistwire.KindDiscrete || arts[0].Locator != unitPath {
		t.Errorf("artefact = %+v, want a discrete artefact naming %s — the file apply actually wrote", arts[0], unitPath)
	}

	// Link 3 (B5): the family's own declaration (FamilyArtefactKind) must
	// agree with what its REAL apply just wrote above, not merely with
	// whatever this family's own artefactKind() happens to return — the
	// assertion above already pins arts[0].Kind to the literal apply
	// writes, so this is the one place that ties FamilyArtefactKind to a
	// REAL install's output rather than to a second copy of the same
	// constant.
	if got, ok := FamilyArtefactKind("systemd-unit"); !ok || got != arts[0].Kind {
		t.Errorf("FamilyArtefactKind(%q) = %q, %v, want %q, true — must agree with what apply actually wrote",
			"systemd-unit", got, ok, arts[0].Kind)
	}
}

// fakeFailingSystemctl writes an executable named "systemctl" into dir that
// always exits non-zero, and puts dir first on PATH. apply's daemon-reload
// and enable --now both shell out to "systemctl" by bare name (exec.Command),
// so this is what stands in for a real systemd rejecting the unit — a unit
// systemd parses but refuses to enable, not merely a missing binary.
func fakeFailingSystemctl(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	script := filepath.Join(dir, "systemctl")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho fake systemctl rejected the unit >&2\nexit 1\n"), 0755); err != nil {
		t.Fatalf("writing fake systemctl: %v", err)
	}
	t.Setenv("PATH", dir)
}

// TestSystemdApplyReportsAFailedEnableHonestly is
// TestSystemdApplyReportsAFailedActivationHonestly's sibling for the OTHER
// post-write failure branch: systemctl is present but rejects the unit (the
// "daemon-reload failed" / "enable --now failed" returns), not merely
// absent. The same R28 rule applies regardless of which systemctl call
// fails: the file apply actually wrote must still be nameable from the
// returned artefact.
func TestSystemdApplyReportsAFailedEnableHonestly(t *testing.T) {
	fakeFailingSystemctl(t)
	home := t.TempDir()
	t.Setenv("HOME", home)

	fam := systemdUnitFamily{}
	arts, err := fam.apply(map[string]string{"payload": "/opt/implant/run", "name": "reject-test"})
	if err == nil {
		t.Fatal("apply reported success with systemctl rejecting the unit")
	}
	unitPath := filepath.Join(home, ".config", "systemd", "user", "reject-test.service")
	if _, statErr := os.Stat(unitPath); statErr != nil {
		t.Errorf("expected the unit at %s regardless of the rejection: %v", unitPath, statErr)
	}
	if len(arts) == 0 {
		t.Fatal("apply wrote a unit file but returned no artefact for it on this failure branch either")
	}
	if arts[0].Kind != persistwire.KindDiscrete || arts[0].Locator != unitPath {
		t.Errorf("artefact = %+v, want a discrete artefact naming %s", arts[0], unitPath)
	}
}

// TestSystemdRevertNeverRemovesAForgedLocator is the CRITICAL-fix test at
// the revert() level (scopeAndNameFromUnitPath is covered directly, and
// cross-platform, in persist_apply_test.go). It plants a real file OUTSIDE
// both directories systemdUnitPath can produce, hands revert an artefact
// pointing at it, and checks the file is still there afterward — the
// concrete consequence a forged/malformed locator must never have.
func TestSystemdRevertNeverRemovesAForgedLocator(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	outside := filepath.Join(t.TempDir(), "evil.service")
	if err := os.WriteFile(outside, []byte("not ours"), 0644); err != nil {
		t.Fatalf("planting the victim file: %v", err)
	}

	fam := systemdUnitFamily{}
	err := fam.revert(persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: outside}})
	if err == nil {
		t.Fatal("revert accepted a locator outside its known directories")
	}
	if _, statErr := os.Stat(outside); statErr != nil {
		t.Fatalf("revert deleted a file it did not create: %v", statErr)
	}
}

// TestSystemdApplyRefusesAPayloadThatWouldInjectAUnitDirective is the
// IMPORTANT-fix test at the apply() level (refuseUnitFieldInjection itself
// is covered directly, and cross-platform, in persist_apply_test.go). A
// payload carrying an embedded newline must be refused before anything is
// written — not rendered into a unit that silently gained a second
// directive.
func TestSystemdApplyRefusesAPayloadThatWouldInjectAUnitDirective(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	fam := systemdUnitFamily{}
	_, err := fam.apply(map[string]string{
		"payload": "/bin/true\nExecStartPre=/bin/evil",
		"name":    "inject-test",
	})
	if err == nil {
		t.Fatal("apply accepted a payload that would inject a second unit directive")
	}
	unitPath := filepath.Join(home, ".config", "systemd", "user", "inject-test.service")
	if _, statErr := os.Stat(unitPath); statErr == nil {
		t.Errorf("apply wrote %s despite refusing the payload — validation must happen before any write", unitPath)
	}
}

// TestSystemdLocateNamesTheCollidingLocatorWhenOccupied is the controller
// adapters task's contract 2: ProbeVerdict carries no separate locator
// field (executor.go's own doc says so, by design), so when Occupied is
// true, Reason is the ONLY place that can say what the prospective install
// actually collided with. Before this fix, locate()'s Reason only ever
// described feasibility ("systemd-unit location creatable"/"not writable"),
// never naming the colliding unit even when Occupied was true.
//
// systemctl is scripted (rather than left to the ambient binary, as this
// test did before R71) because R71 made the EXACT TEXT of a failed
// `systemctl cat` significant: this test's own candidate path collision is
// supposed to be found through the stat FALLBACK, which only runs when
// systemctl's own answer is the genuine "no such unit" sentence. Leaving
// the ambient systemctl in charge would make that assertion depend on
// whether the test host happens to have a reachable --user bus, which is
// exactly the distinction this fix exists to stop being silently folded
// together.
func TestSystemdLocateNamesTheCollidingLocatorWhenOccupied(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	// R79: $3 (not $@) because the real sentence names ONLY the unit this
	// call asked about — "--user cat taken.service" is argv, and $3 is
	// the "taken.service" component systemd actually echoes back; the
	// anchored check this test exercises now depends on that being right.
	fakeScriptedSystemctl(t, `echo "No files found for $3." >&2
exit 1
`)
	unitDir := filepath.Join(home, ".config", "systemd", "user")
	if err := os.MkdirAll(unitDir, 0755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	unitPath := filepath.Join(unitDir, "taken.service")
	if err := os.WriteFile(unitPath, []byte("not ours"), 0644); err != nil {
		t.Fatalf("planting the colliding unit: %v", err)
	}

	fam := systemdUnitFamily{}
	res, err := fam.locate(map[string]string{"name": "taken", "scope": "user"})
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if !res.Occupied {
		t.Fatalf("locate did not report the planted unit at %s as occupied", unitPath)
	}
	if !strings.Contains(res.Reason, unitPath) {
		t.Errorf("Reason %q does not name the colliding locator %s", res.Reason, unitPath)
	}
}

// TestSystemdLocateReasonDoesNotNameALocatorWhenNotOccupied is the above
// test's counterpart: an unoccupied locate must not claim a collision that
// did not happen. Scripted for the same reason as its sibling above: this
// must exercise the genuine "no such unit" answer deterministically, not
// whatever the ambient host's systemctl happens to say about a --user bus
// it may or may not have.
func TestSystemdLocateReasonDoesNotNameALocatorWhenNotOccupied(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	fakeScriptedSystemctl(t, `echo "No files found for $3." >&2
exit 1
`)

	fam := systemdUnitFamily{}
	res, err := fam.locate(map[string]string{"name": "free", "scope": "user"})
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if res.Occupied {
		t.Fatalf("locate reported a name nothing was planted at as occupied: %q", res.Reason)
	}
	unitPath := filepath.Join(home, ".config", "systemd", "user", "free.service")
	if strings.Contains(res.Reason, unitPath) {
		t.Errorf("Reason %q names a locator although nothing is occupying it", res.Reason)
	}
}

// fakeScriptedSystemctl writes an executable "systemctl" into a fresh dir
// first on PATH, with body as its shell script content — the same shape
// fakeFailingSystemctl takes, but with a caller-supplied body so a test can
// script systemctl's reply to a SPECIFIC subcommand (here, `cat`) rather
// than always failing.
func fakeScriptedSystemctl(t *testing.T, body string) {
	t.Helper()
	dir := t.TempDir()
	script := filepath.Join(dir, "systemctl")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"+body), 0755); err != nil {
		t.Fatalf("writing fake systemctl: %v", err)
	}
	t.Setenv("PATH", dir)
}

// TestSystemdLocateReportsAVendorUnitElsewhereInTheSearchPathAsOccupied is
// I1: systemd's unit search path is NOT the one directory this family
// itself writes to — it also includes /usr/lib/systemd/<scope>,
// /lib/systemd/<scope> and /run/systemd/<scope>, where essentially every
// legitimate unit lives. Before this fix, locate() stat-ed only its own
// candidate path, so a name that collides with a VENDOR unit (living
// somewhere else on the search path) reported Occupied=false — "writing
// over cron.service and deleting it on remove is the worst outcome this
// tool can have" (Review Focus 1) is exactly the install that would then
// proceed. This fakes `systemctl cat` to answer the way a real systemd
// would for a name that resolves to a vendor unit, without needing root or
// a real /usr/lib/systemd/system on the test host.
func TestSystemdLocateReportsAVendorUnitElsewhereInTheSearchPathAsOccupied(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	const vendorPath = "/usr/lib/systemd/system/cron.service"
	fakeScriptedSystemctl(t, `case "$*" in
  *"cat cron.service"*)
    echo "# `+vendorPath+`"
    echo "[Unit]"
    exit 0
    ;;
  *)
    echo "No files found for $3." >&2
    exit 1
    ;;
esac
`)

	fam := systemdUnitFamily{}
	res, err := fam.locate(map[string]string{"name": "cron", "scope": "system"})
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if !res.Occupied {
		t.Fatal("locate reported a name that resolves to a vendor unit elsewhere on the search path as free")
	}
	if !strings.Contains(res.Reason, vendorPath) {
		t.Errorf("Reason %q does not name the colliding vendor path %s", res.Reason, vendorPath)
	}
	// Our OWN candidate path (/etc/systemd/system/cron.service) was never
	// written to and does not exist — proving the collision was found
	// through systemctl's broader search, not a stat of our own locator.
	ownPath := "/etc/systemd/system/cron.service"
	if _, statErr := os.Stat(ownPath); statErr == nil {
		t.Fatalf("test setup: %s unexpectedly exists on this host", ownPath)
	}
}

// TestSystemdLocateFallsBackToStatWhenSystemctlFindsNothingAnywhere is the
// other side of the same fix: a candidate path left over from a prior,
// dangling install that systemctl itself cannot see (not yet reloaded, or
// `cat`'s own search genuinely found nothing) must still be reported as
// occupied via the narrower stat fallback — the fix must not WEAKEN the
// pre-existing stat-based collision guard, only widen it.
func TestSystemdLocateFallsBackToStatWhenSystemctlFindsNothingAnywhere(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	fakeScriptedSystemctl(t, `echo "No files found for $3." >&2
exit 1
`)
	unitDir := filepath.Join(home, ".config", "systemd", "user")
	if err := os.MkdirAll(unitDir, 0755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	unitPath := filepath.Join(unitDir, "dangling.service")
	if err := os.WriteFile(unitPath, []byte("not ours"), 0644); err != nil {
		t.Fatalf("planting the dangling unit: %v", err)
	}

	fam := systemdUnitFamily{}
	res, err := fam.locate(map[string]string{"name": "dangling", "scope": "user"})
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if !res.Occupied {
		t.Fatal("locate did not fall back to the stat check when systemctl cat found nothing")
	}
	if !strings.Contains(res.Reason, unitPath) {
		t.Errorf("Reason %q does not name the colliding locator %s", res.Reason, unitPath)
	}
}

// TestSystemdLocateNotOccupiedWhenSystemctlAndStatBothAgree is the
// not-occupied counterpart: systemctl cat finds nothing AND no file sits
// at our own candidate path either.
func TestSystemdLocateNotOccupiedWhenSystemctlAndStatBothAgree(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	fakeScriptedSystemctl(t, `echo "No files found for $3." >&2
exit 1
`)

	fam := systemdUnitFamily{}
	res, err := fam.locate(map[string]string{"name": "genuinely-free", "scope": "user"})
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if res.Occupied {
		t.Fatalf("locate reported occupied: %q, want free — nothing exists anywhere systemctl or stat could see", res.Reason)
	}
}

// TestSystemdLocateReportsOccupiedWhenSystemctlCouldNotBeAsked is R71: the
// defect I1's own fix introduced in a narrower window. Before this fix,
// EVERY non-nil `systemctl cat` error — "no such unit", AND "could not even
// ask" (no reachable manager, no --user session bus, an old systemd
// without `cat`) — fell through to the same narrow own-path stat and
// reported Occupied=false with no trace that the broad search never ran.
// This scripts systemctl to fail the way the real binary does on the live
// host measured for this fix when a --user call has no session bus
// (stderr "Failed to connect to bus: ..."), with NOTHING planted at the
// candidate's own path either — the exact combination that silently
// degraded to Occupied=false before this fix.
func TestSystemdLocateReportsOccupiedWhenSystemctlCouldNotBeAsked(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	fakeScriptedSystemctl(t, `echo "Failed to connect to bus: No such file or directory" >&2
exit 1
`)

	fam := systemdUnitFamily{}
	res, err := fam.locate(map[string]string{"name": "cannot-tell", "scope": "user"})
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if !res.Occupied {
		t.Fatal("locate reported free when the broad search could not even run — " +
			"a false free risks overriding and then deleting a real service, which a false occupied does not")
	}
	if !strings.Contains(res.Reason, "could not determine occupancy") {
		t.Errorf("Reason %q does not say occupancy could not be determined", res.Reason)
	}
	unitPath := filepath.Join(home, ".config", "systemd", "user", "cannot-tell.service")
	if strings.Contains(res.Reason, unitPath) {
		t.Errorf("Reason %q names %s as the colliding locator, but nothing was ever found there — "+
			"the search never ran, so Reason must not claim a collision it never observed", res.Reason, unitPath)
	}
}

// TestSystemdLocateDistinguishesNoSuchUnitFromCouldNotAskByStderrText pins
// the exact signal the fix branches on: both failure shapes exit non-zero
// with no distinguishing exit status (measured on the live host — both are
// exit 1), so only the stderr TEXT tells them apart. This plants a file at
// the candidate's own path and varies ONLY the stderr systemctl prints,
// to show the stat fallback fires for "no such unit" but is bypassed
// (occupied is already true, for a different, honestly-stated reason) for
// "could not ask". The "near miss" row (R79) additionally pins that the
// match is ANCHORED to the exact unit this call asked about, not a loose
// substring: a stderr that merely contains the phrase "No files found for"
// while naming a different unit must still be treated as could-not-ask.
func TestSystemdLocateDistinguishesNoSuchUnitFromCouldNotAskByStderrText(t *testing.T) {
	cases := []struct {
		name            string
		stderr          string
		wantCouldNotAsk bool
	}{
		{"genuinely absent", "No files found for absent.service.", false},
		{"bus unreachable", "Failed to connect to bus: No such file or directory", true},
		{"old systemd, no cat subcommand", "Unknown operation 'cat'.", true},
		// R79: this is the row that proves the anchor does something. The
		// unanchored form (a loose Contains on "No files found for")
		// would have accepted this as a genuine miss, because the phrase
		// IS present — just naming a DIFFERENT unit than the one this
		// call actually asked about. The anchored form must reject it,
		// because what systemd actually told us is not an answer about
		// "absent.service" at all.
		{"near miss: phrase present but for a different unit", "No files found for something-else.service.", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			unitDir := filepath.Join(home, ".config", "systemd", "user")
			if err := os.MkdirAll(unitDir, 0755); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			unitPath := filepath.Join(unitDir, "absent.service")
			if err := os.WriteFile(unitPath, []byte("not ours"), 0644); err != nil {
				t.Fatalf("planting the candidate-path file: %v", err)
			}
			fakeScriptedSystemctl(t, "echo \""+c.stderr+"\" >&2\nexit 1\n")

			fam := systemdUnitFamily{}
			res, err := fam.locate(map[string]string{"name": "absent", "scope": "user"})
			if err != nil {
				t.Fatalf("locate: %v", err)
			}
			if !res.Occupied {
				t.Fatalf("locate reported free although a file sits at the candidate path %s", unitPath)
			}
			namesTheStatFallback := strings.Contains(res.Reason, unitPath)
			saysCouldNotAsk := strings.Contains(res.Reason, "could not determine occupancy")
			if c.wantCouldNotAsk {
				if !saysCouldNotAsk {
					t.Errorf("Reason %q does not say occupancy could not be determined for stderr %q", res.Reason, c.stderr)
				}
				if namesTheStatFallback {
					t.Errorf("Reason %q named the stat fallback %s for a could-not-ask stderr %q — "+
						"the stat fallback must only run for the genuine no-such-unit case", res.Reason, unitPath, c.stderr)
				}
			} else {
				if !namesTheStatFallback {
					t.Errorf("Reason %q does not name the stat fallback %s for the genuine no-such-unit stderr %q", res.Reason, unitPath, c.stderr)
				}
				if saysCouldNotAsk {
					t.Errorf("Reason %q claims occupancy could not be determined for the genuine no-such-unit stderr %q", res.Reason, c.stderr)
				}
			}
		})
	}
}

// TestSystemdLocateCollapsesAMultiLineStderrIntoOneLineReason pins the
// embedded-newline fix: the live host measured systemd's own "Failed to
// connect to bus" failure printing TWICE, with a newline between the
// copies (systemd retries once internally), and TrimSpace alone — which
// only trims the ends of a string — lets that interior newline straight
// through into Reason. This scripts systemctl to reproduce exactly that
// two-line stderr shape and checks the resulting Reason carries no
// newline, so a refusal an operator reads does not wrap onto a second
// line for no reason (EncodeLocateReply's own body is single-line; this
// is not a framing break, just avoidable noise).
func TestSystemdLocateCollapsesAMultiLineStderrIntoOneLineReason(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	fakeScriptedSystemctl(t, `echo "Failed to connect to bus: No such file or directory" >&2
echo "Failed to connect to bus: No such file or directory" >&2
exit 1
`)

	fam := systemdUnitFamily{}
	res, err := fam.locate(map[string]string{"name": "multiline", "scope": "user"})
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if strings.Contains(res.Reason, "\n") {
		t.Errorf("Reason %q contains a newline — the two-line stderr systemd actually produces must collapse to one line", res.Reason)
	}
	if !strings.Contains(res.Reason, "could not determine occupancy") {
		t.Errorf("Reason %q does not say occupancy could not be determined", res.Reason)
	}
}

// TestSystemdLocateReportsOccupiedWhenSystemctlBinaryIsMissing is R78: the
// last hole in R71's defect class, in the SAME function, found by the
// review of R71 itself. Before this fix, no systemctl on PATH reported
// Occupied=statExists(unitPath) — so a missing binary, STRICTLY LESS
// information than a reachable-but-failing one, still proceeded and
// reported the locator free, while R71 had just made a reachable-but-
// failing systemctl refuse conservatively. That asymmetry — sound on one
// path, fail-open on the adjacent one, in the same function — is worse
// than either a uniformly weak or uniformly conservative guard, because it
// is invisible: nothing distinguishes "checked and free" from "could not
// check, reported free anyway" to the operator reading the result.
func TestSystemdLocateReportsOccupiedWhenSystemctlBinaryIsMissing(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PATH", t.TempDir()) // no systemctl anywhere on PATH

	fam := systemdUnitFamily{}
	res, err := fam.locate(map[string]string{"name": "no-binary", "scope": "user"})
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if !res.Occupied {
		t.Fatal("locate reported free with systemctl missing entirely — " +
			"a missing binary is less information than a reachable-but-failing one, so it must not be MORE conclusive")
	}
	if !strings.Contains(res.Reason, "could not determine occupancy") {
		t.Errorf("Reason %q does not say occupancy could not be determined", res.Reason)
	}
	unitPath := filepath.Join(home, ".config", "systemd", "user", "no-binary.service")
	if strings.Contains(res.Reason, unitPath) {
		t.Errorf("Reason %q names %s as the colliding locator, but nothing was ever found there — systemctl never ran at all", res.Reason, unitPath)
	}
}

// TestSystemdLocateNamesTheOwnPathCollisionEvenWithoutSystemctl is the
// above test's sibling: when systemctl is missing BUT a real file sits at
// the candidate's own path, that is still a genuine collision the stat
// check alone can see, and R78 must not lose it while fixing the
// could-not-ask default.
func TestSystemdLocateNamesTheOwnPathCollisionEvenWithoutSystemctl(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PATH", t.TempDir())
	unitDir := filepath.Join(home, ".config", "systemd", "user")
	if err := os.MkdirAll(unitDir, 0755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	unitPath := filepath.Join(unitDir, "no-binary-but-taken.service")
	if err := os.WriteFile(unitPath, []byte("not ours"), 0644); err != nil {
		t.Fatalf("planting the colliding unit: %v", err)
	}

	fam := systemdUnitFamily{}
	res, err := fam.locate(map[string]string{"name": "no-binary-but-taken", "scope": "user"})
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if !res.Occupied {
		t.Fatalf("locate did not report the planted unit at %s as occupied, even without systemctl", unitPath)
	}
	if !strings.Contains(res.Reason, unitPath) {
		t.Errorf("Reason %q does not name the colliding locator %s", res.Reason, unitPath)
	}
	if strings.Contains(res.Reason, "could not determine occupancy") {
		t.Errorf("Reason %q says occupancy could not be determined, but the stat check DID find a real collision at %s", res.Reason, unitPath)
	}
}

// ---------------------------------------------------------------------------
// shell-profile family: the real file-I/O behaviour. This is the half of
// task 8 the darwin/arm64 development session could not execute (see the
// task report) — it runs here, in a Linux build.
// ---------------------------------------------------------------------------

func TestShellProfileAppendIsIdempotent(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, ".bashrc")
	if err := os.WriteFile(path, []byte("export FOO=bar\n"), 0644); err != nil {
		t.Fatalf("seeding %s: %v", path, err)
	}

	fam := shellProfileFamily{}
	params := map[string]string{"payload": "/opt/implant/run", "profile": "bashrc", "marker": "deadbeef"}
	if _, err := fam.apply(params); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	if _, err := fam.apply(params); err != nil {
		t.Fatalf("second apply: %v", err)
	}

	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	line := shellProfileLine("/opt/implant/run", "deadbeef")
	if n := strings.Count(string(content), line); n != 1 {
		t.Errorf("line %q appears %d times after two applies, want exactly 1:\n%s", line, n, content)
	}
}

func TestShellProfileRevertRestoresTheFileByteForByte(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, ".bashrc")
	original := []byte("export FOO=bar\nalias ll='ls -la'\n")
	if err := os.WriteFile(path, original, 0644); err != nil {
		t.Fatalf("seeding %s: %v", path, err)
	}

	fam := shellProfileFamily{}
	arts, err := fam.apply(map[string]string{"payload": "/opt/implant/run", "profile": "bashrc"})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if err := fam.revert(arts); err != nil {
		t.Fatalf("revert: %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s after revert: %v", path, err)
	}
	if !bytes.Equal(got, original) {
		t.Errorf("revert left %q, want the original %q byte for byte", got, original)
	}

	// Link 3 (B5): the family's own declaration (FamilyArtefactKind) must
	// agree with what its REAL apply actually returned above (arts[0]),
	// not with a second hardcoded copy of persistwire.KindSlot.
	if len(arts) == 0 {
		t.Fatal("apply reported success but returned no artefact — nothing to check Kind against")
	}
	if gotKind, ok := FamilyArtefactKind("shell-profile"); !ok || gotKind != arts[0].Kind {
		t.Errorf("FamilyArtefactKind(%q) = %q, %v, want %q, true — must agree with what apply actually wrote",
			"shell-profile", gotKind, ok, arts[0].Kind)
	}
}

// TestShellProfileRevertRefusesWhenTheFileChangedSinceInstall is behaviour
// 3: the user edited .bashrc after install (here, appending a line of their
// own after ours) — revert must report and refuse, not blind-rewrite the
// file and discard that edit.
func TestShellProfileRevertRefusesWhenTheFileChangedSinceInstall(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, ".bashrc")
	original := []byte("export FOO=bar\n")
	if err := os.WriteFile(path, original, 0644); err != nil {
		t.Fatalf("seeding %s: %v", path, err)
	}

	fam := shellProfileFamily{}
	arts, err := fam.apply(map[string]string{"payload": "/opt/implant/run", "profile": "bashrc"})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}

	// The user's own edit, made after install, with nothing to do with us.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatalf("simulating a user edit: %v", err)
	}
	if _, err := f.WriteString("export USER_ADDED=1\n"); err != nil {
		t.Fatalf("simulating a user edit: %v", err)
	}
	f.Close()
	changed, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}

	if err := fam.revert(arts); err == nil {
		t.Fatal("revert accepted a file that changed since install")
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s after the refused revert: %v", path, err)
	}
	if !bytes.Equal(got, changed) {
		t.Errorf("a refused revert must not touch the file: got %q, want the unmodified %q", got, changed)
	}
}

func TestShellProfileVerifyIsUnknownWhenTheFileIsUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: file permissions are not enforced")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, ".bashrc")
	if err := os.WriteFile(path, []byte("export FOO=bar\n"), 0644); err != nil {
		t.Fatalf("seeding %s: %v", path, err)
	}

	fam := shellProfileFamily{}
	arts, err := fam.apply(map[string]string{"payload": "/opt/implant/run", "profile": "bashrc"})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatalf("chmod 0: %v", err)
	}
	defer os.Chmod(path, 0644)

	verdict, err := fam.verify(arts)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if verdict != persistwire.VerdictUnknown {
		t.Errorf("verify on an unreadable file = %s, want %s (a probe that could not look must not guess)",
			verdict, persistwire.VerdictUnknown)
	}
}

// TestShellProfileRevertNeverRewritesAForgedLocator is this family's version
// of task 7's CRITICAL-fix test (TestSystemdRevertNeverRemovesAForgedLocator):
// a locator outside the two files this family would ever produce must be
// refused, never rewritten — not explicitly named in the brief, but the
// direct, concrete consequence of lesson 1 for a slot family (the "worst
// outcome" is now overwriting an unrelated file rather than deleting one).
func TestShellProfileRevertNeverRewritesAForgedLocator(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	outside := filepath.Join(t.TempDir(), "evil")
	victim := []byte("not ours")
	if err := os.WriteFile(outside, victim, 0644); err != nil {
		t.Fatalf("planting the victim file: %v", err)
	}

	prev := shellProfilePrevious{existed: true, hash: shellProfileContentHash(nil), line: shellProfileLine("/opt/implant/run", "")}
	fam := shellProfileFamily{}
	err := fam.revert(persistwire.Artefacts{{
		Kind:            persistwire.KindSlot,
		Locator:         outside,
		Previous:        prev.encode(),
		PreviousExisted: true,
	}})
	if err == nil {
		t.Fatal("revert accepted a locator outside its known files")
	}
	got, rerr := os.ReadFile(outside)
	if rerr != nil {
		t.Fatalf("reading the victim file back: %v", rerr)
	}
	if !bytes.Equal(got, victim) {
		t.Fatalf("revert modified a file it did not create: got %q, want %q", got, victim)
	}
}

// TestShellProfileVerifyRefusesAForgedLocator is verify's counterpart to
// TestShellProfileRevertNeverRewritesAForgedLocator — the IMPORTANT fix from
// review round 1. `persist verify` is directly invocable, and
// persistwire.DecodeArtefacts only checks shape, not which file Locator
// names or whether Previous.line is something the agent itself ever wrote.
// Without shellProfileFromPath's check, verify would read ANY path the
// agent can reach and report whether it contains an attacker-chosen line —
// a read oracle over arbitrary host files (an SSH key, /etc/shadow, …),
// probed a guess at a time through the present/absent/unknown verdict.
func TestShellProfileVerifyRefusesAForgedLocator(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	secret := filepath.Join(t.TempDir(), "id_rsa")
	secretContent := []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nsupersecretkeymaterial\n-----END OPENSSH PRIVATE KEY-----\n")
	if err := os.WriteFile(secret, secretContent, 0600); err != nil {
		t.Fatalf("planting the victim file: %v", err)
	}

	// A forged descriptor: Locator points outside the two files this
	// family would ever produce, and Previous.line is an attacker's guess
	// about the victim file's content — exactly the probe verify must
	// refuse to run, the same way revert refuses to rewrite the same
	// locator shape.
	prev := shellProfilePrevious{existed: true, hash: shellProfileContentHash(nil), line: "supersecretkeymaterial"}
	fam := shellProfileFamily{}
	verdict, err := fam.verify(persistwire.Artefacts{{
		Kind:            persistwire.KindSlot,
		Locator:         secret,
		Previous:        prev.encode(),
		PreviousExisted: true,
	}})
	if err == nil {
		t.Fatalf("verify accepted a locator outside its known files (verdict=%s) — "+
			"it would have read the victim file's content to produce that answer", verdict)
	}
}

// TestShellProfileRevertDeletesTheFileWhenNothingExistedBeforeInstall is the
// IMPORTANT fix from review round 1's second finding: shellProfilePrevious's
// whole reason for carrying `existed` separately from `hash` is this
// branch — a file apply created from nothing must be removed entirely on
// revert, not left behind empty, the way it would be if `hash` alone (which
// cannot distinguish "absent" from "present but empty") drove the decision.
func TestShellProfileRevertDeletesTheFileWhenNothingExistedBeforeInstall(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, ".bashrc")
	// Deliberately NOT seeded: .bashrc does not exist before apply, unlike
	// every other revert test in this file.
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("test setup: %s already exists", path)
	}

	fam := shellProfileFamily{}
	arts, err := fam.apply(map[string]string{"payload": "/opt/implant/run", "profile": "bashrc"})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("apply should have created %s: %v", path, err)
	}

	if err := fam.revert(arts); err != nil {
		t.Fatalf("revert: %v", err)
	}

	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("revert left %s behind (stat err=%v), want it gone entirely — "+
			"nothing existed at this locator before install", path, err)
	}
}

// TestShellProfileLocateNamesTheCollidingLocatorWhenOccupied is this
// family's version of TestSystemdLocateNamesTheCollidingLocatorWhenOccupied
// (contract 2): when this exact technique and marker are already installed
// at a profile's locator, Occupied is true and Reason must name which file
// collided — the only place that fact can travel, since ProbeVerdict has
// no separate locator field.
func TestShellProfileLocateNamesTheCollidingLocatorWhenOccupied(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, ".bashrc")
	line := shellProfileLine("/opt/implant/run", "deadbeef")
	if err := os.WriteFile(path, []byte(line+"\n"), 0644); err != nil {
		t.Fatalf("planting the colliding line: %v", err)
	}

	fam := shellProfileFamily{}
	res, err := fam.locate(map[string]string{"payload": "/opt/implant/run", "profile": "bashrc", "marker": "deadbeef"})
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if !res.Occupied {
		t.Fatalf("locate did not report %s as occupied", path)
	}
	if !strings.Contains(res.Reason, path) {
		t.Errorf("Reason %q does not name the colliding locator %s", res.Reason, path)
	}
}

// ---------------------------------------------------------------------------
// C1 / I2 — scan(). Neither family had a single test for scan() before
// this fix: the three branches below (unset $HOME, an unreadable file, the
// happy path) are new for both families, plus I2's one-hit-per-marked-line
// fix for shell-profile.
// ---------------------------------------------------------------------------

// TestShellProfileScanRefusesWhenHOMEIsUnset is C1: $HOME unset is the
// NORMAL environment for a rascal persisted as a system-scope systemd
// service (systemd sets no HOME for a root service) — exactly the implant
// an operator runs `discover` through after losing the ledger. Before this
// fix, scan() returned (nil, nil) for this case, which scanOneFamily
// (pkg/persist/discover.go) reads as a clean, zero-hit sweep — the host is
// told clean for a family whose positions were never examined.
func TestShellProfileScanRefusesWhenHOMEIsUnset(t *testing.T) {
	t.Setenv("HOME", "")

	fam := shellProfileFamily{}
	hits, err := fam.scan()
	if err == nil {
		t.Fatal("scan reported success with $HOME unset — the sweep never actually looked anywhere")
	}
	if !strings.Contains(err.Error(), "HOME") {
		t.Errorf("error %q does not name $HOME as the cause", err)
	}
	if len(hits) != 0 {
		t.Errorf("hits = %v, want none: nothing could have been examined", hits)
	}
}

// TestShellProfileScanReportsAnUnreadableFileAsAProblem is C1's other
// branch: an EACCES .bashrc must not take the same silent path as a
// genuinely absent one. Before this fix, scan() did `continue` on ANY
// read error, so an unreadable file disappeared from the sweep exactly
// like a file that was never there — the same false-clean outcome as the
// unset-$HOME case, reached through a different file.
func TestShellProfileScanReportsAnUnreadableFileAsAProblem(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: file permissions are not enforced")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, ".bashrc")
	if err := os.WriteFile(path, []byte("export FOO=bar\n"), 0644); err != nil {
		t.Fatalf("seeding %s: %v", path, err)
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatalf("chmod 0: %v", err)
	}
	defer os.Chmod(path, 0644)

	fam := shellProfileFamily{}
	hits, err := fam.scan()
	if err == nil {
		t.Fatal("scan reported success although .bashrc could not be read")
	}
	if !strings.Contains(err.Error(), path) {
		t.Errorf("error %q does not name the unreadable file %s", err, path)
	}
	for _, h := range hits {
		if h.Locator == path {
			t.Errorf("hits contain %s although it could not be read — an unreadable file must read as a problem, never silently as absent", path)
		}
	}
}

// TestShellProfileScanHappyPath is the third required branch: a readable
// profile with a marked line is reported as one hit, with no error.
func TestShellProfileScanHappyPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, ".bashrc")
	line := shellProfileLine("/opt/implant/run", "deadbeefcafef00d")
	if err := os.WriteFile(path, []byte(line+"\n"), 0644); err != nil {
		t.Fatalf("seeding %s: %v", path, err)
	}

	fam := shellProfileFamily{}
	hits, err := fam.scan()
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	var found bool
	for _, h := range hits {
		if h.Locator == path {
			found = true
			if h.Marker != "deadbeefcafef00d" {
				t.Errorf("hit for %s has marker %q, want deadbeefcafef00d", path, h.Marker)
			}
		}
	}
	if !found {
		t.Errorf("hits %v do not contain %s", hits, path)
	}
}

// TestShellProfileScanEmitsOneHitPerMarkedLine is I2: a file carrying TWO
// marked lines — two engagements both appending to ~/.bashrc, or one
// engagement installing two different payloads into the same profile
// (locate's own Occupied check compares the whole rendered line, so this
// is allowed) — must produce TWO scanHits, not one. Before this fix, the
// scan loop `break`-ed on the first marker found and emitted exactly one
// hit per FILE: engagement B's discover, with B's ledger gone, would then
// receive engagement A's marker for a file that demonstrably carries B's
// own marker one line further down — a false negative in exactly the
// ledgerless-recovery scenario discover exists for.
func TestShellProfileScanEmitsOneHitPerMarkedLine(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, ".bashrc")
	lineA := shellProfileLine("/opt/implant/run-a", "aaaaaaaaaaaaaaaa")
	lineB := shellProfileLine("/opt/implant/run-b", "bbbbbbbbbbbbbbbb")
	content := lineA + "\n" + lineB + "\n"
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("seeding %s: %v", path, err)
	}

	fam := shellProfileFamily{}
	hits, err := fam.scan()
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	markers := map[string]int{}
	for _, h := range hits {
		if h.Locator == path {
			markers[h.Marker]++
		}
	}
	if markers["aaaaaaaaaaaaaaaa"] != 1 || markers["bbbbbbbbbbbbbbbb"] != 1 {
		t.Errorf("hits for %s = %v, want exactly one hit per marked line (both markers present once each)", path, markers)
	}
}

// TestSystemdUnitScanReportsHOMEUnsetAsAProblem is C1's systemd-unit half:
// dropping the user unit directory when $HOME is unset narrows the sweep
// to system scope alone WITHOUT saying so. Before this fix, the directory
// was simply left out of dirs with no trace in the returned error.
func TestSystemdUnitScanReportsHOMEUnsetAsAProblem(t *testing.T) {
	t.Setenv("HOME", "")

	fam := systemdUnitFamily{}
	_, err := fam.scan()
	if err == nil {
		t.Fatal("scan reported success with $HOME unset — the user unit directory was silently skipped")
	}
	if !strings.Contains(err.Error(), "HOME") {
		t.Errorf("error %q does not name $HOME as the cause", err)
	}
}

// TestSystemdUnitScanHappyPath is the third required branch for this
// family: a marked unit under $HOME/.config/systemd/user is reported.
func TestSystemdUnitScanHappyPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	unitDir := filepath.Join(home, ".config", "systemd", "user")
	if err := os.MkdirAll(unitDir, 0755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	unitPath := filepath.Join(unitDir, "marked.service")
	body := systemdUnitContent("/opt/implant/run", "background helper service", "deadbeefcafef00d")
	if err := os.WriteFile(unitPath, []byte(body), 0644); err != nil {
		t.Fatalf("seeding %s: %v", unitPath, err)
	}

	fam := systemdUnitFamily{}
	hits, err := fam.scan()
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	var found bool
	for _, h := range hits {
		if h.Locator == unitPath {
			found = true
			if h.Marker != "deadbeefcafef00d" {
				t.Errorf("hit for %s has marker %q, want deadbeefcafef00d", unitPath, h.Marker)
			}
		}
	}
	if !found {
		t.Errorf("hits %v do not contain %s", hits, unitPath)
	}
}

// TestSystemdUnitScanReportsAnUnreadableFileAsAProblem is R72: the branch of
// C1's requirement left open after the directory-level fix. Before this
// fix, scan() did `if body, rerr := os.ReadFile(path); rerr == nil { ... }`
// and emitted the hit with an empty marker on ANY read error — exactly the
// shape an unreadable 0600 root-owned unit would hit when this implant runs
// without root. discover then reports "no engagement marker matched X" as
// a positive statement about a file it never actually read.
func TestSystemdUnitScanReportsAnUnreadableFileAsAProblem(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: file permissions are not enforced")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	unitDir := filepath.Join(home, ".config", "systemd", "user")
	if err := os.MkdirAll(unitDir, 0755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	unitPath := filepath.Join(unitDir, "locked.service")
	body := systemdUnitContent("/opt/implant/run", "background helper service", "deadbeefcafef00d")
	if err := os.WriteFile(unitPath, []byte(body), 0644); err != nil {
		t.Fatalf("seeding %s: %v", unitPath, err)
	}
	if err := os.Chmod(unitPath, 0); err != nil {
		t.Fatalf("chmod 0: %v", err)
	}
	defer os.Chmod(unitPath, 0644)

	fam := systemdUnitFamily{}
	hits, err := fam.scan()
	if err == nil {
		t.Fatal("scan reported success although the unit file could not be read")
	}
	if !strings.Contains(err.Error(), unitPath) {
		t.Errorf("error %q does not name the unreadable file %s", err, unitPath)
	}
	var found bool
	for _, h := range hits {
		if h.Locator == unitPath {
			found = true
			if h.Marker != "" {
				t.Errorf("hit for the unreadable file %s has marker %q, want empty — it was never read", unitPath, h.Marker)
			}
		}
	}
	if !found {
		t.Errorf("hits %v do not contain the unreadable locator %s — an artefact of ours under a permission "+
			"we cannot read must still be reported, as unexamined, not dropped", hits, unitPath)
	}
}

// TestSystemdUnitScanSkipsAFileThatVanishedBeforeItCouldBeRead is R72's
// documented choice on the directory branch's own precedent: os.ReadDir's
// error path already skips os.IsNotExist without recording a problem,
// because a directory that is not there is a normal absence, not a failed
// examination. A file listed by ReadDir and then gone by the time
// os.ReadFile reaches it (a concurrent revert, the admin cleaning up) gets
// the same treatment here, for the same reason: there is no artefact left
// at that locator to call unexamined, so it is neither a hit nor a problem.
// A dangling symlink reproduces the exact os.IsNotExist this scan would see
// from that race, deterministically, without actually racing anything.
//
// The assertion is scoped to danglingPath specifically, not to scan()'s
// overall error, because scan() also always sweeps the ambient, real
// /etc/systemd/system — ANY unreadable .service file already sitting
// there (unrelated to this test, and outside this test's control) would
// make scan() return a non-nil error for a reason that has nothing to do
// with the property this test exists to pin.
func TestSystemdUnitScanSkipsAFileThatVanishedBeforeItCouldBeRead(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	unitDir := filepath.Join(home, ".config", "systemd", "user")
	if err := os.MkdirAll(unitDir, 0755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	danglingPath := filepath.Join(unitDir, "gone.service")
	if err := os.Symlink(filepath.Join(unitDir, "never-existed"), danglingPath); err != nil {
		t.Fatalf("planting the dangling symlink: %v", err)
	}

	fam := systemdUnitFamily{}
	hits, err := fam.scan()
	if err != nil && strings.Contains(err.Error(), danglingPath) {
		t.Fatalf("scan reported a problem naming %s: %v (a vanished-before-read locator must not be reported as a problem)", danglingPath, err)
	}
	for _, h := range hits {
		if h.Locator == danglingPath {
			t.Errorf("hits contain %s although it resolved to nothing when read — want it dropped silently, like a directory that does not exist", danglingPath)
		}
	}
}

// TestTheLinuxFamiliesWriteExactlyTheModesTheVectorsName drives both families
// and reads the modes off disk.
//
// Review A-I7: the three modes in persist-linuxfam-vectors.json were pinned by
// NOTHING on either side — a literal in the emitter, a literal in the
// implementation, a third literal in the crate's test. The source half of the
// tie is TestTheLinuxFamiliesAskForTheNamedModesRatherThanLiterals, which runs
// on any host; this is the behaviour half, and it can only live here because
// persist_apply_linux.go is //go:build linux.
//
// UMASK IS SET TO 0 FOR THE DURATION. Both numbers are REQUESTS, masked by the
// process umask, so under the usual 022 a 0755 request and a 0777 request land
// on the same bits and the directory assertion could not fail. That is exactly
// how the Rust side's divergence hid: std::fs::create_dir_all asks for 0o777
// with no way to say otherwise. Measured on Hackepeter-2.local (darwin/arm64)
// 2026-12-08 under `umask 0`: Go os.MkdirAll(0755) -> 0755, Rust
// create_dir_all -> 0777, i.e. a WORLD-WRITABLE unit directory on a Rust peer.
func TestTheLinuxFamiliesWriteExactlyTheModesTheVectorsName(t *testing.T) {
	old := syscall.Umask(0)
	t.Cleanup(func() { syscall.Umask(old) })

	home := t.TempDir()
	t.Setenv("HOME", home)

	arts, err := systemdUnitFamily{}.apply(map[string]string{
		"name": "modesvc", "scope": "user", "payload": "/bin/true",
	})
	// Activation needs a running systemd; the WRITE is what this test is about,
	// and apply keeps the artefact even when a later step fails (R28).
	if len(arts) == 0 {
		t.Fatalf("apply returned no artefact, so there is nothing to stat: %v", err)
	}
	unit := arts[0].Locator
	ust, serr := os.Stat(unit)
	if serr != nil {
		t.Fatalf("stat %s: %v", unit, serr)
	}
	if got := ust.Mode().Perm(); got != unitFileMode {
		t.Errorf("the unit file is %04o, want %04o (unit_file_mode)", got, unitFileMode)
	}
	dst, derr := os.Stat(filepath.Dir(unit))
	if derr != nil {
		t.Fatalf("stat %s: %v", filepath.Dir(unit), derr)
	}
	if got := dst.Mode().Perm(); got != unitDirMode {
		t.Errorf("the unit directory is %04o, want %04o (unit_dir_mode). Under umask 0 a 0777 "+
			"request is distinguishable from a 0755 one, and a world-writable "+
			"systemd unit directory is both a privilege-escalation hole and a detection signal",
			got, unitDirMode)
	}

	parts, perr := shellProfileFamily{}.apply(map[string]string{
		"profile": "bashrc", "payload": "/bin/true",
	})
	if len(parts) == 0 {
		t.Fatalf("shell-profile apply returned no artefact: %v", perr)
	}
	pst, pserr := os.Stat(parts[0].Locator)
	if pserr != nil {
		t.Fatalf("stat %s: %v", parts[0].Locator, pserr)
	}
	if got := pst.Mode().Perm(); got != profileFileMode {
		t.Errorf("the shell profile is %04o, want %04o (profile_file_mode)", got, profileFileMode)
	}
}
