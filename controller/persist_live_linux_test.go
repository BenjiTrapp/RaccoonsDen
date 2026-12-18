//go:build linux

package main

// TestLiveLinuxPersist* — the live Linux round trip for Task 17. Gated
// behind RD_LIVE=1 so a normal `go test ./...` always skips these (verified
// by TestPersistLiveTestsSelfSkipWithoutRDLive, controller/persist_live_test.go
// — an UNTAGGED file, deliberately, so that guard and
// TestPersistCommandPackageNotImportedByProductionController both compile and
// run on every platform, this one's own `//go:build linux` included); run
// the RD_LIVE-gated tests below via scripts/test/live-test-persist-linux.sh,
// which is their house pattern (scripts/test/live-test-sprint6.sh) and
// documents where each test actually runs and why.
//
// WHAT THIS PROVES, AND WHAT IT DOES NOT (Ruling R67):
//
// It drives the REAL console lifecycle (pkg/persist: Install, Reconfigure,
// Remove, Discover, VerifyCallback) against the REAL implant families
// (pkg/command: persist apply|revert|verify|probe-locator|scan|facts) on a
// REAL init system — the seam that sixteen earlier tasks each tested only
// with a fake on one side. It does NOT drive a real mesh: there is no
// controller-rascal connection here, no selected peer, no REPL. localExecutor
// below calls pkg/command.PersistCommand.Execute directly, in process,
// instead of dispatching over IPC — the mesh hop is already covered
// thoroughly by persist_adapters_test.go's fakeMesh tests, and reproducing it
// here would need a running rascal for no corresponding gain in what this
// file is actually new at proving.
//
// The import of pkg/command is TEST-ONLY (this file, build-tagged linux) so
// the production controller binary gains no dependency on it — see
// TestPersistCommandPackageNotImportedByProductionController
// (controller/persist_live_test.go).
import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/command"
	"internal/sync-mesh/pkg/persist"
	"internal/sync-mesh/pkg/persistwire"
)

// requireLive is every test in this file's first line.
func requireLive(t *testing.T) {
	t.Helper()
	if os.Getenv("RD_LIVE") != "1" {
		t.Skip("live test: set RD_LIVE=1 — run via scripts/test/live-test-persist-linux.sh")
	}
}

// ---------------------------------------------------------------------------
// localExecutor — persist.Executor driven straight into
// pkg/command.PersistCommand.Execute, the in-process half of Ruling R67.
// Its four methods are deliberately near-identical to meshExecutor's own
// (persist.go): same renderPersistFlags, same persistwire parse calls, same
// R29/R30 "recover an artefact folded into error text" handling — because
// that IS the contract an Executor has to honour, mesh or no mesh. The only
// thing missing is the mesh round trip itself, which is the one piece this
// file is not trying to re-prove.
// ---------------------------------------------------------------------------

type localExecutor struct {
	cmd *command.PersistCommand
	key string
}

func newLocalExecutor(cmd *command.PersistCommand, key string) *localExecutor {
	return &localExecutor{cmd: cmd, key: key}
}

func (e *localExecutor) Install(ctx context.Context, r persist.Resolved) (persistwire.Artefacts, error) {
	flags, err := renderPersistFlags(r.ExecutorKey, r.Values)
	if err != nil {
		return nil, err
	}
	reply, err := e.cmd.Execute(ctx, "apply "+flags)
	if err != nil {
		if arts, ok := persistwire.ParseArtefactLine(err.Error()); ok {
			return arts, err
		}
		return nil, err
	}
	arts, ok := persistwire.ParseArtefactLine(reply)
	if !ok {
		return nil, fmt.Errorf("local persist: apply %s: reply %q carries no artefact", r.TechniqueID, reply)
	}
	return arts, nil
}

func (e *localExecutor) Remove(ctx context.Context, a persistwire.Artefacts) error {
	flags, err := renderPersistFlags(e.key, map[string]string{"artefact": a.Encode()})
	if err != nil {
		return err
	}
	reply, err := e.cmd.Execute(ctx, "revert "+flags)
	if err != nil {
		return err
	}
	if _, ok := persistwire.ParseRevertedReply(reply); !ok {
		return fmt.Errorf("local persist: revert %s: unrecognised reply %q", e.key, reply)
	}
	return nil
}

func (e *localExecutor) Verify(ctx context.Context, a persistwire.Artefacts) (persistwire.Verdict, error) {
	flags, err := renderPersistFlags(e.key, map[string]string{"artefact": a.Encode()})
	if err != nil {
		return persistwire.VerdictUnknown, err
	}
	reply, err := e.cmd.Execute(ctx, "verify "+flags)
	if err != nil {
		return persistwire.VerdictUnknown, err
	}
	verdict, ok := persistwire.ParseVerdictReply(reply)
	if !ok {
		return persistwire.VerdictUnknown, fmt.Errorf("local persist: verify %s: unrecognised reply %q", e.key, reply)
	}
	return verdict, nil
}

func (e *localExecutor) Probe(ctx context.Context, r persist.Resolved) (persist.ProbeVerdict, error) {
	flags, err := renderPersistFlags(r.ExecutorKey, r.Values)
	if err != nil {
		return persist.ProbeVerdict{}, err
	}
	reply, err := e.cmd.Execute(ctx, "probe-locator "+flags)
	if err != nil {
		return persist.ProbeVerdict{}, err
	}
	feasible, occupied, reason, ok := persistwire.ParseLocateReply(reply)
	if !ok {
		return persist.ProbeVerdict{}, fmt.Errorf("local persist: probe-locator %s: unrecognised reply %q", r.TechniqueID, reply)
	}
	return persist.ProbeVerdict{Feasible: feasible, Occupied: occupied, Reason: reason}, nil
}

// localScanSource is persist.ScanSource over the same in-process call,
// proving Gap 2: the real family scan() output, rendered by the real
// EncodeScanLines, parsed by the real console-side ParseScanLines inside
// persist.Discover — nothing here re-implements or shortcuts that parse.
type localScanSource struct{ cmd *command.PersistCommand }

func (s localScanSource) Scan(ctx context.Context, _ string, execKey string) (string, error) {
	flags, err := renderPersistFlags(execKey, nil)
	if err != nil {
		return "", err
	}
	return s.cmd.Execute(ctx, "scan "+flags)
}

// localHostFacts is gatherHostFacts' in-process twin: the real `persist
// facts` verb, the real persistwire.ParseFactsReply.
func localHostFacts(cmd *command.PersistCommand) (persist.HostFacts, error) {
	reply, err := cmd.Execute(context.Background(), "facts")
	if err != nil {
		return persist.HostFacts{}, err
	}
	machineID, hostname, bootPlatform, primaryMAC, ok := persistwire.ParseFactsReply(reply)
	if !ok {
		return persist.HostFacts{}, fmt.Errorf("facts reply not recognised: %q", reply)
	}
	return persist.HostFacts{MachineID: machineID, Hostname: hostname, BootPlatform: bootPlatform, PrimaryMAC: primaryMAC}, nil
}

// ---------------------------------------------------------------------------
// heartbeatCheckinSource — Gap 3's substitute. persist.CheckinSource's real
// production implementation (meshCheckinSource, persist.go) answers from the
// live PEER LIST, which this harness deliberately has none of (Ruling R67).
// Asked literally, meshCheckinSource would therefore answer "absent" on
// every call, regardless of whether the persisted invocation actually ran —
// a guaranteed negative dressed as a measurement, exactly what the dispatch
// says not to report as proof.
//
// This answers the SAME question — "has the persisted invocation run since
// install?" — from a different, genuinely observable fact: whether the
// payload the test installed (a tiny script, not a rascal — AcceptNoCallback
// is set for every install in this file) has written a fresh line to its own
// heartbeat file since the time persist.VerifyCallback asks about. The
// script only runs AT ALL if the real init system actually triggers it
// (systemd starting the unit; a new interactive shell sourcing the edited
// profile) — so a Present verdict here means the mechanism genuinely fired,
// not that this source assumed it did. It is not the mesh signal, and this
// file says so everywhere it matters; see the task report for the honesty
// accounting this stands in for.
type heartbeatCheckinSource struct{ path string }

func (h heartbeatCheckinSource) SeenSince(_ string, since time.Time) (bool, error) {
	info, err := os.Stat(h.path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return !info.ModTime().Before(since), nil
}

// ---------------------------------------------------------------------------
// small test-local plumbing
// ---------------------------------------------------------------------------

// openFileLedgerAt returns an Opts.OpenFile that always points at path — one
// throwaway ledger per (sub)test, so tests never share state and never touch
// the real ~/.raccoons-den/persistence.json.
func openFileLedgerAt(path string) func() (persist.Ledger, *persist.DamagedError, error) {
	return func() (persist.Ledger, *persist.DamagedError, error) {
		return persist.OpenFileLedger(path)
	}
}

// writeExecutableScript writes a #!/bin/sh script at path and chmods it
// executable — every heartbeat payload in this file is one of these.
func writeExecutableScript(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatalf("writing script %s: %v", path, err)
	}
}

// loopingHeartbeatScript is the systemd-unit family's payload: it keeps
// running (Type=simple expects a long-lived process) and appends a fresh
// timestamp to hb roughly once a second for as long as the unit is active —
// so "the file has a line newer than install time" is true for the entire
// time the unit stays up, not just an instant after activation.
func loopingHeartbeatScript(hb string) string {
	return fmt.Sprintf("while :; do date +%%s%%N >> %s; sleep 1; done\n", hb)
}

// oneShotHeartbeatScript is the shell-profile family's payload: appended as
// `'<payload>' &`, so it backgrounds and exits — a single fresh line is
// enough to prove THAT invocation ran.
func oneShotHeartbeatScript(hb string) string {
	return fmt.Sprintf("date +%%s%%N >> %s\n", hb)
}

// waitForFileNewerThan polls path until its mtime is at or after since, or
// timeout elapses.
func waitForFileNewerThan(path string, since time.Time, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if info, err := os.Stat(path); err == nil && !info.ModTime().Before(since) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// looksLikeNoSessionBus classifies an apply/install failure as the
// documented environment gap — no user session bus for `systemctl --user`
// to talk to — rather than a tool defect. The dispatch's own wording:
// "systemctl --user fails with a message about the bus rather than about
// the unit." Matched against the two exact phrases systemd/dbus are
// documented to use for this failure (a missing bus socket, or a refused
// connection to it) — deliberately NOT a bare "dbus" or "bus connection"
// needle (Minor 8, review round): either of those would also match a
// genuine tool defect whose error text happens to mention dbus for an
// unrelated reason, silently converting it into an environment-limit skip
// instead of the failure it actually is.
func looksLikeNoSessionBus(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{
		"failed to connect to bus",
		"failed to get d-bus connection",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

// engagementKeyForTest is a fixed, non-empty HMAC key: Resolve and Marker
// both only check that one was supplied at all (resolve.go, fingerprint.go);
// what it contains is this test's own business, never anything stored or
// compared across runs.
var engagementKeyForTest = []byte("task-17-live-round-trip-not-a-real-engagement-key")

const testEngagement = "task17-live"

// ---------------------------------------------------------------------------
// TestLiveLinuxFactsProbe — not part of the main suite. It exists to be
// re-exec'd as a FRESH PROCESS by TestLiveLinuxPersistMACTieBreak (Gap 4's
// "across a fresh process" half): it prints persist facts' primary-mac and
// exits, with no in-process state shared with whatever invoked it.
// ---------------------------------------------------------------------------

func TestLiveLinuxFactsProbe(t *testing.T) {
	requireLive(t)
	facts, err := localHostFacts(command.NewPersistCommand())
	if err != nil {
		t.Fatalf("facts: %v", err)
	}
	fmt.Println("primary-mac-probe=" + facts.PrimaryMAC)
}

// primaryMACFromFreshProcess re-execs this very test binary, asking only for
// TestLiveLinuxFactsProbe, and reads its printed primary-mac back out —
// a genuinely independent process, not a second call inside this one.
func primaryMACFromFreshProcess(t *testing.T) (string, error) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locating this test binary: %w", err)
	}
	cmd := exec.Command(exe, "-test.run=^TestLiveLinuxFactsProbe$")
	cmd.Env = append(os.Environ(), "RD_LIVE=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("re-exec %s -test.run=TestLiveLinuxFactsProbe: %w (output: %s)", exe, err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(line, "primary-mac-probe="); ok {
			return v, nil
		}
	}
	return "", fmt.Errorf("fresh-process probe printed no primary-mac-probe= line (output: %s)", out)
}

// ---------------------------------------------------------------------------
// TestLiveLinuxPersistMACTieBreak — Gap 4.
// ---------------------------------------------------------------------------

// TestLiveLinuxPersistMACTieBreak proves the MAC tie-break rule
// (primaryMACFromInterfaces, pkg/command/persist_facts.go) is actually
// EXERCISED — not merely present — by requiring at least two candidate
// interfaces, and then checking the chosen MAC is BOTH the right one (the
// lowest-named candidate — Ruling R69) AND stable across a repeated call
// in this process and across a freshly exec'd one. The live VM this plan's
// other tests run against has exactly one non-loopback interface
// (documented in the dispatch), so on THAT host this test can only state
// the environment limit; scripts/test/live-test-persist-linux.sh's Docker
// arm adds a second, genuinely non-virtual-by-NAME interface (a macvlan
// named "eth1") specifically so this check has something real to run
// against at least once.
//
// Ruling R69 (review round): an earlier version of this fixture used
// "dummy0" as the second candidate — and the live Docker run on THAT
// fixture elected dummy0's MAC as "primary", because the deny list did not
// yet deny the "dummy" prefix. A dummy interface's MAC is generated fresh
// at kernel-module load, exactly the "changes between boots" failure
// Ruling R53 already names as worse than no MAC at all — demonstrated
// live, not merely anticipated, and fixed at the source
// (virtualInterfacePrefixes, pkg/command/persist_facts.go) rather than
// here. The fixture now uses a name the deny list has no opinion about
// (macvlan interfaces are exactly as synthetic as a dummy one, but named
// "eth1" rather than something the deny list recognises), which is why
// this test can assert the RIGHT answer rather than only a stable one: the
// Docker arm's own container is controlled to contain no denylisted
// interface name at all, so "lowest name among every non-loopback,
// hardware-addressed interface" and "lowest name among the SURVIVING
// (non-denylisted) ones" are the same computation here, with no need to
// duplicate the product's own deny list in this test to check it.
func TestLiveLinuxPersistMACTieBreak(t *testing.T) {
	requireLive(t)

	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatalf("net.Interfaces: %v", err)
	}
	candidates := 0
	wantName, wantMAC := "", ""
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagLoopback != 0 || len(ifc.HardwareAddr) == 0 {
			continue
		}
		candidates++
		if wantName == "" || ifc.Name < wantName {
			wantName, wantMAC = ifc.Name, ifc.HardwareAddr.String()
		}
	}
	if candidates < 2 {
		t.Skipf("environment limit: this host has %d non-loopback interface(s) carrying a hardware address — "+
			"the tie-break rule (deny known-virtual prefixes, then take the lowest surviving NAME) has nothing to "+
			"choose BETWEEN here, so it cannot be exercised on this host; see scripts/test/live-test-persist-linux.sh's "+
			"Docker arm, which adds a second interface for exactly this check", candidates)
	}

	cmd := command.NewPersistCommand()
	facts1, err := localHostFacts(cmd)
	if err != nil {
		t.Fatalf("facts (call 1): %v", err)
	}
	if facts1.PrimaryMAC == "" {
		t.Fatalf("facts reported no primary-mac despite %d candidate interfaces", candidates)
	}
	// Correctness, not merely stability (Ruling R69): the elected MAC must
	// be the LOWEST-named candidate's own — this fixture's own doc above
	// says why computing that without duplicating the product's deny list
	// is safe here.
	if facts1.PrimaryMAC != wantMAC {
		t.Errorf("tie-break elected %q, want %s's MAC %q — %s is the lowest-named of %d candidates "+
			"this fixture presents, none of them denylisted by name",
			facts1.PrimaryMAC, wantName, wantMAC, wantName, candidates)
	}
	facts2, err := localHostFacts(cmd)
	if err != nil {
		t.Fatalf("facts (call 2): %v", err)
	}
	if facts1.PrimaryMAC != facts2.PrimaryMAC {
		t.Errorf("tie-break is NOT stable across repeated calls in the same process: %q then %q — "+
			"a MAC that moves changes the fingerprint, which orphans every ledger row keyed on it",
			facts1.PrimaryMAC, facts2.PrimaryMAC)
	}

	freshMAC, ferr := primaryMACFromFreshProcess(t)
	if ferr != nil {
		t.Errorf("could not check tie-break stability across a fresh process: %v", ferr)
		return
	}
	if freshMAC != facts1.PrimaryMAC {
		t.Errorf("tie-break is NOT stable across a fresh process: in-process %q, fresh process %q", facts1.PrimaryMAC, freshMAC)
	}
	t.Logf("tie-break elected the right (%s) and stable (%q) MAC across %d candidate interfaces, a repeated call, and a fresh process",
		wantName, facts1.PrimaryMAC, candidates)
}

// ---------------------------------------------------------------------------
// TestLiveLinuxPersistShellProfileFamily — bashrc and zshrc.
// ---------------------------------------------------------------------------

// TestLiveLinuxPersistShellProfileFamily runs the brief's full round trip —
// install, verify present, verify-callback (once, Gap 3's substitute),
// reconfigure, verify new present / old absent, remove, verify absent,
// discover reports nothing of ours — for BOTH shell-profile techniques
// (Gap 1: the earlier unverifiable "358 tests... in a container" run
// covered shell-profile and nothing else was committed to reproduce it;
// this is that reproduction). It needs only $HOME and a real shell, so it
// is the one family this script can also run inside a bare container
// (scripts/test/live-test-persist-linux.sh's Docker arm) with no systemd at
// all.
func TestLiveLinuxPersistShellProfileFamily(t *testing.T) {
	requireLive(t)

	cmd := command.NewPersistCommand()
	execr := newLocalExecutor(cmd, "shell-profile")
	persist.Register("shell-profile", execr)

	for _, tc := range []struct {
		techID        string
		callbackProof bool
	}{
		{"bashrc", true}, // callback proof once per family (Gap 3) — see runShellProfileRoundTrip
		{"zshrc", false}, // full round trip, no trigger: this host has no zsh installed to source it with
	} {
		t.Run(tc.techID, func(t *testing.T) {
			runShellProfileRoundTrip(t, cmd, execr, tc.techID, tc.callbackProof)
		})
	}
}

func runShellProfileRoundTrip(t *testing.T, cmd *command.PersistCommand, execr persist.Executor, techID string, callbackProof bool) {
	t.Helper()
	ctx := context.Background()
	technique, ok := persist.ByID(techID)
	if !ok {
		t.Fatalf("no such technique %q in the catalogue", techID)
	}

	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	bin := filepath.Join(dir, "bin")
	for _, d := range []string{home, bin} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	t.Setenv("HOME", home)

	ledgerPath := filepath.Join(dir, "persistence.json")
	openFile := openFileLedgerAt(ledgerPath)

	hbA := filepath.Join(dir, "hb-a")
	hbB := filepath.Join(dir, "hb-b")
	payloadA := filepath.Join(bin, "hb-a.sh")
	payloadB := filepath.Join(bin, "hb-b.sh")
	writeExecutableScript(t, payloadA, oneShotHeartbeatScript(hbA))
	writeExecutableScript(t, payloadB, oneShotHeartbeatScript(hbB))

	facts, err := localHostFacts(cmd)
	if err != nil {
		t.Fatalf("facts: %v", err)
	}
	target := "live-round-trip-" + techID

	installOpts := func(payload string) persist.Opts {
		return persist.Opts{
			Technique:        technique,
			Params:           map[string]string{"payload": payload},
			EngagementKey:    engagementKeyForTest,
			Engagement:       testEngagement,
			Facts:            facts,
			Peer:             "local",
			Target:           target,
			InstalledBy:      "task17-live-test",
			DBErr:            persist.ErrNoStore,
			OpenFile:         openFile,
			AcceptNoCallback: true, // the payload is a heartbeat script, genuinely not a rascal — D1's own override
		}
	}

	// install
	installResult, ierr := persist.Install(ctx, installOpts(payloadA))
	if ierr != nil {
		t.Fatalf("install: %v (damage=%v)", ierr, installResult.Damage)
	}
	t.Cleanup(func() {
		// Best effort: remove whatever artefact this run leaves behind,
		// even on a failing assertion partway through.
		ledger, _, oerr := openFile()
		if oerr != nil {
			return
		}
		if e, gerr := ledger.Get(installResult.Entry.ID); gerr == nil && e.State != persist.StateRemoved {
			_ = execr.Remove(ctx, e.Artefacts)
		}
	})

	// verify present
	verdict, verr := execr.Verify(ctx, installResult.Entry.Artefacts)
	if verr != nil || verdict != persistwire.VerdictPresent {
		t.Fatalf("verify after install: verdict=%s err=%v, want present", verdict, verr)
	}

	// discover WHILE installed — Important 6 (review round): the "nothing
	// of ours" check at the end of this function runs AFTER removal, when
	// every shell-profile hit that could still reach it already carries no
	// marker at all (ours or not — the line is gone). That check would
	// pass identically whether extractShellProfileMarker genuinely reads
	// the marker back out of a live line or is completely broken and
	// always returns "". This is the check that actually exercises
	// shell-profile's half of Gap 2: a REAL marker, written by the REAL
	// apply verb, read back by the REAL scan()/extractShellProfileMarker,
	// parsed by the REAL persist.Discover, while the artefact is still on
	// the host.
	if len(installResult.Entry.Artefacts) == 0 {
		t.Fatal("install reported success but recorded no artefact")
	}
	ourLocator := installResult.Entry.Artefacts[0].Locator
	foundInstalled, derrInstalled := persist.Discover(ctx, persist.DiscoverOpts{
		Engagement:    testEngagement,
		EngagementKey: engagementKeyForTest,
		Target:        target,
		Facts:         facts,
		Peer:          "local",
		Scan:          localScanSource{cmd: cmd},
		DBErr:         persist.ErrNoStore,
		OpenFile:      openFile,
	})
	if derrInstalled != nil {
		t.Fatalf("discover (while installed): %v", derrInstalled)
	}
	var sawOursInstalled bool
	for _, f := range foundInstalled {
		if f.Locator == ourLocator {
			sawOursInstalled = true
			if f.Ownership != persist.OwnOursConfirmed {
				t.Errorf("while installed, discover classified our own artefact as %s, want ours-confirmed (why: %s)", f.Ownership, f.Why)
			}
		}
	}
	if !sawOursInstalled {
		t.Fatalf("while installed, discover did not report our own artefact (%s) at all — found: %+v", ourLocator, foundInstalled)
	}

	// --verify-callback once per family (Gap 3's substitute: see
	// heartbeatCheckinSource's own doc for exactly what this is, and is
	// not, proof of). Triggered here: a new interactive shell sourcing the
	// edited profile — the real trigger an operator's actual login would
	// be — never anything that fakes the outcome. Proof item 3 is
	// explicitly "once per family" (dispatch Gap 3), so only ONE of this
	// family's two techniques actually fires the trigger and calls
	// VerifyCallback; the other still gets the full artefact-level round
	// trip below.
	ledger, _, lerr := openFile()
	if lerr != nil {
		t.Fatalf("opening ledger: %v", lerr)
	}
	if callbackProof {
		installedAt := installResult.Entry.InstalledAt
		triggerShellProfile(t, home)
		if !waitForFileNewerThan(hbA, installedAt, 5*time.Second) {
			t.Fatalf("heartbeat %s was never written after install (%s) — the profile line did not run when a new shell sourced it", hbA, installedAt)
		}
		cbVerdict, cberr := persist.VerifyCallback(ctx, ledger, installResult.Entry.ID, 10*time.Second, heartbeatCheckinSource{path: hbA})
		if cberr != nil || cbVerdict != persistwire.VerdictPresent {
			t.Fatalf("verify-callback (substituted heartbeat source): verdict=%s err=%v, want present", cbVerdict, cberr)
		}
	}

	// reconfigure
	reconfResult, rerr := persist.Reconfigure(ctx, installResult.Entry.ID, map[string]string{"payload": payloadB}, persist.ReconfigureOpts{
		EngagementKey:     engagementKeyForTest,
		InstalledBy:       "task17-live-test",
		DBErr:             persist.ErrNoStore,
		OpenFile:          openFile,
		AcceptNoCallback:  true,
		TargetFingerprint: installResult.Entry.Fingerprint,
	})
	if rerr != nil {
		t.Fatalf("reconfigure: %v (damage=%v)", rerr, reconfResult.Damage)
	}
	if reconfResult.Entry.ID == installResult.Entry.ID {
		t.Fatalf("reconfigure kept the same entry ID %s — R38 requires a NEW row", reconfResult.Entry.ID)
	}

	// verify new present
	newVerdict, nverr := execr.Verify(ctx, reconfResult.Entry.Artefacts)
	if nverr != nil || newVerdict != persistwire.VerdictPresent {
		t.Fatalf("verify new after reconfigure: verdict=%s err=%v, want present", newVerdict, nverr)
	}
	// verify old absent — re-read the OLD row; reconfigureSlot already
	// removed it, this double-checks against the host directly.
	oldEntry, gerr := ledger.Get(installResult.Entry.ID)
	if gerr != nil {
		t.Fatalf("re-reading old entry %s: %v", installResult.Entry.ID, gerr)
	}
	if oldEntry.State != persist.StateRemoved {
		t.Fatalf("old entry %s is %s after reconfigure, want removed", oldEntry.ID, oldEntry.State)
	}
	oldVerdict, overr := execr.Verify(ctx, oldEntry.Artefacts)
	if overr != nil || oldVerdict != persistwire.VerdictAbsent {
		t.Fatalf("verify old after reconfigure: verdict=%s err=%v, want absent", oldVerdict, overr)
	}

	// remove
	removeResult, rmerr := persist.Remove(ctx, reconfResult.Entry.ID, persist.RemoveOpts{
		DBErr:             persist.ErrNoStore,
		OpenFile:          openFile,
		TargetFingerprint: reconfResult.Entry.Fingerprint,
	})
	if rmerr != nil {
		t.Fatalf("remove: %v", rmerr)
	}
	if removeResult.Entry.State != persist.StateRemoved {
		t.Fatalf("after remove, entry %s is %s, want removed", removeResult.Entry.ID, removeResult.Entry.State)
	}

	// verify absent
	absentVerdict, aerr := execr.Verify(ctx, removeResult.Entry.Artefacts)
	if aerr != nil || absentVerdict != persistwire.VerdictAbsent {
		t.Fatalf("verify after remove: verdict=%s err=%v, want absent", absentVerdict, aerr)
	}

	// discover reports nothing of ours
	found, derr := persist.Discover(ctx, persist.DiscoverOpts{
		Engagement:    testEngagement,
		EngagementKey: engagementKeyForTest,
		Target:        target,
		Facts:         facts,
		Peer:          "local",
		Scan:          localScanSource{cmd: cmd},
		DBErr:         persist.ErrNoStore,
		OpenFile:      openFile,
	})
	if derr != nil {
		t.Fatalf("discover: %v", derr)
	}
	for _, f := range found {
		if f.Ownership == persist.OwnOursConfirmed || f.Ownership == persist.OwnOursLikely {
			t.Errorf("discover still reports an entry of ours after a clean remove: %+v", f)
		}
	}
}

// triggerShellProfile fires the real trigger a shell-profile artefact
// depends on: a new interactive shell. `-i` makes bash source
// ~/.bashrc/~/.zshrc regardless of whether a tty is attached; stdin is
// explicitly /dev/null so this never blocks waiting for interactive input.
func triggerShellProfile(t *testing.T, home string) {
	t.Helper()
	cmd := exec.Command("bash", "-i", "-c", "true")
	cmd.Env = append(os.Environ(), "HOME="+home)
	cmd.Stdin = nil
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("triggering a new interactive shell to source the profile: %v (output: %s)", err, out)
	}
}

// ---------------------------------------------------------------------------
// TestLiveLinuxPersistSystemdUnitFamily — systemd-user and systemd-system.
// ---------------------------------------------------------------------------

// TestLiveLinuxPersistSystemdUnitFamily is the shell-profile test's twin for
// the systemd-unit family. systemd-system additionally needs root, which
// this harness does not assume: a refusal naming exactly that ("scope=system
// needs root", persist_apply_linux.go's own locate()) is treated as the
// documented environment limit, not a tool defect, and is reported via
// t.Skip rather than papered over. systemd-user additionally needs a real
// user session bus; a failure whose text names the bus rather than the unit
// is the same kind of environment limit (the dispatch's own worked example)
// and is likewise skipped, loudly, with the underlying error kept in the
// skip message.
//
// PERMANENT HARNESS LIMIT (Minor 13, review round): systemd-system has no
// reachable arm in scripts/test/live-test-persist-linux.sh at all, on
// purpose, not merely on the one documented live host. Proving it for real
// needs a host that is BOTH a real systemd AND root — this script's Docker
// arm has neither (no systemd), and its live-VM arm deliberately never
// assumes or requests root on the operator's own machine. That is a
// property of the harness's own design, not a fact about whichever host
// RD_PERSIST_HOST happens to point at; a future host with passwordless sudo
// would still skip here unless this test were changed to actually use it.
func TestLiveLinuxPersistSystemdUnitFamily(t *testing.T) {
	requireLive(t)

	cmd := command.NewPersistCommand()
	execr := newLocalExecutor(cmd, "systemd-unit")
	persist.Register("systemd-unit", execr)

	for _, techID := range []string{"systemd-user", "systemd-system"} {
		t.Run(techID, func(t *testing.T) {
			runSystemdUnitRoundTrip(t, cmd, execr, techID)
		})
	}
}

func runSystemdUnitRoundTrip(t *testing.T, cmd *command.PersistCommand, execr persist.Executor, techID string) {
	t.Helper()
	ctx := context.Background()
	technique, ok := persist.ByID(techID)
	if !ok {
		t.Fatalf("no such technique %q in the catalogue", techID)
	}

	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", bin, err)
	}
	// Deliberately NOT sandboxing $HOME here, unlike the shell-profile
	// round trip above: `systemctl --user` talks to the ALREADY-RUNNING
	// per-UID user manager, whose unit search path was fixed from ITS OWN
	// startup environment, not this process's. Overriding $HOME for this
	// test process writes the unit file to a path the running manager
	// never searches, and "enable --now" fails with "Unit X.service does
	// not exist" — confirmed by hand against this exact host before this
	// comment was written. That is a property of how systemd --user
	// works, not a defect in persist_apply_linux.go (which writes exactly
	// where the real $HOME says to, matching what a real operator's
	// unsandboxed process would do) and not one this test can route
	// around except by using the real $HOME, same as production would.
	// Randomised unit names (the catalogue's own Randomize:true on "name")
	// keep this from colliding with anything real, and every artefact
	// this test creates is removed in t.Cleanup below, Skip included.

	ledgerPath := filepath.Join(dir, "persistence.json")
	openFile := openFileLedgerAt(ledgerPath)

	hbA := filepath.Join(dir, "hb-a")
	hbB := filepath.Join(dir, "hb-b")
	payloadA := filepath.Join(bin, "hb-a.sh")
	payloadB := filepath.Join(bin, "hb-b.sh")
	writeExecutableScript(t, payloadA, loopingHeartbeatScript(hbA))
	writeExecutableScript(t, payloadB, loopingHeartbeatScript(hbB))

	facts, err := localHostFacts(cmd)
	if err != nil {
		t.Fatalf("facts: %v", err)
	}
	target := "live-round-trip-" + techID

	installOpts := func(payload string) persist.Opts {
		return persist.Opts{
			Technique:        technique,
			Params:           map[string]string{"payload": payload},
			EngagementKey:    engagementKeyForTest,
			Engagement:       testEngagement,
			Facts:            facts,
			Peer:             "local",
			Target:           target,
			InstalledBy:      "task17-live-test",
			DBErr:            persist.ErrNoStore,
			OpenFile:         openFile,
			AcceptNoCallback: true,
		}
	}

	installResult, ierr := persist.Install(ctx, installOpts(payloadA))
	if ierr != nil {
		// Important 2 (review round): whatever this branch turns out to be
		// — a clean root refusal with nothing written, a no-session-bus
		// failure with a real file landed, or something this test has
		// never seen before — localExecutor.Install may have recovered a
		// real, on-disk artefact from the error text (R29/R30) before this
		// point. Attempting cleanup FIRST, unconditionally, on every
		// failure path, is cheap (cleanupStrandedUnit itself no-ops when
		// there is nothing to remove) and is the only way a stranded unit
		// file never survives past this function, regardless of which
		// branch below actually explains the failure.
		cleanupStrandedUnit(ctx, t, execr, installResult)
		if strings.Contains(ierr.Error(), "not feasible on this host") && strings.Contains(ierr.Error(), "needs root") {
			t.Skipf("environment limit: %s needs root and this test does not run as root — not a tool defect: %v", techID, ierr)
		}
		if looksLikeNoSessionBus(ierr) {
			t.Skipf("environment limit: no user session bus available for `systemctl --user` — not a tool defect: %v", ierr)
		}
		t.Fatalf("install: %v (damage=%v)", ierr, installResult.Damage)
	}
	t.Cleanup(func() {
		ledger, _, oerr := openFile()
		if oerr != nil {
			return
		}
		if e, gerr := ledger.Get(installResult.Entry.ID); gerr == nil && e.State != persist.StateRemoved {
			_ = execr.Remove(ctx, e.Artefacts)
		}
	})

	verdict, verr := execr.Verify(ctx, installResult.Entry.Artefacts)
	if verr != nil || verdict != persistwire.VerdictPresent {
		t.Fatalf("verify after install: verdict=%s err=%v, want present", verdict, verr)
	}

	// --verify-callback once per family: the systemd-user leg carries it
	// (systemd-system would need root AND a session bus together, and the
	// user leg already proves the family's trigger fires for real).
	if techID == "systemd-user" {
		installedAt := installResult.Entry.InstalledAt
		if !waitForFileNewerThan(hbA, installedAt, 5*time.Second) {
			t.Fatalf("heartbeat %s was never written after install (%s) — the unit never actually ran", hbA, installedAt)
		}
		ledger, _, lerr := openFile()
		if lerr != nil {
			t.Fatalf("opening ledger for verify-callback: %v", lerr)
		}
		cbVerdict, cberr := persist.VerifyCallback(ctx, ledger, installResult.Entry.ID, 10*time.Second, heartbeatCheckinSource{path: hbA})
		if cberr != nil || cbVerdict != persistwire.VerdictPresent {
			t.Fatalf("verify-callback (substituted heartbeat source): verdict=%s err=%v, want present", cbVerdict, cberr)
		}
	}

	reconfResult, rerr := persist.Reconfigure(ctx, installResult.Entry.ID, map[string]string{"payload": payloadB}, persist.ReconfigureOpts{
		EngagementKey:     engagementKeyForTest,
		InstalledBy:       "task17-live-test",
		DBErr:             persist.ErrNoStore,
		OpenFile:          openFile,
		AcceptNoCallback:  true,
		TargetFingerprint: installResult.Entry.Fingerprint,
	})
	if rerr != nil {
		t.Fatalf("reconfigure: %v (damage=%v)", rerr, reconfResult.Damage)
	}
	if reconfResult.Entry.ID == installResult.Entry.ID {
		t.Fatalf("reconfigure kept the same entry ID %s — a discrete kind must get a NEW row", reconfResult.Entry.ID)
	}

	newVerdict, nverr := execr.Verify(ctx, reconfResult.Entry.Artefacts)
	if nverr != nil || newVerdict != persistwire.VerdictPresent {
		t.Fatalf("verify new after reconfigure: verdict=%s err=%v, want present", newVerdict, nverr)
	}
	ledger, _, lerr := openFile()
	if lerr != nil {
		t.Fatalf("opening ledger: %v", lerr)
	}
	oldEntry, gerr := ledger.Get(installResult.Entry.ID)
	if gerr != nil {
		t.Fatalf("re-reading old entry %s: %v", installResult.Entry.ID, gerr)
	}
	if oldEntry.State != persist.StateRemoved {
		t.Fatalf("old entry %s is %s after reconfigure, want removed", oldEntry.ID, oldEntry.State)
	}
	oldVerdict, overr := execr.Verify(ctx, oldEntry.Artefacts)
	if overr != nil || oldVerdict != persistwire.VerdictAbsent {
		t.Fatalf("verify old after reconfigure: verdict=%s err=%v, want absent", oldVerdict, overr)
	}

	removeResult, rmerr := persist.Remove(ctx, reconfResult.Entry.ID, persist.RemoveOpts{
		DBErr:             persist.ErrNoStore,
		OpenFile:          openFile,
		TargetFingerprint: reconfResult.Entry.Fingerprint,
	})
	if rmerr != nil {
		t.Fatalf("remove: %v", rmerr)
	}
	if removeResult.Entry.State != persist.StateRemoved {
		t.Fatalf("after remove, entry %s is %s, want removed", removeResult.Entry.ID, removeResult.Entry.State)
	}

	absentVerdict, aerr := execr.Verify(ctx, removeResult.Entry.Artefacts)
	if aerr != nil || absentVerdict != persistwire.VerdictAbsent {
		t.Fatalf("verify after remove: verdict=%s err=%v, want absent", absentVerdict, aerr)
	}

	found, derr := persist.Discover(ctx, persist.DiscoverOpts{
		Engagement:    testEngagement,
		EngagementKey: engagementKeyForTest,
		Target:        target,
		Facts:         facts,
		Peer:          "local",
		Scan:          localScanSource{cmd: cmd},
		DBErr:         persist.ErrNoStore,
		OpenFile:      openFile,
	})
	if derr != nil {
		t.Fatalf("discover: %v", derr)
	}
	for _, f := range found {
		if f.Ownership == persist.OwnOursConfirmed || f.Ownership == persist.OwnOursLikely {
			t.Errorf("discover still reports an entry of ours after a clean remove: %+v", f)
		}
	}
}

// cleanupStrandedUnit is runSystemdUnitRoundTrip's answer to R29's own
// partial-success shape surfacing here: an install that failed at the
// systemctl step (no session bus) still wrote the unit file to disk and
// recorded it at StateUnknown with real artefacts (markFailed,
// lifecycle.go) before this test ever gets to decide the failure was an
// environment limit. Leaving it there would strand a real file on the host
// across runs, so this reads it straight back out of the ledger and reverts
// it the same way an operator's `persist remove` would.
func cleanupStrandedUnit(ctx context.Context, t *testing.T, execr persist.Executor, result persist.Result) {
	t.Helper()
	if len(result.Entry.Artefacts) == 0 {
		return
	}
	if err := execr.Remove(ctx, result.Entry.Artefacts); err != nil {
		t.Logf("cleanup: could not revert the stranded artefact from a failed (environment-limited) install: %v", err)
	}
}

// ---------------------------------------------------------------------------
// TestLiveLinuxPersistDiscoverRecoversWithoutTheLedger — the brief's second
// scenario, verbatim: delete the ledger, and discover must still find a
// planted artefact of ours as ours-confirmed (via the engagement marker
// alone — Gap 2's classifyHit path with NO ledger row to lean on) and a
// planted foreign unit as unknown-third-party.
// ---------------------------------------------------------------------------

func TestLiveLinuxPersistDiscoverRecoversWithoutTheLedger(t *testing.T) {
	requireLive(t)

	cmd := command.NewPersistCommand()
	execr := newLocalExecutor(cmd, "systemd-unit")
	persist.Register("systemd-unit", execr)

	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", bin, err)
	}
	// Real $HOME, deliberately — see runSystemdUnitRoundTrip's identical
	// comment for why a sandboxed one breaks `systemctl --user` against
	// the already-running per-UID user manager.
	home := os.Getenv("HOME")
	if home == "" {
		t.Skip("environment limit: $HOME is unset, and the systemd-unit family refuses to guess it (persist_apply_linux.go) — nothing to plant a user-scope unit under")
	}

	technique, ok := persist.ByID("systemd-user")
	if !ok {
		t.Fatal("no systemd-user technique in the catalogue")
	}
	payload := filepath.Join(bin, "hb.sh")
	writeExecutableScript(t, payload, loopingHeartbeatScript(filepath.Join(dir, "hb")))

	target := "live-recovery"
	ledgerPath := filepath.Join(dir, "persistence.json")
	openFile := openFileLedgerAt(ledgerPath)
	facts, ferr := localHostFacts(cmd)
	if ferr != nil {
		t.Fatalf("facts: %v", ferr)
	}

	// Install the NORMAL way (persist.Install, not a direct exec.Install
	// bypass): this really does write a ledger row at ledgerPath before
	// the ledger is deleted below, matching the brief's scenario — "delete
	// the ledger" only means something if there was one.
	installResult, ierr := persist.Install(context.Background(), persist.Opts{
		Technique:        technique,
		Params:           map[string]string{"payload": payload},
		EngagementKey:    engagementKeyForTest,
		Engagement:       testEngagement,
		Facts:            facts,
		Peer:             "local",
		Target:           target,
		InstalledBy:      "task17-live-test",
		DBErr:            persist.ErrNoStore,
		OpenFile:         openFile,
		AcceptNoCallback: true,
	})
	if ierr != nil {
		// Important 2's same fix, applied here: attempt cleanup on every
		// failure path, not only the one branch this test happens to name
		// — localExecutor.Install may have recovered a real artefact from
		// the error text regardless of which refusal this turns out to be.
		cleanupStrandedUnit(context.Background(), t, execr, installResult)
		if looksLikeNoSessionBus(ierr) {
			t.Skipf("environment limit: no user session bus available for `systemctl --user` — not a tool defect: %v", ierr)
		}
		t.Fatalf("install (before deleting the ledger): %v (damage=%v)", ierr, installResult.Damage)
	}
	t.Cleanup(func() { _ = execr.Remove(context.Background(), installResult.Entry.Artefacts) })
	if len(installResult.Entry.Artefacts) == 0 {
		t.Fatal("install reported success but recorded no artefact")
	}
	ourLocator := installResult.Entry.Artefacts[0].Locator

	// A planted FOREIGN unit at the same scanned location, no marker — a
	// third party's service, never anything this family installed.
	//
	// Critical (review round): $HOME here is deliberately the operator's
	// REAL home (see the comment above on why this test cannot sandbox
	// it), so writing here must never be able to clobber something that
	// already exists. The name carries a pseudo-random suffix (math/rand,
	// never claimed to be cryptographically unpredictable — nothing here
	// rests on that) to make an accidental collision merely unlikely; the
	// name is not the safety property regardless — O_EXCL is: if a file
	// at this exact path already exists for any reason, this refuses to
	// touch it at all (collision or not, created by this family or by
	// something else entirely) rather than truncating and later deleting
	// content it did not create. The cleanup is registered ONLY once
	// creation is confirmed to have happened right here, in this call —
	// never unconditionally — so a skip never runs a removal it never had
	// an exclusive write to pair with.
	foreignPath := filepath.Join(home, ".config", "systemd", "user",
		fmt.Sprintf("totally-unrelated-thing-%x.service", rand.Int64()))
	if err := os.MkdirAll(filepath.Dir(foreignPath), 0o755); err != nil {
		t.Fatalf("mkdir for foreign unit: %v", err)
	}
	foreignBody := "[Unit]\nDescription=Totally Unrelated Thing\n\n[Service]\nType=simple\nExecStart=/bin/true\n\n[Install]\nWantedBy=default.target\n"
	foreignFile, err := os.OpenFile(foreignPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		if os.IsExist(err) {
			t.Skipf("environment limit: %s already exists in the real $HOME and this test refuses to touch a path it did not create: %v", foreignPath, err)
		}
		t.Fatalf("creating foreign unit: %v", err)
	}
	// Only now — the file is confirmed newly created by THIS call — is
	// removing it ever safe to register.
	t.Cleanup(func() { _ = os.Remove(foreignPath) })
	if _, err := foreignFile.WriteString(foreignBody); err != nil {
		foreignFile.Close()
		t.Fatalf("writing foreign unit: %v", err)
	}
	if err := foreignFile.Close(); err != nil {
		t.Fatalf("closing foreign unit: %v", err)
	}

	// "delete the ledger" — literally. The row Install just wrote is gone
	// with it; only the real artefact and its marker remain on the host.
	if err := os.Remove(ledgerPath); err != nil {
		t.Fatalf("deleting the ledger: %v", err)
	}

	found, derr := persist.Discover(context.Background(), persist.DiscoverOpts{
		Engagement:    testEngagement,
		EngagementKey: engagementKeyForTest,
		Target:        target,
		Facts:         facts,
		Peer:          "local",
		Scan:          localScanSource{cmd: cmd},
		DBErr:         persist.ErrNoStore,
		OpenFile:      openFileLedgerAt(ledgerPath),
	})
	if derr != nil {
		t.Fatalf("discover (ledger deleted): %v", derr)
	}

	var sawOurs, sawForeign bool
	for _, f := range found {
		switch f.Locator {
		case ourLocator:
			sawOurs = true
			if f.Ownership != persist.OwnOursConfirmed {
				t.Errorf("our own planted artefact classified as %s, want ours-confirmed (why: %s)", f.Ownership, f.Why)
			}
		case foreignPath:
			sawForeign = true
			if f.Ownership != persist.OwnUnknownThirdParty {
				t.Errorf("the foreign unit classified as %s, want unknown-third-party (why: %s)", f.Ownership, f.Why)
			}
		}
	}
	if !sawOurs {
		t.Errorf("discover did not report our own planted artefact (%s) at all — found: %+v", ourLocator, found)
	}
	if !sawForeign {
		t.Errorf("discover did not report the planted foreign unit (%s) at all — found: %+v", foreignPath, found)
	}
}
