package rlysibling

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// helperEnv makes the test binary act as the sibling when it is re-executed:
// it sleeps until it is signalled, which is what a relay tunnel does from the
// outside. The payload bytes are therefore THIS binary, which matters on
// darwin — a copy of a system binary is SIGKILLed by code signing (measured:
// `cp /bin/sleep` to a temp path and running it exits 137), while a copy of a
// Go-linked binary carries its own ad-hoc signature and runs.
const helperEnv = "RLYSIBLING_TEST_SLEEP"

func TestMain(m *testing.M) {
	if os.Getenv(helperEnv) != "" {
		// The re-executed child. Sleep long enough that nothing in this
		// package can race it, and let Close be the thing that ends it.
		time.Sleep(10 * time.Minute)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// selfImage is the test binary's own bytes, used as the sibling payload.
func selfImage(t *testing.T) []byte {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Skipf("cannot locate the test binary: %v", err)
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Skipf("cannot read the test binary: %v", err)
	}
	return b
}

// launchHelper starts the test binary as a sibling and registers its teardown.
func launchHelper(t *testing.T) *Handle {
	t.Helper()
	t.Setenv(helperEnv, "1") // inherited by the child; see Launch's env contract
	h, err := Launch(context.Background(), selfImage(t), nil)
	if err != nil {
		t.Fatalf("Launch: %v", err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return h
}

// TestSiblingRunsAsASeparateProcess is the design decision made checkable: the
// sibling must be a CHILD PROCESS and must not pass through the in-memory
// loader slot (pkg/bof/inflight.go, CLAUDE.md pitfall 14).
//
// FALSIFICATION: route the launch through the BOF path instead — have Launch
// call bof.RunNamed, or have this package import pkg/bof at all — and the
// dependency assertion below goes red, because an in-memory load would hold
// the one process-global execution slot for the length of the engagement.
func TestSiblingRunsAsASeparateProcess(t *testing.T) {
	h := launchHelper(t)

	if h.PID == os.Getpid() {
		t.Fatal("the sibling shares the caller's PID — it was loaded in-process, not launched")
	}
	if h.PID <= 0 {
		t.Fatalf("Handle.PID = %d, want a real child PID", h.PID)
	}
	if !h.Running() {
		t.Fatalf("the sibling is not running: %v", h.Err())
	}

	// A real OS process, visible to the OS and not to a loader slot.
	if err := processExists(h.PID); err != nil {
		t.Errorf("PID %d is not a live process: %v", h.PID, err)
	}

	// And it must not have gone through the loader slot: this package may not
	// reach pkg/bof at all. Measured with the toolchain rather than asserted
	// in prose.
	for _, dep := range ownCone(t) {
		if dep == "internal/sync-mesh/pkg/bof" || strings.HasPrefix(dep, "internal/sync-mesh/pkg/bof/") {
			t.Errorf("pkg/rlysibling reaches %s — a sibling routed through the in-memory loader "+
				"would hold the one process-global execution slot for the whole engagement", dep)
		}
	}
}

// TestParentNeedsNoRelayCapability holds the point of the whole task: the
// delivering agent is an ORDINARY, untagged build. This test runs untagged
// (the default), so its own compilation is half the proof; the other half is
// that nothing on this path reaches a relayalt-gated package, which would drag
// the relay API strings back into the artefact the build tag exists to keep
// them out of.
func TestParentNeedsNoRelayCapability(t *testing.T) {
	// This file compiles and runs with no build tag at all, and Launch worked
	// above, so the launching half needs no relay capability.
	for _, dep := range ownCone(t) {
		switch dep {
		case "internal/sync-mesh/pkg/rlymesh",
			"internal/sync-mesh/pkg/rlysig",
			"internal/sync-mesh/pkg/rlyback",
			"internal/sync-mesh/pkg/rlycreds":
			t.Errorf("pkg/rlysibling reaches %s — the DELIVERING agent would then carry the relay "+
				"stack it exists to avoid carrying", dep)
		}
	}
	if got := Transport; got != "rly+tcp" {
		t.Errorf("Transport = %q, want rly+tcp (the bridge posture: the sibling keeps a TCP leg "+
			"so it can meet a plain-TCP parent on loopback)", got)
	}
}

// TestLaunchIsFilelessOnLinux: memfd, so the sibling's image never lands on the
// target's filesystem.
//
// IT ALSO MEASURES THE THREE THINGS MEMFD DOES NOT HIDE, which the honesty
// surface (pkg/evasion RestGaps) and ProcessShape both describe as measured —
// and which, until this test was first run on Linux, nothing had measured: the
// `memfd:<label> (deleted)` exe link, the fd-3 pinning that makes
// /proc/self/fd/3 resolve to the anonymous image at execve time, and `comm`
// coming out as the fd NUMBER. The last is the one a rule should key on,
// because argv[0] and the memfd label are operator-chosen and comm is not.
//
// FALSIFICATION: make stageImage write a temp file on Linux too and this goes
// red on all of them — Handle.Fileless, the /proc/<pid>/exe readlink, fd 3 and
// comm.
func TestLaunchIsFilelessOnLinux(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skipf("memfd_create is a Linux facility; on %s the sibling touches disk and "+
			"TestLaunchTouchesDiskElsewhereAndSaysSo covers that", runtime.GOOS)
	}
	h := launchHelper(t)
	if !h.Fileless {
		t.Error("Handle.Fileless is false on linux — the memfd path did not run")
	}
	if h.Path != "" {
		t.Errorf("Handle.Path = %q on linux; a fileless launch has nothing to clean up", h.Path)
	}
	proc := "/proc/" + strconv.Itoa(h.PID)
	link, err := os.Readlink(proc + "/exe")
	if err != nil {
		t.Fatalf("readlink %s/exe: %v", proc, err)
	}
	if !strings.Contains(link, "memfd:") {
		t.Errorf("/proc/%d/exe = %q, want a memfd: anonymous inode", h.PID, link)
	}
	// The fd-3 pinning. Without it /proc/self/fd/3 would not have resolved to
	// the image at execve time and the launch could not have happened at all —
	// but a child that inherited some OTHER fd 3 would still run, so this is
	// asserted rather than inferred from the exec having worked.
	fd3, err := os.Readlink(proc + "/fd/3")
	if err != nil {
		t.Errorf("readlink %s/fd/3: %v — the backing descriptor is not pinned at the child's "+
			"fd 3, which is what /proc/self/fd/3 resolves through", proc, err)
	} else if !strings.Contains(fd3, "memfd:") {
		t.Errorf("/proc/%d/fd/3 = %q, want the anonymous image", h.PID, fd3)
	}
	// comm is the fd number, because the kernel derives it from the basename
	// of the exec path. This is the anchor NOT under the operator's control.
	comm, err := os.ReadFile(proc + "/comm")
	if err != nil {
		t.Fatalf("read %s/comm: %v", proc, err)
	}
	if got := strings.TrimSpace(string(comm)); got != "3" {
		t.Errorf("/proc/%d/comm = %q, want \"3\" — ProcessShape and the honesty surface both tell "+
			"a rule's author that comm comes out as the fd number and is the one anchor the "+
			"operator does not choose", h.PID, got)
	}
}

// TestLaunchTouchesDiskElsewhereAndSaysSo is the OS-asymmetry, reported rather
// than averaged away: there is no memfd outside Linux, so the image is written
// to a file — and the Handle NAMES that file, so the operator can clean up.
//
// FALSIFICATION: drop Path from the Handle (or leave it empty) and the operator
// is left with an executable in a temp directory they were never told about.
func TestLaunchTouchesDiskElsewhereAndSaysSo(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("linux launches from a memfd; TestLaunchIsFilelessOnLinux covers that")
	}
	h := launchHelper(t)
	if h.Fileless {
		t.Errorf("Handle.Fileless is true on %s, where there is no memfd", runtime.GOOS)
	}
	if h.Path == "" {
		t.Fatalf("Handle.Path is empty on %s — the operator is not told which file to remove", runtime.GOOS)
	}
	if !filepath.IsAbs(h.Path) {
		t.Errorf("Handle.Path = %q, want an absolute path (the operator cleans up from elsewhere)", h.Path)
	}
	if _, err := os.Stat(h.Path); err != nil {
		t.Errorf("Handle.Path %q does not exist while the sibling runs: %v", h.Path, err)
	}
	if d := h.Describe(); !strings.Contains(d, h.Path) {
		t.Errorf("Describe() does not name the file it wrote:\n%s", d)
	}
	// Close removes it, so the honest report is "here is the artefact, and it
	// is gone once you close the sibling".
	if err := h.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(h.Path); !os.IsNotExist(err) {
		t.Errorf("Close left %q behind (stat err = %v)", h.Path, err)
	}
}

// TestCloseReapsTheSibling: no orphan, no zombie.
//
// FALSIFICATION: have Close kill without calling Wait and the process stays as
// a zombie, which processExists still finds — so the assertion is on Running()
// AND on the reaped exit state, not on the signal having been sent.
func TestCloseReapsTheSibling(t *testing.T) {
	h := launchHelper(t)
	pid := h.PID

	if err := h.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if h.Running() {
		t.Error("the sibling is still running after Close")
	}
	if !h.Reaped() {
		t.Error("Close returned without reaping the child — a zombie is left in the process table")
	}
	// Close is idempotent: `rly close` twice must not error, and must not kill
	// a PID the OS has since handed to somebody else.
	if err := h.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
	// After reaping, the PID must no longer resolve to a live child of ours.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if err := processExists(pid); err != nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Errorf("PID %d is still present 2s after Close", pid)
}

// TestLaunchDoesNotUseTheCommandsContextAsTheSiblingsLifetime. A peer command's
// context dies with the command; a tunnel must not. This is the bug
// exec.CommandContext would hand us for free.
func TestLaunchDoesNotBindTheSiblingToTheLaunchContext(t *testing.T) {
	t.Setenv(helperEnv, "1")
	ctx, cancel := context.WithCancel(context.Background())
	h, err := Launch(ctx, selfImage(t), nil)
	if err != nil {
		t.Fatalf("Launch: %v", err)
	}
	t.Cleanup(func() { _ = h.Close() })
	cancel() // what happens the moment `rly deliver` returns

	time.Sleep(300 * time.Millisecond)
	if !h.Running() {
		t.Fatalf("cancelling the launch context killed the sibling (%v) — a relay tunnel has to "+
			"outlive the command that asked for it", h.Err())
	}
}

// TestLaunchRefusesAnImageForAnotherOS. A kit built for the wrong OS fails at
// exec with a message about a path, which says nothing useful; the magic check
// names the actual problem before anything is staged.
func TestLaunchRefusesAnImageForAnotherOS(t *testing.T) {
	for _, tc := range []struct {
		name string
		bin  []byte
	}{
		{"empty", nil},
		{"short", []byte{0x7f}},
		{"text", []byte("#!/bin/sh\necho hi\n")},
	} {
		if _, err := Launch(context.Background(), tc.bin, nil); err == nil {
			t.Errorf("Launch(%s) succeeded; want a refusal naming the image format", tc.name)
		}
	}
	// And the per-OS magic is checked as a pure function so every target is
	// covered from one host.
	for _, tc := range []struct {
		goos string
		bin  []byte
		ok   bool
	}{
		{"linux", []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0}, true},
		{"linux", []byte{'M', 'Z', 0, 0, 0, 0, 0, 0}, false},
		{"windows", []byte{'M', 'Z', 0, 0, 0, 0, 0, 0}, true},
		{"windows", []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0}, false},
		{"darwin", []byte{0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0}, true},
		{"darwin", []byte{0xce, 0xfa, 0xed, 0xfe, 0, 0, 0, 0}, true},
		{"darwin", []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0}, false},
	} {
		err := CheckImage(tc.bin, tc.goos)
		if tc.ok && err != nil {
			t.Errorf("CheckImage(%s, % x) = %v, want nil", tc.goos, tc.bin[:4], err)
		}
		if !tc.ok && err == nil {
			t.Errorf("CheckImage(%s, % x) = nil, want a refusal", tc.goos, tc.bin[:4])
		}
	}
}

// TestSiblingArgsCarryNoSecret. The PSK seals every signaling frame and derives
// both rendezvous labels, so the sibling needs it — and it must arrive through
// the inherited environment, never on argv, which `ps` shows to every user on
// the host.
//
// IT TESTS THE OPERATOR-CONTROLLED PATH AND NOT ONLY THE FIXED FLAGS. The first
// version of this test passed `[]string{"-debug"}` as the extras and asserted
// over the result, which only ever measured the two flags this file writes
// itself — it could not see that `extra` was appended verbatim, after the forced
// flags, from a `--arg` that rejected nothing but the empty string. So the
// forbidden list below is fed THROUGH `extra`, which is where an operator's
// tokens actually enter.
func TestSiblingArgsCarryNoSecret(t *testing.T) {
	args, err := SiblingArgs("/ip4/127.0.0.1/tcp/4001/p2p/12D3KooWfake", []string{"-debug"})
	if err != nil {
		t.Fatalf("SiblingArgs with an ordinary extra flag: %v", err)
	}
	joined := strings.Join(args, " ")
	for _, forbidden := range []string{"-psk", "--psk", "MESH_PSK", "-lots-token", "LOTS_TOKEN"} {
		if strings.Contains(joined, forbidden) {
			t.Errorf("SiblingArgs put %q on argv: %q", forbidden, joined)
		}
	}
	if !strings.Contains(joined, "-transport rly+tcp") {
		t.Errorf("SiblingArgs does not force the bridge posture: %q", joined)
	}
	if !strings.Contains(joined, "-bootstrap /ip4/127.0.0.1/tcp/4001/p2p/12D3KooWfake") {
		t.Errorf("SiblingArgs does not hand the sibling its parent's loopback address: %q", joined)
	}
	if !strings.Contains(joined, "-debug") {
		t.Errorf("SiblingArgs dropped the operator's extra flags: %q", joined)
	}

	// The operator-controlled path. Each of these must be REFUSED rather than
	// appended, and the refusal must name the token so an operator who meant
	// well learns which flag and why.
	for _, tok := range []string{
		"-psk", "--psk", "-PSK", "-psk=hunter2",
		"MESH_PSK=hunter2", "-mesh_psk", "-lots-token", "-LOTS_TOKEN", "--token=abc",
	} {
		got, err := SiblingArgs("/ip4/127.0.0.1/tcp/4001/p2p/12D3KooWfake", []string{tok})
		if err == nil {
			t.Errorf("SiblingArgs accepted the operator extra %q and put it on a child's argv: %q — "+
				"`ps` shows argv to every user on the host and the controller records the command "+
				"line it sent", tok, strings.Join(got, " "))
			continue
		}
		if !strings.Contains(err.Error(), "argv") {
			t.Errorf("the refusal for %q does not say why (%v)", tok, err)
		}
	}

	// The OTHER consequence of a blind passthrough, which has nothing to do
	// with secrets: Go's flag package lets a LATER occurrence win, so an extra
	// -transport or -bootstrap would silently override the two flags this
	// function exists to force — producing a sibling with no relay leg, or one
	// pointed at nobody, that still reported as delivered.
	for _, tok := range [][]string{
		{"-transport", "tcp"},
		{"--transport=tcp"},
		{"-bootstrap", "/ip4/203.0.113.7/tcp/4001/p2p/12D3KooWelse"},
	} {
		got, err := SiblingArgs("/ip4/127.0.0.1/tcp/4001/p2p/12D3KooWfake", tok)
		if err == nil {
			t.Errorf("SiblingArgs accepted %q, and Go's flag package lets the LAST occurrence win: "+
				"%q — the sibling would come up without the posture or the pairing this function "+
				"forces and still report as delivered", tok, strings.Join(got, " "))
		}
	}
	// And an ordinary value that merely LOOKS like one of them is still the
	// operator's business: the check is on the flag NAME, not on a substring,
	// or `--arg -rly-signal` style flags would start failing by accident.
	if _, err := SiblingArgs("", []string{"-rly-signal", "transport"}); err != nil {
		t.Errorf("SiblingArgs refused an ordinary flag and its value (%v) — the check must be on "+
			"the flag name, not on a substring", err)
	}
}

// TestRejectExtraArgIsOneTableForBothCallers. The refusal has to happen in the
// flag parser (so the operator learns before a kit crosses the mesh) and in
// SiblingArgs (so it cannot be bypassed by a caller who forgot), and those must
// not be two lists that can drift.
func TestRejectExtraArgIsOneTableForBothCallers(t *testing.T) {
	for name := range forbiddenExtraArgs {
		if err := RejectExtraArg("-" + name); err == nil {
			t.Errorf("RejectExtraArg(-%s) = nil, but it is in forbiddenExtraArgs", name)
		}
		if _, err := SiblingArgs("", []string{"--" + name}); err == nil {
			t.Errorf("SiblingArgs accepted --%s, which RejectExtraArg refuses — the boundary "+
				"check and the table have drifted apart", name)
		}
	}
	// Every reason must actually be a reason. A refusal that says only "no"
	// sends the operator looking for a workaround, and for -psk the workaround
	// they find is worse than the flag.
	for name, why := range forbiddenExtraArgs {
		if len(why) < 40 {
			t.Errorf("forbiddenExtraArgs[%q] = %q, which is not a reason", name, why)
		}
	}
}

// TestProcessShapeDescribesWhatTheDetectionRuleNeeds. The loudest artefact this
// feature produces is the parent/child relationship, and the rule for exactly
// that shape is now written (detection/sigma/teams_relay_sibling_process.yml).
// This is the guard that the description the rule's author reads stays accurate
// and stays per-OS.
//
// BOTH LOOPBACK FAMILIES ARE ASSERTED, and that is not pedantry: this text is
// the rule author's spec, it once named only 127.0.0.1, and the clause written
// from it keyed only on /ip4/ — so on a parent whose loopback mesh leg is
// v6-only the shipped rule was silent. pkg/command/rly.go pickLoopbackAddr
// accepts `/ip4/127.0.0.1/tcp/` OR `/ip6/::1/tcp/` and hands over whichever
// the parent is listening on, so a description missing one of them produces a
// rule missing one of them.
//
// FALSIFICATION: drop either multiaddr family from ProcessShape and this goes
// red naming the one that went.
func TestProcessShapeDescribesWhatTheDetectionRuleNeeds(t *testing.T) {
	for _, goos := range []string{"linux", "windows", "darwin"} {
		s := ProcessShape(goos)
		for _, must := range []string{"child", "/ip4/127.0.0.1/tcp/", "/ip6/::1/tcp/", Transport} {
			if !strings.Contains(s, must) {
				t.Errorf("ProcessShape(%s) does not mention %q:\n%s", goos, must, s)
			}
		}
		if goos == "linux" {
			if !strings.Contains(s, "memfd:") {
				t.Errorf("ProcessShape(linux) does not name the memfd exe link:\n%s", s)
			}
		} else if !strings.Contains(s, "disk") {
			t.Errorf("ProcessShape(%s) does not say the image lands on disk:\n%s", goos, s)
		}
	}
	// The three answers must actually differ, or the per-OS parameter is
	// decoration and the rule's author is reading an average.
	if ProcessShape("linux") == ProcessShape("windows") {
		t.Error("ProcessShape does not vary by OS — delivery is OS-asymmetric and the rule's shape with it")
	}
}

// ownCone is this package's in-module dependency closure, measured with the
// toolchain. It skips rather than fails without a toolchain, so a test binary
// run on a host without Go does not report a violation it could not measure.
func ownCone(t *testing.T) []string {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not available")
	}
	cmd := exec.Command(goBin, "list", "-deps", "internal/sync-mesh/pkg/rlysibling")
	cmd.Dir = "../.."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	var deps []string
	for _, p := range strings.Fields(string(out)) {
		if strings.HasPrefix(p, "internal/sync-mesh/") {
			deps = append(deps, p)
		}
	}
	if len(deps) == 0 {
		t.Fatal("go list resolved no in-module dependencies — the query is wrong, not the graph")
	}
	return deps
}
