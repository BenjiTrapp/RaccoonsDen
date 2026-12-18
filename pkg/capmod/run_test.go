package capmod_test

// Tests for the Class II sidecar runner. The module under test is a real
// executable built in TestMain and run through the real exec path (memfd on
// Linux, a temp file on Windows): a mock runner would only prove the tests
// agree with themselves.
//
// What each platform reaches (the tier is stated here because it is easy to
// round up): on Linux every test below EXECUTES the runner. On Windows the
// same tests would run but have not been run by this plan. On every other
// platform only TestUnsupportedPlatformSaysSo runs and the rest skip: the code
// compiles there, nothing more.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"internal/sync-mesh/pkg/capmod"
)

// moduleExe is the compiled test module, nil where the runner is unsupported.
var moduleExe []byte

func runnerSupported() bool { return runtime.GOOS == "linux" || runtime.GOOS == "windows" }

func TestMain(m *testing.M) {
	if runnerSupported() {
		exe, err := buildTestModule()
		if err != nil {
			fmt.Fprintln(os.Stderr, "capmod tests: cannot build the test module:", err)
			os.Exit(1)
		}
		moduleExe = exe
	}
	os.Exit(m.Run())
}

func buildTestModule() ([]byte, error) {
	dir, err := os.MkdirTemp("", "capmod-testmodule-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	out := filepath.Join(dir, "testmodule")
	if runtime.GOOS == "windows" {
		out += ".exe"
	}
	// CGO off: a memfd-exec'd binary must not depend on a dynamic loader or libc
	// being present, and the test image may be musl or glibc.
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-o", out, "./testdata/testmodule")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("go build: %v\n%s", err, b)
	}
	return os.ReadFile(out)
}

func needRunner(t *testing.T) {
	t.Helper()
	if !runnerSupported() {
		t.Skipf("the runner is not supported on %s; this platform reaches 'compiled' only, not 'executed'", runtime.GOOS)
	}
}

// runHost is the agent side: it records what the module asked for.
type runHost struct {
	mu       sync.Mutex
	scope    map[string]bool
	loot     []string
	progress []string
}

func (h *runHost) ScopeCheck(target string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.scope[target]
}
func (h *runHost) LootWrite(kind string, data []byte) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.loot = append(h.loot, fmt.Sprintf("%s:%x", kind, data))
	return nil
}
func (h *runHost) MeshDial(hops []string, addr string) (net.Conn, error) {
	return nil, errors.New("runHost: no mesh")
}
func (h *runHost) Progress(text string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.progress = append(h.progress, text)
}
func (h *runHost) progressLines() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.progress...)
}

// runMode runs the test module in one of its modes and bounds the whole call,
// so a runner that fails to enforce its own timeout fails the test instead of
// hanging the suite.
func runMode(t *testing.T, mode, args string, h capmod.Host, o capmod.RunOptions) (capmod.Result, error) {
	t.Helper()
	needRunner(t)
	if h == nil {
		h = &runHost{}
	}
	if o.Argv0 == "" {
		o.Argv0 = "kworker/u8:3"
	}
	type out struct {
		res capmod.Result
		err error
	}
	done := make(chan out, 1)
	go func() {
		r, err := capmod.RunModule(context.Background(), moduleExe, capmod.Task{Command: mode, Args: args}, h, o)
		done <- out{r, err}
	}()
	select {
	case o := <-done:
		return o.res, o.err
	case <-time.After(60 * time.Second):
		t.Fatalf("RunModule(%s) did not return within 60s: its own timeout (%v) is not being enforced, and an operator would see a dead agent", mode, o.Timeout)
		return capmod.Result{}, nil
	}
}

func mustFail(t *testing.T, res capmod.Result, err error, what string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: RunModule reported success (result %+v); the operator would believe the module ran", what, res)
	}
	if res != (capmod.Result{}) {
		t.Errorf("%s: an error came back alongside a non-empty result %+v; a caller that ignores err would act on a failed run", what, res)
	}
}

// Review Focus 4 — a hung module must be nameable, not just absent.
func TestHungModuleTimesOutNamingTheModule(t *testing.T) {
	const argv0 = "recon-sidecar"
	start := time.Now()
	res, err := runMode(t, "hang", "", nil, capmod.RunOptions{Timeout: 200 * time.Millisecond, Argv0: argv0})
	mustFail(t, res, err, "a module that never answers")
	if !errors.Is(err, capmod.ErrModuleTimeout) {
		t.Fatalf("a hung module returned %v, want ErrModuleTimeout — the caller could not tell a hang from any other failure", err)
	}
	if !strings.Contains(err.Error(), argv0) {
		t.Errorf("the timeout error %q does not name the module %q: 'something timed out' is exactly the message that cost 20 minutes of confusion", err, argv0)
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("a 200ms timeout took %v to be reported; the operator would still see a dead agent", took)
	}
}

func TestModuleThatExitsWithoutAResultIsAnError(t *testing.T) {
	const argv0 = "quiet-module"
	res, err := runMode(t, "noresult", "", nil, capmod.RunOptions{Argv0: argv0})
	mustFail(t, res, err, "a module that exits 0 having written nothing")
	if !strings.Contains(err.Error(), argv0) || !strings.Contains(err.Error(), "without writing a result") {
		t.Errorf("error %q must name %q and say it exited without a result — an empty success here would read as 'ran, found nothing'", err, argv0)
	}
	if errors.Is(err, capmod.ErrModuleTimeout) {
		t.Errorf("a module that exited was reported as a timeout: %v", err)
	}
}

func TestStderrAppearsInTheError(t *testing.T) {
	const argv0 = "noisy-module"
	res, err := runMode(t, "stderr-exit1", "disk on fire", nil, capmod.RunOptions{Argv0: argv0})
	mustFail(t, res, err, "a module that writes to stderr and exits 1")
	for _, want := range []string{argv0, "disk on fire", "exit status 1"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q: the operator is left to guess why the module died", err, want)
		}
	}
}

func TestPSKIsNotOnArgv(t *testing.T) {
	const psk = "hunter2-correct-horse-battery"
	res, err := runMode(t, "report-self", "", nil, capmod.RunOptions{Argv0: "psk-probe", PSK: psk})
	if err != nil {
		t.Fatalf("RunModule: %v", err)
	}
	var self struct {
		Args    []string `json:"args"`
		Cmdline string   `json:"cmdline"`
		PSKEnv  string   `json:"psk_env"`
	}
	if err := json.Unmarshal([]byte(res.Output), &self); err != nil {
		t.Fatalf("module report %q: %v", res.Output, err)
	}
	if strings.Contains(strings.Join(self.Args, " "), psk) || strings.Contains(self.Cmdline, psk) {
		t.Errorf("the PSK is on the module's argv (args %q, cmdline %q): any local user can read it with ps", self.Args, self.Cmdline)
	}
	if self.PSKEnv != psk {
		t.Errorf("the module sees %s=%q, want the PSK: it has no other way to receive it", capmod.PSKEnv, self.PSKEnv)
	}
	if runtime.GOOS == "linux" && self.Cmdline == "" {
		t.Error("the module could not read its own /proc/self/cmdline, so the argv check above proved nothing")
	}
}

func TestNoPSKLeavesNoEnvironmentEntry(t *testing.T) {
	t.Setenv(capmod.PSKEnv, "inherited-from-the-agent")
	res, err := runMode(t, "report-self", "", nil, capmod.RunOptions{Argv0: "psk-probe"})
	if err != nil {
		t.Fatalf("RunModule: %v", err)
	}
	if strings.Contains(res.Output, "inherited-from-the-agent") {
		t.Errorf("a PSK from the agent's own environment leaked into a module that was given none: %s", res.Output)
	}
}

func TestUnsupportedPlatformSaysSo(t *testing.T) {
	if runnerSupported() {
		t.Skipf("%s supports the runner", runtime.GOOS)
	}
	res, err := capmod.RunModule(context.Background(), []byte("irrelevant"), capmod.Task{Command: "x"}, &runHost{},
		capmod.RunOptions{Argv0: "some-module"})
	mustFail(t, res, err, "an unsupported platform")
	if !errors.Is(err, capmod.ErrUnsupportedPlatform) || !strings.Contains(err.Error(), "not supported on this platform") {
		t.Errorf("error %q must say the platform is unsupported — a silent no-op would look like a module that ran", err)
	}
	if !strings.Contains(err.Error(), "some-module") {
		t.Errorf("error %q does not name the module", err)
	}
}

func TestResultComesBackAndTaskArgsSurviveIntact(t *testing.T) {
	args := "say \"hi\"\nthere café 🦝"
	res, err := runMode(t, "echo", args, nil, capmod.RunOptions{})
	if err != nil {
		t.Fatalf("RunModule: %v", err)
	}
	if res.Output != "echo:"+args || res.Err != "" {
		t.Errorf("result %+v, want the echo of the task args", res)
	}
}

func TestModuleReportedFailureIsAResultNotATransportError(t *testing.T) {
	res, err := runMode(t, "module-error", "target unreachable", nil, capmod.RunOptions{})
	if err != nil {
		t.Fatalf("a module that ran and reported its own failure returned a transport error: %v", err)
	}
	if res.Err != "target unreachable" {
		t.Errorf("Result.Err = %q, want the module's own message; losing it hides why the capability failed", res.Err)
	}
}

func TestHostServicesReachTheAgentHost(t *testing.T) {
	h := &runHost{scope: map[string]bool{"10.0.0.5": true}}
	res, err := runMode(t, "host", "", h, capmod.RunOptions{})
	if err != nil {
		t.Fatalf("RunModule: %v", err)
	}
	if res.Output != "in=true out=false" || res.Err != "" {
		t.Errorf("result %+v: the module did not get the scope answers the host gave", res)
	}
	if got := h.loot; len(got) != 1 || got[0] != "ntds:010203" {
		t.Errorf("host saw loot %v, want [ntds:010203]; collected data would be lost", got)
	}
	if got := h.progressLines(); len(got) != 1 || got[0] != "scanning 3/9" {
		t.Errorf("host saw progress %v", got)
	}
}

func TestLargeTaskAndLargeResultSurvive(t *testing.T) {
	// Bigger than any pipe buffer, so the task write has to overlap with the
	// module reading it, and the result has to overlap with the agent reading it.
	big := strings.Repeat("a", 1<<20)
	res, err := runMode(t, "echo-len", big, nil, capmod.RunOptions{})
	if err != nil || res.Output != fmt.Sprint(len(big)) {
		t.Fatalf("1 MiB task: result %+v, err %v", res, err)
	}
	res, err = runMode(t, "big-result", fmt.Sprint(1<<20), nil, capmod.RunOptions{})
	if err != nil || len(res.Output) != 1<<20 {
		t.Fatalf("1 MiB result: %d bytes, err %v", len(res.Output), err)
	}
}

func TestOversizedTaskIsRefusedBeforeAnythingRuns(t *testing.T) {
	needRunner(t)
	_, err := capmod.RunModule(context.Background(), moduleExe,
		capmod.Task{Command: "echo", Args: strings.Repeat("a", capmod.MaxFrame)}, &runHost{}, capmod.RunOptions{Argv0: "big-task"})
	if !errors.Is(err, capmod.ErrFrameTooLarge) || !strings.Contains(err.Error(), "big-task") {
		t.Errorf("error %v: a task over the frame cap must be refused by name, not truncated or sent half-way", err)
	}
}

// The oversize-result trace: the module's result cannot fit a frame.
func TestOversizeResultIsAnErrorNamingTheModule(t *testing.T) {
	const argv0 = "chatty-module"

	// Hostile or broken: a header over the cap. The reader refuses it from the
	// header alone and must not wait for 2 MiB that is never coming.
	res, err := runMode(t, "oversize-header", "", nil, capmod.RunOptions{Argv0: argv0, Timeout: 30 * time.Second})
	mustFail(t, res, err, "a frame header over the cap")
	if !errors.Is(err, capmod.ErrFrameTooLarge) || !strings.Contains(err.Error(), argv0) {
		t.Errorf("error %q must wrap ErrFrameTooLarge and name %q", err, argv0)
	}
	if errors.Is(err, capmod.ErrModuleTimeout) {
		t.Errorf("an oversize frame was reported as a timeout: the runner waited instead of refusing at the header")
	}

	// Well-behaved: a Go module cannot send it, and fails visibly.
	res, err = runMode(t, "result-too-big", fmt.Sprint(capmod.MaxFrame), nil, capmod.RunOptions{Argv0: argv0})
	mustFail(t, res, err, "a module whose result does not fit a frame")
	for _, want := range []string{argv0, "exceeds the 2 MiB cap"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q (the module's own stderr should have explained)", err, want)
		}
	}
}

// The crash trace.
func TestCrashingModuleIsAnErrorNamingTheModule(t *testing.T) {
	const argv0 = "fragile-module"
	res, err := runMode(t, "panic", "kaboom", nil, capmod.RunOptions{Argv0: argv0})
	mustFail(t, res, err, "a module that panics")
	for _, want := range []string{argv0, "kaboom", "exit status 2"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}

	// Dying inside a frame is a short frame, not a result.
	res, err = runMode(t, "short-frame", "", nil, capmod.RunOptions{Argv0: argv0})
	mustFail(t, res, err, "a module cut off mid-frame")
	if !errors.Is(err, capmod.ErrShortFrame) || !strings.Contains(err.Error(), argv0) {
		t.Errorf("error %q must wrap ErrShortFrame and name %q: a fragment must never be mistaken for a result", err, argv0)
	}
}

func TestNonZeroExitAfterAResultIsStillAnError(t *testing.T) {
	const argv0 = "sloppy-module"
	res, err := runMode(t, "exit-after-result", "", nil, capmod.RunOptions{Argv0: argv0})
	mustFail(t, res, err, "a module that wrote a result and then exited 3")
	for _, want := range []string{argv0, "exit status 3", "cleanup failed"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
}

func TestFrameAfterTheResultIsAnError(t *testing.T) {
	res, err := runMode(t, "frame-after-result", "", nil, capmod.RunOptions{Argv0: "two-results"})
	mustFail(t, res, err, "a module that writes two results")
	if !strings.Contains(err.Error(), "two-results") || !strings.Contains(err.Error(), "after its result") {
		t.Errorf("error %q: which of two results is the real one is unknowable, so it must be a failure naming the module", err)
	}
}

func TestUnrecognisedFrameEndsTheRunNamingTheModule(t *testing.T) {
	res, err := runMode(t, "unrecognised-frame", "", nil, capmod.RunOptions{Argv0: "garbled", Timeout: 30 * time.Second})
	mustFail(t, res, err, "a frame that is neither a service call nor a result")
	if !errors.Is(err, capmod.ErrMalformedRequest) || !strings.Contains(err.Error(), "garbled") {
		t.Errorf("error %q must wrap ErrMalformedRequest and name the module", err)
	}
	if errors.Is(err, capmod.ErrModuleTimeout) {
		t.Errorf("a malformed frame was reported as a timeout; the runner kept waiting on a conversation it could no longer trust")
	}
}

func TestUnreadableResultIsAnError(t *testing.T) {
	res, err := runMode(t, "unreadable-result", "", nil, capmod.RunOptions{Argv0: "bad-types", Timeout: 30 * time.Second})
	mustFail(t, res, err, "a result whose output is not a string")
	if !strings.Contains(err.Error(), "bad-types") || !strings.Contains(err.Error(), "result") {
		t.Errorf("error %q must name the module and say its result was unreadable", err)
	}
}

func TestModuleThatHangsAfterItsResultTimesOut(t *testing.T) {
	res, err := runMode(t, "hang-after-result", "", nil, capmod.RunOptions{Argv0: "lingerer", Timeout: 300 * time.Millisecond})
	mustFail(t, res, err, "a module that wrote its result and then never exited")
	if !errors.Is(err, capmod.ErrModuleTimeout) || !strings.Contains(err.Error(), "lingerer") {
		t.Errorf("error %q must be a timeout naming the module", err)
	}
	if !strings.Contains(err.Error(), "result") {
		t.Errorf("error %q should say the result had arrived, so the operator knows the work finished", err)
	}
}

func TestCancelledContextNamesTheModule(t *testing.T) {
	needRunner(t)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(200 * time.Millisecond); cancel() }()
	res, err := capmod.RunModule(ctx, moduleExe, capmod.Task{Command: "hang"}, &runHost{}, capmod.RunOptions{Argv0: "cancelled-module"})
	mustFail(t, res, err, "a cancelled run")
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "cancelled-module") {
		t.Errorf("error %q must wrap context.Canceled and name the module", err)
	}
	if errors.Is(err, capmod.ErrModuleTimeout) {
		t.Errorf("an operator cancel was reported as a timeout")
	}
}

func TestStderrIsBoundedAndCannotInjectTerminalControl(t *testing.T) {
	res, err := runMode(t, "stderr-exit1", "\x1b[31mred\x1b[0m\x07", nil, capmod.RunOptions{Argv0: "escapist"})
	mustFail(t, res, err, "a module with control sequences in stderr")
	if strings.ContainsAny(err.Error(), "\x1b\x07") {
		t.Errorf("error %q carries raw control bytes from the module: printing it would let a module drive the operator's terminal", err)
	}

	res, err = runMode(t, "stderr-flood", "", nil, capmod.RunOptions{Argv0: "flooder"})
	mustFail(t, res, err, "a module flooding stderr")
	if len(err.Error()) > 8<<10 {
		t.Errorf("error is %d bytes: a module can bury the agent's log in its own stderr", len(err.Error()))
	}
}

func TestRefusesInputsThatCouldNeverRun(t *testing.T) {
	needRunner(t)
	ok := capmod.Task{Command: "echo"}
	o := capmod.RunOptions{Argv0: "refused"}
	cases := []struct {
		name string
		exe  []byte
		task capmod.Task
		host capmod.Host
		want string
	}{
		// OpenModule accepts an operator-signed empty payload, so emptiness
		// reaches this layer and must be refused here, by name.
		{"empty executable", nil, ok, &runHost{}, "empty"},
		{"not an executable image", []byte("#!/bin/sh\necho hi\n"), ok, &runHost{}, "not an"},
		{"no command", moduleExe, capmod.Task{}, &runHost{}, "no command"},
		// A nil Host would be a nil dereference in the agent the first time
		// the module made a service call.
		{"nil host", moduleExe, ok, nil, "Host"},
	}
	for _, c := range cases {
		res, err := capmod.RunModule(context.Background(), c.exe, c.task, c.host, o)
		if err == nil || res != (capmod.Result{}) {
			t.Errorf("%s: RunModule returned %+v, %v; want a refusal", c.name, res, err)
			continue
		}
		if !strings.Contains(err.Error(), "refused") || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q must name the module and contain %q", c.name, err, c.want)
		}
	}
}

func TestEmptyArgv0StillNamesTheModuleSomehow(t *testing.T) {
	needRunner(t)
	_, err := capmod.RunModule(context.Background(), moduleExe, capmod.Task{Command: "noresult"}, &runHost{}, capmod.RunOptions{})
	if err == nil || !strings.Contains(err.Error(), "capmod-module") {
		t.Errorf("error %v: with no Argv0 the error must still carry a module name, not an empty %q", err, "")
	}
}

// invocationOutcome names a RunModule result by the vectors' outcome code. The
// matching on Go's wording is Go's business, as with bakedErrCode: the vectors
// carry only the code.
func invocationOutcome(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, capmod.ErrMalformedRequest):
		return "unrecognised-frame"
	case strings.Contains(err.Error(), "after its result"):
		return "frame-after-result"
	case strings.Contains(err.Error(), "without writing a result"):
		return "no-result"
	case strings.Contains(err.Error(), "exit status"):
		return "non-zero-exit"
	}
	return "other: " + err.Error()
}

// replayInvocation runs a committed invocation vector against the real runner:
// a real process plays the module's side and checks the agent's frames against
// the contract byte for byte, so a runner that sent the task late, or sent
// something first, fails here and not in the field. Skipped (not passed)
// where there is no runner.
func replayInvocation(t *testing.T, iv InvocationVec) {
	t.Helper()
	needRunner(t)
	script, err := json.Marshal(map[string]any{"steps": iv.Steps, "exit": iv.ModuleExit})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CAPMOD_TEST_SCRIPT", string(script))

	// The script module sees exactly the vector's task (its command is not a
	// test mode: CAPMOD_TEST_SCRIPT switches the module into playback).
	h := &vecHost{spec: iv.Host}
	res, err := capmod.RunModule(context.Background(), moduleExe, mustTask(t, iv.Steps[0].JSON), h,
		capmod.RunOptions{Argv0: "vector-module", Timeout: 30 * time.Second})
	if got := invocationOutcome(err); got != iv.Outcome {
		t.Fatalf("the runner concluded %q (%v), contract says %q", got, err, iv.Outcome)
	}
	if iv.Outcome == "ok" {
		if iv.Result == nil || res != *iv.Result {
			t.Errorf("result %+v, contract says %+v", res, iv.Result)
		}
	} else if res != (capmod.Result{}) {
		t.Errorf("a failed invocation returned a result %+v", res)
	} else if !strings.Contains(err.Error(), "vector-module") {
		t.Errorf("error %q does not name the module", err)
	}
	got := h.recorded()
	if len(got) != len(iv.HostCalls) || (len(got) > 0 && !reflect.DeepEqual(got, iv.HostCalls)) {
		t.Errorf("the host saw %+v, contract says %+v", got, iv.HostCalls)
	}
}

func mustTask(t *testing.T, j string) capmod.Task {
	t.Helper()
	var task capmod.Task
	if err := json.Unmarshal([]byte(j), &task); err != nil {
		t.Fatalf("task %s: %v", j, err)
	}
	return task
}

// blockingHost is a Host whose LootWrite does not return until released: the
// stuck Host method ServeHost documents it cannot interrupt.
type blockingHost struct {
	*runHost
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func newBlockingHost(t *testing.T) *blockingHost {
	t.Helper()
	h := &blockingHost{runHost: &runHost{}, entered: make(chan struct{}), release: make(chan struct{})}
	// Let the stuck call finish when the test is over, so the test itself does
	// not leak the goroutine it is demonstrating.
	t.Cleanup(func() { close(h.release) })
	return h
}

func (h *blockingHost) LootWrite(kind string, data []byte) error {
	h.once.Do(func() { close(h.entered) })
	<-h.release
	return nil
}

// A Host call that outlives the module cannot be stopped, so the runner stops
// waiting for it. That must never be silent, success included: after RunModule
// returns, host code is still running against the Host the caller passed in,
// and a caller that does not know cannot tear that Host down safely.
func TestAbandonedHostCallIsReportedOnASuccessfulRun(t *testing.T) {
	defer capmod.SetHostPatience(300 * time.Millisecond)()
	h := newBlockingHost(t)
	res, err := runMode(t, "fire-and-forget", "result", h, capmod.RunOptions{Argv0: "impatient"})
	select {
	case <-h.entered:
	default:
		t.Fatal("the Host method was never entered, so this test exercised nothing")
	}
	if err == nil {
		t.Fatalf("RunModule returned (%+v, nil) while a Host call was still running: the caller has no way to know its Host is still in use", res)
	}
	if !errors.Is(err, capmod.ErrHostAbandoned) || !strings.Contains(err.Error(), "impatient") {
		t.Errorf("error %q must wrap ErrHostAbandoned and name the module", err)
	}
	// The same shape as ErrArtifactLeft: the work finished and its result is
	// real, so it comes back alongside the sentinel.
	if res.Output != "done" || res.Err != "" {
		t.Errorf("result %+v: the module's genuine result was discarded because of the abandoned call", res)
	}
}

func TestAbandonedHostCallIsReportedOnAFailedRunToo(t *testing.T) {
	defer capmod.SetHostPatience(300 * time.Millisecond)()
	h := newBlockingHost(t)
	res, err := runMode(t, "fire-and-forget", "none", h, capmod.RunOptions{Argv0: "impatient"})
	mustFail(t, res, err, "a module that sent a request and exited without a result")
	if !errors.Is(err, capmod.ErrHostAbandoned) || !strings.Contains(err.Error(), "without writing a result") {
		t.Errorf("error %q must carry both the real failure and ErrHostAbandoned", err)
	}
}
