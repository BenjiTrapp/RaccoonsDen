package command

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"internal/sync-mesh/pkg/capmod"
	"internal/sync-mesh/pkg/signing"
)

// These tests live in package command (not command_test) because the property
// under test is what happens to REGISTERED capStubs, and registerStubs and the
// executor's fallback are unexported. They build the stubs the way a scoped
// build's caps_<group>_off.go does, so they do not depend on build tags.

const modPSK = "psk-module-commands"

// --- trust anchors -----------------------------------------------------------

// Trust is process-global and append-only (signing.AddOperatorKey), so the two
// operators are installed once and shared by every test in this file.
var (
	opOnce sync.Once
	opA    ed25519.PrivateKey
	opB    ed25519.PrivateKey
	kidA   string
	kidB   string
)

func operators(t *testing.T) {
	t.Helper()
	opOnce.Do(func() {
		for _, dst := range []struct {
			priv *ed25519.PrivateKey
			kid  *string
		}{{&opA, &kidA}, {&opB, &kidB}} {
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatalf("keygen: %v", err)
			}
			b64 := base64.StdEncoding.EncodeToString(pub)
			if err := signing.AddOperatorKey(b64); err != nil {
				t.Fatalf("AddOperatorKey: %v", err)
			}
			*dst.priv, *dst.kid = priv, signing.OperatorID(b64)
		}
	})
	if opA == nil || opB == nil || kidA == "" || kidB == "" || kidA == kidB {
		t.Fatal("the two trusted operators were not installed; signer pinning cannot be tested")
	}
}

// --- doubles -----------------------------------------------------------------

// countingSource serves one blob for ANY id and counts the asks, which is what
// lets a test say "the module plane was never consulted" rather than merely
// "an error came back".
type countingSource struct {
	mu    sync.Mutex
	blob  []byte
	err   error
	calls int
}

func (s *countingSource) Fetch(context.Context, capmod.ModuleID) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.err != nil {
		return nil, s.err
	}
	return s.blob, nil
}

func (s *countingSource) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

type nopHost struct{}

func (nopHost) ScopeCheck(string) bool                      { return true }
func (nopHost) LootWrite(string, []byte) error              { return nil }
func (nopHost) MeshDial([]string, string) (net.Conn, error) { return nil, errors.New("no dial") }
func (nopHost) Progress(string)                             {}

// recordingCommand stands in for Executor.fallback. A refused module command
// must never reach it: that fallback is `/bin/sh -c <payload>`.
type recordingCommand struct {
	mu    sync.Mutex
	calls []string
}

func (r *recordingCommand) Name() string        { return "recording-fallback" }
func (r *recordingCommand) Description() string { return "records fallback invocations" }
func (r *recordingCommand) Execute(_ context.Context, raw string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, raw)
	return "", nil
}
func (r *recordingCommand) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
}

// fakeRunner replaces capmod.RunModule for the tests that are about WHAT the
// command hands the runner rather than about running a process, so they hold on
// every platform (the real runner exists on Linux and Windows only).
type fakeRunner struct {
	mu    sync.Mutex
	calls int
	exe   []byte
	task  capmod.Task
	host  capmod.Host
	opts  capmod.RunOptions
	res   capmod.Result
	err   error
}

func (f *fakeRunner) run(_ context.Context, exe []byte, t capmod.Task, h capmod.Host, o capmod.RunOptions) (capmod.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.exe, f.task, f.host, f.opts = exe, t, h, o
	return f.res, f.err
}

func useRunner(t *testing.T, f *fakeRunner) {
	t.Helper()
	old := runModuleFn
	runModuleFn = f.run
	t.Cleanup(func() { runModuleFn = old })
}

// --- builders ----------------------------------------------------------------

func bakedWith(t *testing.T, entries ...capmod.BakedEntry) []byte {
	t.Helper()
	b, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func deliverable(group, kid string) capmod.BakedEntry {
	return capmod.BakedEntry{Group: group, Verdict: capmod.VerdictDeliverable, Class: capmod.ClassII,
		ModuleID: capmod.ModuleID("capmod-" + group), SignerKID: kid}
}

// bakedOnly carries a ModuleID and the pinned signer on purpose. A baked-only
// entry normally has neither, but then a baked-only group wrongly treated as
// deliverable would be stopped by Cache.get rejecting the empty id BEFORE
// Source.Fetch, and the "source was never called" assertion would pass for the
// wrong reason. With both set, only the verdict stands between the group and a
// fetch-and-run, so the call counts below are the property they claim to be.
func bakedOnly(group string) capmod.BakedEntry {
	return capmod.BakedEntry{Group: group, Verdict: capmod.VerdictBakedOnly,
		ModuleID: capmod.ModuleID("capmod-" + group), SignerKID: kidA}
}

func seal(t *testing.T, payload []byte, priv ed25519.PrivateKey, psk string) []byte {
	t.Helper()
	b, err := capmod.SealModule(payload, priv, psk)
	if err != nil {
		t.Fatalf("SealModule: %v", err)
	}
	return b
}

// stubbedExecutor registers the stubs a scoped build would for the given
// groups, using the real command names the caps_<group>_off.go files use.
func stubbedExecutor() *Executor {
	e := NewExecutor()
	registerStubs(e, "recon", "recon", "ldap", "winrm")
	registerStubs(e, "lateral", "smb", "netshare-search", "deploy", "validate", "discover", "rly")
	registerStubs(e, "creds", "harvest")
	registerStubs(e, "media", "screen", "clipboard")
	registerStubs(e, "tap", "intercept", "proxy", "logtap")
	return e
}

func execErr(t *testing.T, e *Executor, payload string) error {
	t.Helper()
	_, err := e.Execute(context.Background(), payload)
	if err == nil {
		t.Fatalf("%q ran without an error; this case is meant to be refused", payload)
	}
	return err
}

// --- the property that matters most ------------------------------------------

// Review Focus 5 — a baked-only group must never reach the module plane. If it
// did, `screen` would capture a session the child process is not in and `tap`
// would run without the handles it needs, failing in a way nobody can read.
// Asserting only that an error came back would pass for a command that fetched
// a module and then failed; the call count is the property.
func TestBakedOnlyGroupNeverConsultsTheModulePlane(t *testing.T) {
	operators(t)
	src := &countingSource{blob: seal(t, []byte("\x7fELF valid for ANY id"), opA, modPSK)}
	run := &fakeRunner{}
	useRunner(t, run)

	e := stubbedExecutor()
	RegisterModuleCommands(e, bakedWith(t, bakedOnly("media"), bakedOnly("tap")),
		capmod.NewCache(src, modPSK), nopHost{}, capmod.RunOptions{})

	// Run everything first and look at the counts BEFORE any per-command check:
	// a command that fetched and ran must be reported as exactly that, not as a
	// side effect of "it did not return an error".
	errs := map[string]error{}
	for _, cmd := range []string{"screen", "clipboard", "intercept", "proxy", "logtap"} {
		_, errs[cmd] = e.Execute(context.Background(), cmd)
	}
	if n := src.count(); n != 0 {
		t.Fatalf("a baked-only group fetched a module (%d calls) — it would run in the wrong session", n)
	}
	if run.calls != 0 {
		t.Fatalf("a baked-only group ran a module (%d runs) — it would run in the wrong session", run.calls)
	}
	for cmd, err := range errs {
		if err == nil {
			t.Errorf("%s: ran without an error; it is meant to be refused", cmd)
			continue
		}
		if !strings.Contains(err.Error(), CauseBakedOnly) {
			t.Errorf("%s: reason not stated, got %q — the operator cannot tell why it is refused", cmd, err)
		}
		if !strings.HasPrefix(err.Error(), CapUnavailablePrefix) {
			t.Errorf("%s: %q lacks %q; the operator REPL stops offering --via", cmd, err, CapUnavailablePrefix)
		}
	}
}

// Two commands of a DELIVERABLE group cannot be delivered. They keep their
// stubs, and the stub is what must answer; the module plane must not be asked.
func TestWholeCommandBakedOnlyInADeliverableGroupStaysStubbed(t *testing.T) {
	operators(t)
	src := &countingSource{blob: seal(t, []byte("\x7fELF"), opA, modPSK)}
	run := &fakeRunner{res: capmod.Result{Output: "ran"}}
	useRunner(t, run)

	e := stubbedExecutor()
	RegisterModuleCommands(e, bakedWith(t, deliverable("lateral", kidA)),
		capmod.NewCache(src, modPSK), nopHost{}, capmod.RunOptions{})

	for _, cmd := range []string{"smb", "rly"} {
		if _, ok := e.commands[cmd].(capStub); !ok {
			t.Errorf("%s is a %T, want a capStub: a stateful/transport command was handed to a child process that cannot run it", cmd, e.commands[cmd])
		}
		err := execErr(t, e, cmd+" //host/share")
		if !strings.HasPrefix(err.Error(), CapUnavailablePrefix) || !strings.Contains(err.Error(), CauseBakedOnly) {
			t.Errorf("%s: %q, want the capability prefix and %q", cmd, err, CauseBakedOnly)
		}
	}
	if src.count() != 0 || run.calls != 0 {
		t.Fatalf("smb/rly reached the module plane (fetches=%d runs=%d)", src.count(), run.calls)
	}

	for _, cmd := range []string{"netshare-search", "deploy", "validate", "discover"} {
		if _, ok := e.commands[cmd].(*moduleCommand); !ok {
			t.Errorf("%s is a %T, want a module-backed command: the deliverable group was not wired", cmd, e.commands[cmd])
		}
	}
}

// --- the other refusal causes -------------------------------------------------

func TestDeliverableGroupWithNoSourceRefusesWithAReason(t *testing.T) {
	operators(t)
	for name, c := range map[string]*capmod.Cache{
		"nil cache":            nil,
		"cache with no source": capmod.NewCache(nil, modPSK),
	} {
		t.Run(name, func(t *testing.T) {
			e := stubbedExecutor()
			RegisterModuleCommands(e, bakedWith(t, deliverable("recon", kidA)), c, nopHost{}, capmod.RunOptions{})
			err := execErr(t, e, "recon -h")
			if !strings.HasPrefix(err.Error(), CapUnavailablePrefix) || !strings.Contains(err.Error(), CauseNotBakedNoSource) {
				t.Errorf("got %q, want the capability prefix and %q so the operator knows nothing can supply this", err, CauseNotBakedNoSource)
			}
		})
	}
}

func TestInvalidSignatureRefusesAndSaysSo(t *testing.T) {
	operators(t)
	stranger := func() ed25519.PrivateKey { _, p, _ := ed25519.GenerateKey(rand.Reader); return p }()
	src := &countingSource{blob: seal(t, []byte("\x7fELF"), stranger, modPSK)} // key nobody trusts
	run := &fakeRunner{}
	useRunner(t, run)

	e := stubbedExecutor()
	RegisterModuleCommands(e, bakedWith(t, deliverable("recon", kidA)),
		capmod.NewCache(src, modPSK), nopHost{}, capmod.RunOptions{})

	err := execErr(t, e, "recon")
	if !strings.HasPrefix(err.Error(), CapUnavailablePrefix) || !strings.Contains(err.Error(), CauseSignatureInvalid) {
		t.Errorf("got %q, want the capability prefix and %q", err, CauseSignatureInvalid)
	}
	if run.calls != 0 {
		t.Fatalf("a module that failed verification was run (%d runs): that is code execution from an unverified blob", run.calls)
	}
}

func TestFetchFailureIsModuleUnavailableAndDoesNotEchoTheSource(t *testing.T) {
	operators(t)
	src := &countingSource{err: errors.New("dial tcp 10.9.8.7:443: connection refused (internal-secret-host)")}
	e := stubbedExecutor()
	RegisterModuleCommands(e, bakedWith(t, deliverable("recon", kidA)),
		capmod.NewCache(src, modPSK), nopHost{}, capmod.RunOptions{})

	err := execErr(t, e, "recon")
	if !strings.HasPrefix(err.Error(), CapUnavailablePrefix) || !strings.Contains(err.Error(), CauseModuleUnavailable) {
		t.Errorf("got %q, want the capability prefix and %q", err, CauseModuleUnavailable)
	}
	if strings.Contains(err.Error(), "10.9.8.7") || strings.Contains(err.Error(), "internal-secret-host") {
		t.Errorf("the source's error text reached the command result: %q — it travels to a peer", err)
	}
	var local interface{ Unwrap() error }
	if !errors.As(err, &local) || !strings.Contains(fmt.Sprint(errors.Unwrap(err)), "internal-secret-host") {
		t.Errorf("the detail is not kept locally inspectable (unwrap = %v); an operator on the host loses the diagnosis", errors.Unwrap(err))
	}
}

// --- R11: one cause outward, five distinct errors inward ----------------------

// The five pkg/capmod errors differ on purpose, and the difference is a
// pre-shared-key correctness oracle (see capmod.ErrSealOpen). A command result
// travels to a peer, so no two of them may be distinguishable from the outside.
func TestVerificationFailuresAreIndistinguishableOutwardButKeepTheirDetailLocally(t *testing.T) {
	operators(t)

	garbage := []byte("not a module envelope at all")
	cases := []struct {
		name string
		psk  string // what the CACHE holds
		blob []byte
		want error // the local diagnosis that must stay inspectable
	}{
		{"wrong PSK", modPSK, seal(t, []byte("\x7fELF"), opA, "some-other-psk"), capmod.ErrSealOpen},
		{"not an envelope", "", garbage, capmod.ErrNotEnveloped},
		{"untrusted signer", modPSK, seal(t, []byte("\x7fELF"), func() ed25519.PrivateKey { _, p, _ := ed25519.GenerateKey(rand.Reader); return p }(), modPSK), capmod.ErrBadSignature},
		{"trusted but wrong signer", modPSK, seal(t, []byte("\x7fELF"), opB, modPSK), capmod.ErrWrongSigner},
		{"signed but empty", modPSK, seal(t, nil, opA, modPSK), capmod.ErrEmptyModule},
	}

	var first string
	for i, tc := range cases {
		e := stubbedExecutor()
		RegisterModuleCommands(e, bakedWith(t, deliverable("recon", kidA)),
			capmod.NewCache(&countingSource{blob: tc.blob}, tc.psk), nopHost{}, capmod.RunOptions{})
		err := execErr(t, e, "recon")

		if !strings.Contains(err.Error(), CauseSignatureInvalid) {
			t.Errorf("%s: got %q, want cause %q", tc.name, err, CauseSignatureInvalid)
		}
		if i == 0 {
			first = err.Error()
		} else if err.Error() != first {
			t.Errorf("%s is distinguishable from %q:\n   %q\n   %q\n a peer can use the difference to confirm a PSK guess", tc.name, cases[0].name, err.Error(), first)
		}
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: the local detail %v was lost; burn detection on the host can no longer tell it from the others", tc.name, tc.want)
		}
	}
}

// R16: the signer is pinned to GroupPlan.SignerKID. This host trusts BOTH
// operators; a module signed by B must not run on an agent built for A.
func TestModuleIsPinnedToTheBuildsSignerNotAnyTrustedOperator(t *testing.T) {
	operators(t)
	src := &countingSource{blob: seal(t, []byte("\x7fELF module from operator B"), opB, modPSK)}
	run := &fakeRunner{res: capmod.Result{Output: "ran"}}
	useRunner(t, run)

	e := stubbedExecutor()
	RegisterModuleCommands(e, bakedWith(t, deliverable("recon", kidA)),
		capmod.NewCache(src, modPSK), nopHost{}, capmod.RunOptions{})
	err := execErr(t, e, "recon")
	if !strings.Contains(err.Error(), CauseSignatureInvalid) {
		t.Errorf("got %q, want %q", err, CauseSignatureInvalid)
	}
	if run.calls != 0 {
		t.Fatalf("operator B's module ran on a build pinned to operator A (%d runs): one operator could push a capability onto another's agents", run.calls)
	}

	e = stubbedExecutor()
	RegisterModuleCommands(e, bakedWith(t, deliverable("recon", kidB)),
		capmod.NewCache(src, modPSK), nopHost{}, capmod.RunOptions{})
	if out, err := e.Execute(context.Background(), "recon"); err != nil || out != "ran" {
		t.Errorf("a module signed by the pinned operator did not run: out=%q err=%v", out, err)
	}
}

// An empty KID must fail closed. A build that lost its signer must not be
// downgraded to "any trusted key will do".
func TestEmptySignerKIDFailsClosed(t *testing.T) {
	operators(t)
	src := &countingSource{blob: seal(t, []byte("\x7fELF"), opA, modPSK)}
	run := &fakeRunner{}
	useRunner(t, run)

	e := stubbedExecutor()
	RegisterModuleCommands(e, bakedWith(t, deliverable("recon", "")),
		capmod.NewCache(src, modPSK), nopHost{}, capmod.RunOptions{})
	err := execErr(t, e, "recon")
	if !strings.HasPrefix(err.Error(), CapUnavailablePrefix) {
		t.Errorf("got %q, want the capability prefix", err)
	}
	if run.calls != 0 {
		t.Fatalf("a module ran with no pinned signer (%d runs)", run.calls)
	}
	if !errors.Is(err, capmod.ErrNoSigner) {
		t.Errorf("local detail lost: %v, want ErrNoSigner so the operator can find the misconfiguration", err)
	}
}

// --- success ------------------------------------------------------------------

// What the command hands the runner is the contract with every module: the
// verified payload, the command name and the RAW argument string (the module
// parses its own arguments), the host, and the caller's options.
func TestDeliverableGroupHandsTheRunnerTheVerifiedModuleAndTheTask(t *testing.T) {
	operators(t)
	payload := []byte("\x7fELF the recon module")
	src := &countingSource{blob: seal(t, payload, opA, modPSK)}
	run := &fakeRunner{res: capmod.Result{Output: "recon output"}}
	useRunner(t, run)

	h := nopHost{}
	opts := capmod.RunOptions{Argv0: "kworker", PSK: modPSK}
	e := stubbedExecutor()
	RegisterModuleCommands(e, bakedWith(t, deliverable("recon", kidA)), capmod.NewCache(src, modPSK), h, opts)

	out, err := e.Execute(context.Background(), `ldap --dc "10.0.0.1" -q  x`)
	if err != nil || out != "recon output" {
		t.Fatalf("out=%q err=%v, want the module's output", out, err)
	}
	if string(run.exe) != string(payload) {
		t.Errorf("runner got %q, want the verified module payload", run.exe)
	}
	if run.task != (capmod.Task{Command: "ldap", Args: `--dc "10.0.0.1" -q  x`}) {
		t.Errorf("runner got task %+v, want the command name and the raw argument string", run.task)
	}
	if run.host != capmod.Host(h) || run.opts != opts {
		t.Errorf("runner got host=%v opts=%+v, want the caller's host and options", run.host, run.opts)
	}
}

// A module reporting its OWN failure is its answer, not a missing capability.
// It must not wear the capability-unavailable prefix, or the REPL offers --via
// for a command that ran and failed.
func TestModuleReportedErrorIsNotACapabilityRefusal(t *testing.T) {
	operators(t)
	src := &countingSource{blob: seal(t, []byte("\x7fELF"), opA, modPSK)}
	useRunner(t, &fakeRunner{res: capmod.Result{Output: "partial", Err: "ldap bind failed"}})

	e := stubbedExecutor()
	RegisterModuleCommands(e, bakedWith(t, deliverable("recon", kidA)), capmod.NewCache(src, modPSK), nopHost{}, capmod.RunOptions{})
	out, err := e.Execute(context.Background(), "recon")
	if err == nil || err.Error() != "ldap bind failed" || out != "partial" {
		t.Errorf("out=%q err=%v, want the module's own output and error verbatim", out, err)
	}
	if err != nil && strings.HasPrefix(err.Error(), CapUnavailablePrefix) {
		t.Error("a module's own failure carries the capability prefix; the REPL would offer --via for a command that ran")
	}
}

func TestRunnerFailureIsModuleUnavailableAndDoesNotEchoTheRunner(t *testing.T) {
	operators(t)
	src := &countingSource{blob: seal(t, []byte("\x7fELF"), opA, modPSK)}
	useRunner(t, &fakeRunner{err: errors.New("exit status 7: stderr: /tmp/secret-path boom")})

	e := stubbedExecutor()
	RegisterModuleCommands(e, bakedWith(t, deliverable("recon", kidA)), capmod.NewCache(src, modPSK), nopHost{}, capmod.RunOptions{})
	err := execErr(t, e, "recon")
	if !strings.HasPrefix(err.Error(), CapUnavailablePrefix) || !strings.Contains(err.Error(), CauseModuleUnavailable) {
		t.Errorf("got %q, want the capability prefix and %q", err, CauseModuleUnavailable)
	}
	if strings.Contains(err.Error(), "secret-path") {
		t.Errorf("the module's stderr reached the command result: %q", err)
	}
}

// The result of a module that RAN is not discarded because of a lingering
// resource problem, and the problem is not swallowed either.
func TestRunThatSucceededButLeftAnArtifactStillDeliversTheResultAndSaysSo(t *testing.T) {
	operators(t)
	src := &countingSource{blob: seal(t, []byte("\x7fELF"), opA, modPSK)}
	useRunner(t, &fakeRunner{
		res: capmod.Result{Output: "found 3 hosts"},
		err: fmt.Errorf("module image C:\\Temp\\x.exe: %w", capmod.ErrArtifactLeft),
	})

	e := stubbedExecutor()
	RegisterModuleCommands(e, bakedWith(t, deliverable("recon", kidA)), capmod.NewCache(src, modPSK), nopHost{}, capmod.RunOptions{})
	out, err := e.Execute(context.Background(), "recon")
	if err != nil {
		t.Fatalf("err=%v: the module ran and produced a result; refusing it as unavailable throws the work away", err)
	}
	if !strings.Contains(out, "found 3 hosts") || !strings.Contains(out, "left on disk") {
		t.Errorf("out=%q, want the result AND a warning that a module image is on the target's disk", out)
	}
}

// The real runner, the real wire, a real module: only where the runner exists.
func TestDeliverableGroupRunsARealModule(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skipf("the runner is not supported on %s; this platform reaches 'compiled' only, not 'executed'", runtime.GOOS)
	}
	operators(t)

	// NO TOOLCHAIN, NO TEST — and said out loud rather than failed. This test
	// BUILDS a real module with `go build` and then runs it, so without a
	// toolchain on PATH there is nothing to execute and the failure says
	// nothing at all about the code under test. CI's own windows lane has one
	// (actions/setup-go); the lab host this branch was measured on
	// (KINGSLANDING, Windows Server 2019) does not, and a cross-compiled test
	// binary carries a toolchain nowhere.
	//
	// A SKIP, NOT A PASS: scripts/test/windows-required-tests.txt deliberately
	// does not list this name, precisely because it cannot hold on every host,
	// so skipping here cannot make that gate report something it never saw.
	if _, err := exec.LookPath("go"); err != nil {
		t.Skipf("no Go toolchain on PATH (%v): this test builds and runs a real module, so there is nothing to execute here", err)
	}

	dir := t.TempDir()
	exe := filepath.Join(dir, "testmodule")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	build := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-o", exe, "../capmod/testdata/testmodule")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("cannot build the test module: %v\n%s", err, b)
	}
	image, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}

	// The test module's modes are command names; "echo" is one.
	e := NewExecutor()
	registerStubs(e, "recon", "echo")
	src := &countingSource{blob: seal(t, image, opA, modPSK)}
	RegisterModuleCommands(e, bakedWith(t, deliverable("recon", kidA)), capmod.NewCache(src, modPSK), nopHost{}, capmod.RunOptions{PSK: modPSK})

	out, err := e.Execute(context.Background(), "echo hello  world")
	if err != nil {
		t.Fatalf("a signed, pinned module did not run: %v", err)
	}
	if out != "echo:hello  world" {
		t.Errorf("out=%q, want the module to have echoed its Task args verbatim", out)
	}
}

// --- the refusal contract -----------------------------------------------------

// controller/repl.go matches CapUnavailablePrefix to offer --via; a cause token
// is appended AFTER it and must never replace or precede it.
func TestRefusalKeepsTheStablePrefix(t *testing.T) {
	operators(t)
	stranger := func() ed25519.PrivateKey { _, p, _ := ed25519.GenerateKey(rand.Reader); return p }()

	type setup struct {
		name  string
		baked []byte
		cache *capmod.Cache
		cmd   string
		cause string
	}
	cases := []setup{
		{"baked-only", bakedWith(t, bakedOnly("media")), capmod.NewCache(&countingSource{}, modPSK), "screen", CauseBakedOnly},
		{"whole-command baked-only", bakedWith(t, deliverable("lateral", kidA)), capmod.NewCache(&countingSource{}, modPSK), "smb", CauseBakedOnly},
		{"no source", bakedWith(t, deliverable("recon", kidA)), nil, "recon", CauseNotBakedNoSource},
		{"fetch failure", bakedWith(t, deliverable("recon", kidA)), capmod.NewCache(&countingSource{err: errors.New("down")}, modPSK), "recon", CauseModuleUnavailable},
		{"bad signature", bakedWith(t, deliverable("recon", kidA)), capmod.NewCache(&countingSource{blob: seal(t, []byte("x"), stranger, modPSK)}, modPSK), "recon", CauseSignatureInvalid},
		{"unregistered by RegisterModuleCommands", nil, nil, "recon", CauseNotBakedNoSource},
	}
	for _, tc := range cases {
		e := stubbedExecutor()
		RegisterModuleCommands(e, tc.baked, tc.cache, nopHost{}, capmod.RunOptions{})
		err := execErr(t, e, tc.cmd)
		msg := err.Error()
		if !strings.HasPrefix(msg, CapUnavailablePrefix) {
			t.Errorf("%s: %q lacks the stable prefix; the operator REPL stops matching it", tc.name, msg)
		}
		rest := strings.TrimSpace(strings.TrimPrefix(msg, CapUnavailablePrefix))
		if !strings.HasPrefix(rest, tc.cause) {
			t.Errorf("%s: %q, want the cause token %q first after the prefix", tc.name, msg, tc.cause)
		}
		for _, must := range []string{fmt.Sprintf("%q", tc.cmd), "--via"} {
			if !strings.Contains(msg, must) {
				t.Errorf("%s: %q lost %q — the operator must still learn the command and the way out", tc.name, msg, must)
			}
		}
	}
}

// Executor.Execute reaches the shell fallback only for names ABSENT from the map,
// so a registered command that errors is safe by construction. The test replaces
// the fallback with a recorder so it asserts the property rather than the
// construction: if a refusal were ever turned into "not found", `harvest` would
// silently become `/bin/sh -c harvest`.
func TestModuleCommandDoesNotFallBackToTheShell(t *testing.T) {
	operators(t)
	stranger := func() ed25519.PrivateKey { _, p, _ := ed25519.GenerateKey(rand.Reader); return p }()

	for name, c := range map[string]*capmod.Cache{
		"fetch failure": capmod.NewCache(&countingSource{err: errors.New("down")}, modPSK),
		"bad signature": capmod.NewCache(&countingSource{blob: seal(t, []byte("x"), stranger, modPSK)}, modPSK),
		"wrong signer":  capmod.NewCache(&countingSource{blob: seal(t, []byte("x"), opB, modPSK)}, modPSK),
		"no source":     nil,
	} {
		rec := &recordingCommand{}
		e := stubbedExecutor()
		e.fallback = rec
		RegisterModuleCommands(e, bakedWith(t, deliverable("creds", kidA), bakedOnly("media")), c, nopHost{}, capmod.RunOptions{})

		for _, cmd := range []string{"harvest sam", "screen"} {
			if _, err := e.Execute(context.Background(), cmd); err == nil {
				t.Errorf("%s / %q: ran without an error", name, cmd)
			}
		}
		if n := rec.count(); n != 0 {
			t.Errorf("%s: a refused module command reached the shell fallback %d time(s): %q", name, n, rec.calls)
		}
	}

	// Without this the zero above could mean "the recorder is not wired in".
	rec := &recordingCommand{}
	e := stubbedExecutor()
	e.fallback = rec
	if _, err := e.Execute(context.Background(), "definitely-not-registered arg"); err != nil || rec.count() != 1 {
		t.Fatalf("control: an unregistered name reached the fallback %d times (err=%v), want exactly 1; the recorder is not the executor's fallback", rec.count(), err)
	}
}

// --- enumeration --------------------------------------------------------------

// The command names come from the registered stubs and nowhere else (the baked
// form carries none). A group the build did not stub contributes nothing, and a
// baked entry cannot make the executor invent a command.
func TestRegisterModuleCommandsOnlyRewritesStubsOfDeliverableGroups(t *testing.T) {
	operators(t)
	src := &countingSource{blob: seal(t, []byte("\x7fELF"), opA, modPSK)}
	e := NewExecutor()
	registerStubs(e, "recon", "recon", "ldap")
	real := &recordingCommand{}
	e.Register(namedCommand{Command: real, name: "cloud"}) // a real, compiled-in command of a deliverable group

	RegisterModuleCommands(e, bakedWith(t, deliverable("recon", kidA), deliverable("cloud", kidA), deliverable("vmloot", kidA)),
		capmod.NewCache(src, modPSK), nopHost{}, capmod.RunOptions{})

	if _, ok := e.commands["recon"].(*moduleCommand); !ok {
		t.Errorf("recon is %T, want a module command", e.commands["recon"])
	}
	if _, ok := e.commands["cloud"].(namedCommand); !ok {
		t.Errorf("cloud is %T: a command that IS compiled in was replaced by a fetch of the same capability", e.commands["cloud"])
	}
	if _, invented := e.commands["vmloot"]; invented {
		t.Error("RegisterModuleCommands registered a command no stub named; the names must be single-sourced in caps_<group>_off.go")
	}
	if len(e.commands) != 3 {
		t.Errorf("executor has %d commands, want exactly recon, ldap and cloud", len(e.commands))
	}
}

type namedCommand struct {
	Command
	name string
}

func (n namedCommand) Name() string { return n.name }

// An implant must never act on a table it cannot parse. The stubs are honest
// already, so leaving them alone is the fail-closed answer.
func TestUnparseableBakedFormLeavesTheStubsAlone(t *testing.T) {
	operators(t)
	src := &countingSource{blob: seal(t, []byte("\x7fELF"), opA, modPSK)}
	for name, baked := range map[string][]byte{
		"garbage":                      []byte("{not json"),
		"nil":                          nil,
		"deliverable without a module": []byte(`[{"group":"recon","verdict":"deliverable"}]`),
	} {
		e := stubbedExecutor()
		RegisterModuleCommands(e, baked, capmod.NewCache(src, modPSK), nopHost{}, capmod.RunOptions{})
		for cmd, c := range e.commands {
			if s, ok := c.(capStub); !ok || s.cause != "" {
				t.Errorf("%s: %s is %T after an unusable baked form, want the original stub", name, cmd, c)
			}
		}
		if src.count() != 0 {
			t.Errorf("%s: the module plane was consulted on an unusable table", name)
		}
	}
}

// The exclusion list lives in this package (the baked form carries no command
// names), so pkg/capmod/plan cross-checks it against the manifest. This pins
// only the shape of what it exposes.
func TestModuleExcludedCommandsAreNamedByGroup(t *testing.T) {
	got := ModuleExcludedCommands()
	if len(got["lateral"]) != 2 {
		t.Fatalf("got %v, want lateral to exclude smb and rly", got)
	}
	got["lateral"][0] = "mutated"
	if ModuleExcludedCommands()["lateral"][0] == "mutated" {
		t.Error("the returned exclusion list aliases the package's own; a caller could re-enable delivery of smb/rly")
	}
}
