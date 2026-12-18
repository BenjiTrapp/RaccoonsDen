package main

// Tests for the recon module. The module under test is the real executable,
// built in TestMain and run as a child process: a test that called main()'s
// pieces in-process would prove nothing about stdout being the protocol, about
// the exit code, or about what a command printing to stdout does to the frames.
//
// Two drivers run it. runDirect is the agent's side of the conversation written
// out by hand (it answers scope.check, nothing else) and runs on every platform,
// because pkg/capmod's runner is Linux/Windows only and the tests that most need
// to run — "does the module ask before it touches a host" — should not be
// skipped on a developer's Mac. TestRunsUnderTheRealRunner then repeats the
// essentials through capmod.RunModule, so the hand-written agent is not the only
// thing vouching for the module; it skips where the runner does not exist.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"internal/sync-mesh/pkg/capmod"
	capmodplan "internal/sync-mesh/pkg/capmod/plan"
	"internal/sync-mesh/pkg/importguard"
)

var moduleExe string // path of the built module

// Measured with `go list -deps ./cmd/capmod-recon` on go1.27.1 darwin/arm64: 352
// packages, 117 of them third-party (go-ldap, gokrb5, goxpath, winrm, go-smb2
// and what they pull). That is the module's legitimate weight; the stand-in
// module is 140. The bounds sit a few percent above, as a backstop for "someone
// added a stack" — the forbidden list in TestModuleCarriesNothingStructural is
// what names the stacks that must not come along. Widen from a measurement, not
// a guess.
const (
	moduleDepsBound       = 370
	moduleThirdPartyBound = 122
)

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "capmod-recon-test-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	moduleExe = filepath.Join(dir, "capmod-recon")
	if runtime.GOOS == "windows" {
		moduleExe += ".exe"
	}
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-o", moduleExe, ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "capmod-recon tests: cannot build the module: %v\n%s", err, b)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// runDirect starts the module, sends it the task, and plays the agent: it
// answers scope.check from allow and refuses every other service. It returns the
// module's one result, the targets it was asked about, and the process outcome.
func runDirect(t *testing.T, task capmod.Task, allow func(target string) bool) (res capmod.Result, asked []string, waitErr error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, moduleExe)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("cannot start the module: %v", err)
	}

	tb, _ := json.Marshal(task)
	if err := capmod.WriteFrame(stdin, tb); err != nil {
		t.Fatalf("cannot send the task: %v", err)
	}

	gotResult := false
	for {
		b, err := capmod.ReadFrame(stdout)
		if err != nil {
			break
		}
		var probe struct {
			Svc string          `json:"svc"`
			Arg json.RawMessage `json:"arg"`
		}
		if json.Unmarshal(b, &probe) == nil && probe.Svc != "" {
			var reply []byte
			if probe.Svc == string(capmod.SvcScopeCheck) {
				var target string
				_ = json.Unmarshal(probe.Arg, &target)
				asked = append(asked, target)
				reply, _ = json.Marshal(map[string]any{"ok": true, "val": allow(target)})
			} else {
				reply, _ = json.Marshal(map[string]any{"ok": false, "err": "unknown host service"})
			}
			if err := capmod.WriteFrame(stdin, reply); err != nil {
				t.Fatalf("cannot answer the module: %v", err)
			}
			continue
		}
		if gotResult {
			t.Errorf("a frame followed the result: %s — the result must be last", b)
		}
		if err := json.Unmarshal(b, &res); err != nil {
			t.Fatalf("unreadable result %q: %v", b, err)
		}
		gotResult = true
	}
	stdin.Close()
	waitErr = cmd.Wait()
	if !gotResult && waitErr == nil {
		t.Errorf("the module exited 0 having sent no result (stderr %q): the agent would read that as success", stderr.String())
	}
	return res, asked, waitErr
}

func allowAll(string) bool { return true }
func denyAll(string) bool  { return false }
func only(ok ...string) func(string) bool {
	return func(s string) bool {
		for _, o := range ok {
			if o == s {
				return true
			}
		}
		return false
	}
}

func TestModuleAnswersATask(t *testing.T) {
	res, asked, err := runDirect(t, capmod.Task{Command: "wql", Args: "list"}, denyAll)
	if err != nil {
		t.Fatalf("module exited with %v", err)
	}
	if res.Err != "" {
		t.Fatalf("wql list returned an error: %s", res.Err)
	}
	if !strings.Contains(strings.ToLower(res.Output), "select") && len(res.Output) < 100 {
		t.Errorf("wql list output %q does not look like the query catalog: the module ran something, but not the command", res.Output)
	}
	if len(asked) != 0 {
		t.Errorf("a local catalog listing asked scope about %v: only commands that reach a host should", asked)
	}
}

// P5 lives in the agent. The module must ask it, before touching a host, for
// every command that reaches one — and must not decide for itself.
func TestModuleUsesScopeCheckBeforeAWriteOp(t *testing.T) {
	start := time.Now()
	res, asked, err := runDirect(t, capmod.Task{Command: "relayscan", Args: "192.0.2.10"}, denyAll)
	if err != nil {
		t.Fatalf("module exited with %v", err)
	}
	if res.Err == "" || !strings.Contains(res.Err, "outside the engagement scope") {
		t.Fatalf("relayscan against a denied target returned %+v: the module scanned a host the agent said is out of scope", res)
	}
	if res.Output != "" {
		t.Errorf("a denied scan returned output %q", res.Output)
	}
	if len(asked) != 1 || asked[0] != "192.0.2.10" {
		t.Errorf("the agent was asked about %v, want exactly [192.0.2.10]: the answer must come from the agent, once per host", asked)
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("a denied scan took %v: it was probing before it had an answer", d)
	}
}

func TestModuleProceedsWhenScopeAllows(t *testing.T) {
	// --no-smb --no-coercion leave nothing to probe, so this stays off the network.
	res, asked, err := runDirect(t, capmod.Task{Command: "relayscan", Args: "192.0.2.10 --no-smb --no-coercion"}, only("192.0.2.10"))
	if err != nil {
		t.Fatalf("module exited with %v", err)
	}
	if res.Err != "" {
		t.Errorf("an in-scope target was refused: %s", res.Err)
	}
	if len(asked) != 1 {
		t.Errorf("asked %v, want one check", asked)
	}
}

func TestModuleChecksEveryHostOfARange(t *testing.T) {
	res, asked, _ := runDirect(t, capmod.Task{Command: "relayscan", Args: "192.0.2.10-12 --no-smb --no-coercion"}, only("192.0.2.10", "192.0.2.11"))
	if !strings.Contains(res.Err, "192.0.2.12") {
		t.Errorf("Err = %q: the one out-of-scope host in a range must be named and stop the scan", res.Err)
	}
	if len(asked) != 3 {
		t.Errorf("asked %v, want all three hosts up to the denial", asked)
	}
}

func TestEveryNetworkCommandIsGated(t *testing.T) {
	// Sample arguments that get each command as far as the point it would
	// connect. A command added to networkCommands without being gated fails here.
	args := map[string]string{
		"wql":       `192.0.2.20 admin pw --raw "SELECT Name FROM Win32_Process"`,
		"relayscan": "192.0.2.20",
	}
	for name := range networkCommands {
		if networkUngated[name] {
			continue
		}
		a, ok := args[name]
		if !ok {
			t.Errorf("network command %q has no sample arguments in this test: add some, so its gate is exercised", name)
			continue
		}
		res, asked, _ := runDirect(t, capmod.Task{Command: name, Args: a}, denyAll)
		if !strings.Contains(res.Err, "outside the engagement scope") {
			t.Errorf("%s with a denying agent returned %+v: it reached for a host without an in-scope answer", name, res)
		}
		if len(asked) == 0 {
			t.Errorf("%s never asked the agent about scope", name)
		}
	}
}

func TestNetworkUngatedIsPinned(t *testing.T) {
	want := map[string]bool{"recon": true, "ldap": true, "winrm": true, "spray": true}
	for name := range networkUngated {
		if !networkCommands[name] {
			t.Errorf("%q is in networkUngated but not in networkCommands: an exemption from the gate test must be for a classified network command", name)
		}
		if !want[name] {
			t.Errorf("%q was added to networkUngated: that accepts a network-reaching command as NOT scope-gated, and TestEveryNetworkCommandIsGated will no longer check it. That needs a deliberate decision, not a quiet edit -- gate the command instead, or change this pin in the same commit that makes the decision", name)
		}
	}
	for name := range want {
		if !networkUngated[name] {
			t.Errorf("%q was removed from networkUngated: if it is now gated, add sample arguments to TestEveryNetworkCommandIsGated and update this pin", name)
		}
	}
}

func TestUnservedCommandSaysSoRatherThanUnknown(t *testing.T) {
	for name := range unserved {
		res, asked, _ := runDirect(t, capmod.Task{Command: name, Args: "x"}, allowAll)
		if !strings.Contains(res.Err, "not served") {
			t.Errorf("%s: Err = %q, want it to say the module does not serve it yet", name, res.Err)
		}
		if len(asked) != 0 {
			t.Errorf("%s: an unserved command asked scope about %v", name, asked)
		}
	}
	res, _, _ := runDirect(t, capmod.Task{Command: "nonesuch"}, allowAll)
	if res.Err == "" || strings.Contains(res.Err, "not served") {
		t.Errorf("an unknown command answered %q: a typo must not read like a known gap", res.Err)
	}
}

func TestModuleWithNoTaskFailsWithoutAResult(t *testing.T) {
	cmd := exec.Command(moduleExe)
	cmd.Stdin = bytes.NewReader(nil)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		t.Fatalf("a module with no task exited %v: running something nobody asked for is the failure", err)
	}
	if out.Len() != 0 {
		t.Errorf("a module with no task wrote %q to stdout", out.Bytes())
	}
	if !strings.Contains(errb.String(), "no task") {
		t.Errorf("stderr %q does not say why: the agent keeps it to explain a failure", errb.String())
	}
}

// What the module serves must be exactly what the manifest assigns, so that a
// command cannot be added to the manifest, or to the module, and be forgotten by
// the other. Unserved is how a known gap stays visible instead of silent.
func TestSpecCoversTheManifestExactly(t *testing.T) {
	p, ok := capmodplan.Manifest()["recon"]
	if !ok {
		t.Fatal("the manifest has no recon group")
	}
	s := spec(func(...string) error { return nil }, nil)

	have := map[string]string{}
	for n := range s.Commands {
		have[n] = "served"
	}
	for n := range s.Unserved {
		if _, dup := have[n]; dup {
			t.Errorf("%q is both served and unserved", n)
		}
		have[n] = "unserved"
	}
	var want []string
	for _, n := range p.Commands {
		want = append(want, n)
		if _, ok := have[n]; !ok {
			t.Errorf("the manifest assigns %q to the recon module and the module neither serves nor declares it unserved: an agent that excludes recon would lose the command silently", n)
		}
	}
	for n := range have {
		found := false
		for _, w := range want {
			found = found || w == n
		}
		if !found {
			t.Errorf("the module mentions %q, which the manifest does not assign to recon", n)
		}
	}
	if len(have) != len(want) {
		t.Errorf("module covers %d commands, manifest %d", len(have), len(want))
	}
	if s.Group != "recon" || p.ModuleID != "capmod-recon" {
		t.Errorf("group %q / module id %q: build and delivery both look the module up by these", s.Group, p.ModuleID)
	}
	if fmt.Sprint(s.Refused) != fmt.Sprint(p.BakedOnlySubcommands) && (len(s.Refused) != 0 || len(p.BakedOnlySubcommands) != 0) {
		t.Errorf("module refuses %v, manifest says %v", s.Refused, p.BakedOnlySubcommands)
	}
}

func TestEveryServedCommandIsClassifiedLocalOrNetwork(t *testing.T) {
	s := spec(func(...string) error { return nil }, nil)
	for name := range s.Commands {
		_, net := networkCommands[name]
		_, local := localCommands[name]
		if net == local {
			t.Errorf("%q must be in exactly one of networkCommands and localCommands (net=%v local=%v): an unclassified command is one nobody decided to gate", name, net, local)
		}
	}
	for name := range networkCommands {
		if _, ok := s.Commands[name]; !ok {
			t.Errorf("networkCommands lists %q, which the module does not serve", name)
		}
	}
	for name := range localCommands {
		if _, ok := s.Commands[name]; !ok {
			t.Errorf("localCommands lists %q, which the module does not serve", name)
		}
	}
}

// A plugin carries its heavy dependency and nothing else. recon legitimately
// pulls go-ldap, gokrb5 and goxpath, so its package count is far above the
// stand-in's 155; what must NOT come with it is anything structural.
func TestModuleCarriesNothingStructural(t *testing.T) {
	deps := importguard.Deps(t, ".")
	forbidden := map[string]string{
		"internal/sync-mesh/pkg/node":          "the mesh node (libp2p)",
		"internal/sync-mesh/pkg/command":       "the agent's executor, which imports the node",
		"internal/sync-mesh/pkg/capmod/stream": "the delivery client (libp2p)",
		"internal/sync-mesh/pkg/capmod/plan":   "build-host manifest",
		"internal/sync-mesh/pkg/capset":        "operator-readable capability descriptions",
		"internal/sync-mesh/pkg/via":           "mesh hop dialling (libp2p)",
	}
	for pkg, why := range forbidden {
		if deps[pkg] {
			t.Errorf("the recon module links %s (%s): the split would save nothing", pkg, why)
		}
	}
	var libp2p []string
	var third int
	for d := range deps {
		if strings.HasPrefix(d, "github.com/libp2p/") {
			libp2p = append(libp2p, d)
		}
		if first, _, _ := strings.Cut(d, "/"); strings.Contains(first, ".") {
			third++
		}
	}
	sort.Strings(libp2p)
	if len(libp2p) > 0 {
		t.Errorf("the recon module links libp2p (%v ...)", libp2p[:min(3, len(libp2p))])
	}
	t.Logf("recon module: %d transitive packages (bound %d), %d third-party (bound %d)", len(deps), moduleDepsBound, third, moduleThirdPartyBound)
	if third > moduleThirdPartyBound {
		t.Errorf("the recon module links %d third-party packages, bound %d (measured 117)", third, moduleThirdPartyBound)
	}
	if len(deps) > moduleDepsBound {
		t.Errorf("the recon module links %d packages, bound %d: something was added that this module should not carry", len(deps), moduleDepsBound)
	}
	for _, need := range []string{"github.com/go-ldap/ldap/v3", "internal/sync-mesh/pkg/recon"} {
		if !deps[need] {
			t.Errorf("%s is not in the module's graph: the module is not carrying the dependency it exists to carry (or the query is wrong)", need)
		}
	}
}

// Repeat the essentials through the real runner, so the hand-written agent above
// is not the only thing vouching for the module.
func TestRunsUnderTheRealRunner(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skipf("pkg/capmod's runner does not exist on %s; this platform reaches 'driven by hand', not 'run by the runner'", runtime.GOOS)
	}
	exe, err := os.ReadFile(moduleExe)
	if err != nil {
		t.Fatal(err)
	}
	h := &denyHost{}
	res, err := capmod.RunModule(context.Background(), exe, capmod.Task{Command: "relayscan", Args: "192.0.2.30"}, h,
		capmod.RunOptions{Argv0: "capmod-recon", Timeout: 60 * time.Second})
	if err != nil {
		t.Fatalf("RunModule: %v", err)
	}
	if !strings.Contains(res.Err, "outside the engagement scope") {
		t.Errorf("result %+v: a denied target got through the real runner", res)
	}
	if got := h.targets(); len(got) != 1 || got[0] != "192.0.2.30" {
		t.Errorf("host was asked %v", got)
	}

	res, err = capmod.RunModule(context.Background(), exe, capmod.Task{Command: "wql", Args: "list"}, h,
		capmod.RunOptions{Argv0: "capmod-recon", Timeout: 60 * time.Second})
	if err != nil || res.Err != "" || res.Output == "" {
		t.Errorf("wql list through the runner = (%+v, %v)", res, err)
	}
}

type denyHost struct {
	mu sync.Mutex
	ts []string
}

func (h *denyHost) ScopeCheck(target string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ts = append(h.ts, target)
	return false
}
func (h *denyHost) targets() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.ts...)
}
func (*denyHost) LootWrite(string, []byte) error              { return nil }
func (*denyHost) MeshDial([]string, string) (net.Conn, error) { return nil, errors.New("no mesh") }
func (*denyHost) Progress(string)                             {}
