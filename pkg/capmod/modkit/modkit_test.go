package modkit_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"internal/sync-mesh/pkg/capmod"
	"internal/sync-mesh/pkg/capmod/modkit"
	"internal/sync-mesh/pkg/importguard"
)

// recorder is a Command that remembers whether it ran. A refusal that happens
// AFTER the command has started is no refusal, so "ran" is the thing to watch.
type recorder struct {
	mu   sync.Mutex
	ran  []string
	out  string
	fail error
}

func (r *recorder) Execute(_ context.Context, args string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ran = append(r.ran, args)
	return r.out + args, r.fail
}

func (r *recorder) calls() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.ran...)
}

// The forms below are the ones pkg/command's harvest actually accepts: it walks
// strings.Fields(args) and matches each token with flagIs. A refusal that only
// looked at the first word, or only at the bare spelling, would let `harvest
// full sam=true` straight through while the operator believed the module had
// refused it.
func TestRefusedSeesEveryTokenAndEverySpelling(t *testing.T) {
	refused := []string{"sam", "lsa", "dcc2", "secrets"}
	for _, args := range []string{
		"sam",
		"SAM",
		"full sam",
		"browser registry lsa",
		"sam=true",
		"secrets=1",
		"dcc2=yes",
		"lsa=on",
		"  full   secrets  ",
		"browser\tsam",
	} {
		if name, ok := modkit.Refused(args, refused); !ok {
			t.Errorf("Refused(%q) let it through: a delivered module would have run a path that needs an impersonated token, and failed in a way that looks like a harvest that found nothing", args)
		} else if name == "" {
			t.Errorf("Refused(%q) refused without naming the subcommand: the operator cannot tell what to do instead", args)
		}
	}
}

func TestRefusedLeavesOtherArgumentsAlone(t *testing.T) {
	refused := []string{"sam", "lsa", "dcc2", "secrets"}
	for _, args := range []string{
		"",
		"full",
		"browser registry keychain",
		"all",
		"sam=false", // not an enable: harvest's flagIs does not match it either
		"samba",     // a different word that merely starts the same
		"files C:\\Users\\sam\\Documents",
	} {
		if name, ok := modkit.Refused(args, refused); ok {
			t.Errorf("Refused(%q) refused %q: a legitimate invocation would be blocked for no reason", args, name)
		}
	}
	if _, ok := modkit.Refused("sam", nil); ok {
		t.Error("an empty refuse list refused something")
	}
}

func spec(t *testing.T, cmds map[string]modkit.Command, refused ...string) modkit.Spec {
	t.Helper()
	return modkit.Spec{Group: "testgroup", Commands: cmds, Refused: refused}
}

func TestDispatchRefusesBeforeTheCommandRuns(t *testing.T) {
	rec := &recorder{}
	s := spec(t, map[string]modkit.Command{"harvest": rec}, "sam", "lsa", "dcc2", "secrets")

	res := s.Dispatch(context.Background(), capmod.Task{Command: "harvest", Args: "full secrets"})

	if res.Err == "" {
		t.Fatal("a refused subcommand produced no error: the operator would read the empty result as a clean host")
	}
	if res.Output != "" {
		t.Errorf("a refused subcommand produced output %q", res.Output)
	}
	if got := rec.calls(); len(got) != 0 {
		t.Errorf("the command ran (%q) before the refusal: for harvest that means SAM/LSA material is read by a process that cannot do it correctly", got)
	}
	for _, want := range []string{"secrets", "baked", "token"} {
		if !strings.Contains(res.Err, want) {
			t.Errorf("refusal %q does not mention %q: it must say what was refused and why it cannot be delivered", res.Err, want)
		}
	}
}

func TestDispatchRunsAnAllowedTask(t *testing.T) {
	rec := &recorder{out: "ok:"}
	s := spec(t, map[string]modkit.Command{"harvest": rec}, "sam")

	res := s.Dispatch(context.Background(), capmod.Task{Command: "harvest", Args: "browser"})

	if res.Err != "" || res.Output != "ok:browser" {
		t.Errorf("Dispatch = %+v, want the command's own output", res)
	}
}

func TestDispatchTurnsACommandErrorIntoAResultNotACrash(t *testing.T) {
	rec := &recorder{fail: errors.New("usage: nope")}
	s := spec(t, map[string]modkit.Command{"x": rec})

	res := s.Dispatch(context.Background(), capmod.Task{Command: "x"})

	if res.Err != "usage: nope" {
		t.Errorf("Err = %q, want the command's error verbatim", res.Err)
	}
}

func TestDispatchUnknownAndUnservedAreDistinct(t *testing.T) {
	s := spec(t, map[string]modkit.Command{"a": &recorder{}})
	s.Unserved = map[string]string{"b": "needs the mesh node"}

	unknown := s.Dispatch(context.Background(), capmod.Task{Command: "zzz"})
	unserved := s.Dispatch(context.Background(), capmod.Task{Command: "b"})

	if unknown.Err == "" || unserved.Err == "" {
		t.Fatalf("both must fail, got %+v and %+v", unknown, unserved)
	}
	if !strings.Contains(unserved.Err, "needs the mesh node") {
		t.Errorf("an unserved command's refusal %q omits its reason: the operator cannot tell a gap from a typo", unserved.Err)
	}
	if strings.Contains(unknown.Err, "needs the mesh node") {
		t.Errorf("an unknown command's error %q borrowed another command's reason", unknown.Err)
	}
}

func TestDispatchRefusesAnOversizeResultInsteadOfLosingIt(t *testing.T) {
	big := &recorder{out: strings.Repeat("x", capmod.MaxFrame)}
	s := spec(t, map[string]modkit.Command{"big": big})

	res := s.Dispatch(context.Background(), capmod.Task{Command: "big"})

	if res.Err == "" {
		t.Fatal("an output that cannot fit a frame was passed through: WriteResult would fail and the agent would see no result at all")
	}
	if !strings.Contains(res.Err, "frame") {
		t.Errorf("Err = %q: say that the output was too large for a frame", res.Err)
	}
	if res.Output != "" {
		t.Error("an oversize output was truncated into the result: a silently clipped listing is worse than an error")
	}
}

// Serve is the whole module main() minus os.Exit: one task in, one result out.
func TestServeAnswersOneTask(t *testing.T) {
	rec := &recorder{out: "got:"}
	s := spec(t, map[string]modkit.Command{"echo": rec})

	var in, out bytes.Buffer
	task := []byte(`{"command":"echo","args":"hello"}`)
	if err := capmod.WriteFrame(&in, task); err != nil {
		t.Fatal(err)
	}

	if err := modkit.Serve(s, &in, &out); err != nil {
		t.Fatalf("Serve: %v", err)
	}

	b, err := capmod.ReadFrame(&out)
	if err != nil {
		t.Fatalf("no result frame: %v", err)
	}
	if string(b) != `{"output":"got:hello"}` {
		t.Errorf("result frame = %s, want the contract's {\"output\":...} shape", b)
	}
	if _, err := capmod.ReadFrame(&out); err != io.EOF {
		t.Errorf("a second frame followed the result (%v): the result must be the last frame", err)
	}
}

func TestServeWithNoTaskIsAnErrorNotADefaultRun(t *testing.T) {
	rec := &recorder{}
	s := spec(t, map[string]modkit.Command{"echo": rec})

	err := modkit.Serve(s, bytes.NewReader(nil), io.Discard)

	if err == nil {
		t.Error("Serve with a closed stdin returned nil: a module that ran something because nobody told it not to is doing what nobody asked")
	}
	if len(rec.calls()) != 0 {
		t.Error("a command ran without a task")
	}
}

// agentEnd answers a module's scope.check requests on b, with the verdict for
// each target. It speaks the wire shape pinned by testdata/vectors.json and
// returns the targets it was asked about.
func agentEnd(t *testing.T, b net.Conn, allow map[string]bool) (asked func() []string) {
	t.Helper()
	var mu sync.Mutex
	var targets []string
	host := hostFunc(func(target string) bool {
		mu.Lock()
		defer mu.Unlock()
		targets = append(targets, target)
		return allow[target]
	})
	go func() { _ = capmod.ServeHost(context.Background(), b, host) }()
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), targets...)
	}
}

type hostFunc func(string) bool

func (f hostFunc) ScopeCheck(target string) bool             { return f(target) }
func (hostFunc) LootWrite(string, []byte) error              { return nil }
func (hostFunc) MeshDial([]string, string) (net.Conn, error) { return nil, errors.New("no mesh") }
func (hostFunc) Progress(string)                             {}

func TestScopeGateAllowsOnlyWhenEveryTargetIsInScope(t *testing.T) {
	a, b := net.Pipe()
	asked := agentEnd(t, b, map[string]bool{"10.0.0.1": true, "10.0.0.2": true})
	gate := modkit.ScopeGate(a)

	if err := gate("10.0.0.1", "10.0.0.2"); err != nil {
		t.Errorf("gate refused two in-scope targets: %v", err)
	}
	if got := asked(); len(got) != 2 {
		t.Errorf("host was asked about %v, want both targets", got)
	}
}

func TestScopeGateStopsAtTheFirstDeniedTarget(t *testing.T) {
	a, b := net.Pipe()
	asked := agentEnd(t, b, map[string]bool{"10.0.0.1": true})
	gate := modkit.ScopeGate(a)

	err := gate("10.0.0.1", "203.0.113.9", "10.0.0.1")

	if err == nil {
		t.Fatal("gate allowed a target the host denied: the engagement scope would be bypassed by using a module")
	}
	if !strings.Contains(err.Error(), "203.0.113.9") {
		t.Errorf("error %q does not name the denied target", err)
	}
	if got := asked(); len(got) != 2 {
		t.Errorf("host was asked %v: the gate should stop at the first denial and not keep probing", got)
	}
}

func TestScopeGateFailsClosedWhenTheHostIsGone(t *testing.T) {
	a, b := net.Pipe()
	b.Close()
	gate := modkit.ScopeGate(a)

	done := make(chan error, 1)
	go func() { done <- gate("10.0.0.1") }()

	select {
	case err := <-done:
		if err == nil {
			t.Error("gate allowed a target with no host to ask: an unanswerable scope question must be a denial")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("gate hung on a closed pipe")
	}
}

func TestScopeGateRefusesNoTargetsAtAll(t *testing.T) {
	a, b := net.Pipe()
	agentEnd(t, b, nil)
	if err := modkit.ScopeGate(a)(); err == nil {
		t.Error("gate approved an empty target list: a command that resolved nothing to check must not proceed as if it had checked")
	}
}

func TestRefusedForReturnsACopy(t *testing.T) {
	l := modkit.RefusedFor("creds")
	if len(l) == 0 {
		t.Fatal("creds has no refuse list: harvest's token-bound paths would run in a delivered module")
	}
	l[0] = "tampered"
	if modkit.RefusedFor("creds")[0] == "tampered" {
		t.Error("RefusedFor handed out its own slice: one module could edit another's refuse list")
	}
	if got := modkit.RefusedFor("recon"); len(got) != 0 {
		t.Errorf("recon refuses %v, but it has no baked-only subcommands", got)
	}
}

// helperEnv makes this test binary act as a module whose one command prints to
// stdout, so Main's stdout discipline is tested on a real process boundary.
const helperEnv = "MODKIT_TEST_AS_MODULE"

func TestMain(m *testing.M) {
	if os.Getenv(helperEnv) == "1" {
		modkit.Main("helper", func(func(...string) error, *capmod.Agent) modkit.Spec {
			return modkit.Spec{Group: "testgroup", Commands: map[string]modkit.Command{"chatty": chatty{}}}
		})
		os.Exit(0)
	}
	os.Exit(m.Run())
}

type chatty struct{}

func (chatty) Execute(context.Context, string) (string, error) {
	fmt.Println("this goes to the module's stdout, which is the protocol")
	fmt.Print("and so does this, with no newline")
	return "fine", nil
}

// stdout IS the protocol. A command that prints to it would put bytes where a
// length header should be, and the agent would see a corrupt frame instead of the
// result. Main points os.Stdout at stderr while commands run.
func TestMainKeepsACommandsStdoutOutOfTheFrames(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), helperEnv+"=1")
	var task bytes.Buffer
	if err := capmod.WriteFrame(&task, []byte(`{"command":"chatty","args":""}`)); err != nil {
		t.Fatal(err)
	}
	cmd.Stdin = &task
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr

	if err := cmd.Run(); err != nil {
		t.Fatalf("module exited with %v (stderr %q)", err, stderr.String())
	}

	b, err := capmod.ReadFrame(&stdout)
	if err != nil {
		t.Fatalf("stdout does not start with a frame (%v): the command's printing corrupted the protocol; stdout=%q", err, stdout.String())
	}
	if string(b) != `{"output":"fine"}` {
		t.Errorf("result = %s", b)
	}
	if stdout.Len() != 0 {
		t.Errorf("%d bytes followed the result on stdout: %q", stdout.Len(), stdout.String())
	}
	if !strings.Contains(stderr.String(), "this goes to the module's stdout") {
		t.Errorf("the command's output vanished instead of going to stderr: %q", stderr.String())
	}
}

// modkit is linked by every module, so whatever it imports is paid for by every
// plugin. pkg/capmod's own guard keeps the mesh stack out of the contract
// package; this keeps it out of the layer on top, and keeps the build-host-only
// manifest (which would drag pkg/capset into a plugin) from being imported "just
// to check the refuse list" — that check is a test in pkg/capmod/plan instead.
func TestModkitStaysOutOfTheMeshAndTheManifest(t *testing.T) {
	deps := importguard.Deps(t, ".")
	for pkg, why := range map[string]string{
		"internal/sync-mesh/pkg/node":          "the mesh node (libp2p)",
		"internal/sync-mesh/pkg/command":       "the agent's executor",
		"internal/sync-mesh/pkg/capmod/stream": "the delivery client (libp2p)",
		"internal/sync-mesh/pkg/capmod/plan":   "the build-host manifest",
		"internal/sync-mesh/pkg/capset":        "operator-readable capability descriptions",
	} {
		if deps[pkg] {
			t.Errorf("modkit links %s (%s): every module would carry it", pkg, why)
		}
	}
	for d := range deps {
		if strings.HasPrefix(d, "github.com/libp2p/") {
			t.Errorf("modkit links %s: every module would carry the mesh stack", d)
			break
		}
	}
	if !deps["internal/sync-mesh/pkg/capmod"] {
		t.Error("modkit does not import pkg/capmod — the query is not resolving what it should")
	}
}
