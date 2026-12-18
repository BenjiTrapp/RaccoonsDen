package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"internal/sync-mesh/pkg/persist"
	"internal/sync-mesh/pkg/persistwire"
)

// ---------------------------------------------------------------------------
// fakeMesh — the one fake every test in this file shares. It never opens a
// socket: Send/WaitAsync are driven entirely by scripted replies, so these
// tests exercise the SAME code path a live mesh would (dispatchPeerCommand's
// "error: " unwrapping included) without a running rascal anywhere in the
// loop — the dispatch's own "keep the seam narrow enough to fake"
// instruction.
// ---------------------------------------------------------------------------

type scriptedReply struct {
	resp string
	err  error // mesh-level failure (e.g. "timeout"); nil means WaitAsync delivered resp
}

type fakeMesh struct {
	mu sync.Mutex
	// byPeerCmd scripts a command dispatched to a SPECIFIC peer, keyed on
	// "<peer>\x1f<cmdText>" — so a test can prove a dispatch reached the
	// peer it was actually meant for, not merely that SOME script
	// matched the command text regardless of who asked. An earlier
	// version of this fake keyed on command text alone, which meant
	// querying the wrong peer (the baseline peer instead of the one
	// SeenSince's loop is actually meant to poll, say) would still pass
	// every test here.
	byPeerCmd map[string]scriptedReply
	// direct scripts a command sent straight through Send with no peer
	// routing at all — "peerlist" is the one real example (main.go's
	// refreshPeers), a daemon-level query rather than "send <peer> <cmd>".
	direct map[string]scriptedReply
	// sendErr, when set, makes every "send" fail before a command ID is
	// even handed out — the "peer is simply gone" case, distinct from a
	// reply that arrived carrying an error.
	sendErr error
}

func newFakeMesh() *fakeMesh {
	return &fakeMesh{byPeerCmd: map[string]scriptedReply{}, direct: map[string]scriptedReply{}}
}

// on scripts cmdText, dispatched to peer specifically.
func (f *fakeMesh) on(peer, cmdText, resp string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.byPeerCmd[peer+"\x1f"+cmdText] = scriptedReply{resp: resp, err: err}
}

// onDirect scripts cmd for a Send call with no peer routing at all.
func (f *fakeMesh) onDirect(cmd, resp string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.direct[cmd] = scriptedReply{resp: resp, err: err}
}

func (f *fakeMesh) Send(cmd string, args ...string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if cmd != "send" {
		r, ok := f.direct[cmd]
		if !ok {
			return "", fmt.Errorf("fakeMesh: no direct script for Send(%q)", cmd)
		}
		return r.resp, r.err
	}
	if f.sendErr != nil {
		return "", f.sendErr
	}
	if len(args) < 2 {
		return "", errors.New("fakeMesh: send needs a peer and a command")
	}
	// The cmdID carries BOTH peer and command text, so WaitAsync can look
	// the reply up under the same (peer, cmd) key on resolves it was
	// scripted against.
	return "cmd-" + args[0] + "\x1f" + args[1], nil
}

func (f *fakeMesh) WaitAsync(cmdID string, _ time.Duration) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := strings.TrimPrefix(cmdID, "cmd-")
	r, ok := f.byPeerCmd[key]
	if !ok {
		peer, cmdText, _ := strings.Cut(key, "\x1f")
		return "", fmt.Errorf("fakeMesh: no script for peer %q, command %q", peer, cmdText)
	}
	return r.resp, r.err
}

// ---------------------------------------------------------------------------
// registry test cleanup — pkg/persist's executors map is an unsynchronised
// package-level map (persist.Register's own doc), and this file's registry
// tests are the first ones in the controller package to write into it.
// pkg/persist exposes no getter (by design — see executor.go), so this
// package cannot read back and restore whatever was there before the way
// pkg/persist's own withExecutor test helper does; the best available
// discipline is leaving nothing dispatching through THIS test's
// now-out-of-scope fakeMesh once the test ends.
// ---------------------------------------------------------------------------

// brokenMeshForCleanup is what every persist executor this package
// registered is left pointed at once the test that registered it ends:
// any dispatch through it fails loudly, rather than silently reusing a
// finished test's fakeMesh (and whatever script state it still holds) if
// some later, unrelated test drives persist.Install/Remove without first
// calling registerPersistExecutors itself.
type brokenMeshForCleanup struct{}

func (brokenMeshForCleanup) Send(string, ...string) (string, error) {
	return "", errors.New("persist mesh: dispatched after the test that registered this executor already ended")
}
func (brokenMeshForCleanup) WaitAsync(string, time.Duration) (string, error) {
	return "", errors.New("persist mesh: dispatched after the test that registered this executor already ended")
}

// withRegisteredPersistExecutors registers mesh for the duration of the
// test, then re-registers every catalogue family against
// brokenMeshForCleanup once it ends.
func withRegisteredPersistExecutors(t *testing.T, mesh meshClient) {
	t.Helper()
	registerPersistExecutors(mesh)
	t.Cleanup(func() {
		registerPersistExecutors(brokenMeshForCleanup{})
	})
}

// TestWithRegisteredPersistExecutorsBreaksDispatchAfterItsOwnTestEnds is
// Minor 11's own proof: a subtest registers through
// withRegisteredPersistExecutors and returns; ITS cleanup runs before
// control reaches this function's own body again (the ordinary Go
// testing.T.Cleanup contract for a non-parallel subtest); a persist.Remove
// driven afterward, through the SAME registered family, must fail with
// brokenMeshForCleanup's own message rather than quietly succeeding
// through the subtest's now-finished fakeMesh.
func TestWithRegisteredPersistExecutorsBreaksDispatchAfterItsOwnTestEnds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	ledger, _, err := persist.OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	art := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd-unit/cleanup-check"}}
	added, err := ledger.Add(persist.Entry{
		Engagement: "eng-1", Fingerprint: "fp1:hostname:deadbeef",
		TechniqueID: "no-such-technique-cleanup-check", Family: persist.Family("systemd-unit"),
	})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	if err := ledger.Confirm(added.ID, art); err != nil {
		t.Fatalf("Confirm: %v", err)
	}

	t.Run("inner", func(t *testing.T) {
		withRegisteredPersistExecutors(t, newFakeMesh()) // no scripts: irrelevant, this subtest never dispatches
	})
	// "inner"'s own t.Cleanup has now run: persist.Register("systemd-unit", ...)
	// should point at brokenMeshForCleanup, not "inner"'s fakeMesh.

	_, err = persist.Remove(withPeer(context.Background(), "peer-a"), added.ID, persist.RemoveOpts{
		OpenFile: func() (persist.Ledger, *persist.DamagedError, error) { return persist.OpenFileLedger(path) },
		DBErr:    persist.ErrNoStore,
		// Matches the row's own Fingerprint (set on Add above) — this
		// test is about brokenMeshForCleanup's dispatch-after-cleanup
		// failure, not the wrong-host refusal, so TargetFingerprint must
		// not itself be the reason this call errors.
		TargetFingerprint: "fp1:hostname:deadbeef",
	})
	if err == nil {
		t.Fatal("Remove succeeded through an executor that should have been pointed at brokenMeshForCleanup once the inner test ended")
	}
	if !strings.Contains(err.Error(), "already ended") {
		t.Errorf("err = %q, want brokenMeshForCleanup's own message", err)
	}
}

// ---------------------------------------------------------------------------
// renderPersistFlags
// ---------------------------------------------------------------------------

func TestRenderPersistFlagsSortsParamsForADeterministicCommandLine(t *testing.T) {
	got, err := renderPersistFlags("systemd-unit", map[string]string{"scope": "user", "name": "svc-a", "payload": "/opt/x"})
	if err != nil {
		t.Fatalf("renderPersistFlags: %v", err)
	}
	want := `--exec="systemd-unit" --name="svc-a" --payload="/opt/x" --scope="user"`
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestRenderPersistFlagsRoundTripsAValueWithEmbeddedSpaces(t *testing.T) {
	// "/home/user/My Documents/agent" is the catalogue's own example of a
	// legal KindPath value (resolve_test.go). It must come back wrapped in
	// one matching pair of double quotes and contain no stray quote of its
	// own, the shape pkg/command's splitArgs (reident.go) requires to
	// re-tokenize it as ONE flag value rather than several arguments.
	got, err := renderPersistFlags("systemd-unit", map[string]string{"payload": "/home/user/My Documents/agent"})
	if err != nil {
		t.Fatalf("renderPersistFlags: %v", err)
	}
	if got != `--exec="systemd-unit" --payload="/home/user/My Documents/agent"` {
		t.Errorf("got %q", got)
	}
}

func TestRenderPersistFlagsRefusesAValueThatWouldBreakOutOfItsQuotes(t *testing.T) {
	cases := map[string]string{
		"embedded double quote": `/opt/"evil`,
		"embedded newline":      "/opt/evil\nrm -rf /",
	}
	for name, v := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := renderPersistFlags("systemd-unit", map[string]string{"payload": v}); err == nil {
				t.Errorf("renderPersistFlags accepted %q", v)
			}
		})
	}
}

// TestRenderPersistFlagsRefusesAParamNameThatWouldBreakTheLine is Minor 7:
// values are checked for exactly this reason (the comment on
// refusePersistFlagValue explains it), and a param NAME can corrupt the
// same single line a value can — a reconfigure, or a technique added
// later, could hand this function a name with a space or a quote just as
// easily as a value could carry one.
func TestRenderPersistFlagsRefusesAParamNameThatWouldBreakTheLine(t *testing.T) {
	cases := map[string]string{
		"embedded double quote": `na"me`,
		"embedded space":        "na me",
	}
	for case_, name := range cases {
		t.Run(case_, func(t *testing.T) {
			if _, err := renderPersistFlags("systemd-unit", map[string]string{name: "x"}); err == nil {
				t.Errorf("renderPersistFlags accepted param name %q", name)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// withPeer / peerFromContext
// ---------------------------------------------------------------------------

func TestPeerFromContextRecoversWhatWithPeerSet(t *testing.T) {
	ctx := withPeer(context.Background(), "peer-xyz")
	got, err := peerFromContext(ctx)
	if err != nil {
		t.Fatalf("peerFromContext: %v", err)
	}
	if got != "peer-xyz" {
		t.Errorf("got %q", got)
	}
}

func TestPeerFromContextRefusesAContextWithNoPeerSet(t *testing.T) {
	if _, err := peerFromContext(context.Background()); err == nil {
		t.Fatal("peerFromContext accepted a context with no peer")
	}
}

// ---------------------------------------------------------------------------
// meshExecutor.Install — contract 1 (R29/R30): the partial-success
// descriptor must survive to the console.
// ---------------------------------------------------------------------------

func TestMeshExecutorInstallParsesTheArtefactOutOfASuccessReply(t *testing.T) {
	mesh := newFakeMesh()
	mesh.on("peer-a", `persist apply --exec="systemd-unit" --name="svc-a"`, "applied systemd-unit\n"+
		persistwire.EncodeArtefactLine(persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/svc-a.service"}}), nil)

	exec := newMeshExecutor(mesh, "systemd-unit")
	ctx := withPeer(context.Background(), "peer-a")
	arts, err := exec.Install(ctx, persist.Resolved{TechniqueID: "systemd-user", ExecutorKey: "systemd-unit", Values: map[string]string{"name": "svc-a"}})
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	want := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/svc-a.service"}}
	if !reflect.DeepEqual(arts, want) {
		t.Errorf("artefacts = %#v, want %#v", arts, want)
	}
}

// TestMeshExecutorInstallRecoversAPartialArtefactFromAFailureReply is the
// MOST IMPORTANT test in this file: contract 1. systemdUnitFamily.apply can
// write the unit file (real, on disk) and then fail activation; persistApplyVerb
// folds that artefact into its error text (R29/R30); handler.go sends the
// error text and drops everything else. Install must parse the descriptor
// back OUT of the error and return (artefacts, err) — BOTH — or the row
// this feeds (persist.Install, lifecycle.go) has no locator to record and
// the artefact on the host becomes unremovable (this project's headline
// anti-goal).
//
// R54 finding 3: this must be scripted as the REAL wire shape — a normal
// response ("error: "+text, with WaitAsync's own error nil) — not through
// scriptedReply.err, which this fake's own doc reserves for a dispatch
// that got NO reply at all. handler.go never fails the IPC call itself;
// it always replies, with the "error: " prefix carrying the failure.
func TestMeshExecutorInstallRecoversAPartialArtefactFromAFailureReply(t *testing.T) {
	partial := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/partial-install.service"}}
	mesh := newFakeMesh()
	mesh.on("peer-a", `persist apply --exec="systemd-unit" --name="partial-install"`,
		"error: persist apply systemd-unit: unit written to /etc/systemd/system/partial-install.service but systemctl enable --now failed: rejected\n"+
			persistwire.EncodeArtefactLine(partial), nil)

	exec := newMeshExecutor(mesh, "systemd-unit")
	ctx := withPeer(context.Background(), "peer-a")
	arts, err := exec.Install(ctx, persist.Resolved{TechniqueID: "systemd-user", ExecutorKey: "systemd-unit", Values: map[string]string{"name": "partial-install"}})
	if err == nil {
		t.Fatal("expected an error: the activation step failed")
	}
	if !reflect.DeepEqual(arts, partial) {
		t.Fatalf("artefacts = %#v, want the partial artefact %#v recovered from the error text", arts, partial)
	}
}

// TestMeshExecutorInstallReturnsNoArtefactWhenApplyWroteNothing is the
// above test's counterpart: an ordinary failure (nothing ever written)
// must not invent an artefact. Scripted as the same real "error: " wire
// shape, for the same reason as the test above.
func TestMeshExecutorInstallReturnsNoArtefactWhenApplyWroteNothing(t *testing.T) {
	mesh := newFakeMesh()
	mesh.on("peer-a", `persist apply --exec="systemd-unit" --name="total-failure"`,
		"error: persist apply systemd-unit: no permission to write anywhere", nil)

	exec := newMeshExecutor(mesh, "systemd-unit")
	ctx := withPeer(context.Background(), "peer-a")
	arts, err := exec.Install(ctx, persist.Resolved{TechniqueID: "systemd-user", ExecutorKey: "systemd-unit", Values: map[string]string{"name": "total-failure"}})
	if err == nil {
		t.Fatal("expected an error")
	}
	if arts != nil {
		t.Errorf("artefacts = %#v, want none: apply wrote nothing", arts)
	}
}

// TestMeshExecutorInstallDistinguishesATimeoutFromARefusal: a dispatch
// that never got a reply at all (WaitAsync's own transport-level error)
// must still read as an error with NO artefact recoverable — the
// MarkUnknown path — AND must be identifiable as a TIMEOUT specifically,
// via errors.Is against errMeshDispatchTimeout (Minor 10), not by
// comparing err.Error() to the bare string "timeout": the operator
// surface this file feeds needs D4's "may still complete" told apart
// from "definitely not" reliably, not by a substring match that an
// implant error with the same literal text could also satisfy.
func TestMeshExecutorInstallDistinguishesATimeoutFromARefusal(t *testing.T) {
	mesh := newFakeMesh()
	// A mesh-level failure (no reply at all) is modelled through
	// scriptedReply.err, exactly as this fake's own doc says to.
	mesh.on("peer-a", `persist apply --exec="systemd-unit" --name="slow-peer"`, "", errors.New("timeout"))

	exec := newMeshExecutor(mesh, "systemd-unit")
	ctx := withPeer(context.Background(), "peer-a")
	arts, err := exec.Install(ctx, persist.Resolved{TechniqueID: "systemd-user", ExecutorKey: "systemd-unit", Values: map[string]string{"name": "slow-peer"}})
	if err == nil || !errors.Is(err, errMeshDispatchTimeout) {
		t.Fatalf("err = %v, want errors.Is(err, errMeshDispatchTimeout)", err)
	}
	if arts != nil {
		t.Errorf("artefacts = %#v, want none on a bare timeout", arts)
	}
}

func TestMeshExecutorInstallRefusesWithoutAPeerInContext(t *testing.T) {
	exec := newMeshExecutor(newFakeMesh(), "systemd-unit")
	_, err := exec.Install(context.Background(), persist.Resolved{ExecutorKey: "systemd-unit"})
	if err == nil {
		t.Fatal("Install accepted a context with no peer")
	}
	if !strings.Contains(err.Error(), "no peer in context") {
		t.Fatalf("err = %q, want it to name the missing peer specifically (not merely fail some other way)", err)
	}
}

// ---------------------------------------------------------------------------
// meshExecutor.Remove / Verify — rendered through persistwire's R52 codecs,
// never a re-typed literal.
// ---------------------------------------------------------------------------

func TestMeshExecutorRemoveAcceptsTheRealRevertedReply(t *testing.T) {
	art := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/remove-me.service"}}
	mesh := newFakeMesh()
	verb := `persist revert --exec="systemd-unit" --artefact="` + art.Encode() + `"`
	mesh.on("peer-a", verb, persistwire.EncodeRevertedReply("systemd-unit"), nil)

	exec := newMeshExecutor(mesh, "systemd-unit")
	ctx := withPeer(context.Background(), "peer-a")
	if err := exec.Remove(ctx, art); err != nil {
		t.Fatalf("Remove: %v", err)
	}
}

func TestMeshExecutorRemoveRejectsAnUnrecognisedReply(t *testing.T) {
	art := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/remove-me.service"}}
	mesh := newFakeMesh()
	verb := `persist revert --exec="systemd-unit" --artefact="` + art.Encode() + `"`
	mesh.on("peer-a", verb, "something unexpected", nil)

	exec := newMeshExecutor(mesh, "systemd-unit")
	ctx := withPeer(context.Background(), "peer-a")
	if err := exec.Remove(ctx, art); err == nil {
		t.Fatal("Remove accepted a reply that is not persistwire's reverted shape")
	}
}

// TestDispatchUnwrapsHandlersOwnErrorConvention pins the house rule every
// adapter in this file depends on and that no other test here actually
// exercises end to end: handler.go's error path sends "error: "+err.Error()
// back as an ORDINARY response (resp non-empty, err nil from WaitAsync),
// never as an IPC-level failure — the same convention repl.go:373,
// graph.go, adapi.go and intercept.go each already check for by hand. A
// mesh reply that arrives this way must still read as a Go error to
// meshExecutor.Remove, exactly as a dispatch that failed outright would.
func TestDispatchUnwrapsHandlersOwnErrorConvention(t *testing.T) {
	art := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/remove-me.service"}}
	mesh := newFakeMesh()
	verb := `persist revert --exec="systemd-unit" --artefact="` + art.Encode() + `"`
	// The real wire shape: WaitAsync's own error is nil, and the text
	// carries handler.go's "error: " prefix — never scriptedReply.err,
	// which is reserved for a dispatch that got no reply at all.
	mesh.on("peer-a", verb, "error: no such executor \"systemd-unit\"", nil)

	exec := newMeshExecutor(mesh, "systemd-unit")
	ctx := withPeer(context.Background(), "peer-a")
	err := exec.Remove(ctx, art)
	if err == nil {
		t.Fatal("Remove accepted an \"error: \" reply as a success")
	}
	if strings.Contains(err.Error(), "error: ") {
		t.Errorf("err = %q, want the \"error: \" wrapper stripped off, not carried through", err)
	}
	if !strings.Contains(err.Error(), "no such executor") {
		t.Errorf("err = %q, want the implant's own message preserved", err)
	}
}

func TestMeshExecutorVerifyParsesEachOfTheThreeStates(t *testing.T) {
	art := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/verify-me.service"}}
	for _, v := range []persistwire.Verdict{persistwire.VerdictPresent, persistwire.VerdictAbsent, persistwire.VerdictUnknown} {
		mesh := newFakeMesh()
		verb := `persist verify --exec="systemd-unit" --artefact="` + art.Encode() + `"`
		mesh.on("peer-a", verb, persistwire.EncodeVerdictReply(v), nil)

		exec := newMeshExecutor(mesh, "systemd-unit")
		ctx := withPeer(context.Background(), "peer-a")
		got, err := exec.Verify(ctx, art)
		if err != nil {
			t.Fatalf("Verify(%s): %v", v, err)
		}
		if got != v {
			t.Errorf("Verify = %q, want %q", got, v)
		}
	}
}

// TestMeshExecutorVerifyNeverCollapsesAFailureToAbsent pins persistwire's
// own three-state rule at the adapter boundary: a probe that could not look
// (a mesh error, a timeout, an unparseable reply) must come back Unknown,
// never Absent — "it is gone" is a claim this call did not earn.
func TestMeshExecutorVerifyNeverCollapsesAFailureToAbsent(t *testing.T) {
	art := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/verify-me.service"}}
	mesh := newFakeMesh()
	verb := `persist verify --exec="systemd-unit" --artefact="` + art.Encode() + `"`
	mesh.on("peer-a", verb, "", errors.New("timeout"))

	exec := newMeshExecutor(mesh, "systemd-unit")
	ctx := withPeer(context.Background(), "peer-a")
	got, err := exec.Verify(ctx, art)
	if err == nil {
		t.Fatal("expected an error")
	}
	if got != persistwire.VerdictUnknown {
		t.Errorf("Verify on a failed dispatch = %q, want %q", got, persistwire.VerdictUnknown)
	}
}

// ---------------------------------------------------------------------------
// meshExecutor.Probe — contract 2: Occupied's Reason must name the
// colliding locator (checked here as a passthrough of persistwire's own
// ParseLocateReply; the family-level fix and its own test live in
// pkg/command/persist_apply_linux_test.go).
// ---------------------------------------------------------------------------

func TestMeshExecutorProbeReportsFeasibilityAndOccupancySeparately(t *testing.T) {
	mesh := newFakeMesh()
	verb := `persist probe-locator --exec="systemd-unit" --name="taken"`
	mesh.on("peer-a", verb, persistwire.EncodeLocateReply(true, true, "systemd-unit location creatable; occupied by /etc/systemd/system/taken.service"), nil)

	exec := newMeshExecutor(mesh, "systemd-unit")
	ctx := withPeer(context.Background(), "peer-a")
	pv, err := exec.Probe(ctx, persist.Resolved{ExecutorKey: "systemd-unit", Values: map[string]string{"name": "taken"}})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if !pv.Feasible || !pv.Occupied {
		t.Fatalf("ProbeVerdict = %+v", pv)
	}
	if !strings.Contains(pv.Reason, "/etc/systemd/system/taken.service") {
		t.Errorf("Reason %q does not name the colliding locator", pv.Reason)
	}
}

// ---------------------------------------------------------------------------
// meshScanSource — contract 5: the scan sentinel is recognised through
// persistwire.NoLocatorsFoundReply, and a folded-error reply still carries
// its hits through to Discover's own parser untouched.
// ---------------------------------------------------------------------------

func TestMeshScanSourceReturnsTheReplyUnaltered(t *testing.T) {
	mesh := newFakeMesh()
	mesh.on("peer-a", `persist scan --exec="systemd-unit"`, persistwire.NoLocatorsFoundReply("systemd-unit"), nil)

	src := meshScanSource{mesh: mesh}
	out, err := src.Scan(context.Background(), "peer-a", "systemd-unit")
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if out != persistwire.NoLocatorsFoundReply("systemd-unit") {
		t.Errorf("Scan = %q, want the shared sentinel unaltered", out)
	}
}

// TestMeshScanSourceSurfacesAFoldedErrorForDiscoversOwnParser is scripted
// as the real "error: " wire shape (R54 finding 3's reasoning, applied
// here too): a family's scan partially failing is handler.go's ordinary
// error-reply convention, not a mesh-level dispatch failure.
func TestMeshScanSourceSurfacesAFoldedErrorForDiscoversOwnParser(t *testing.T) {
	hit := persistwire.ScanHit{Locator: "/etc/systemd/system/found-it.service", Marker: "cafef00dcafef00d"}
	mesh := newFakeMesh()
	mesh.on("peer-a", `persist scan --exec="systemd-unit"`,
		"error: persist scan systemd-unit: /home/other/.config/systemd/user: permission denied\n"+persistwire.EncodeScanLines([]persistwire.ScanHit{hit}), nil)

	src := meshScanSource{mesh: mesh}
	_, err := src.Scan(context.Background(), "peer-a", "systemd-unit")
	if err == nil {
		t.Fatal("expected an error: the family's scan partially failed")
	}
	hits, ok := persistwire.ParseScanLines(err.Error())
	if !ok || len(hits) != 1 || hits[0] != hit {
		t.Fatalf("ParseScanLines(err) = %#v, %v, want [%#v], true", hits, ok, hit)
	}
}

// TestDiscoverThroughMeshScanSourceClassifiesARealScanReply is an
// integration-shaped test: Discover (pkg/persist) driven end-to-end through
// meshScanSource against a scripted mesh, proving the adapter's Scan output
// is exactly what Discover's own ParseScanLines/NoLocatorsFoundReply
// recognise — not merely that my own test asserts on the right shape.
func TestDiscoverThroughMeshScanSourceClassifiesARealScanReply(t *testing.T) {
	mesh := newFakeMesh()
	mesh.on("peer-a", `persist scan --exec="systemd-unit"`,
		persistwire.EncodeScanLines([]persistwire.ScanHit{{Locator: "/etc/systemd/system/foreign.service", Marker: ""}}), nil)
	mesh.on("peer-a", `persist scan --exec="shell-profile"`, persistwire.NoLocatorsFoundReply("shell-profile"), nil)
	// Discover sweeps every executor key the catalogue names (discover.go:
	// byFamily[t.Executor]), not just the two families that existed before
	// the proxy-library plan — dll-proxy-replace/dylib-proxy-replace each
	// name a "-slot" key distinct from their own Family string (spec §8.3),
	// so all FOUR proxy-library keys need a script here, not two.
	mesh.on("peer-a", `persist scan --exec="dll-proxy"`, persistwire.NoLocatorsFoundReply("dll-proxy"), nil)
	mesh.on("peer-a", `persist scan --exec="dll-proxy-slot"`, persistwire.NoLocatorsFoundReply("dll-proxy-slot"), nil)
	mesh.on("peer-a", `persist scan --exec="dylib-proxy"`, persistwire.NoLocatorsFoundReply("dylib-proxy"), nil)
	mesh.on("peer-a", `persist scan --exec="dylib-proxy-slot"`, persistwire.NoLocatorsFoundReply("dylib-proxy-slot"), nil)
	// vscode-extension-dual plan 2, task 5's own row: one more family, one
	// more script.
	mesh.on("peer-a", `persist scan --exec="vscode-extension"`, persistwire.NoLocatorsFoundReply("vscode-extension"), nil)

	found, err := persist.Discover(context.Background(), persist.DiscoverOpts{
		Engagement:    "eng-1",
		EngagementKey: []byte("engagement-key-material"),
		Target:        "host-under-test",
		Facts:         persist.HostFacts{Hostname: "host-under-test"},
		Peer:          "peer-a",
		Scan:          meshScanSource{mesh: mesh},
		DBErr:         persist.ErrNoStore,
	})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	var sawForeign bool
	for _, f := range found {
		if f.Locator == "/etc/systemd/system/foreign.service" {
			sawForeign = true
			if f.Ownership != persist.OwnUnknownThirdParty {
				t.Errorf("Ownership = %q, want %q (no marker, no ledger row)", f.Ownership, persist.OwnUnknownThirdParty)
			}
		}
	}
	if !sawForeign {
		t.Fatalf("Discover did not report the foreign unit at all: %#v", found)
	}
}

// ---------------------------------------------------------------------------
// gatherHostFacts
// ---------------------------------------------------------------------------

func TestGatherHostFactsReadsAllFourFieldsFromTheRealFactsReply(t *testing.T) {
	mesh := newFakeMesh()
	mesh.on("peer-a", "persist facts", persistwire.EncodeFactsReply("4f1c0b7a2d9e4c3f8a6b5d7e9c1a2b3c", "real-host-01", "linux/amd64", "02:42:ac:11:00:02"), nil)

	facts, err := gatherHostFacts(mesh, "peer-a")
	if err != nil {
		t.Fatalf("gatherHostFacts: %v", err)
	}
	want := persist.HostFacts{MachineID: "4f1c0b7a2d9e4c3f8a6b5d7e9c1a2b3c", Hostname: "real-host-01", BootPlatform: "linux/amd64", PrimaryMAC: "02:42:ac:11:00:02"}
	if facts != want {
		t.Errorf("facts = %+v, want %+v", facts, want)
	}
}

// TestGatherHostFactsReachesTheIntendedPeerNotJustAny is Minor 5's own
// positive proof at this call site: two peers are scripted with
// DIFFERENT facts, and gatherHostFacts must return the one belonging to
// the peer it was actually asked for.
func TestGatherHostFactsReachesTheIntendedPeerNotJustAny(t *testing.T) {
	mesh := newFakeMesh()
	mesh.on("peer-a", "persist facts", persistwire.EncodeFactsReply("", "host-a", "linux/amd64", ""), nil)
	mesh.on("peer-b", "persist facts", persistwire.EncodeFactsReply("", "host-b", "linux/amd64", ""), nil)

	facts, err := gatherHostFacts(mesh, "peer-b")
	if err != nil {
		t.Fatalf("gatherHostFacts: %v", err)
	}
	if facts.Hostname != "host-b" {
		t.Errorf("Hostname = %q, want %q (gatherHostFacts queried the wrong peer)", facts.Hostname, "host-b")
	}
}

// TestGatherHostFactsAcceptsEmptyFieldsAsTheContainerCase is Ruling R53's
// own documented first-class case: a container has no machine-id, and a
// host with no non-loopback interface has no primary MAC. Neither must
// make gatherHostFacts refuse the reply.
func TestGatherHostFactsAcceptsEmptyFieldsAsTheContainerCase(t *testing.T) {
	mesh := newFakeMesh()
	mesh.on("peer-a", "persist facts", persistwire.EncodeFactsReply("", "container-7", "linux/amd64", ""), nil)

	facts, err := gatherHostFacts(mesh, "peer-a")
	if err != nil {
		t.Fatalf("gatherHostFacts: %v", err)
	}
	if facts.MachineID != "" || facts.PrimaryMAC != "" || facts.Hostname != "container-7" {
		t.Errorf("facts = %+v", facts)
	}
}

func TestGatherHostFactsErrorsWhenTheReplyIsNotRecognised(t *testing.T) {
	mesh := newFakeMesh()
	mesh.on("peer-a", "persist facts", "garbled reply that is not the facts shape at all", nil)

	if _, err := gatherHostFacts(mesh, "peer-a"); err == nil {
		t.Fatal("gatherHostFacts accepted an unrecognised reply")
	}
}

// TestGatherHostFactsReportsAFingerprintStrongerThanHostnameAlone is
// Ruling R53's own closing assertion: before R53, gatherHostFacts had no
// source for machine-id, boot-platform or a primary MAC at all, and every
// fingerprint it produced was hostname-only — "fp1:hostname:…" forever,
// which collides between two hosts that merely share a hostname (two
// containers from the same image is the common case), and `remove`
// acting on the colliding fingerprint can delete the OTHER host's
// artefact. This proves the fix at the one place that matters: given a
// full `persist facts` reply, the fingerprint built from gatherHostFacts'
// own output names MORE than "hostname" in FingerprintFacts — not merely
// that the four fields were parsed correctly (the test above already
// shows that), but that they actually strengthen the key a real install
// would use.
func TestGatherHostFactsReportsAFingerprintStrongerThanHostnameAlone(t *testing.T) {
	mesh := newFakeMesh()
	mesh.on("peer-a", "persist facts", persistwire.EncodeFactsReply("4f1c0b7a2d9e4c3f8a6b5d7e9c1a2b3c", "web-01", "linux/amd64", "02:42:ac:11:00:02"), nil)

	facts, err := gatherHostFacts(mesh, "peer-a")
	if err != nil {
		t.Fatalf("gatherHostFacts: %v", err)
	}
	fp := persist.Fingerprint(facts)
	usedFacts, ok := persist.FingerprintFacts(fp)
	if !ok {
		t.Fatalf("FingerprintFacts(%q) = false", fp)
	}
	if len(usedFacts) <= 1 {
		t.Fatalf("fingerprint %q rests on %v alone — R53 is not closed if a real facts reply still produces a hostname-only key", fp, usedFacts)
	}
	foundNonHostname := false
	for _, f := range usedFacts {
		if f != persist.FactHostname {
			foundNonHostname = true
		}
	}
	if !foundNonHostname {
		t.Fatalf("fingerprint %q names only %v, all of which is hostname — want at least one of machine-id/boot-platform/primary-mac too", fp, usedFacts)
	}
}

// ---------------------------------------------------------------------------
// meshCheckinSource.SeenSince
// ---------------------------------------------------------------------------

// TestSeenSinceDoesNotMistakeTheInstallingPeersOwnSessionForACheckin is
// callback.go's own stated hazard, proven at the adapter: "a check-in from
// before the install proves nothing about the persisted invocation (it
// could be the very same process that was already running before Install
// ever ran)". The FIRST poll, whatever it finds already connected and
// matching, only ever seeds the baseline — see meshCheckinSource's own
// doc for why this is unconditional, not limited to the hinted peer.
func TestSeenSinceDoesNotMistakeTheInstallingPeersOwnSessionForACheckin(t *testing.T) {
	mesh := newFakeMesh()
	mesh.onDirect("peerlist", `["peer-installer"]`, nil)
	mesh.on("peer-installer", "persist facts", persistwire.EncodeFactsReply("", "callback-host", "linux/amd64", ""), nil)

	fp := persist.Fingerprint(persist.HostFacts{Hostname: "callback-host", BootPlatform: "linux/amd64"})
	src := newMeshCheckinSource(mesh, "peer-installer")

	seen, err := src.SeenSince(fp, time.Now())
	if err != nil {
		t.Fatalf("SeenSince: %v", err)
	}
	if seen {
		t.Fatal("SeenSince reported true on the FIRST poll, which can only seed a baseline")
	}
}

// TestSeenSinceDoesNotConfirmFromAnAlreadyConnectedSecondPeerOnTheFirstPoll
// is Important 2's own regression test: a SECOND peer, unrelated to
// baselinePeerHint, already connected and already matching on the very
// first poll — a second live session to the same host, or persistence an
// earlier engagement left behind — must NOT confirm. The earlier,
// buggy version of this code seeded the baseline with ONLY
// baselinePeerHint, so this exact scenario reported true immediately.
func TestSeenSinceDoesNotConfirmFromAnAlreadyConnectedSecondPeerOnTheFirstPoll(t *testing.T) {
	mesh := newFakeMesh()
	// peer-second is NOT the hinted installing peer, and is already
	// connected and matching before SeenSince is ever asked anything.
	mesh.onDirect("peerlist", `["peer-second"]`, nil)
	mesh.on("peer-second", "persist facts", persistwire.EncodeFactsReply("", "shared-host", "linux/amd64", ""), nil)

	fp := persist.Fingerprint(persist.HostFacts{Hostname: "shared-host", BootPlatform: "linux/amd64"})
	src := newMeshCheckinSource(mesh, "peer-installer") // peer-installer is not even connected here

	seen, err := src.SeenSince(fp, time.Now())
	if err != nil {
		t.Fatalf("SeenSince: %v", err)
	}
	if seen {
		t.Fatal("SeenSince confirmed from a peer that was already connected and matching on the FIRST poll — it has no basis to call that a NEW check-in")
	}
}

// TestSeenSinceReportsTrueWhenADifferentPeerWithTheSameFingerprintAppears
// is the positive case this whole adapter exists for: the host rebooted
// (or the shell profile re-ran), came back as a NEW peer identity on a
// SUBSEQUENT poll — relative to an EARLIER poll's baseline — and that new
// peer's own fingerprint matches.
func TestSeenSinceReportsTrueWhenADifferentPeerWithTheSameFingerprintAppears(t *testing.T) {
	mesh := newFakeMesh()
	fp := persist.Fingerprint(persist.HostFacts{Hostname: "rebooted-host", BootPlatform: "linux/amd64"})
	src := newMeshCheckinSource(mesh, "peer-original")

	// First poll: nothing connected yet. This only seeds the baseline.
	mesh.onDirect("peerlist", `[]`, nil)
	if seen, err := src.SeenSince(fp, time.Now()); err != nil || seen {
		t.Fatalf("first poll: seen=%v err=%v, want false, nil", seen, err)
	}

	// Second poll: peer-reborn appears — genuinely NEW relative to the
	// first poll's (empty) baseline.
	mesh.onDirect("peerlist", `["peer-reborn"]`, nil)
	mesh.on("peer-reborn", "persist facts", persistwire.EncodeFactsReply("", "rebooted-host", "linux/amd64", ""), nil)
	seen, err := src.SeenSince(fp, time.Now())
	if err != nil {
		t.Fatalf("second poll: %v", err)
	}
	if !seen {
		t.Fatal("SeenSince reported false although a DIFFERENT peer with the matching fingerprint appeared relative to the previous poll's baseline")
	}
}

// TestSeenSinceKeepsReportingTrueOnceANewPeerWasSeenEvenIfItLaterDrops
// matters because VerifyCallback polls repeatedly: once a genuine new
// check-in is observed it must not flip back to false just because that
// peer later disconnects again.
func TestSeenSinceKeepsReportingTrueOnceANewPeerWasSeenEvenIfItLaterDrops(t *testing.T) {
	mesh := newFakeMesh()
	fp := persist.Fingerprint(persist.HostFacts{Hostname: "flaky-host", BootPlatform: "linux/amd64"})
	src := newMeshCheckinSource(mesh, "peer-original")

	mesh.onDirect("peerlist", `[]`, nil)
	if seen, err := src.SeenSince(fp, time.Now()); err != nil || seen {
		t.Fatalf("first poll: seen=%v err=%v, want false, nil", seen, err)
	}

	mesh.onDirect("peerlist", `["peer-reborn"]`, nil)
	mesh.on("peer-reborn", "persist facts", persistwire.EncodeFactsReply("", "flaky-host", "linux/amd64", ""), nil)
	if seen, err := src.SeenSince(fp, time.Now()); err != nil || !seen {
		t.Fatalf("second poll: seen=%v err=%v, want true, nil", seen, err)
	}

	mesh.onDirect("peerlist", `[]`, nil) // the new peer dropped again
	seen, err := src.SeenSince(fp, time.Now())
	if err != nil {
		t.Fatalf("third poll: %v", err)
	}
	if !seen {
		t.Fatal("SeenSince forgot a genuine check-in once the peer disconnected again")
	}
}

func TestSeenSinceReportsFalseWithNoErrorWhenNoPeersAreConnected(t *testing.T) {
	mesh := newFakeMesh()
	mesh.onDirect("peerlist", `[]`, nil)

	src := newMeshCheckinSource(mesh, "peer-original")
	seen, err := src.SeenSince("fp1:hostname:deadbeef", time.Now())
	if err != nil {
		t.Fatalf("SeenSince: %v", err)
	}
	if seen {
		t.Fatal("SeenSince reported true with nothing connected at all")
	}
}

// TestSeenSinceReportsUnknownWhenEveryLivePeerFailsToAnswer is the
// three-state rule carried to this adapter: a poll that could not look at
// ANY live peer is "I don't know", never a confident "it has not checked
// in" — the same discipline VerifyCallback's own doc already applies when
// its window runs out mid-wait. Checked on the FIRST poll too (before any
// baseline exists), proving the error path takes priority over "first
// poll always seeds and returns false".
func TestSeenSinceReportsUnknownWhenEveryLivePeerFailsToAnswer(t *testing.T) {
	mesh := newFakeMesh()
	mesh.onDirect("peerlist", `["peer-unreachable"]`, nil)
	mesh.on("peer-unreachable", "persist facts", "", errors.New("timeout"))

	src := newMeshCheckinSource(mesh, "peer-original")
	seen, err := src.SeenSince("fp1:hostname:deadbeef", time.Now())
	if err == nil {
		t.Fatal("expected an error: no live peer could be queried")
	}
	if seen {
		t.Error("SeenSince reported true despite being unable to query anything")
	}
}

// TestSeenSinceNeverConfirmsAPeerThatOnlyAnsweredAfterAnEarlierQueryFailure
// is Ruling R55 finding 1: the mirror image of Important 2. A peer whose
// `persist facts` query FAILED on one poll — and so was never recorded
// as matching OR as excluded — must not be able to register as "new"
// the moment a LATER poll finally gets a clean, matching answer from
// that SAME peer identity. Before this fix, a query failure meant the
// peer simply never entered the baseline at all, so a later success
// looked exactly like a genuinely new peer appearing — a confirmed
// check-in from a peer this source had, in fact, already seen and
// already tried to account for. This is the identical unsafe direction
// Important 2 closed (a false `present`), reached by a different route
// (recovery after failure, rather than a second peer already connected).
//
// Two peers are used so the "every live peer failed" branch does not
// fire on poll 1 (peer-steady never matches, so its own successful
// answer does not mask the scenario): peer-flaky fails on poll 1 and
// answers, matching, on poll 2.
func TestSeenSinceNeverConfirmsAPeerThatOnlyAnsweredAfterAnEarlierQueryFailure(t *testing.T) {
	mesh := newFakeMesh()
	fp := persist.Fingerprint(persist.HostFacts{Hostname: "recovered-host", BootPlatform: "linux/amd64"})
	src := newMeshCheckinSource(mesh, "peer-original")

	// Poll 1: peer-flaky's facts query fails outright; peer-steady
	// answers but does not match fp at all.
	mesh.onDirect("peerlist", `["peer-flaky","peer-steady"]`, nil)
	mesh.on("peer-flaky", "persist facts", "", errors.New("timeout"))
	mesh.on("peer-steady", "persist facts", persistwire.EncodeFactsReply("", "unrelated-host", "linux/amd64", ""), nil)
	if seen, err := src.SeenSince(fp, time.Now()); err != nil || seen {
		t.Fatalf("poll 1: seen=%v err=%v, want false, nil", seen, err)
	}

	// Poll 2: peer-flaky now answers cleanly, and matches — but it is
	// the SAME peer identity this source already observed on poll 1,
	// merely unresolved then, not a genuinely new session.
	mesh.on("peer-flaky", "persist facts", persistwire.EncodeFactsReply("", "recovered-host", "linux/amd64", ""), nil)
	seen, err := src.SeenSince(fp, time.Now())
	if err != nil {
		t.Fatalf("poll 2: %v", err)
	}
	if seen {
		t.Fatal("SeenSince confirmed a peer that merely RECOVERED from an earlier query failure — it was already seen on the previous poll, just unresolved, never a new check-in")
	}
}

// TestSeenSinceNeverConfirmsAPeerThatFailedOnASubsequentPollEither is the
// above test's sibling, isolating the OTHER branch the same fix touches:
// a peer that failed to answer on a poll AFTER the baseline already
// existed (not the very first poll) must be recorded too, for the
// identical reason.
func TestSeenSinceNeverConfirmsAPeerThatFailedOnASubsequentPollEither(t *testing.T) {
	mesh := newFakeMesh()
	fp := persist.Fingerprint(persist.HostFacts{Hostname: "recovered-host-2", BootPlatform: "linux/amd64"})
	src := newMeshCheckinSource(mesh, "peer-original")

	// Poll 1: nothing connected yet — establishes an empty baseline.
	mesh.onDirect("peerlist", `[]`, nil)
	if seen, err := src.SeenSince(fp, time.Now()); err != nil || seen {
		t.Fatalf("poll 1: seen=%v err=%v, want false, nil", seen, err)
	}

	// Poll 2: a SECOND poll, already past the first-poll branch, where
	// peer-flaky's query fails. peer-steady answers but does not match,
	// so the poll is a PARTIAL failure, not the "every live peer failed"
	// case — the baseline already exists at this point, so this
	// exercises the SEEDED branch's own unresolved handling, not the
	// first-poll one TestSeenSinceNeverConfirmsAPeerThatOnlyAnsweredAfterAnEarlierQueryFailure
	// already covers.
	mesh.onDirect("peerlist", `["peer-flaky","peer-steady"]`, nil)
	mesh.on("peer-flaky", "persist facts", "", errors.New("timeout"))
	mesh.on("peer-steady", "persist facts", persistwire.EncodeFactsReply("", "unrelated-host-2", "linux/amd64", ""), nil)
	if seen, err := src.SeenSince(fp, time.Now()); err != nil || seen {
		t.Fatalf("poll 2: seen=%v err=%v, want false, nil", seen, err)
	}

	// Poll 3: peer-flaky recovers and matches — still the same peer
	// identity already observed (unresolved) on poll 2.
	mesh.on("peer-flaky", "persist facts", persistwire.EncodeFactsReply("", "recovered-host-2", "linux/amd64", ""), nil)
	seen, err := src.SeenSince(fp, time.Now())
	if err != nil {
		t.Fatalf("poll 3: %v", err)
	}
	if seen {
		t.Fatal("SeenSince confirmed a peer that recovered from a query failure on a SUBSEQUENT (non-first) poll — it was already seen, just unresolved, never a new check-in")
	}
}

// delayingMesh wraps fakeMesh and sleeps for a per-peer duration inside
// WaitAsync before delegating — the one thing fakeMesh's own WaitAsync
// cannot do (it ignores its timeout argument and answers immediately),
// and the one thing TestSeenSinceQueriesLivePeersConcurrentlyNotSerially
// needs to tell a serial loop apart from a concurrent one by wall time
// alone.
type delayingMesh struct {
	*fakeMesh
	delay map[string]time.Duration
}

func (d *delayingMesh) WaitAsync(cmdID string, timeout time.Duration) (string, error) {
	key := strings.TrimPrefix(cmdID, "cmd-")
	peer, _, _ := strings.Cut(key, "\x1f")
	if dur, ok := d.delay[peer]; ok {
		time.Sleep(dur)
	}
	return d.fakeMesh.WaitAsync(cmdID, timeout)
}

// TestSeenSinceQueriesLivePeersConcurrentlyNotSerially is Minor 3
// (re-rated MUST-NOT-SHIP): at the house default meshDispatchTimeout
// (30s), querying N live peers SERIALLY could cost up to N*30s on a
// single poll — comfortably past the default 90s VerifyCallback window
// with only three unresponsive peers, a guaranteed negative dressed as a
// measurement. This plants FIVE peers that each take
// perPeerDelay to answer and checks the whole SeenSince call finishes in
// well under their SUM, proving the queries ran in parallel rather than
// one after another.
func TestSeenSinceQueriesLivePeersConcurrentlyNotSerially(t *testing.T) {
	const peerCount = 5
	const perPeerDelay = 200 * time.Millisecond

	peers := make([]string, peerCount)
	delays := map[string]time.Duration{}
	fake := newFakeMesh()
	for i := range peers {
		p := fmt.Sprintf("peer-slow-%d", i)
		peers[i] = p
		delays[p] = perPeerDelay
		// None of them match the fingerprint being polled for — this test
		// is purely about wall-clock time, not classification.
		fake.on(p, "persist facts", persistwire.EncodeFactsReply("", p, "linux/amd64", ""), nil)
	}
	peersJSON, err := json.Marshal(peers)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	fake.onDirect("peerlist", string(peersJSON), nil)
	mesh := &delayingMesh{fakeMesh: fake, delay: delays}

	src := newMeshCheckinSource(mesh, "peer-original")
	start := time.Now()
	if _, err := src.SeenSince("fp-does-not-matter", time.Now()); err != nil {
		t.Fatalf("SeenSince: %v", err)
	}
	elapsed := time.Since(start)

	serialWorstCase := peerCount * perPeerDelay
	if elapsed >= serialWorstCase {
		t.Errorf("SeenSince took %s to query %d peers at %s each (serial worst case %s) — "+
			"queries ran one after another instead of concurrently", elapsed, peerCount, perPeerDelay, serialWorstCase)
	}
}

// ---------------------------------------------------------------------------
// payloadCheckForBuild — D1's hard requirement: wired, and distinguishing.
// ---------------------------------------------------------------------------

func TestPayloadCheckForBuildReportsABakedKeyOnlyForAStagedBuild(t *testing.T) {
	bakedKey, known := payloadCheckForBuild(true)()
	if !known || !bakedKey {
		t.Errorf("staged: (bakedKey=%t known=%t), want (true, true)", bakedKey, known)
	}
	bakedKey, known = payloadCheckForBuild(false)()
	if !known || bakedKey {
		t.Errorf("stageless: (bakedKey=%t known=%t), want (false, true)", bakedKey, known)
	}
}

// TestPayloadCheckForBuildComposesWithPersistInstallsD1Refusal is Minor
// 6 / contract 4's end-to-end proof: persist.Install's own D1 refusal
// (refuseWithoutCallback, lifecycle.go) driven with the REAL
// payloadCheckForBuild and AcceptNoCallback left at its zero value
// (false) — so the POLICY (refuse without proof) and the REAL CHECK
// (payloadCheckForBuild) are actually composed together in one call, not
// merely both present somewhere in this file's tests.
func TestPayloadCheckForBuildComposesWithPersistInstallsD1Refusal(t *testing.T) {
	technique, ok := persist.ByID("systemd-user")
	if !ok {
		t.Fatal("test setup: the catalogue has no systemd-user technique")
	}
	key := []byte("engagement-key-material")
	target := "host-under-test"

	t.Run("stageless build is refused before any dispatch", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "persistence.json")
		// No scripts registered on this mesh at all: if Install dispatched
		// anything, the fake would error on the unscripted command, and
		// that error — not a clean D1 refusal — would be what this test
		// saw, so a dispatch happening at all is distinguishable from the
		// refusal this test actually wants.
		mesh := newFakeMesh()
		withRegisteredPersistExecutors(t, mesh)

		_, err := persist.Install(withPeer(context.Background(), "peer-a"), persist.Opts{
			Technique:     technique,
			Params:        map[string]string{"payload": "/opt/x", "name": "d1-refused"},
			EngagementKey: key,
			Engagement:    "eng-1",
			Facts:         persist.HostFacts{Hostname: target},
			Peer:          "peer-a",
			Target:        target,
			PayloadCheck:  payloadCheckForBuild(false), // stageless: no baked key
			DBErr:         persist.ErrNoStore,
			OpenFile: func() (persist.Ledger, *persist.DamagedError, error) {
				return persist.OpenFileLedger(path)
			},
		})
		if err == nil {
			t.Fatal("Install succeeded despite a stageless PayloadCheck reporting no baked key")
		}
		if !strings.Contains(err.Error(), "refusing") {
			t.Errorf("err = %q, want D1's own refusal text, not some other failure (e.g. an unscripted dispatch)", err)
		}
	})

	t.Run("staged build proceeds to dispatch and installs", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "persistence.json")
		mesh := newFakeMesh()
		withRegisteredPersistExecutors(t, mesh)

		resolved, err := persist.Resolve(technique, map[string]string{"payload": "/opt/x", "name": "d1-accepted"}, key)
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		marker, err := persist.Marker(key, resolved.TechniqueID, target)
		if err != nil {
			t.Fatalf("Marker: %v", err)
		}
		values := map[string]string{"marker": marker}
		for k, v := range resolved.Values {
			values[k] = v
		}
		flags, err := renderPersistFlags(resolved.ExecutorKey, values)
		if err != nil {
			t.Fatalf("renderPersistFlags: %v", err)
		}
		art := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/d1-accepted.service"}}
		mesh.on("peer-a", "persist probe-locator "+flags, persistwire.EncodeLocateReply(true, false, "ok"), nil)
		mesh.on("peer-a", "persist apply "+flags, "applied systemd-unit\n"+persistwire.EncodeArtefactLine(art), nil)
		verifyFlags, err := renderPersistFlags(resolved.ExecutorKey, map[string]string{"artefact": art.Encode()})
		if err != nil {
			t.Fatalf("renderPersistFlags (verify): %v", err)
		}
		mesh.on("peer-a", "persist verify "+verifyFlags, persistwire.EncodeVerdictReply(persistwire.VerdictPresent), nil)

		result, err := persist.Install(withPeer(context.Background(), "peer-a"), persist.Opts{
			Technique:     technique,
			Params:        map[string]string{"payload": "/opt/x", "name": "d1-accepted"},
			EngagementKey: key,
			Engagement:    "eng-1",
			Facts:         persist.HostFacts{Hostname: target},
			Peer:          "peer-a",
			Target:        target,
			PayloadCheck:  payloadCheckForBuild(true), // staged: baked key
			DBErr:         persist.ErrNoStore,
			OpenFile: func() (persist.Ledger, *persist.DamagedError, error) {
				return persist.OpenFileLedger(path)
			},
		})
		if err != nil {
			t.Fatalf("Install: %v", err)
		}
		if result.Entry.State != persist.StateInstalled {
			t.Errorf("State = %q, want %q", result.Entry.State, persist.StateInstalled)
		}
		if !reflect.DeepEqual(result.Entry.Artefacts, art) {
			t.Errorf("Artefacts = %#v, want %#v", result.Entry.Artefacts, art)
		}
	})
}

// ---------------------------------------------------------------------------
// R20 — the ErrNoStore mapping.
// ---------------------------------------------------------------------------

func TestPersistDBArgsMapsANilEngagementStoreToErrNoStore(t *testing.T) {
	mu.Lock()
	engStore = nil
	mu.Unlock()

	_, _, err := persistDBArgs()
	if !errors.Is(err, persist.ErrNoStore) {
		t.Errorf("err = %v, want persist.ErrNoStore", err)
	}
}

// TestOpenFilePersistLedgerOpensTheSamePathDefaultFileLedgerPathDerives is
// the file half of the R20 wiring: SelectLedger's openFile parameter must
// open the SAME cross-engagement ledger persist.DefaultFileLedgerPath
// names, or a row written through one handle would be invisible to
// anything that opens the "default" path directly — exactly the kind of
// split-record hazard SelectLedger's own merge logic exists to prevent.
// $HOME is redirected to a temp dir so this test never touches a real
// operator's ~/.raccoons-den.
func TestOpenFilePersistLedgerOpensTheSamePathDefaultFileLedgerPathDerives(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	ledger, damage, err := openFilePersistLedger()
	if err != nil {
		t.Fatalf("openFilePersistLedger: %v", err)
	}
	if damage != nil {
		t.Fatalf("damage = %+v, want none for a freshly created ledger", damage)
	}
	added, err := ledger.Add(persist.Entry{Engagement: "eng-1", Fingerprint: "fp1:hostname:deadbeef", TechniqueID: "t"})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}

	wantPath, err := persist.DefaultFileLedgerPath()
	if err != nil {
		t.Fatalf("DefaultFileLedgerPath: %v", err)
	}
	reopened, _, err := persist.OpenFileLedger(wantPath)
	if err != nil {
		t.Fatalf("reopening %s, the path openFilePersistLedger should have written to: %v", wantPath, err)
	}
	got, err := reopened.Get(added.ID)
	if err != nil {
		t.Fatalf("the row Add wrote through openFilePersistLedger's handle is not visible at the default path: %v", err)
	}
	if got.TechniqueID != "t" {
		t.Errorf("got %+v", got)
	}
}

// ---------------------------------------------------------------------------
// contract 6 — the first real Executor in the registry, reached through
// the catalogue's own family keys, never a hardcoded list.
// ---------------------------------------------------------------------------

// TestRegisterPersistExecutorsWiresEveryCatalogueFamilyThroughToTheMesh
// drives persist.Remove (pkg/persist, completely unaware of the mesh) for
// EVERY distinct family key persist.Catalogue() names, through whatever
// registerPersistExecutors registered for it — never a hand-built
// meshExecutor of this test's own construction — proving registration
// reads the catalogue rather than a hardcoded family list: a family added
// to the catalogue tomorrow is covered by this loop without this file
// changing.
func TestRegisterPersistExecutorsWiresEveryCatalogueFamilyThroughToTheMesh(t *testing.T) {
	families := map[string]bool{}
	for _, tq := range persist.Catalogue() {
		families[tq.Executor] = true
	}
	if len(families) == 0 {
		t.Fatal("test setup: the catalogue named no families at all")
	}

	mesh := newFakeMesh()
	withRegisteredPersistExecutors(t, mesh)

	for family := range families {
		family := family
		t.Run(family, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "persistence.json")
			ledger, _, err := persist.OpenFileLedger(path)
			if err != nil {
				t.Fatalf("OpenFileLedger: %v", err)
			}
			art := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/" + family + "/thing"}}
			added, err := ledger.Add(persist.Entry{
				Engagement: "eng-1", Fingerprint: "fp1:hostname:deadbeef",
				TechniqueID: "no-such-technique-" + family, Family: persist.Family(family),
			})
			if err != nil {
				t.Fatalf("Add: %v", err)
			}
			if err := ledger.Confirm(added.ID, art); err != nil {
				t.Fatalf("Confirm: %v", err)
			}

			mesh.on("peer-a", `persist revert --exec="`+family+`" --artefact="`+art.Encode()+`"`, persistwire.EncodeRevertedReply(family), nil)
			mesh.on("peer-a", `persist verify --exec="`+family+`" --artefact="`+art.Encode()+`"`, persistwire.EncodeVerdictReply(persistwire.VerdictAbsent), nil)

			result, err := persist.Remove(withPeer(context.Background(), "peer-a"), added.ID, persist.RemoveOpts{
				OpenFile: func() (persist.Ledger, *persist.DamagedError, error) { return persist.OpenFileLedger(path) },
				DBErr:    persist.ErrNoStore,
				// Matches the row's own Fingerprint (set on Add above).
				TargetFingerprint: "fp1:hostname:deadbeef",
			})
			if err != nil {
				t.Fatalf("family %q: Remove: %v", family, err)
			}
			if result.Entry.State != persist.StateRemoved {
				t.Errorf("family %q: State = %q, want %q", family, result.Entry.State, persist.StateRemoved)
			}
		})
	}
}

// TestRegisterPersistExecutorsInstallEndToEnd is contract 6's positive,
// full-cycle proof: persist.Install, driven through resolve → probe →
// dispatch → confirm exactly as lifecycle.go orders it, reaching the
// registered meshExecutor for "systemd-unit" by its catalogue key alone.
func TestRegisterPersistExecutorsInstallEndToEnd(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	mesh := newFakeMesh()
	withRegisteredPersistExecutors(t, mesh)

	technique, ok := persist.ByID("systemd-user")
	if !ok {
		t.Fatal("test setup: the catalogue has no systemd-user technique")
	}
	key := []byte("engagement-key-material")
	target := "host-under-test"
	resolved, err := persist.Resolve(technique, map[string]string{"payload": "/opt/x", "name": "e2e-svc"}, key)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	marker, err := persist.Marker(key, resolved.TechniqueID, target)
	if err != nil {
		t.Fatalf("Marker: %v", err)
	}
	values := map[string]string{"marker": marker}
	for k, v := range resolved.Values {
		values[k] = v
	}
	flags, err := renderPersistFlags(resolved.ExecutorKey, values)
	if err != nil {
		t.Fatalf("renderPersistFlags: %v", err)
	}
	art := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/e2e-svc.service"}}
	mesh.on("peer-a", "persist probe-locator "+flags, persistwire.EncodeLocateReply(true, false, "ok"), nil)
	mesh.on("peer-a", "persist apply "+flags, "applied systemd-unit\n"+persistwire.EncodeArtefactLine(art), nil)
	verifyFlags, err := renderPersistFlags(resolved.ExecutorKey, map[string]string{"artefact": art.Encode()})
	if err != nil {
		t.Fatalf("renderPersistFlags (verify): %v", err)
	}
	mesh.on("peer-a", "persist verify "+verifyFlags, persistwire.EncodeVerdictReply(persistwire.VerdictPresent), nil)

	result, err := persist.Install(withPeer(context.Background(), "peer-a"), persist.Opts{
		Technique:        technique,
		Params:           map[string]string{"payload": "/opt/x", "name": "e2e-svc"},
		EngagementKey:    key,
		Engagement:       "eng-1",
		Facts:            persist.HostFacts{Hostname: target},
		Peer:             "peer-a",
		Target:           target,
		AcceptNoCallback: true,
		DBErr:            persist.ErrNoStore,
		OpenFile: func() (persist.Ledger, *persist.DamagedError, error) {
			return persist.OpenFileLedger(path)
		},
	})
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if result.Entry.State != persist.StateInstalled {
		t.Errorf("State = %q, want %q", result.Entry.State, persist.StateInstalled)
	}
	if !reflect.DeepEqual(result.Entry.Artefacts, art) {
		t.Errorf("Artefacts = %#v, want %#v", result.Entry.Artefacts, art)
	}
}

// ---------------------------------------------------------------------------
// persist adopt — Task 6 / design decision C4. The operator-facing verb
// is "adopt"; the Go function it calls is persist.ClaimFound, named
// deliberately differently so the two cannot be confused in code. adopt
// never takes ownership or technique from the operator's own typing — it
// re-runs persist.Discover for the selected peer (the exact sweep
// `persist discover` runs) and claims whichever real Found's Locator
// matches the one argument it was given, exactly.
// ---------------------------------------------------------------------------

// TestPersistAdoptClaimsAMatchedOursFinding is the verb's central case: a
// REAL Discover sweep (scripted scan replies, not a canned Found)
// classifies a systemd-unit hit as ours-confirmed via a marker match, and
// adopt claims exactly that finding through the real persist.ClaimFound —
// proven by reading the ledger row back off disk afterward, not merely by
// the printed "adopted" line, and by the audit entry's own recorded
// MITRE ids (the decisions-already-made-for-you audit tag: this ONE
// claimed technique's MITRE, not persistCatalogueMITRE's catalogue-wide
// union, which would also have tagged bashrc/zshrc's T1546.004 even
// though this claim never touched either).
func TestPersistAdoptClaimsAMatchedOursFinding(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MESH_PSK", "test-psk-for-adopt-1")
	withAuditFile(t)

	setActiveEngagement("eng-adopt-1")
	t.Cleanup(func() { setActiveEngagement("") })

	const peer = "peer-adopt-1"
	const locator = "/etc/systemd/system/claimed-svc.service"
	const target = "adopt-host-1"
	mesh := newFakeMesh()
	mesh.on(peer, "persist facts", persistwire.EncodeFactsReply("", target, "linux/amd64", ""), nil)

	key := persistEngagementKey()
	marker, err := persist.Marker(key, "systemd-user", target)
	if err != nil {
		t.Fatalf("Marker: %v", err)
	}
	mesh.on(peer, `persist scan --exec="systemd-unit"`,
		persistwire.EncodeScanLines([]persistwire.ScanHit{{Locator: locator, Marker: marker}}), nil)
	mesh.on(peer, `persist scan --exec="shell-profile"`, persistwire.NoLocatorsFoundReply("shell-profile"), nil)

	var buf bytes.Buffer
	persistAdoptCmd(&buf, mesh, peer, []string{locator})
	out := buf.String()
	if !strings.Contains(out, "adopted") {
		t.Fatalf("adopt did not report success:\n%s", out)
	}
	if !strings.Contains(out, locator) {
		t.Errorf("adopt output does not name the claimed locator:\n%s", out)
	}

	ledger, _, err := persist.OpenFileLedger(mustLedgerPath(t))
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	entries, err := ledger.List(persist.Filter{Engagement: "eng-adopt-1"})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("ledger has %d entries, want exactly 1 (adopt wrote a second row, or none)", len(entries))
	}
	e := entries[0]
	if e.TechniqueID != "systemd-user" {
		t.Errorf("TechniqueID = %q, want systemd-user", e.TechniqueID)
	}
	if e.State != persist.StateInstalled {
		t.Errorf("State = %q, want %q", e.State, persist.StateInstalled)
	}
	if len(e.Artefacts) != 1 || e.Artefacts[0].Locator != locator {
		t.Errorf("Artefacts = %#v, want exactly one artefact at %q", e.Artefacts, locator)
	}

	ae := auditEntryFor(t, "persist adopt")
	if !eqTechniques(ae.Techniques, []string{"T1543.002"}) {
		t.Errorf("persist adopt audit entry techniques = %v, want [T1543.002] (the ONE claimed technique, not the catalogue union)", ae.Techniques)
	}
	if ae.Detail != locator {
		t.Errorf("persist adopt audit entry detail = %q, want the locator", ae.Detail)
	}
}

// TestPersistAdoptRefusesALocatorTheSweepDidNotFind pins the dispatch's
// own wording decision: an unmatched locator names what the sweep DID
// see (so an operator who mistyped a path can correct it without running
// `discover` again), never the generic "no such locator". The ledger must
// be left exactly as it was — the three-state discipline applies to a
// refusal exactly as it does to every other verb in this file.
//
// The sweep's one real hit is deliberately classified ours-confirmed (a
// marker match), not unknown-third-party: a wrong-match bug that ignores
// the typed locator and grabs the first Found regardless would otherwise
// land on the SAME unknown-third-party refusal path by coincidence (its
// own Why text happens to name the real locator too), which would let
// this test pass for the wrong reason. With an ours-confirmed hit, that
// same bug actually claims it — caught by the "adopted" check below,
// which a masking-free falsification confirmed (see the task report).
func TestPersistAdoptRefusesALocatorTheSweepDidNotFind(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MESH_PSK", "test-psk-for-adopt-2")

	setActiveEngagement("eng-adopt-2")
	t.Cleanup(func() { setActiveEngagement("") })

	const peer = "peer-adopt-2"
	const foundLocator = "/etc/systemd/system/actually-found.service"
	const typoLocator = "/etc/systemd/system/actualy-found.service" // operator's own typo
	const target = "adopt-host-2"
	mesh := newFakeMesh()
	mesh.on(peer, "persist facts", persistwire.EncodeFactsReply("", target, "linux/amd64", ""), nil)

	key := persistEngagementKey()
	marker, err := persist.Marker(key, "systemd-user", target)
	if err != nil {
		t.Fatalf("Marker: %v", err)
	}
	mesh.on(peer, `persist scan --exec="systemd-unit"`,
		persistwire.EncodeScanLines([]persistwire.ScanHit{{Locator: foundLocator, Marker: marker}}), nil)
	mesh.on(peer, `persist scan --exec="shell-profile"`, persistwire.NoLocatorsFoundReply("shell-profile"), nil)

	var buf bytes.Buffer
	persistAdoptCmd(&buf, mesh, peer, []string{typoLocator})
	out := buf.String()
	if strings.Contains(out, "adopted") {
		t.Fatalf("adopt claimed a locator the sweep never found:\n%s", out)
	}
	if !strings.Contains(out, foundLocator) {
		t.Errorf("refusal does not name what the sweep DID find (%q):\n%s", foundLocator, out)
	}
	if strings.Contains(strings.ToLower(out), "no such locator") {
		t.Errorf("refusal used the generic phrasing the dispatch rules out (\"no such locator\"):\n%s", out)
	}

	ledger, _, err := persist.OpenFileLedger(mustLedgerPath(t))
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	entries, err := ledger.List(persist.Filter{Engagement: "eng-adopt-2"})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("ledger has %d entries after a refused adopt, want 0 — a refusal must leave the ledger exactly as it was", len(entries))
	}
}

// TestPersistAdoptRefusesAnUnknownThirdPartyLocator is B4/D2/Ruling R68's
// own point, at the verb rather than only in the lifecycle: an artefact
// with no basis for ownership must never become something teardown can
// delete. The refusal must render the finding's own Why verbatim — Why
// is mandatory on every Found and ClaimFound deliberately drops it
// (Ruling R106), so this is one of the two places it is carried forward.
func TestPersistAdoptRefusesAnUnknownThirdPartyLocator(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MESH_PSK", "test-psk-for-adopt-3")

	setActiveEngagement("eng-adopt-3")
	t.Cleanup(func() { setActiveEngagement("") })

	const peer = "peer-adopt-3"
	const locator = "/etc/systemd/system/foreign.service"
	mesh := newFakeMesh()
	mesh.on(peer, "persist facts", persistwire.EncodeFactsReply("", "adopt-host-3", "linux/amd64", ""), nil)
	mesh.on(peer, `persist scan --exec="systemd-unit"`,
		persistwire.EncodeScanLines([]persistwire.ScanHit{{Locator: locator, Marker: ""}}), nil)
	mesh.on(peer, `persist scan --exec="shell-profile"`, persistwire.NoLocatorsFoundReply("shell-profile"), nil)

	var buf bytes.Buffer
	persistAdoptCmd(&buf, mesh, peer, []string{locator})
	out := buf.String()
	if strings.Contains(out, "adopted") {
		t.Fatalf("adopt claimed an unknown-third-party finding:\n%s", out)
	}
	if !strings.Contains(out, "unknown-third-party") {
		t.Errorf("refusal does not name the ownership class:\n%s", out)
	}
	wantWhy := "no engagement marker and no ledger row matched " + locator
	if !strings.Contains(out, wantWhy) {
		t.Errorf("refusal does not render Found.Why verbatim:\nwant substring %q\ngot:\n%s", wantWhy, out)
	}

	ledger, _, err := persist.OpenFileLedger(mustLedgerPath(t))
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	entries, err := ledger.List(persist.Filter{Engagement: "eng-adopt-3"})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("ledger has %d entries after a refused third-party adopt, want 0", len(entries))
	}
}

// TestPersistAdoptNeedsAPeer mirrors TestInstallRequiresASelectedPeer's
// own falsification-resistant discipline (the dispatch's explicit
// instruction for this test): the exact WHOLE output is asserted, not a
// substring, so deleting the early return would still be caught even if
// some later failure happened to also mention "peer".
func TestPersistAdoptNeedsAPeer(t *testing.T) {
	mesh := newFakeMesh() // nothing scripted: any dispatch attempt is itself a failure
	out, handled, err := runPersistWebOp(mesh, "", []string{"adopt", "/etc/systemd/system/x.service"})
	if !handled {
		t.Fatal("persist adopt was not claimed by the web dispatch at all")
	}
	if out != "" {
		t.Errorf("output = %q, want empty — nothing further attempted", out)
	}
	wantErr := "persist adopt needs a peer — open a peer's tab in the console first"
	if err == nil || err.Error() != wantErr {
		t.Errorf("err = %v, want exactly %q", err, wantErr)
	}
}

// ---------------------------------------------------------------------------
// Ruling R106 — a claimed KindSlot artefact is reachable by teardown but
// NOT removable by this tool (the original file content around the
// claimed line was never recorded by discover). This honesty lives in
// rendered text and nowhere else on Entry or Artefact, so it needs its
// own test in both directions: stated for a claimed slot, and NOT stated
// for a claimed discrete artefact (the opposite error would be just as
// wrong).
// ---------------------------------------------------------------------------

// TestPersistAdoptStatesTheSlotCaveatForAClaimedSlotArtefact claims
// "bashrc" (the catalogue's KindSlot Linux technique) and asserts the
// R106 sentence is printed at the moment of adoption.
func TestPersistAdoptStatesTheSlotCaveatForAClaimedSlotArtefact(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MESH_PSK", "test-psk-for-adopt-slot")

	setActiveEngagement("eng-adopt-slot")
	t.Cleanup(func() { setActiveEngagement("") })

	const peer = "peer-adopt-slot"
	const locator = "/home/user/.bashrc"
	const target = "adopt-slot-host"
	mesh := newFakeMesh()
	mesh.on(peer, "persist facts", persistwire.EncodeFactsReply("", target, "linux/amd64", ""), nil)

	key := persistEngagementKey()
	marker, err := persist.Marker(key, "bashrc", target)
	if err != nil {
		t.Fatalf("Marker: %v", err)
	}
	mesh.on(peer, `persist scan --exec="systemd-unit"`, persistwire.NoLocatorsFoundReply("systemd-unit"), nil)
	mesh.on(peer, `persist scan --exec="shell-profile"`,
		persistwire.EncodeScanLines([]persistwire.ScanHit{{Locator: locator, Marker: marker}}), nil)

	var buf bytes.Buffer
	persistAdoptCmd(&buf, mesh, peer, []string{locator})
	out := buf.String()
	if !strings.Contains(out, "adopted") {
		t.Fatalf("adopt did not report success:\n%s", out)
	}
	for _, phrase := range []string{"reachable", "NOT removable by this tool", "remove the line by hand"} {
		if !strings.Contains(out, phrase) {
			t.Errorf("adopt of a claimed slot artefact does not state R106's caveat (missing %q):\n%s", phrase, out)
		}
	}
}

// TestPersistAdoptDoesNotStateTheSlotCaveatForAClaimedVSCodeExtensionSlotArtefact
// is this task's required fix, exercised through the REAL `persist adopt`
// verb rather than only at the predicate (persist_unrestorable_slot_test.go
// covers that half): claiming a vscode-extension-linux slot — the same
// adopted shape (PreviousExisted true, Previous empty) as the bashrc row
// just above — must NOT print Ruling R106's "NOT removable by this tool"
// sentence, because vscodeExtRevertAdoptedSlot really can remove it. This
// is the exact false-warning scenario this task's own fix exists for:
// before the fix, this row would have told the operator to go remove by
// hand something the tool would have removed.
func TestPersistAdoptDoesNotStateTheSlotCaveatForAClaimedVSCodeExtensionSlotArtefact(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MESH_PSK", "test-psk-for-adopt-vscodeext-slot")

	setActiveEngagement("eng-adopt-vscodeext-slot")
	t.Cleanup(func() { setActiveEngagement("") })

	const peer = "peer-adopt-vscodeext-slot"
	const locator = "/home/user/.vscode/extensions/acme.helper-1.0.0"
	const target = "adopt-vscodeext-slot-host"
	mesh := newFakeMesh()
	mesh.on(peer, "persist facts", persistwire.EncodeFactsReply("", target, "linux/amd64", ""), nil)

	key := persistEngagementKey()
	marker, err := persist.Marker(key, "vscode-extension-linux", target)
	if err != nil {
		t.Fatalf("Marker: %v", err)
	}
	mesh.on(peer, `persist scan --exec="systemd-unit"`, persistwire.NoLocatorsFoundReply("systemd-unit"), nil)
	mesh.on(peer, `persist scan --exec="shell-profile"`, persistwire.NoLocatorsFoundReply("shell-profile"), nil)
	mesh.on(peer, `persist scan --exec="vscode-extension"`,
		persistwire.EncodeScanLines([]persistwire.ScanHit{{Locator: locator, Marker: marker}}), nil)

	var buf bytes.Buffer
	persistAdoptCmd(&buf, mesh, peer, []string{locator})
	out := buf.String()
	if !strings.Contains(out, "adopted") {
		t.Fatalf("adopt did not report success:\n%s", out)
	}
	for _, phrase := range []string{"NOT removable by this tool", "remove the line by hand"} {
		if strings.Contains(out, phrase) {
			t.Errorf("adopt of a claimed vscode-extension slot artefact wrongly states R106's caveat "+
				"(found %q) — this family's own revert CAN restore this shape:\n%s", phrase, out)
		}
	}
}

// TestPersistAdoptDoesNotStateTheSlotCaveatForAClaimedDiscreteArtefact is
// the dispatch's own explicit "do not" clause: a claimed unit file
// reverts normally, and saying otherwise would be the opposite error.
func TestPersistAdoptDoesNotStateTheSlotCaveatForAClaimedDiscreteArtefact(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MESH_PSK", "test-psk-for-adopt-discrete")

	setActiveEngagement("eng-adopt-discrete")
	t.Cleanup(func() { setActiveEngagement("") })

	const peer = "peer-adopt-discrete"
	const locator = "/etc/systemd/system/claimed-discrete.service"
	const target = "adopt-discrete-host"
	mesh := newFakeMesh()
	mesh.on(peer, "persist facts", persistwire.EncodeFactsReply("", target, "linux/amd64", ""), nil)

	key := persistEngagementKey()
	marker, err := persist.Marker(key, "systemd-user", target)
	if err != nil {
		t.Fatalf("Marker: %v", err)
	}
	mesh.on(peer, `persist scan --exec="systemd-unit"`,
		persistwire.EncodeScanLines([]persistwire.ScanHit{{Locator: locator, Marker: marker}}), nil)
	mesh.on(peer, `persist scan --exec="shell-profile"`, persistwire.NoLocatorsFoundReply("shell-profile"), nil)

	var buf bytes.Buffer
	persistAdoptCmd(&buf, mesh, peer, []string{locator})
	out := buf.String()
	if !strings.Contains(out, "adopted") {
		t.Fatalf("adopt did not report success:\n%s", out)
	}
	if strings.Contains(out, "NOT removable by this tool") {
		t.Errorf("adopt of a claimed DISCRETE artefact wrongly states the slot caveat — the opposite error R106 warns against:\n%s", out)
	}
}

// ---------------------------------------------------------------------------
// Review round 1 — Finding 1 / Ruling R108. The original gate
// (techOK && technique.Kind == persistwire.KindSlot) is true for a
// HEALTHY, already-installed slot row too, and persist.ClaimFound's own
// lift branch (findClaimedRow) hands back exactly such a row unchanged
// whenever a claim matches one that already exists — so adopting an
// artefact the ledger already tracks as installed would wrongly print
// R106's "NOT removable by this tool" sentence for a row that `persist
// remove` reverts perfectly normally. This is the opposite error the
// dispatch forbids, arriving by the lift path rather than a fresh claim.
// ---------------------------------------------------------------------------

// TestPersistAdoptDoesNotStateTheSlotCaveatWhenLiftingAnAlreadyHealthyRow
// pre-seeds the ledger with a HEALTHY installed "bashrc" row — Previous
// non-empty, exactly what a real install writes (pkg/command's
// shellProfileFamily.apply never leaves Previous empty) — then adopts the
// same locator via a real marker match. ClaimFound's lift branch must
// return that existing row untouched, and the slot caveat must be absent.
func TestPersistAdoptDoesNotStateTheSlotCaveatWhenLiftingAnAlreadyHealthyRow(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MESH_PSK", "test-psk-for-adopt-lift")

	setActiveEngagement("eng-adopt-lift")
	t.Cleanup(func() { setActiveEngagement("") })

	const peer = "peer-adopt-lift"
	const locator = "/home/user/.bashrc"
	const target = "adopt-lift-host"
	mesh := newFakeMesh()
	mesh.on(peer, "persist facts", persistwire.EncodeFactsReply("", target, "linux/amd64", ""), nil)

	fp := persist.Fingerprint(persist.HostFacts{Hostname: target, BootPlatform: "linux/amd64"})
	ledger, _, err := persist.OpenFileLedger(mustLedgerPath(t))
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	added, err := ledger.Add(persist.Entry{
		Engagement: "eng-adopt-lift", Fingerprint: fp, Peer: peer, Target: target,
		TechniqueID: "bashrc", Family: persist.FamilyShellProfile,
	})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	// A HEALTHY install's own shape: Previous is never empty for this
	// family (lifecycle_claim.go's own construction-site comment —
	// shellProfileFamily.apply always carries at least the hash/line
	// marker). Any non-empty value proves the point; the real encoding
	// is pkg/command-internal and unreachable from this package.
	healthyArt := persistwire.Artefacts{{Kind: persistwire.KindSlot, Locator: locator, Previous: "hash:17:export PATH", PreviousExisted: true}}
	if err := ledger.Confirm(added.ID, healthyArt); err != nil {
		t.Fatalf("Confirm: %v", err)
	}

	key := persistEngagementKey()
	marker, err := persist.Marker(key, "bashrc", target)
	if err != nil {
		t.Fatalf("Marker: %v", err)
	}
	mesh.on(peer, `persist scan --exec="systemd-unit"`, persistwire.NoLocatorsFoundReply("systemd-unit"), nil)
	mesh.on(peer, `persist scan --exec="shell-profile"`,
		persistwire.EncodeScanLines([]persistwire.ScanHit{{Locator: locator, Marker: marker}}), nil)

	var buf bytes.Buffer
	persistAdoptCmd(&buf, mesh, peer, []string{locator})
	out := buf.String()
	if !strings.Contains(out, "adopted") {
		t.Fatalf("adopt did not report success:\n%s", out)
	}
	if strings.Contains(out, "NOT removable by this tool") {
		t.Errorf("adopt wrongly stated R106's caveat for a LIFTED, already-healthy row — the opposite error, arriving by the lift path:\n%s", out)
	}

	entries, err := ledger.List(persist.Filter{Engagement: "eng-adopt-lift"})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("ledger has %d entries, want exactly 1 — adopt must have LIFTED the existing row, not written a second one", len(entries))
	}
	if entries[0].ID != added.ID {
		t.Errorf("the lifted row's ID = %q, want the pre-existing row's own ID %q", entries[0].ID, added.ID)
	}
}

// ---------------------------------------------------------------------------
// Review round 1 — Finding 2. Found.Why reached the operator only on the
// third-party refusal; a successful claim printed a bare "adopted" with
// the finding's own Why text — including a sentence discover.go wrote
// SPECIFICALLY for this verb — silently dropped.
// ---------------------------------------------------------------------------

// TestPersistAdoptRendersWhyOnASuccessfulClaimIncludingTheRevivedRowWarning
// builds the exact fixture discover.go's classifyHit writes the sentence
// for: a StateRemoved row, verified absent at this locator, seen present
// on the host again. Rather than asserting a sentence typed by hand, this
// drives the real persist.Discover/classifyHit through a scripted scan
// reply and checks the operator-facing text IS the one the catalogue
// wrote ("this needs investigation, not a routine adopt").
func TestPersistAdoptRendersWhyOnASuccessfulClaimIncludingTheRevivedRowWarning(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MESH_PSK", "test-psk-for-adopt-why")

	setActiveEngagement("eng-adopt-why")
	t.Cleanup(func() { setActiveEngagement("") })

	const peer = "peer-adopt-why"
	const locator = "/etc/systemd/system/revived.service"
	const target = "adopt-why-host"
	mesh := newFakeMesh()
	mesh.on(peer, "persist facts", persistwire.EncodeFactsReply("", target, "linux/amd64", ""), nil)

	fp := persist.Fingerprint(persist.HostFacts{Hostname: target, BootPlatform: "linux/amd64"})
	ledger, _, err := persist.OpenFileLedger(mustLedgerPath(t))
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	added, err := ledger.Add(persist.Entry{
		Engagement: "eng-adopt-why", Fingerprint: fp, Peer: peer, Target: target,
		TechniqueID: "systemd-user", Family: persist.FamilySystemdUnit,
	})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	art := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: locator}}
	if err := ledger.Confirm(added.ID, art); err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	// Removed and (by the ledger's own account) verified absent — then
	// the scan below reports it present on the host again.
	if err := ledger.MarkRemoved(added.ID); err != nil {
		t.Fatalf("MarkRemoved: %v", err)
	}

	// No marker match (an install from before markers existed is the
	// realistic case for a row this old) — classifyHit falls to the
	// ledger-row branch, finds THIS row by locator+target, and — because
	// its State is StateRemoved — writes the "needs investigation"
	// sentence rather than the routine ours-likely one.
	mesh.on(peer, `persist scan --exec="systemd-unit"`,
		persistwire.EncodeScanLines([]persistwire.ScanHit{{Locator: locator, Marker: ""}}), nil)
	mesh.on(peer, `persist scan --exec="shell-profile"`, persistwire.NoLocatorsFoundReply("shell-profile"), nil)

	var buf bytes.Buffer
	persistAdoptCmd(&buf, mesh, peer, []string{locator})
	out := buf.String()
	if !strings.Contains(out, "adopted") {
		t.Fatalf("adopt did not report success:\n%s", out)
	}
	wantWhy := "this needs investigation, not a routine adopt"
	if !strings.Contains(out, wantWhy) {
		t.Errorf("adopt swallowed the revived-row warning discover.go wrote for this exact case:\nwant substring %q\ngot:\n%s", wantWhy, out)
	}
}

// ---------------------------------------------------------------------------
// Review round 1 — Finding 6. The "sweep did not complete" branch (an
// incomplete Discover with zero classified Found) had no test at all.
// ---------------------------------------------------------------------------

// TestPersistAdoptDoesNotClaimAHostIsCleanWhenTheSweepNeverRan mirrors
// persist_repl_test.go's identical-shaped discover test: leaving MESH_PSK
// unset makes persist.Discover refuse before ever scanning (no
// engagement key), so found is nil and derr is non-nil — the branch that
// must say the sweep did not complete, never fall through to the
// unmatched-locator message (a different, wrong claim: that one asserts
// the sweep DID run and found nothing at this locator).
func TestPersistAdoptDoesNotClaimAHostIsCleanWhenTheSweepNeverRan(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MESH_PSK", "") // no engagement key: Discover refuses before ever scanning

	setActiveEngagement("eng-adopt-no-sweep")
	t.Cleanup(func() { setActiveEngagement("") })

	const peer = "peer-adopt-no-sweep"
	const locator = "/etc/systemd/system/whatever.service"
	mesh := newFakeMesh()
	mesh.on(peer, "persist facts", persistwire.EncodeFactsReply("", "no-sweep-host", "linux/amd64", ""), nil)

	var buf bytes.Buffer
	persistAdoptCmd(&buf, mesh, peer, []string{locator})
	out := buf.String()
	if strings.Contains(out, "adopted") {
		t.Fatalf("adopt claimed something despite the sweep never running:\n%s", out)
	}
	if !strings.Contains(out, "did not complete") {
		t.Errorf("adopt did not say plainly that the sweep did not complete:\n%s", out)
	}
	if strings.Contains(out, "the sweep found nothing") || strings.Contains(out, "the sweep DID find") {
		t.Errorf("adopt used the UNMATCHED-LOCATOR wording, which asserts the sweep actually ran:\n%s", out)
	}
}
