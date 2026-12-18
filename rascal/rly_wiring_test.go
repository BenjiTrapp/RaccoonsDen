package main

// THE UNTAGGED HALF OF THE RELAY WIRING'S TESTS.
//
// Everything asserted here is compiled in both builds, because rly_wiring.go
// is untagged (its header says why). What cannot be asserted untagged is
// anything that needs a relay multiaddr or one of the four backends:
// rlymesh.Multiaddr answers ErrNotCompiled without the tag and pkg/rlyback is
// not a package at all, so the peerstore feeder and the backend selection live
// in rly_wiring_alt_test.go.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/rlymesh"
	"internal/sync-mesh/pkg/rlysig"
	"internal/sync-mesh/pkg/teamsc2"
)

// stubSignaler records what it was asked to do, so the late-binding window can
// be told apart from a backend that is in and simply failing.
type stubSignaler struct {
	name      string
	published []string
	awaited   []string
}

func (s *stubSignaler) Name() string { return s.name }

// Publish records both labels, because which of the two a wiring reads is the
// whole of the defect this signature exists to prevent: the first is where the
// value is written and the second is the rendezvous it is for.
func (s *stubSignaler) Publish(_ context.Context, label, partner, addr string) error {
	s.published = append(s.published, label+" "+partner+" "+addr)
	return nil
}

func (s *stubSignaler) Await(_ context.Context, label string, _ time.Duration) (string, error) {
	s.awaited = append(s.awaited, label)
	return "sealed", nil
}

// THE WINDOW MUST BE LOUD. The mesh is built before node.NewNode and three of
// the four signaling channels only exist after it, so there is a window in
// which rlymesh.Config.Signaler is a thing that cannot signal. A silent window
// — a queue, a wait, a nil-error no-op — would be indistinguishable from a
// partner that never published, which is the diagnosis pkg/rlysig's LastErr
// exists to prevent.
func TestTheSignalingWindowSaysWhatIsNotInstalledYet(t *testing.T) {
	late := newLateSignaler(rlySignalSite)

	// Before install: Name is the channel the operator chose, so the mesh's
	// own log lines name it from the first one.
	if got := late.Name(); got != rlySignalSite {
		t.Errorf("Name() before install = %q, want %q", got, rlySignalSite)
	}

	err := late.Publish(context.Background(), "0123456789ab", "0123456789cd", "203.0.113.9:40000")
	if err == nil {
		t.Fatal("Publish in the not-yet-installed window succeeded, so a rendezvous was silently dropped")
	}
	got, aerr := late.Await(context.Background(), "0123456789ab", time.Second)
	if aerr == nil {
		t.Fatal("Await in the not-yet-installed window succeeded")
	}
	if got != "" {
		t.Errorf("Await returned %q alongside its error", got)
	}
	// Each error has to say three things, and this is the condition the
	// ruling attached to approving the adapter at all: which channel, that it
	// is the channel and not the relay that is missing, and that it clears by
	// itself. An operator who reads "timeout" goes and looks at the relay.
	for _, e := range []error{err, aerr} {
		msg := e.Error()
		for _, want := range []string{rlySignalSite, "not up", "signaling channel"} {
			if !strings.Contains(msg, want) {
				t.Errorf("the window's error %q does not say %q", msg, want)
			}
		}
	}

	// It does not WAIT, which is the other half of the same requirement: a
	// 50ms budget against an Await asked for a second.
	start := time.Now()
	if _, err := late.Await(context.Background(), "0123456789ab", time.Second); err == nil {
		t.Fatal("Await succeeded")
	}
	if d := time.Since(start); d > 50*time.Millisecond {
		t.Errorf("Await in the window took %v; it must refuse at once rather than wait out its timeout", d)
	}

	// After install everything goes through, which is this test's own
	// falsifier: a lateSignaler that refused forever would pass every
	// assertion above.
	inner := &stubSignaler{name: "lots"}
	late.install(inner)
	if err := late.Publish(context.Background(), "0123456789ab", "0123456789cd", "203.0.113.9:40000"); err != nil {
		t.Fatalf("Publish after install: %v", err)
	}
	if _, err := late.Await(context.Background(), "0123456789ab", time.Second); err != nil {
		t.Fatalf("Await after install: %v", err)
	}
	if len(inner.published) != 1 || len(inner.awaited) != 1 {
		t.Errorf("the installed backend saw %d publishes and %d awaits, want 1 and 1", len(inner.published), len(inner.awaited))
	}
	// BOTH LABELS REACH THE BACKEND, in order. The window is a pass-through
	// and a pass-through that dropped the rendezvous it was publishing for
	// would leave a point-to-point backend with nothing to address.
	if got, want := inner.published[0], "0123456789ab 0123456789cd 203.0.113.9:40000"; got != want {
		t.Errorf("the backend was handed %q, want %q", got, want)
	}
	// And Name is now the backend's own, so the log says what is carrying the
	// rendezvous rather than what was asked for.
	if got := late.Name(); got != "lots" {
		t.Errorf("Name() after install = %q, want the backend's own", got)
	}
}

// The feed that routes a shared channel must never block the loop that reads
// it: that loop is the command path, and a signaling record nobody is awaiting
// would otherwise stall an operator's command behind it.
func TestAFullSignalingFeedDropsRatherThanBlocks(t *testing.T) {
	ch := make(chan string, 2)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 20; i++ {
			rlyOfferPayload(ch, "rsg1 0123456789ab x")
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("rlyOfferPayload blocked on a full feed; the command path it rides would have stalled with it")
	}
	if len(ch) != 2 {
		t.Errorf("the feed holds %d records, want its capacity of 2", len(ch))
	}

	cmds := make(chan teamsc2.Command, 1)
	done = make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 20; i++ {
			rlyOfferCommand(cmds, teamsc2.Command{Cmd: "rsg1 0123456789ab x"})
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("rlyOfferCommand blocked on a full feed")
	}
}

// The shim rlyback.CommandPoll's doc calls the required wiring. It must hand
// back exactly what the reader's Run loop routed to it, must return at once
// when there is nothing, and must never touch the log — which here is the
// property that it reads one channel and has no other input at all.
func TestTheLogShimHandsBackOnlyWhatWasRoutedToIt(t *testing.T) {
	ch := make(chan teamsc2.Command, 4)
	poll := rlyDrainCommands(ch)

	// Nothing waiting: an empty answer, no error, and no waiting.
	start := time.Now()
	got, err := poll(context.Background())
	if err != nil {
		t.Fatalf("an empty poll: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("an empty poll returned %d commands", len(got))
	}
	if d := time.Since(start); d > 50*time.Millisecond {
		t.Errorf("an empty poll took %v; the backend reads on a cadence and this must not add one", d)
	}

	ch <- teamsc2.Command{CmdID: "a", Cmd: "one"}
	ch <- teamsc2.Command{CmdID: "b", Cmd: "two"}
	got, err = poll(context.Background())
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	if len(got) != 2 || got[0].CmdID != "a" || got[1].CmdID != "b" {
		t.Fatalf("poll = %+v, want the two routed commands in order", got)
	}
	// Drained, not re-read: a second poll must not hand the same record back,
	// or the backend would judge it again on every cadence tick.
	if got, _ := poll(context.Background()); len(got) != 0 {
		t.Errorf("a second poll returned %d commands, want 0", len(got))
	}
}

// The correlation id a published rendezvous rides as on the polling channel.
// Fresh per publish, because a signaling record answers no task and a fixed id
// is a static marker in a controller's queue that would also be de-duplicated.
func TestThePollingCorrelationIDIsFreshEachTime(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 64; i++ {
		id := rlyCorrelationID()
		if id == "" {
			t.Fatal("an empty correlation id; a result queue would collapse two publishes into one")
		}
		if seen[id] {
			t.Fatalf("correlation id %q repeated within 64 draws", id)
		}
		seen[id] = true
	}
}

// A publish on a channel that is not running has to say so rather than
// reporting success into nothing.
func TestPublishingOnAStoppedPollingChannelIsAnError(t *testing.T) {
	submit := rlyPollSubmit(nil, rlyCorrelationID)
	if err := submit(context.Background(), "rsg1 0123456789ab x"); err == nil {
		t.Error("a publish onto a polling client that is not running reported success")
	}
}

// The protocol identifier the mesh signaling backend pushes on is derived the
// way this project derives every other one, so a relay signaling stream is
// another PSK-derived hex id among the kit's and not a framework-identifying
// string. The derivation lives in the wiring because pkg/rlyback may not
// import pkg/node.
func TestTheSignalingProtocolIDIsPSKDerived(t *testing.T) {
	a := rlySignalProtoID("one-psk")
	b := rlySignalProtoID("another-psk")
	if a == b {
		t.Errorf("two PSKs derive the same signaling protocol id %q", a)
	}
	for _, id := range []string{a, b} {
		for _, bad := range []string{"rly", "sig", "relay", "teams", "turn"} {
			if strings.Contains(strings.ToLower(id), bad) {
				t.Errorf("the derived protocol id %q names %q", id, bad)
			}
		}
		if !strings.HasSuffix(id, "/1.0.0") {
			t.Errorf("the derived protocol id %q is not in this project's shape", id)
		}
	}
	// And the fallback, which is unreachable in practice because pkg/node
	// refuses a relay mode with no PSK, exists so that the no-PSK answer is
	// not a bare version string shared by every deployment.
	if got := rlySignalProtoID(""); got != defaultRlySigProtoID {
		t.Errorf("rlySignalProtoID(\"\") = %q, want %q", got, defaultRlySigProtoID)
	}
}

// WEAK-ASSERTION DISCLOSURE. Untagged, rlysig.Label returns the empty string
// (signal_off.go says why: there is no rendezvous to derive for a build that
// cannot signal), so this test can only check that the derivation is REACHED
// and that it reports a key it cannot use. The property that matters — that
// the self label is the one a partner derives from this node's peer id — needs
// the tag and is asserted in rly_wiring_alt_test.go.
func TestTheSelfLabelRefusesAKeyThatIsNotAnIdentity(t *testing.T) {
	if _, err := rlySelfLabel("psk", nil); err == nil {
		t.Error("rlySelfLabel accepted a nil key")
	}
	if _, err := rlySelfLabel("psk", make([]byte, 7)); err == nil {
		t.Error("rlySelfLabel accepted a 7-byte key")
	}
}

// The untagged build has no backend to install, and the refusal has to be the
// sentinel of the package that owns the signaling interface rather than a bare
// error, so a caller's errors.Is compiles and answers in both builds.
func TestTheUntaggedBuildHasNoSignalingBackend(t *testing.T) {
	if relayAltBuild {
		t.Skip("this build carries the relay transport; the tagged half asserts the four backends")
	}
	_, err := rlyBackendFor(rlySignalMesh, "psk", "/x/1.0.0", nil, rlyDeps{})
	if !errors.Is(err, rlysig.ErrNotCompiled) {
		t.Errorf("rlyBackendFor = %v, want rlysig.ErrNotCompiled", err)
	}
	if _, err := rlyCredsFunc()(context.Background()); err == nil {
		t.Error("the untagged credential fetch reported success")
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Dying with an allocation open.

// A FATAL AFTER THE MESH EXISTS MUST RELEASE THE ALLOCATION FIRST, because
// logger.Fatal calls os.Exit (pkg/logger/logger.go:96-99) and os.Exit runs no
// deferred function — so `defer rlyWire.close()` in main does not run on any
// fatal path, and the kit abandons a live TURN allocation on public
// infrastructure until its lifetime lapses. The allocation is the one resource
// this wiring exists to own.
//
// The order is the assertion and not just the fact: a release after the exit
// is no release at all.
func TestAFatalAfterTheMeshExistsReleasesTheAllocationFirst(t *testing.T) {
	var order []string
	restore := rlyDie
	rlyDie = func(format string, v ...any) { order = append(order, "exit") }
	t.Cleanup(func() { rlyDie = restore })

	w := newRlyWiring("psk", node.TransportRly, rlyOptions{signal: rlySignalMesh}, nil)
	w.release = func() error {
		order = append(order, "release")
		return nil
	}

	w.fatal("the reason this kit is stopping")
	if len(order) != 2 || order[0] != "release" || order[1] != "exit" {
		t.Fatalf("a fatal relay path did %v, want the allocation released before the exit", order)
	}

	// Twice is one release: every fatal path calls this, and `defer
	// rlyWire.close()` may also have run on a path that did not die.
	// rlymesh.Close is itself idempotent; this is the wiring not asking twice.
	order = nil
	w.fatal("again")
	if len(order) != 1 || order[0] != "exit" {
		t.Errorf("a second fatal did %v, want the exit alone", order)
	}
}

// A nil wiring is every non-relay kit, and the fatal paths in main are shared
// with them: a kit on -transport tcp must die exactly as it did before.
func TestAFatalWithNoRelayWiringStillDies(t *testing.T) {
	var exits int
	restore := rlyDie
	rlyDie = func(format string, v ...any) { exits++ }
	t.Cleanup(func() { rlyDie = restore })

	var w *rlyWiring
	w.fatal("no relay here")
	if exits != 1 {
		t.Errorf("a fatal on a nil wiring exited %d times, want 1", exits)
	}
}

// THE GUARD ON THE ABOVE, because nothing in this package drives main. The
// property is positional: once `defer rlyWire.close()` has run, the wiring may
// hold an allocation, and from that line on a logger.Fatal is an allocation
// abandoned. So from that line to the end of the file there must be none —
// rlyWire.fatal is the only way out, and it is nil-safe for the kits that have
// no wiring.
//
// It reads source, which is crude in one direction worth naming: a fatal
// reached from a function defined ABOVE that line, or in another file, is
// invisible here. Those exist (install's own fatal is one, and it is now
// w.fatal); what this catches is the thing that actually happened — a fatal
// added to main's straight-line startup after the wiring was built.
func TestNoFatalInMainAbandonsTheAllocation(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(src), "\n")

	owns := -1
	for i, l := range lines {
		if strings.Contains(l, "defer rlyWire.close()") {
			owns = i
			break
		}
	}
	if owns < 0 {
		t.Fatal("main.go no longer defers rlyWire.close(); this guard has nothing to measure, and the ownership it guards is gone")
	}

	var bad []string
	for i := owns + 1; i < len(lines); i++ {
		if strings.Contains(lines[i], "logger.Fatal(") {
			bad = append(bad, fmt.Sprintf("main.go:%d: %s", i+1, strings.TrimSpace(lines[i])))
		}
	}
	if len(bad) > 0 {
		t.Errorf("%d fatal(s) after the relay wiring takes ownership of the allocation:\n  %s\n"+
			"logger.Fatal calls os.Exit, so `defer rlyWire.close()` never runs and the kit leaves a live TURN allocation "+
			"on public infrastructure. Use rlyWire.fatal, which releases first and is nil-safe for a kit with no wiring.",
			len(bad), strings.Join(bad, "\n  "))
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// -work-hours, and the one place the two relay modes differ.

// THE SAME FATAL/WARN SPLIT install APPLIES, applied to the window.
//
// The divergence from the beacon — fatal on a window that does not parse,
// where applyHourWindows warns and disables — is right for the exclusive mode
// and is argued at rlyWorkWindow: a disabled relay window is a host holding a
// TURN allocation around the clock, which is the exact shape the window exists
// to avoid. It is wrong for the bridge mode for the reason install already
// states in the other direction: the TCP leg survives, so the kit is not dead,
// and a mistyped flag that kills an rly+tcp kit kills something that would
// have kept working — over a flag the beacon in the same binary merely warns
// about.
func TestAnUnreadableWorkWindowIsFatalOnlyWhereThereIsNoOtherLeg(t *testing.T) {
	// Exclusive: fatal, and the error still names the flag.
	w, err := rlyWorkWindowFor(node.TransportRly, true, "9:00-17:00")
	if err == nil {
		t.Fatal("-transport rly accepted a window it cannot read; the kit would hold an allocation around the clock")
	}
	if !strings.Contains(err.Error(), "-work-hours") {
		t.Errorf("the refusal %q does not name the flag", err)
	}
	if w != nil {
		t.Errorf("a refused window returned %v alongside its error", w)
	}

	// Bridge: no error, no window, and the kit keeps its TCP leg.
	if w, err := rlyWorkWindowFor(node.TransportRlyTCP, true, "9:00-17:00"); err != nil || w != nil {
		t.Errorf("rlyWorkWindowFor(rly+tcp, set, %q) = (%v, %v), want (nil, nil): the bridge keeps its TCP leg", "9:00-17:00", w, err)
	}

	// Its own falsifier, both modes: a window that DOES parse is the window,
	// and an unset flag is no window at all (D4), whichever mode it is.
	for _, mode := range []node.TransportMode{node.TransportRly, node.TransportRlyTCP} {
		got, err := rlyWorkWindowFor(mode, true, "8-20")
		if err != nil {
			t.Fatalf("mode %d: rlyWorkWindowFor(set, 8-20): %v", mode, err)
		}
		if got == nil || *got != (rlymesh.WorkWindow{Start: 8, End: 20}) {
			t.Errorf("mode %d: rlyWorkWindowFor(set, 8-20) = %v, want &{8 20}", mode, got)
		}
		if got, err := rlyWorkWindowFor(mode, false, "8-20"); err != nil || got != nil {
			t.Errorf("mode %d: rlyWorkWindowFor(unset, 8-20) = (%v, %v), want (nil, nil)", mode, got, err)
		}
	}
}
