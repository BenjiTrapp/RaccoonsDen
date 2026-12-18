package main

// The mesh adapters — the connection between pkg/persist's catalogue-driven
// lifecycle (console-side, no mesh dependency by design) and pkg/command's
// five implant verbs (persist apply|revert|verify|probe-locator|scan,
// pkg/command/persist_apply.go). The two halves were built in separate
// tasks and have never been wired together before this file: pkg/persist's
// executors map starts empty, and nothing in the repo implements Executor,
// ScanSource, CheckinSource or PayloadCheck until now.
//
// It lives here, rather than in either of those packages, for the same
// reason egress.go's file-ledger fallback does (egressLedger): pkg/persist
// must stay free of the mesh (that is why CheckinSource and ScanSource are
// interfaces at all), and pkg/command must never import pkg/persist (an
// AST-level test proves it). The controller already holds the mesh client
// and the engagement store, so it is the one place both halves are in
// reach of each other.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"internal/sync-mesh/pkg/persist"
	"internal/sync-mesh/pkg/persistwire"
)

// meshClient is the narrow slice of *ipc.ControllerClient the adapters in
// this file need: dispatch a command and wait for its reply. Kept as an
// interface, rather than the concrete type, is what makes every adapter
// below testable with a scripted fake instead of a running mesh — if an
// adapter could not be tested without one, the seam would be in the wrong
// place.
type meshClient interface {
	Send(cmd string, args ...string) (string, error)
	WaitAsync(cmdID string, timeout time.Duration) (string, error)
}

// meshDispatchTimeout is how long a dispatch waits for a reply before
// treating the command as still possibly in flight. A package variable, not
// a literal in dispatchPeerCommand, so a test could shrink it if a real
// timeout ever needed exercising (none here do: WaitAsync's timeout error
// is scripted directly on the fake instead).
var meshDispatchTimeout = 30 * time.Second

// peerContextKey is how a peer travels through ctx to the Executor methods
// below. persist.Executor's own methods (Install/Remove/Verify/Probe) take
// no peer of their own — Resolved and Artefacts describe WHAT to do, never
// WHERE — so ctx is the one channel left to say which live peer "the host"
// means for a given call. pkg/command/handler.go already threads
// source_peer/target_peer through ctx on the other side of the same mesh
// for the same reason; this is that same convention's console-side
// counterpart. A typed, unexported key (rather than a bare string) is used
// so this value can never collide with, or be set by, anything outside
// this file.
type peerContextKey struct{}

// withPeer returns a context carrying peer, the host every persist.Executor
// call made with it dispatches to. The caller that drives persist.Install,
// persist.Remove or persist.VerifyCallback must set this before calling in —
// without it, every method below refuses rather than guessing which peer
// "the host" means.
func withPeer(ctx context.Context, peer string) context.Context {
	return context.WithValue(ctx, peerContextKey{}, peer)
}

// peerFromContext is withPeer's inverse.
func peerFromContext(ctx context.Context) (string, error) {
	p, _ := ctx.Value(peerContextKey{}).(string)
	if p == "" {
		return "", errors.New("persist mesh: no peer in context; the caller must set one with withPeer before dispatching to the mesh")
	}
	return p, nil
}

// dispatchPeerCommand sends cmd to peer and returns the implant's reply,
// applying the ONE convention every adapter that talks to a peer command
// already applies by hand (repl.go:373, graph.go, adapi.go, intercept.go):
// handler.go's error path sends "error: "+err.Error() as an ORDINARY
// response, not an IPC-level failure (ruling R30 leaves that convention
// untouched — it is what every command's async error path depends on), so
// this is the one place that turns it back into a Go error for every
// caller in this file, rather than each repeating the same
// strings.CutPrefix check.
//
// The error this returns covers two different things a caller must be able
// to tell apart: a dispatch that never got a reply at all (WaitAsync's own
// error — D4's "may still complete" case), wrapped in errMeshDispatchTimeout
// so a caller can use errors.Is rather than string-matching the literal
// text "timeout" (ipc.go's own WaitAsync returns exactly that string for
// its timeout, and handler.go's error convention means an IMPLANT error
// whose own message happens to be the word "timeout" would otherwise be
// indistinguishable from a transport timeout at this layer — the operator
// surface this file feeds needs to tell those apart, and a bare string
// equality check is the wrong tool for it); and a reply that DID arrive
// but reported trouble (the peer command's own error text, recovered from
// the "error: " wrapper, returned as a plain error with no sentinel).
// meshExecutor.Install is the one caller that needs to tell BOTH outcomes
// apart from a genuine refusal, and it does so by trying to parse an
// artefact out of whichever text it got, not by a type switch.
func dispatchPeerCommand(mesh meshClient, peer, cmd string, timeout time.Duration) (string, error) {
	cmdID, err := mesh.Send("send", peer, cmd)
	if err != nil {
		return "", err
	}
	if cmdID == "" {
		return "", errors.New("persist mesh: dispatch produced no command id")
	}
	resp, err := mesh.WaitAsync(cmdID, timeout)
	if err != nil {
		if err.Error() == "timeout" {
			return "", fmt.Errorf("%w: %s", errMeshDispatchTimeout, cmd)
		}
		return "", err
	}
	if rest, ok := strings.CutPrefix(resp, "error: "); ok {
		return "", errors.New(rest)
	}
	return resp, nil
}

// errMeshDispatchTimeout is dispatchPeerCommand's sentinel for a dispatch
// that got no reply within meshDispatchTimeout. It exists so a caller can
// test for THIS specific outcome with errors.Is rather than comparing
// err.Error() to the literal string "timeout" — the text WaitAsync's own
// timeout happens to use (pkg/ipc/ipc.go) and, because handler.go's error
// convention carries the implant's error text verbatim, also a string an
// implant-side error could legitimately contain on its own. errors.Is
// cannot confuse the two: only THIS function's own timeout path ever
// wraps this value.
var errMeshDispatchTimeout = errors.New("persist mesh: dispatch timed out waiting for a reply")

// dispatchPersist is dispatchPeerCommand specialised to the "persist "
// command family every method in this file but gatherHostFacts/the
// check-in source dispatches, at the house default meshDispatchTimeout.
func dispatchPersist(mesh meshClient, peer, verb string) (string, error) {
	return dispatchPeerCommand(mesh, peer, "persist "+verb, meshDispatchTimeout)
}

// refusePersistFlagValue is what every double-quoted flag value must
// satisfy to safely survive the mesh's one round trip from here to
// pkg/command's splitArgs (reident.go): splitArgs has no escape sequence at
// all inside a quoted token, so an embedded '"' would close the quote
// early — splitting one flag's value into two tokens, or into a dangling
// unclosed quote — and a control character (a newline chief among them)
// would make the single line this function builds stop being one line.
// pkg/persist.Resolve already refuses every character here for every
// param kind the catalogue ships today (resolve.go's own pathRefused is a
// larger set, for the same direction-of-error reason refuseUnitFieldInjection
// re-checks what Resolve already checked); this is the last place that can
// still catch a value that reached here some other way — a reconfigure
// supplying a raw map, a technique added later with a looser Kind — the
// same premise every *_apply.go family's own injection refusal already
// acts on for "persist apply is directly invocable, do not assume Resolve
// ran first".
func refusePersistFlagValue(name, v string) error {
	for _, r := range v {
		if r == '"' || unicode.IsControl(r) {
			return fmt.Errorf("persist mesh: param %q: character %q cannot be sent as a double-quoted flag value", name, r)
		}
	}
	return nil
}

// refusePersistFlagName is refusePersistFlagValue's stricter sibling for a
// param NAME rather than its value: a name is never quoted (`--%s="%s"`
// puts it right after "--" with nothing around it), so refusePersistFlagValue's
// set is not strict enough here — a space would split one flag into two
// tokens before splitArgs ever reaches the quoted value, and an embedded
// "=" would end the flag name early and turn the rest of it into part of
// the value. Caught this way instead of ONLY by refusePersistFlagValue's
// looser set, which a space (a legal VALUE character) would otherwise
// slip through as if it were just as safe in a name.
func refusePersistFlagName(name string) error {
	for _, r := range name {
		if r == '"' || r == ' ' || r == '=' || unicode.IsControl(r) {
			return fmt.Errorf("persist mesh: param name %q: character %q cannot appear in an unquoted flag name", name, r)
		}
	}
	return nil
}

// renderPersistFlags builds the "--exec=... --p=v ..." argument text one
// of pkg/command's catalogue-driven verbs expects, from exactly the values
// Resolved (or an artefact descriptor) carries. Every value is wrapped in
// one matching pair of double quotes — the one quoting shape splitArgs
// (pkg/command/reident.go) understands — so a value containing a space (a
// legal KindPath value: "/home/user/My Documents/agent") still arrives as
// ONE flag rather than being split on the space. Param NAMES are checked
// too, not only values: they come from the catalogue's own fixed
// Param.Name set today, never from the operator's free-text input, but
// this function has no way to enforce that a caller only ever passes a
// catalogue-derived map — a reconfigure, or a technique added later,
// could hand it a name with a space or a quote just as easily as a
// value could carry one, and either corrupts the single line this
// function builds the same way.
//
// Keys are sorted so the rendered line — and therefore the exact text a
// test's fake mesh scripts a reply against — is deterministic; Resolved's
// own Values is an unordered map, and dispatching the same install twice
// must not depend on map iteration order to look the same on the wire.
func renderPersistFlags(execKey string, values map[string]string) (string, error) {
	if err := refusePersistFlagValue("exec", execKey); err != nil {
		return "", err
	}
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)

	var b strings.Builder
	fmt.Fprintf(&b, `--exec="%s"`, execKey)
	for _, name := range names {
		if err := refusePersistFlagName(name); err != nil {
			return "", err
		}
		v := values[name]
		if err := refusePersistFlagValue(name, v); err != nil {
			return "", err
		}
		fmt.Fprintf(&b, ` --%s="%s"`, name, v)
	}
	return b.String(), nil
}

// ---------------------------------------------------------------------------
// meshExecutor — persist.Executor over the mesh. The first real
// implementation ever registered (contract 6): every earlier task's test
// stood in a fake for this interface instead.
// ---------------------------------------------------------------------------

type meshExecutor struct {
	mesh meshClient
	key  string
}

func newMeshExecutor(mesh meshClient, key string) *meshExecutor {
	return &meshExecutor{mesh: mesh, key: key}
}

// Install dispatches `persist apply` and returns what it left on the host.
//
// Contract 1 (R29/R30), and the most important thing this file does: when
// the apply verb fails AFTER it already wrote something real (the unit
// file landed, systemctl then rejected it), persistApplyVerb folds that
// artefact into its own error TEXT, because handler.go's shared
// "error: "+err.Error() reply drops everything else. This method is the
// one place that descriptor can be read back out — persistwire's own
// ParseArtefactLine, never a hand-rolled re-parse — and on ANY error it
// tries exactly that: if the error text carries a parseable artefact line,
// it is returned ALONGSIDE the error, never discarded. persist.Install
// (lifecycle.go) depends on getting both: it records the artefact on the
// intent row before marking it unknown, so remove still has a locator to
// act on. Returning (nil, err) here for a partial success would make that
// artefact — on a customer's host, under a randomised name nobody can
// guess — unremovable for good.
func (e *meshExecutor) Install(ctx context.Context, r persist.Resolved) (persistwire.Artefacts, error) {
	peer, err := peerFromContext(ctx)
	if err != nil {
		return nil, err
	}
	flags, err := renderPersistFlags(r.ExecutorKey, r.Values)
	if err != nil {
		return nil, err
	}
	reply, err := dispatchPersist(e.mesh, peer, "apply "+flags)
	if err != nil {
		if arts, ok := persistwire.ParseArtefactLine(err.Error()); ok {
			return arts, err
		}
		return nil, err
	}
	arts, ok := persistwire.ParseArtefactLine(reply)
	if !ok {
		return nil, fmt.Errorf("persist mesh: apply %s: reply %q carries no artefact", r.TechniqueID, reply)
	}
	return arts, nil
}

// Remove dispatches `persist revert` against exactly the artefacts given —
// never anything Resolve or the catalogue would derive fresh, the same
// "only what the row itself recorded" discipline Remove (lifecycle.go)
// already keeps on the console side.
func (e *meshExecutor) Remove(ctx context.Context, a persistwire.Artefacts) error {
	peer, err := peerFromContext(ctx)
	if err != nil {
		return err
	}
	flags, err := renderPersistFlags(e.key, map[string]string{"artefact": a.Encode()})
	if err != nil {
		return err
	}
	reply, err := dispatchPersist(e.mesh, peer, "revert "+flags)
	if err != nil {
		return err
	}
	if _, ok := persistwire.ParseRevertedReply(reply); !ok {
		return fmt.Errorf("persist mesh: revert %s: unrecognised reply %q", e.key, reply)
	}
	return nil
}

// Verify dispatches `persist verify`. Any failure to dispatch or to parse
// the reply reports Unknown, never Absent: persistwire.Verdict's own
// three-state rule says a probe that could not look must not be read as
// "it is gone", and that holds exactly as much for a mesh error here as it
// does for the implant-side read-back failures persist_apply_linux.go
// already returns Unknown for.
func (e *meshExecutor) Verify(ctx context.Context, a persistwire.Artefacts) (persistwire.Verdict, error) {
	peer, err := peerFromContext(ctx)
	if err != nil {
		return persistwire.VerdictUnknown, err
	}
	flags, err := renderPersistFlags(e.key, map[string]string{"artefact": a.Encode()})
	if err != nil {
		return persistwire.VerdictUnknown, err
	}
	reply, err := dispatchPersist(e.mesh, peer, "verify "+flags)
	if err != nil {
		return persistwire.VerdictUnknown, err
	}
	verdict, ok := persistwire.ParseVerdictReply(reply)
	if !ok {
		return persistwire.VerdictUnknown, fmt.Errorf("persist mesh: verify %s: unrecognised reply %q", e.key, reply)
	}
	return verdict, nil
}

// Probe dispatches `persist probe-locator`. r.Values already carries the
// marker by the time lifecycle.go calls this (Install sets it before
// either Probe or Install runs), so the colliding-locator check a family
// like shell-profile makes — "is THIS exact technique and marker already
// here" — sees the real value, not a placeholder.
func (e *meshExecutor) Probe(ctx context.Context, r persist.Resolved) (persist.ProbeVerdict, error) {
	peer, err := peerFromContext(ctx)
	if err != nil {
		return persist.ProbeVerdict{}, err
	}
	flags, err := renderPersistFlags(r.ExecutorKey, r.Values)
	if err != nil {
		return persist.ProbeVerdict{}, err
	}
	reply, err := dispatchPersist(e.mesh, peer, "probe-locator "+flags)
	if err != nil {
		return persist.ProbeVerdict{}, err
	}
	feasible, occupied, reason, ok := persistwire.ParseLocateReply(reply)
	if !ok {
		return persist.ProbeVerdict{}, fmt.Errorf("persist mesh: probe-locator %s: unrecognised reply %q", r.TechniqueID, reply)
	}
	return persist.ProbeVerdict{Feasible: feasible, Occupied: occupied, Reason: reason}, nil
}

// ---------------------------------------------------------------------------
// meshScanSource — persist.ScanSource over the mesh, for Discover.
// ---------------------------------------------------------------------------

type meshScanSource struct{ mesh meshClient }

// Scan dispatches `persist scan` and returns the reply EXACTLY as it came
// back — success body or, per Ruling R48, error text with hits folded into
// it — never interpreted here. Discover's own parser (persistwire's
// ParseScanLines/NoLocatorsFoundReply) is the one place that shape is
// read, the same reasoning ScanSource's own doc (discover.go) already
// states; this method's only job is recovering the implant's plain reply
// from handler.go's "error: " wrapper, exactly as dispatchPeerCommand does
// for every other verb in this file.
func (s meshScanSource) Scan(_ context.Context, peer, execKey string) (string, error) {
	flags, err := renderPersistFlags(execKey, nil)
	if err != nil {
		return "", err
	}
	return dispatchPersist(s.mesh, peer, "scan "+flags)
}

// ---------------------------------------------------------------------------
// gatherHostFacts — the one place a live peer's persist.HostFacts gets
// built. Any other code path that needs one (a future install/discover
// verb) must call this SAME function rather than re-implement it: two
// independent extractions of "the same" host facts could key one host two
// different ways and never agree with each other — the R30/R48 defect
// class, recurring here in a new shape were this duplicated.
// ---------------------------------------------------------------------------

// gatherHostFacts asks peer, over the mesh, for the facts
// persist.Fingerprint hashes a host by, via the `persist facts` verb
// (pkg/command/persist_facts.go, Ruling R53) and persistwire's own codec
// for it — never a re-typed parse of some other verb's output. Before
// R53 this read only Hostname out of the unrelated `info` verb, which
// left every fingerprint keyed on hostname alone: two hosts that happen
// to share one (two containers from the same image, most often) would
// collide under that key, and `remove` acting on the colliding
// fingerprint could delete the OTHER host's artefact — this project's
// anti-goal, reached without the operator doing anything wrong. `persist
// facts` reports all four fields HostFacts declares; any of them may
// legitimately come back empty (a container has no machine-id), which
// is why ParseFactsReply's ok only reports a genuinely unrecognised
// reply, never a reply that merely has some fields empty.
func gatherHostFacts(mesh meshClient, peer string) (persist.HostFacts, error) {
	reply, err := dispatchPersist(mesh, peer, "facts")
	if err != nil {
		return persist.HostFacts{}, err
	}
	machineID, hostname, bootPlatform, primaryMAC, ok := persistwire.ParseFactsReply(reply)
	if !ok {
		return persist.HostFacts{}, fmt.Errorf("persist mesh: facts reply from %s is not recognised: %q", peer, reply)
	}
	return persist.HostFacts{MachineID: machineID, Hostname: hostname, BootPlatform: bootPlatform, PrimaryMAC: primaryMAC}, nil
}

// checkinPeerQueryTimeout bounds each peer's "persist facts" query inside
// SeenSince — Minor 3 / R55's own window-floor discipline, applied to a
// dispatch timeout rather than a poll interval this time: at the house
// default meshDispatchTimeout (30s), querying every live peer SERIALLY
// meant a mesh with a few unresponsive peers could exceed the whole
// default 90s VerifyCallback window on ONE poll alone — a guaranteed
// negative dressed as a measurement, the exact shape R55 ruled against.
// Bounding each peer's own wait well under the window, combined with
// gatherHostFactsConcurrently running every peer's query in parallel
// rather than summing their waits, keeps one poll's wall-clock cost close
// to ONE dispatch timeout regardless of how many peers are connected.
const checkinPeerQueryTimeout = 8 * time.Second

// gatherHostFactsWithTimeout is gatherHostFacts with an explicit,
// shorter-than-house-default timeout — SeenSince's own bounded query,
// never used by any verb that needs the full meshDispatchTimeout.
func gatherHostFactsWithTimeout(mesh meshClient, peer string, timeout time.Duration) (persist.HostFacts, error) {
	reply, err := dispatchPeerCommand(mesh, peer, "persist facts", timeout)
	if err != nil {
		return persist.HostFacts{}, err
	}
	machineID, hostname, bootPlatform, primaryMAC, ok := persistwire.ParseFactsReply(reply)
	if !ok {
		return persist.HostFacts{}, fmt.Errorf("persist mesh: facts reply from %s is not recognised: %q", peer, reply)
	}
	return persist.HostFacts{MachineID: machineID, Hostname: hostname, BootPlatform: bootPlatform, PrimaryMAC: primaryMAC}, nil
}

// gatherHostFactsConcurrently queries every peer in peers AT ONCE, each
// bounded by checkinPeerQueryTimeout, and returns the three outcomes
// SeenSince needs: which peers matched fp, which could not be queried at
// all, and the problem text for each of those — the SAME three outcomes
// the old serial loop produced, computed in parallel so N unresponsive
// peers cost ONE timeout period, not N of them.
func gatherHostFactsConcurrently(mesh meshClient, peers []string, fp string) (matched, unresolved, problems []string) {
	type outcome struct {
		peer    string
		matched bool
		err     error
	}
	results := make(chan outcome, len(peers))
	var wg sync.WaitGroup
	for _, p := range peers {
		wg.Add(1)
		go func(p string) {
			defer wg.Done()
			facts, ferr := gatherHostFactsWithTimeout(mesh, p, checkinPeerQueryTimeout)
			if ferr != nil {
				results <- outcome{peer: p, err: ferr}
				return
			}
			results <- outcome{peer: p, matched: persist.Fingerprint(facts) == fp}
		}(p)
	}
	wg.Wait()
	close(results)
	for r := range results {
		switch {
		case r.err != nil:
			problems = append(problems, fmt.Sprintf("%s: %v", r.peer, r.err))
			unresolved = append(unresolved, r.peer)
		case r.matched:
			matched = append(matched, r.peer)
		}
	}
	return matched, unresolved, problems
}

// livePeerIDs mirrors refreshPeers' own "peerlist" call (main.go): a bare
// JSON array of connected peer IDs, answered directly by Send with no
// cmdID/WaitAsync round trip — a daemon-side query, not a peer dispatch.
func livePeerIDs(mesh meshClient) ([]string, error) {
	reply, err := mesh.Send("peerlist")
	if err != nil {
		return nil, err
	}
	var peers []string
	if err := json.Unmarshal([]byte(reply), &peers); err != nil {
		return nil, fmt.Errorf("persist mesh: peerlist: %w", err)
	}
	return peers, nil
}

// ---------------------------------------------------------------------------
// meshCheckinSource — persist.CheckinSource for VerifyCallback.
// ---------------------------------------------------------------------------

// meshCheckinSource answers whether a NEW peer identity bearing a given
// fingerprint has appeared on the mesh since this source started
// watching — never whether SOME peer with that fingerprint merely happens
// to be connected right now. That distinction is the whole point:
// callback.go's own doc states the hazard this guards against plainly — "a
// check-in from before the install proves nothing about the persisted
// invocation; it could be the very same process that was already running
// before Install ever ran" — and the peer that just finished the install
// is, by definition, still connected the instant VerifyCallback starts
// polling. Without an exclusion, the very first poll would read that
// session as a successful callback.
//
// The exclusion is NOT limited to the one hinted installing peer: the
// FIRST poll for a fingerprint records EVERY peer matching it right now
// into the baseline and reports false, unconditionally — never true, no
// matter how many peers already match. A second, already-connected
// session to the same host, or persistence an EARLIER engagement left
// behind, is exactly as invisible to this call as the installing peer
// itself: this function has no way to tell any of them apart from "the
// persisted invocation finally called home", so the only safe reading of
// anything already present on the FIRST look is "pre-existing, not
// proof of anything". Only a peer that is NEW relative to a PREVIOUS
// poll's baseline — one this source watched appear — can ever report
// true. (An earlier version of this file seeded the baseline with only
// baselinePeerHint, so any OTHER already-connected matching peer at
// construction time would confirm on the very first poll; that was
// wrong, in exactly the unsafe direction this file's own doc already
// named, and is what this paragraph now describes correctly.)
//
// There is no connect-TIMESTAMP anywhere in this mesh's API today (the
// "peer_connected" event main.go already consumes carries a peer ID and
// nothing else) — a real gap this adapter works around, not one it
// hides: SeenSince's own `t` parameter is therefore not read back out of
// anything timestamped; "new" is approximated instead by "not in any
// baseline this source has already recorded".
//
// The DIRECTION of the remaining approximation is deliberately the safe
// one: it can only make this source MISS a check-in that already
// happened before this source's first poll — reporting Absent (via
// VerifyCallback) for persistence that in fact called home — never
// manufacture a check-in that did not happen FROM THIS SOURCE's OWN
// point of view. The one residual risk this cannot close, and the
// reason "never" above is not absolute: a SEPARATE, independently-live
// session that happens to share this exact fingerprint and connects only
// AFTER this source's first poll would still read as "new" — the same
// weak-fingerprint collision risk Discover's own fingerprintCaveat
// already warns an operator about, carried here in a different shape,
// not one this adapter can detect or rule out on its own. So a negative
// result from this source is not proof the persistence does not work —
// it may simply have checked in before this source started watching —
// but a positive result should still be read as "likely", not
// cryptographically certain. Treat a failed `verify-callback` as
// "unproven", never as "proven broken".
type meshCheckinSource struct {
	mesh meshClient
	// peers is a seam over livePeerIDs so a test can script the live peer
	// list without a real "peerlist" round trip; production always leaves
	// this at its default.
	peers func(meshClient) ([]string, error)
	// baselinePeerHint is the installing peer (Entry.Peer): seeded into
	// the FIRST poll's baseline alongside whatever else matches then, in
	// case it is not itself connected at that moment (so a later
	// reconnect of the SAME peer identity — unusual, but not impossible —
	// still reads as pre-existing rather than new).
	baselinePeerHint string

	mu       sync.Mutex
	baseline map[string]map[string]bool // fingerprint -> peer IDs not counted as "new"
	// confirmed remembers a fingerprint that has ALREADY been reported
	// true once: a genuine check-in observed on one poll must not read as
	// false again just because that peer disconnects before the next
	// poll — VerifyCallback keeps calling SeenSince until it stops
	// waiting, and "it called back, then dropped" is still "it called
	// back".
	confirmed map[string]bool
}

// newMeshCheckinSource builds a fresh CheckinSource for one VerifyCallback
// call. baselinePeer should be the ledger row's own Entry.Peer — see
// baselinePeerHint's own doc. Pass "" when no such peer is known (an
// orphaned row); the first poll's baseline is then built from whatever is
// observed matching at that point alone.
func newMeshCheckinSource(mesh meshClient, baselinePeer string) *meshCheckinSource {
	return &meshCheckinSource{mesh: mesh, peers: livePeerIDs, baseline: map[string]map[string]bool{}, baselinePeerHint: baselinePeer, confirmed: map[string]bool{}}
}

// SeenSince answers persist.CheckinSource for fp.
//
// The FIRST call for a given fp can only establish a baseline, never
// confirm a check-in: it records every currently-matching peer (plus
// baselinePeerHint) and returns false unconditionally, regardless of how
// many peers already match — see the type's own doc for why. Every
// SUBSEQUENT call reports true the first time a peer carrying that
// fingerprint is seen that was NOT in the baseline the previous call
// recorded, and that true then STAYS true for the lifetime of this
// source (the `confirmed` map): VerifyCallback keeps polling until it
// stops waiting, and a genuine check-in observed on one poll must not
// read as false again merely because that peer disconnected before the
// next one. A query failure against every live peer is reported as an
// error, never a confident false, checked before the baseline logic
// below even runs: the same three-state discipline VerifyCallback's own
// doc already applies when its window runs out mid-wait.
//
// A peer whose query fails on SOME poll (but not every live peer, so the
// error path above does not fire) is still recorded into the baseline —
// Ruling R55 finding 1, the mirror image of the false-positive Important
// 2 closed: without this, a peer that failed once and then answered
// cleanly, matching, on a LATER poll would look exactly like a genuinely
// new peer appearing, confirming a check-in from a session this source
// had, in fact, already observed. "Could not tell" is recorded as
// "already accounted for", never left to default to "not yet seen".
func (s *meshCheckinSource) SeenSince(fp string, _ time.Time) (bool, error) {
	s.mu.Lock()
	if s.confirmed[fp] {
		s.mu.Unlock()
		return true, nil
	}
	s.mu.Unlock()

	peers, err := s.peers(s.mesh)
	if err != nil {
		return false, fmt.Errorf("persist mesh: checkin: listing peers: %w", err)
	}

	matched, unresolved, problems := gatherHostFactsConcurrently(s.mesh, peers, fp)
	if len(peers) > 0 && len(problems) == len(peers) {
		// Every live peer failed to answer: this call could not look at
		// all, which is "I don't know", never a confident "it has not
		// checked in". Checked before the baseline logic below, so an
		// unqueryable mesh never gets to masquerade as either a clean
		// first poll or a confirmed non-event.
		return false, fmt.Errorf("persist mesh: checkin: could not query any live peer: %s", strings.Join(problems, "; "))
	}

	s.mu.Lock()
	base, seeded := s.baseline[fp]
	s.mu.Unlock()

	if !seeded {
		next := map[string]bool{}
		for _, p := range matched {
			next[p] = true
		}
		// R55 finding 1: a peer whose query FAILED is recorded too, not
		// only one that matched. "Could not tell" must never default to
		// "not yet seen" — that is exactly what would let it register
		// as a brand-new check-in the moment a LATER poll finally gets
		// a clean, matching answer from the SAME peer identity, the
		// mirror image of the false-positive Important 2 closed. The
		// safe reading of "I could not look at this one" is "treat as
		// already accounted for", never "treat as absent so far".
		for _, p := range unresolved {
			next[p] = true
		}
		if s.baselinePeerHint != "" {
			next[s.baselinePeerHint] = true
		}
		s.mu.Lock()
		s.baseline[fp] = next
		s.mu.Unlock()
		return false, nil
	}

	newPeer := false
	next := map[string]bool{}
	for p := range base {
		next[p] = true
	}
	for _, p := range matched {
		if !base[p] {
			newPeer = true
		}
		next[p] = true
	}
	for _, p := range unresolved {
		next[p] = true // seen, even though unresolved this poll — never "new" on a later one
	}
	s.mu.Lock()
	s.baseline[fp] = next
	s.mu.Unlock()

	if newPeer {
		s.mu.Lock()
		s.confirmed[fp] = true
		s.mu.Unlock()
		return true, nil
	}
	return false, nil
}

// ---------------------------------------------------------------------------
// payloadCheckForBuild — D1's hard requirement: a real PayloadCheck.
// ---------------------------------------------------------------------------

// payloadCheckForBuild returns the Opts.PayloadCheck (pkg/persist/lifecycle.go)
// a caller supplies for an install whose payload was produced in the given
// build mode. staged=true is the cmd/stub path (controller/buildengine.go):
// the only one that ever bakes a PSK in via -X main.psk. Every other build
// — notably the stageless ./rascal, which reads --psk/$MESH_PSK at
// runtime (rascal/main.go) — has no baked key, and sanitizeArgs strips
// --psk from whatever gets persisted regardless, so the honest answer for
// anything but a staged build is "no baked key", not "unknown": known is
// always true here.
//
// staged is an OPERATOR ASSERTION, not a verified fact: the REPL surface
// (persistInstallCmd) reads it off a bare `--staged` flag about an
// arbitrary `--payload=` path nothing here inspects, so "which build mode
// produced this payload" is a claim the operator makes when typing the
// command, not something this function (or anything upstream of it)
// confirms against the file itself. known=true says this function never
// answers "I don't know" for the question it IS asked — it does not say
// the answer it gives is independently verified.
func payloadCheckForBuild(staged bool) func() (bakedKey bool, known bool) {
	return func() (bool, bool) { return staged, true }
}

// ---------------------------------------------------------------------------
// R20 — the engagement store → SelectLedger mapping.
// ---------------------------------------------------------------------------

// persistDBArgs returns persist.SelectLedger's db/dbDamage/dbErr triple,
// sourced from the current engagement store. engStore == nil is main.go's
// own documented meaning (main.go:55, "nil = none open / nosqlite build") —
// exactly the genuinely-ABSENT case SelectLedger's own doc requires stay
// silent (persist.ErrNoStore), never reported as damage (Ruling R20): no
// named engagement, no PSK set, or a nosqlite build all leave engStore nil,
// and none of them means a store that should have been there failed.
//
// engStore.PersistLedger itself already returns persist.ErrNoStore for a
// nil receiver too (pkg/store/persistence.go, and the nosqlite stub,
// pkg/store/store_stub.go, wraps the identical sentinel) — calling it
// directly on a nil engStore would already map correctly — but checking
// here first makes the mapping obvious at the one call site that matters,
// rather than relying on a nil-safe method a future refactor could
// silently stop being.
func persistDBArgs() (persist.Ledger, *persist.DamagedError, error) {
	if engStore == nil {
		return nil, nil, persist.ErrNoStore
	}
	return engStore.PersistLedger()
}

// openFilePersistLedger is SelectLedger's openFile parameter: the
// cross-engagement file fallback, opened the same way egress's own
// file-ledger (egressLedger, egress.go) is — "the local ledger remains
// authoritative for teardown" is the exact reasoning Opts.OpenFile exists
// to serve, and egress.go is where that pattern already lives in this
// codebase.
func openFilePersistLedger() (persist.Ledger, *persist.DamagedError, error) {
	path, err := persist.DefaultFileLedgerPath()
	if err != nil {
		return nil, nil, err
	}
	return persist.OpenFileLedger(path)
}

// ---------------------------------------------------------------------------
// contract 6 — registration.
// ---------------------------------------------------------------------------

// registerPersistExecutors registers meshExecutor under every family key
// persist.Catalogue() names, read from the catalogue rather than a
// hardcoded list of family strings (contract 6): a family the catalogue
// adds later is registered automatically instead of silently staying
// unregistered. Call once, at console start-up, matching persist.Register's
// own doc that the registry is an unsynchronised package-level map meant
// to be written once before anything reads it.
func registerPersistExecutors(mesh meshClient) {
	seen := map[string]bool{}
	for _, t := range persist.Catalogue() {
		if seen[t.Executor] {
			continue
		}
		seen[t.Executor] = true
		persist.Register(t.Executor, newMeshExecutor(mesh, t.Executor))
	}
}
