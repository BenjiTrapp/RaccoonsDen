package main

// Ruling R75 / R80 — before runPersistWebOp existed, /api/exec had no case for
// `persist` at all and every `persist …` typed in the web console fell straight
// through to the generic peer dispatch, landing as a raw string on the
// implant's LEGACY one-technique-per-OS install. These tests drive
// runPersistWebOp directly (the function graph.go's /api/exec handler calls),
// the behavioural equivalent of hook_test.go's TestHookIsWiredIntoTheWebAPIDispatch
// but stronger: that test can only grep graph.go's source for the right
// strings, which proves the case exists and names the right function but
// nothing about what that function actually DOES with a peer. Here the real
// function runs against a scripted mesh and a real on-disk ledger, so a
// regression that kept the wiring but broke the peer-resolution logic (R80's
// whole concern) would still be caught.
//
// TestWebAPIDispatchesPersistBeforeTheGenericPeerFallback, at the bottom, is
// the source-grep check for wiring order — kept for the same reason
// localcmd_test.go keeps one for `forward`/`socks`: it is weaker on its own,
// but it is the only way to confirm graph.go's handler calls this function
// at all, and in the right place relative to the fallback it must precede.

import (
	"os"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/persist"
	"internal/sync-mesh/pkg/persistwire"
)

// TestWebOpInstallWritesARealLedgerRowUnlikeTheLegacyPath is the central R75
// regression test: a web-dispatched `persist install` must go through the
// SAME catalogue-driven lifecycle the REPL uses (pkg/persist.Install, a real
// ledger row written to disk) rather than silently landing on the legacy
// implant-side install, which writes no ledger row at all. Proven by actually
// reading the row back out through `persist ledger`, dispatched the same way
// (runPersistWebOp), rather than trusting the "installed" string alone.
func TestWebOpInstallWritesARealLedgerRowUnlikeTheLegacyPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MESH_PSK", "web-op-install-psk-0123456789")

	const peer = "web-peer-install"
	mesh := newFakeMesh()
	withRegisteredPersistExecutors(t, mesh)
	mesh.on(peer, "persist facts", persistwire.EncodeFactsReply("", "web-install-host", "linux/amd64", ""), nil)

	setActiveEngagement("eng-web-install")
	t.Cleanup(func() { setActiveEngagement("") })

	technique, ok := persist.ByID("systemd-user")
	if !ok {
		t.Fatal("test setup: catalogue has no systemd-user technique")
	}
	key := persistEngagementKey()
	target := "web-install-host"
	resolved, err := persist.Resolve(technique, map[string]string{"payload": "/opt/x", "name": "web-op-svc"}, key)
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
	art := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/web-op-svc.service"}}
	mesh.on(peer, "persist probe-locator "+flags, persistwire.EncodeLocateReply(true, false, "ok"), nil)
	mesh.on(peer, "persist apply "+flags, "applied systemd-unit\n"+persistwire.EncodeArtefactLine(art), nil)
	verifyFlags, err := renderPersistFlags(resolved.ExecutorKey, map[string]string{"artefact": art.Encode()})
	if err != nil {
		t.Fatalf("renderPersistFlags (verify): %v", err)
	}
	mesh.on(peer, "persist verify "+verifyFlags, persistwire.EncodeVerdictReply(persistwire.VerdictPresent), nil)

	out, handled, err := runPersistWebOp(mesh, peer, []string{"install", "systemd-user", "--payload=/opt/x", "--name=web-op-svc", "--accept-no-callback"})
	if !handled {
		t.Fatal("runPersistWebOp did not claim `install` — the web console would fall through to the legacy path")
	}
	if err != nil {
		t.Fatalf("runPersistWebOp install: %v", err)
	}
	if !strings.Contains(out, "installed") {
		t.Errorf("install output does not report success:\n%s", out)
	}

	// The proof this is the REAL lifecycle, not the legacy one: read the
	// ledger back through the SAME web entry point and find the row.
	ledgerOut, handled, err := runPersistWebOp(mesh, peer, []string{"ledger"})
	if !handled || err != nil {
		t.Fatalf("runPersistWebOp ledger: handled=%v err=%v", handled, err)
	}
	if !strings.Contains(ledgerOut, "systemd-user") {
		t.Errorf("the ledger does not show the just-installed entry — install did not write a real row:\n%s", ledgerOut)
	}
}

// TestWebOpRefusesPeerRequiringVerbsWithNoWebPeer is Ruling R80's refusal
// half: a web request naming no peer (req.ID == "") must fail honestly for
// every verb that needs one, rather than silently doing nothing or — worse —
// acting on some other host.
func TestWebOpRefusesPeerRequiringVerbsWithNoWebPeer(t *testing.T) {
	mesh := newFakeMesh() // nothing scripted: any dispatch attempt is itself a failure
	for _, verb := range []string{"install", "remove", "reconfigure", "discover"} {
		out, handled, err := runPersistWebOp(mesh, "", []string{verb, "systemd-user"})
		if !handled {
			t.Errorf("persist %s was not claimed by the web dispatch at all", verb)
			continue
		}
		if err == nil {
			t.Errorf("persist %s with no web peer succeeded (output %q); it must refuse", verb, out)
			continue
		}
		if !strings.Contains(err.Error(), "peer") {
			t.Errorf("persist %s refusal does not mention a missing peer: %v", verb, err)
		}
	}
}

// TestWebOpDoesNotConflateWebPeerWithTheREPLsSelectedPeer is R80's own named
// hazard: the REPL's package-level `selectedPeer` (set by `use <peerID>`) and
// the web console's peer (req.ID) are two independent selections. A web
// request with none selected must refuse outright — it must NOT fall back to
// whatever the REPL happens to have selected, which could be a different,
// unrelated host. Proven by setting selectedPeer to a peer with NOTHING
// scripted on the fake mesh, then calling the web op with an EMPTY peer: if
// the bug were present, the call would attempt to dispatch to that REPL peer
// and fail with the fake's own "no script for" error, a different failure
// from the honest "no peer" refusal this test requires.
func TestWebOpDoesNotConflateWebPeerWithTheREPLsSelectedPeer(t *testing.T) {
	mu.Lock()
	prev := selectedPeer
	selectedPeer = "repl-only-peer-unrelated-to-the-web-request"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); selectedPeer = prev; mu.Unlock() })

	mesh := newFakeMesh() // nothing scripted for "repl-only-peer-unrelated-to-the-web-request"
	_, handled, err := runPersistWebOp(mesh, "", []string{"install", "systemd-user", "--payload=/opt/x", "--accept-no-callback"})
	if !handled {
		t.Fatal("persist install was not claimed by the web dispatch at all")
	}
	if err == nil {
		t.Fatal("persist install with no web peer succeeded — it must have dispatched to the REPL's selectedPeer instead of refusing")
	}
	if strings.Contains(err.Error(), "no script for") || strings.Contains(err.Error(), "reading host facts") {
		t.Fatalf("the refusal reached a mesh dispatch at all (%v) — it used the REPL's selectedPeer "+
			"instead of refusing for the web request's own empty peer", err)
	}
	if !strings.Contains(err.Error(), "peer") {
		t.Errorf("refusal does not mention a missing peer: %v", err)
	}
}

// TestWebOpLeavesLegacyVerbsUnhandled is the other half of Ruling R75's own
// scoping decision: probe/status/apply/revert/verify/probe-locator/scan/facts
// are genuine implant-side commands that already work correctly through the
// generic peer dispatch (graph.go:1977) — this function must NOT claim them,
// or the web dispatch would swap their existing timeout/queue-tracking
// behaviour for persist_ops.go's own simpler one, a behaviour change to a
// surface this fix has no reason to touch. An unrecognised subcommand must
// be left alone for the same reason.
func TestWebOpLeavesLegacyVerbsUnhandled(t *testing.T) {
	mesh := newFakeMesh()
	for _, verb := range []string{"probe", "status", "apply", "revert", "verify", "probe-locator", "scan", "facts", "frobnicate"} {
		out, handled, err := runPersistWebOp(mesh, "some-peer", []string{verb})
		if handled {
			t.Errorf("persist %s was claimed by the web dispatch; it must fall through to the generic peer dispatch unchanged", verb)
		}
		if out != "" || err != nil {
			t.Errorf("persist %s (unhandled) returned output=%q err=%v, want both zero so the caller's fallthrough is clean", verb, out, err)
		}
	}
}

// TestWebOpLedgerAndVerifyCallbackNeedNoWebPeer pins Ruling R57's own
// decision, carried onto the web path: `ledger` and `verify-callback` act on
// this console's own record, not a live peer, so an empty web peer must not
// refuse either of them.
func TestWebOpLedgerAndVerifyCallbackNeedNoWebPeer(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	ledger, _, err := persist.OpenFileLedger(mustLedgerPath(t))
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	added, err := ledger.Add(persist.Entry{
		Engagement: "eng-web-ledger", Fingerprint: "fp1:hostname:deadbeef",
		TechniqueID: "systemd-user", Family: persist.FamilySystemdUnit,
	})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	art := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/web-ledger.service"}}
	if err := ledger.Confirm(added.ID, art); err != nil {
		t.Fatalf("Confirm: %v", err)
	}

	mesh := newFakeMesh()
	mesh.onDirect("peerlist", `[]`, nil) // nothing is ever connected, so nothing ever checks in

	out, handled, err := runPersistWebOp(mesh, "", []string{"ledger", "--all"})
	if !handled || err != nil {
		t.Fatalf("persist ledger with no web peer: handled=%v err=%v", handled, err)
	}
	if !strings.Contains(out, added.ID) {
		t.Errorf("persist ledger with no web peer does not show the entry:\n%s", out)
	}

	out, handled, err = runPersistWebOp(mesh, "", []string{"verify-callback", added.ID, "--window=10ms"})
	if !handled {
		t.Fatal("persist verify-callback was not claimed by the web dispatch")
	}
	if err != nil {
		t.Fatalf("persist verify-callback with no web peer: %v", err)
	}
	if !strings.Contains(out, "no callback observed") && !strings.Contains(out, "callback observed") {
		t.Errorf("persist verify-callback with no web peer produced no verdict:\n%s", out)
	}
}

// TestWebOpBareAndHelpPrintUsage matches the REPL's own `persist`/`persist
// help` behaviour: console-side usage, no peer, no mesh round trip.
func TestWebOpBareAndHelpPrintUsage(t *testing.T) {
	mesh := newFakeMesh()
	for _, args := range [][]string{nil, {"help"}} {
		out, handled, err := runPersistWebOp(mesh, "", args)
		if !handled || err != nil {
			t.Fatalf("runPersistWebOp(%v): handled=%v err=%v", args, handled, err)
		}
		if !strings.Contains(out, "install") || !strings.Contains(out, "ledger") {
			t.Errorf("runPersistWebOp(%v) usage does not list the verbs:\n%s", args, out)
		}
	}
}

// TestWebAPIDispatchesPersistBeforeTheGenericPeerFallback is the wiring
// check — hook_test.go's TestHookIsWiredIntoTheWebAPIDispatch's own shape,
// since graph.go's /api/exec handler is an anonymous closure registered
// inline in graphOn() and cannot be called directly in a test without
// standing up the whole mux. Weaker than the behavioural tests above on its
// own (it cannot prove runPersistWebOp's LOGIC is correct, only that it is
// called), but it is the only way to confirm the web handler actually reaches
// this function, and in the right place: strings.Fields(req.Command)[0] ==
// "persist" has to be checked BEFORE the generic peer dispatch
// (`client.Send("send", req.ID, req.Command)`), or it would never run at
// all — and BEFORE the `req.ID == ""` global-command switch, whose own
// default case answers "global command not recognized or peer ID required"
// and returns immediately. That second ordering constraint is not
// theoretical: positioning the persist intercept AFTER that switch (where it
// first landed, alongside notes) passed every behavioural test above — they
// call runPersistWebOp directly and never see graph.go's control flow at all
// — and still broke `persist ledger`/`verify-callback`/bare `persist` with
// no peer tab open, caught only by curling the live demo's /api/exec.
func TestWebAPIDispatchesPersistBeforeTheGenericPeerFallback(t *testing.T) {
	src, err := os.ReadFile("graph.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)

	iPersist := strings.Index(s, `pf[0] == "persist"`)
	if iPersist < 0 {
		t.Fatal("/api/exec has no `persist` intercept — the ⌘ Commands palette advertises it and it would fall through to the legacy implant-side install")
	}
	if !strings.Contains(s, "runPersistWebOp(client, req.ID, pf[1:])") {
		t.Error("/api/exec does not call runPersistWebOp, so the web console cannot drive the catalogue-driven lifecycle")
	}
	iFallback := strings.Index(s, `// Peer commands`)
	if iFallback < 0 {
		t.Fatal("the generic peer-command fallback's own marker comment is gone; this test's premise no longer holds")
	}
	if iPersist > iFallback {
		t.Error("the persist intercept comes AFTER the generic peer dispatch, so it would never run")
	}
	iGlobalNoPeer := strings.Index(s, `// Global commands (no peer needed)`)
	if iGlobalNoPeer < 0 {
		t.Fatal("the `req.ID == \"\"` global-command block's own marker comment is gone; this test's premise no longer holds")
	}
	if iPersist > iGlobalNoPeer {
		t.Error("the persist intercept comes AFTER the `req.ID == \"\"` global-command switch, whose own default " +
			"case answers \"global command not recognized or peer ID required\" and returns first — so " +
			"`persist ledger`/`verify-callback`/bare `persist` with NO peer tab open would never reach it")
	}
	if !strings.Contains(s, "json.NewEncoder(w).Encode(map[string]interface{}{\"output\": webText(out), \"type\": \"text\"})") {
		t.Error("persist's web output does not appear to go through webText anywhere in graph.go")
	}
}
