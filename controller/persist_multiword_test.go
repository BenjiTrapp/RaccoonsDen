package main

// Final review (parked under Ruling R146, unparked) — Finding 1: an
// operator typing `persist install systemd-user --payload=… --description=Backup
// synchronization helper` at the console got `description="Backup"` with
// `synchronization` and `helper` discarded as unused positionals, silently —
// persistInstallCmd ignored `pos[1:]`. Two fixes, both general-shape rather
// than description-specific (any multi-word catalogue param value hits the
// identical bug through the identical code, and reconfigure's `changes`
// share persistCatalogueParams with install's `params`):
//
//  1. persistInstallCmd and persistReconfigureCmd now refuse loudly,
//     naming the dropped words, instead of silently keeping only the
//     first one (persistExtraPositionalsErr, persist_ops.go).
//  2. runPersistMesh (the console dispatch) now decodes the "b64:" value
//     convention runPersistWebOp has decoded since Task 10 — the
//     mechanism the card's pcEncode already relies on was reachable from
//     the web terminal only; an operator (or a script piping commands
//     into this REPL's stdin) typing a flag at the console had no way to
//     carry a value tokenisation would otherwise mangle.
//
// This file's own tests were run against a reverted version of both
// fixes first and confirmed red before the fixes went back in — see the
// fix report.

import (
	"strings"
	"testing"

	"internal/sync-mesh/pkg/persist"
	"internal/sync-mesh/pkg/persistwire"
)

// TestPersistInstallRefusesTrailingPositionalsInsteadOfSilentlyDroppingThem
// is Finding 1's own reproduction: the EXACT unquoted multi-word
// --description the review measured. Before the fix this reached
// persist.Install with description="Backup" and no warning at all — the
// worst outcome available, because the host would then carry that value
// as if the operator had asked for it. The assertions below would NOT
// have caught the original defect if they only checked for a non-empty
// error: they check that the specific dropped words are NAMED, that
// nothing claims success, and — by leaving `mesh` completely unscripted —
// that the refusal fires before any mesh round trip at all (an
// unscripted "persist facts" dispatch would itself produce a DIFFERENT
// error, "reading host facts: …", which is asserted absent).
func TestPersistInstallRefusesTrailingPositionalsInsteadOfSilentlyDroppingThem(t *testing.T) {
	mu.Lock()
	prevPeer := selectedPeer
	selectedPeer = "peer-trailing-pos-install"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); selectedPeer = prevPeer; mu.Unlock() })

	// No scripts registered at all: if the refusal did not fire before
	// dispatch, gatherHostFacts' own "persist facts" call would hit the
	// fakeMesh's "no script for" error instead, and this test's assertions
	// below would catch THAT as a different, wrong failure mode.
	mesh := newFakeMesh()

	out := captureStdout(t, func() {
		runPersistMesh(mesh, []string{
			"install", "systemd-user",
			"--payload=/opt/.rascal",
			"--description=Backup", "synchronization", "helper",
		})
	})

	if strings.Contains(out, "installed") {
		t.Fatalf("install reported success with a silently truncated description:\n%s", out)
	}
	if strings.Contains(out, "reading host facts") {
		t.Fatalf("refusal did not fire before the mesh round trip — gatherHostFacts ran anyway:\n%s", out)
	}
	for _, dropped := range []string{"synchronization", "helper"} {
		if !strings.Contains(out, dropped) {
			t.Errorf("refusal does not name the dropped word %q:\n%s", dropped, out)
		}
	}
	// The operator's actual request ("Backup synchronization helper")
	// must never appear truncated to just its first word anywhere in the
	// refusal text standing in for a value that was actually applied.
	if strings.Contains(out, `description="Backup"`) {
		t.Fatalf("refusal text itself claims a truncated description was set:\n%s", out)
	}
}

// TestPersistReconfigureRefusesTrailingPositionalsInsteadOfSilentlyDroppingThem
// is the symmetric twin in persistReconfigureCmd, which shares
// persistCatalogueParams with persistInstallCmd and is exposed to the
// identical multi-word-value hazard through its own `changes` map.
func TestPersistReconfigureRefusesTrailingPositionalsInsteadOfSilentlyDroppingThem(t *testing.T) {
	mu.Lock()
	prevPeer := selectedPeer
	selectedPeer = "peer-trailing-pos-reconfigure"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); selectedPeer = prevPeer; mu.Unlock() })

	mesh := newFakeMesh()

	out := captureStdout(t, func() {
		runPersistMesh(mesh, []string{
			"reconfigure", "some-entry-id",
			"--payload=/opt/.other",
			"--description=Backup", "synchronization", "helper",
		})
	})

	if strings.Contains(out, "reconfigured") {
		t.Fatalf("reconfigure reported success with a silently truncated description:\n%s", out)
	}
	if strings.Contains(out, "reading host facts") {
		t.Fatalf("refusal did not fire before the mesh round trip — gatherHostFacts ran anyway:\n%s", out)
	}
	for _, dropped := range []string{"synchronization", "helper"} {
		if !strings.Contains(out, dropped) {
			t.Errorf("refusal does not name the dropped word %q:\n%s", dropped, out)
		}
	}
}

// TestRunPersistMeshDecodesB64ValuesLikeTheWebDispatchAlreadyDoes proves
// the second half of Finding 1: the "b64:" convention runPersistWebOp has
// decoded since Task 10 (persist_encode.go) now also reaches
// persistInstallCmd through the console's own dispatch, runPersistMesh —
// not just through the web terminal. The fake mesh is scripted with the
// EXACT "persist apply …" line renderPersistFlags builds from the real,
// decoded multi-word description; if the decode hop were missing, the
// literal "b64:…" text would flow into the description param instead (no
// character in the "b64:" alphabet is refused by KindText, so this would
// NOT be caught by validation — it would silently install the wrong,
// unreadable description), the scripted mesh would receive a DIFFERENT
// command line than the one scripted, and persist.Install would fail
// with the fake mesh's own "no script for" error — which is what this
// test saw before the fix (see the fix report for the red run).
func TestRunPersistMeshDecodesB64ValuesLikeTheWebDispatchAlreadyDoes(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MESH_PSK", "repl-b64-description-psk-0123456789")

	peer := "peer-repl-b64-desc"
	mu.Lock()
	prevPeer := selectedPeer
	selectedPeer = peer
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); selectedPeer = prevPeer; mu.Unlock() })

	setActiveEngagement("eng-repl-b64-desc")
	t.Cleanup(func() { setActiveEngagement("") })

	mesh := newFakeMesh()
	withRegisteredPersistExecutors(t, mesh)
	target := peer + "-host"
	mesh.on(peer, "persist facts", persistwire.EncodeFactsReply("", target, "linux/amd64", ""), nil)

	technique, ok := persist.ByID("systemd-user")
	if !ok {
		t.Fatal("test setup: catalogue has no systemd-user technique")
	}
	payload := "/opt/.rascal"
	name := "repl-b64-svc"
	desc := "Backup synchronization helper, runs hourly."

	key := persistEngagementKey()
	resolved, err := persist.Resolve(technique, map[string]string{
		"payload": payload, "name": name, "description": desc,
	}, key)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resolved.Values["description"] != desc {
		t.Fatalf("test setup: Resolve did not carry the description through unchanged: %q", resolved.Values["description"])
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
	if !strings.Contains(flags, desc) {
		t.Fatalf("test setup: renderPersistFlags's own output does not contain the description — "+
			"the scripted mesh command and the real dispatch would both omit it equally:\n%s", flags)
	}

	art := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/" + name + ".service"}}
	mesh.on(peer, "persist probe-locator "+flags, persistwire.EncodeLocateReply(true, false, "ok"), nil)
	mesh.on(peer, "persist apply "+flags, "applied systemd-unit\n"+persistwire.EncodeArtefactLine(art), nil)
	verifyFlags, err := renderPersistFlags(resolved.ExecutorKey, map[string]string{"artefact": art.Encode()})
	if err != nil {
		t.Fatalf("renderPersistFlags (verify): %v", err)
	}
	mesh.on(peer, "persist verify "+verifyFlags, persistwire.EncodeVerdictReply(persistwire.VerdictPresent), nil)

	out := captureStdout(t, func() {
		runPersistMesh(mesh, []string{
			"install", "systemd-user",
			"--payload=" + payload,
			"--name=" + name,
			"--description=" + persistEncodeFlagValue(desc),
			"--accept-no-callback",
		})
	})
	if !strings.Contains(out, "installed") {
		t.Fatalf("install did not report success — the b64: description did not reach the scripted "+
			"dispatch intact (runPersistMesh did not decode it):\n%s", out)
	}
}
