package main

// Task 15 / Ruling R63 — the seven audit call sites in persist_ops.go are
// the only places the persistence catalogue is "in hand" console-side, so
// they are the only place attack.TagPersistInstall can ever actually be
// called from. These tests drive the real production call sites
// (runPersistMesh), the same way persist_repl_test.go does, and read the
// recorded audit.Entry.Techniques back out — proving the wiring is
// exercised, not merely compiled (the precedent this file exists to not
// repeat: Task 14a's payloadCheckForBuild shipped with no production
// caller, and only a subsequent review made wiring it a hard
// requirement).

import (
	"testing"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/persist"
	"internal/sync-mesh/pkg/persistwire"
)

// auditEntryFor returns the newest recorded audit.Entry whose Command field
// is an exact match, or fails the test. Recent(0) is newest-first, so this
// is also safe when a test's own setup causes more than one matching entry
// to exist.
func auditEntryFor(t *testing.T, command string) audit.Entry {
	t.Helper()
	if auditLog == nil {
		t.Fatal("auditLog is nil — the test did not wire one with withAuditFile")
	}
	for _, e := range auditLog.Recent(0) {
		if e.Command == command {
			return e
		}
	}
	t.Fatalf("no audit entry found for command %q", command)
	return audit.Entry{}
}

func eqTechniques(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// TestPersistInstallAuditEntryCarriesCatalogueMITRE: install's audit event
// must be tagged from the resolved technique's Technique.MITRE
// (attack.TagPersistInstall), not from a keyword scan — persistSubs no
// longer exists at all. The Log call happens before dispatch
// (persist_ops.go), so this needs no executor scripted: the entry is
// recorded whether or not the install itself goes on to succeed.
func TestPersistInstallAuditEntryCarriesCatalogueMITRE(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	withAuditFile(t)

	mu.Lock()
	prevPeer := selectedPeer
	selectedPeer = "peer-tag-install"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); selectedPeer = prevPeer; mu.Unlock() })

	mesh := newFakeMesh()
	mesh.on("peer-tag-install", "persist facts", persistwire.EncodeFactsReply("", "tag-install-host", "linux/amd64", ""), nil)

	runPersistMesh(mesh, []string{"install", "systemd-user", "--payload=/opt/.rascal", "--accept-no-callback"})

	e := auditEntryFor(t, "persist install")
	if !eqTechniques(e.Techniques, []string{"T1543.002"}) {
		t.Errorf("persist install audit entry techniques = %v, want [T1543.002]", e.Techniques)
	}
	if e.Detail != "systemd-user" {
		t.Errorf("persist install audit entry detail = %q, want the technique id, no secret", e.Detail)
	}
}

// TestPersistRemoveAuditEntryCarriesTheEntrysTechniqueMITRE: `persist
// remove <id>` only knows the ledger row's id, not its technique — the
// audit entry must still carry the installed entry's own technique MITRE
// ids, resolved via persistEntryMITRE's own ledger peek. The row is marked
// removed before this call, so removeEntry's idempotent early-return means
// no executor needs to be scripted (same setup as
// TestRemoveByIDReportsAlreadyRemovedRatherThanClaimingThisCallDidIt); the
// audit Log call still happens before that early-return path returns.
//
// Ruling R91: persistRemoveCmd now gathers host facts and fingerprints
// them BEFORE the audit Log call, so the fakeMesh needs a "persist facts"
// script this time (every other verb driven through runPersistMesh
// already needs one) — and the row's own Fingerprint must be the fp that
// scripted reply actually produces, not an arbitrary placeholder, or
// Remove refuses with ErrWrongHost before it ever reaches the
// already-removed row it is meant to exercise.
func TestPersistRemoveAuditEntryCarriesTheEntrysTechniqueMITRE(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	withAuditFile(t)

	mu.Lock()
	prevPeer := selectedPeer
	selectedPeer = "peer-tag-remove"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); selectedPeer = prevPeer; mu.Unlock() })

	fp := persist.Fingerprint(persist.HostFacts{Hostname: "tag-remove-host", BootPlatform: "linux/amd64"})
	ledger, _, err := persist.OpenFileLedger(mustLedgerPath(t))
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	added, err := ledger.Add(persist.Entry{
		Engagement: "eng-tag-remove", Fingerprint: fp, Peer: "peer-tag-remove",
		TechniqueID: "systemd-user", Family: persist.FamilySystemdUnit,
	})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	art := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/tag-remove.service"}}
	if err := ledger.Confirm(added.ID, art); err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if err := ledger.MarkRemoved(added.ID); err != nil {
		t.Fatalf("MarkRemoved: %v", err)
	}

	mesh := newFakeMesh()
	mesh.on("peer-tag-remove", "persist facts", persistwire.EncodeFactsReply("", "tag-remove-host", "linux/amd64", ""), nil)
	runPersistMesh(mesh, []string{"remove", added.ID})

	e := auditEntryFor(t, "persist remove")
	if !eqTechniques(e.Techniques, []string{"T1543.002"}) {
		t.Errorf("persist remove audit entry techniques = %v, want [T1543.002]", e.Techniques)
	}
	if e.Detail != added.ID {
		t.Errorf("persist remove audit entry detail = %q, want the entry id %q, no secret", e.Detail, added.ID)
	}
}

// TestPersistRemoveAllAuditEntryCarriesTheUnionOfMatchedEntriesMITRE:
// `remove --all` acts on every row the filter matches, not one — the audit
// event must name the UNION of every matched entry's technique, not just
// the first or none at all. Two entries sharing the same technique must
// still produce one deduplicated id.
func TestPersistRemoveAllAuditEntryCarriesTheUnionOfMatchedEntriesMITRE(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	withAuditFile(t)

	mu.Lock()
	prevPeer := selectedPeer
	selectedPeer = "peer-tag-removeall"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); selectedPeer = prevPeer; mu.Unlock() })

	mu.Lock()
	prevEng := activeEngagement
	activeEngagement = "eng-tag-removeall"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); activeEngagement = prevEng; mu.Unlock() })

	mesh := newFakeMesh()
	mesh.on("peer-tag-removeall", "persist facts", persistwire.EncodeFactsReply("", "tag-removeall-host", "linux/amd64", ""), nil)

	facts := persist.HostFacts{Hostname: "tag-removeall-host", BootPlatform: "linux/amd64"}
	fp := persist.Fingerprint(facts)

	ledger, _, err := persist.OpenFileLedger(mustLedgerPath(t))
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	// Two entries, same technique (systemd-user, T1543.002) — the union
	// must still come back deduplicated to one id.
	for _, locator := range []string{"/etc/systemd/system/tag-removeall-a.service", "/etc/systemd/system/tag-removeall-b.service"} {
		added, err := ledger.Add(persist.Entry{
			Engagement: "eng-tag-removeall", Fingerprint: fp, Peer: "peer-tag-removeall",
			TechniqueID: "systemd-user", Family: persist.FamilySystemdUnit,
		})
		if err != nil {
			t.Fatalf("Add: %v", err)
		}
		art := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: locator}}
		if err := ledger.Confirm(added.ID, art); err != nil {
			t.Fatalf("Confirm: %v", err)
		}
		if err := ledger.MarkRemoved(added.ID); err != nil {
			t.Fatalf("MarkRemoved: %v", err)
		}
	}

	runPersistMesh(mesh, []string{"remove", "--all", "--confirm"})

	e := auditEntryFor(t, "persist remove")
	if !eqTechniques(e.Techniques, []string{"T1543.002"}) {
		t.Errorf("persist remove --all audit entry techniques = %v, want [T1543.002] (deduplicated across both entries)", e.Techniques)
	}
	if e.Detail != "--all --confirm" {
		t.Errorf("persist remove --all audit entry detail = %q, want literal flags, no secret", e.Detail)
	}
}

// TestPersistReconfigureAuditEntryCarriesTheEntrysTechniqueMITRE mirrors
// the remove case: reconfigure only knows the entry id, and the audit
// event must still carry that row's own technique.
//
// Ruling R91: persistReconfigureCmd now gathers host facts and
// fingerprints them BEFORE the audit Log call (the same ordering
// persistRemoveCmd's own sibling test above needed), so the fakeMesh
// needs a "persist facts" script. The row's Fingerprint is the real fp
// that scripted reply produces — not a mismatched placeholder — so the
// call clears the new ErrWrongHost guard and goes on to fail at
// Reconfigure's own no-artefacts guard instead (this fixture only Adds
// the row, never Confirms it with artefacts): the audit Log call now
// precedes that real, further-downstream failure rather than merely
// preceding the cheap wrong-host refusal a mismatched fingerprint would
// have tripped first.
func TestPersistReconfigureAuditEntryCarriesTheEntrysTechniqueMITRE(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	withAuditFile(t)

	mu.Lock()
	prevPeer := selectedPeer
	selectedPeer = "peer-tag-reconfigure"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); selectedPeer = prevPeer; mu.Unlock() })

	fp := persist.Fingerprint(persist.HostFacts{Hostname: "tag-reconfigure-host", BootPlatform: "linux/amd64"})
	ledger, _, err := persist.OpenFileLedger(mustLedgerPath(t))
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	added, err := ledger.Add(persist.Entry{
		Engagement: "eng-tag-reconfigure", Fingerprint: fp, Peer: "peer-tag-reconfigure",
		TechniqueID: "systemd-user", Family: persist.FamilySystemdUnit,
	})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}

	mesh := newFakeMesh()
	// Only "persist facts" is scripted: the audit Log call now happens
	// after gatherHostFacts succeeds but still before persist.Reconfigure
	// itself runs, so this is recorded regardless of how the reconfigure
	// call ends up failing — here, via Reconfigure's own no-artefacts
	// guard ("has no recorded artefacts to reconfigure"), reached because
	// the Fingerprint above now matches what this fact reply produces
	// and so clears the wrong-host guard that ran before it.
	mesh.on("peer-tag-reconfigure", "persist facts", persistwire.EncodeFactsReply("", "tag-reconfigure-host", "linux/amd64", ""), nil)
	runPersistMesh(mesh, []string{"reconfigure", added.ID, "--payload=/opt/.other", "--accept-no-callback"})

	e := auditEntryFor(t, "persist reconfigure")
	if !eqTechniques(e.Techniques, []string{"T1543.002"}) {
		t.Errorf("persist reconfigure audit entry techniques = %v, want [T1543.002]", e.Techniques)
	}
	if e.Detail != added.ID {
		t.Errorf("persist reconfigure audit entry detail = %q, want the entry id %q, no secret", e.Detail, added.ID)
	}
}

// TestPersistDiscoverAuditEntryCarriesTheWholeCatalogueMITRE: discover
// sweeps every catalogue-known position, not one chosen technique — the
// audit event must carry the UNION of every catalogue technique's MITRE
// ids (today: systemd-user/systemd-system → T1543.002, bashrc/zshrc →
// T1546.004, dll-proxy-phantom/dll-proxy-replace → T1574.001,
// dylib-proxy-weak/dylib-proxy-replace → T1574.004, the three
// vscode-extension-* rows → T1176.002), deduplicated, not just the first
// one found.
func TestPersistDiscoverAuditEntryCarriesTheWholeCatalogueMITRE(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	withAuditFile(t)

	mu.Lock()
	prevPeer := selectedPeer
	selectedPeer = "peer-tag-discover"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); selectedPeer = prevPeer; mu.Unlock() })

	mesh := newFakeMesh()
	mesh.on("peer-tag-discover", "persist facts", persistwire.EncodeFactsReply("", "tag-discover-host", "linux/amd64", ""), nil)

	// No MESH_PSK: Discover itself will refuse (no engagement key) — but
	// the audit Log call happens BEFORE persist.Discover is even called,
	// so the entry is still recorded. Set explicitly rather than relying
	// on it being unset in the ambient environment, so this test's
	// premise holds regardless of what the developer running it happens
	// to have exported.
	t.Setenv("MESH_PSK", "")
	runPersistMesh(mesh, []string{"discover"})

	e := auditEntryFor(t, "persist discover")
	want := []string{"T1543.002", "T1546.004", "T1574.001", "T1574.004", "T1176.002"}
	if !eqTechniques(e.Techniques, want) {
		t.Errorf("persist discover audit entry techniques = %v, want %v (the whole catalogue, deduplicated)", e.Techniques, want)
	}
	if e.Detail != "" {
		t.Errorf("persist discover audit entry detail = %q, want empty", e.Detail)
	}
}

// TestPersistVerifyCallbackAuditEntryCarriesTheEntrysTechniqueMITRE:
// verify-callback already reads the ledger row before dispatching (to seed
// meshCheckinSource's baseline peer hint) — the audit event must use that
// same row's TechniqueID, not re-derive anything from the command line.
func TestPersistVerifyCallbackAuditEntryCarriesTheEntrysTechniqueMITRE(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	withAuditFile(t)

	ledger, _, err := persist.OpenFileLedger(mustLedgerPath(t))
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	added, err := ledger.Add(persist.Entry{
		Engagement: "eng-tag-verify", Fingerprint: "fp1:hostname:deadbeef", Peer: "peer-tag-verify",
		TechniqueID: "systemd-user", Family: persist.FamilySystemdUnit,
	})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	art := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/tag-verify.service"}}
	if err := ledger.Confirm(added.ID, art); err != nil {
		t.Fatalf("Confirm: %v", err)
	}

	mesh := newFakeMesh()
	mesh.onDirect("peerlist", `[]`, nil) // nothing ever checks in; keep the window tiny

	runPersistMesh(mesh, []string{"verify-callback", added.ID, "--window=10ms"})

	e := auditEntryFor(t, "persist verify-callback")
	if !eqTechniques(e.Techniques, []string{"T1543.002"}) {
		t.Errorf("persist verify-callback audit entry techniques = %v, want [T1543.002]", e.Techniques)
	}
	if e.Detail != added.ID {
		t.Errorf("persist verify-callback audit entry detail = %q, want the entry id %q, no secret", e.Detail, added.ID)
	}
}

func mustLedgerPath(t *testing.T) string {
	t.Helper()
	path, err := persist.DefaultFileLedgerPath()
	if err != nil {
		t.Fatalf("DefaultFileLedgerPath: %v", err)
	}
	return path
}
