package main

// Final review (parked under Ruling R146, unparked) — Finding 2: a recent
// fix declared `description` a catalogue Param carrying a Note that states
// a real residual (left blank, every systemd-unit install writes the
// identical fixed sentence — a cross-deployment correlation IOC). That
// Note is rendered on the card (static/graph.gohtml's pcParamRow, under
// every field that carries one) and travels on `persist catalogue --json`
// (persistParamJSON.Note) — but `persist catalogue`'s human listing
// (persistCatalogueHumanListing, persist_json.go) prints only (id,
// evidence tier), and cmdhelp.go's `persist` entry never named
// `description` either. The operator most likely to leave the field
// blank — the one who never opens the card — never saw why that mattered.
//
// The fix: persistWarnUnsetNoteParams (persist_ops.go) warns at the one
// moment the risk is concrete — an install or reconfigure about to leave
// a Note-carrying param at its default because the operator's own input
// for it was empty — rather than dumping every technique's param schema
// into the bulk catalogue listing (which the dispatch explicitly weighed
// and rejected as unreadable). cmdhelp.go's `persist` entry additionally
// now names `description` by its own flag, for an operator who reads
// `persist -h` before typing anything.
//
// These tests were run against a reverted persist_ops.go first and
// confirmed red — see the fix report.

import (
	"strings"
	"testing"

	"internal/sync-mesh/pkg/persist"
	"internal/sync-mesh/pkg/persistwire"
)

// TestPersistInstallWarnsWhenANoteCarryingParamIsLeftUnset drives the
// real production call site (runPersistMesh) with NO --description at
// all, for a technique (systemd-user) whose catalogue Param carries the
// exact OpSec residual I-7 named, and asserts the Note text itself
// reaches the operator before the host is ever touched.
func TestPersistInstallWarnsWhenANoteCarryingParamIsLeftUnset(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MESH_PSK", "note-warn-unset-psk-0123456789")

	peer := "peer-note-warn-unset"
	mu.Lock()
	prevPeer := selectedPeer
	selectedPeer = peer
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); selectedPeer = prevPeer; mu.Unlock() })

	setActiveEngagement("eng-note-warn-unset")
	t.Cleanup(func() { setActiveEngagement("") })

	technique, ok := persist.ByID("systemd-user")
	if !ok {
		t.Fatal("test setup: catalogue has no systemd-user technique")
	}
	var wantNote string
	for _, p := range technique.Params {
		if p.Name == "description" {
			wantNote = p.Note
		}
	}
	if wantNote == "" {
		t.Fatal("test setup: systemd-user's description param carries no Note to warn with")
	}

	mesh := newFakeMesh()
	mesh.on(peer, "persist facts", persistwire.EncodeFactsReply("", peer+"-host", "linux/amd64", ""), nil)

	out := captureStdout(t, func() {
		runPersistMesh(mesh, []string{
			"install", "systemd-user", "--payload=/opt/.rascal", "--accept-no-callback",
		})
	})
	if !strings.Contains(out, wantNote) {
		t.Errorf("install with no --description did not surface the catalogue's own Note to the operator:\n%s\n\nwant it to contain:\n%s", out, wantNote)
	}
	if !strings.Contains(out, "description:") {
		t.Errorf("the warning does not name the param it is about (\"description:\"):\n%s", out)
	}
}

// TestPersistInstallDoesNotWarnWhenTheNoteCarryingParamIsSet is the
// negative proof: an operator who DID supply --description must not be
// told anything about a residual that, for their install, does not
// apply. Without this assertion, a version of the fix that just always
// prints the Note regardless of input would pass the test above too.
func TestPersistInstallDoesNotWarnWhenTheNoteCarryingParamIsSet(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MESH_PSK", "note-warn-set-psk-0123456789")

	peer := "peer-note-warn-set"
	mu.Lock()
	prevPeer := selectedPeer
	selectedPeer = peer
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); selectedPeer = prevPeer; mu.Unlock() })

	setActiveEngagement("eng-note-warn-set")
	t.Cleanup(func() { setActiveEngagement("") })

	mesh := newFakeMesh()
	mesh.on(peer, "persist facts", persistwire.EncodeFactsReply("", peer+"-host", "linux/amd64", ""), nil)

	out := captureStdout(t, func() {
		runPersistMesh(mesh, []string{
			"install", "systemd-user", "--payload=/opt/.rascal",
			"--description=a fresh, plausible sentence for this engagement",
			"--accept-no-callback",
		})
	})
	if strings.Contains(out, "description:") {
		t.Errorf("install with --description explicitly set still printed the unset-param warning:\n%s", out)
	}
}

// TestCmdHelpPersistEntryNamesDescription is Finding 2's other half: an
// operator who reads `persist -h` before typing anything must be able to
// learn --description exists and why it matters, not just discover it by
// reading the catalogue's Go source.
func TestCmdHelpPersistEntryNamesDescription(t *testing.T) {
	entry, ok := cmdHelpRegistry["persist"]
	if !ok {
		t.Fatal("cmdHelpRegistry has no \"persist\" entry")
	}
	var found *helpArg
	for i, a := range entry.optional {
		if strings.HasPrefix(a.name, "--description") {
			found = &entry.optional[i]
		}
	}
	if found == nil {
		t.Fatalf("persist's cmdhelp entry does not document --description at all:\n%+v", entry.optional)
	}
	if !strings.Contains(found.desc, "background helper service") && !strings.Contains(found.desc, "SAME fixed sentence") && !strings.Contains(found.desc, "correlation") {
		t.Errorf("--description's cmdhelp text does not name the actual residual (the fixed-sentence correlation IOC): %q", found.desc)
	}
}

// TestPersistReconfigureWarnsWhenANoteCarryingParamIsLeftUnset is the
// symmetric twin against persistReconfigureCmd, which learns its
// technique only from the existing ledger row's TechniqueID
// (persistEntryTechnique) rather than from the command line directly —
// the one real difference from install's own wiring, and therefore its
// own place the fix could have been applied to the wrong map or skipped
// outright.
func TestPersistReconfigureWarnsWhenANoteCarryingParamIsLeftUnset(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	mu.Lock()
	prevPeer := selectedPeer
	selectedPeer = "peer-reconfigure-note-warn"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); selectedPeer = prevPeer; mu.Unlock() })

	fp := persist.Fingerprint(persist.HostFacts{Hostname: "reconfigure-note-warn-host", BootPlatform: "linux/amd64"})
	ledger, _, err := persist.OpenFileLedger(mustLedgerPath(t))
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	added, err := ledger.Add(persist.Entry{
		Engagement: "eng-reconfigure-note-warn", Fingerprint: fp, Peer: "peer-reconfigure-note-warn",
		TechniqueID: "systemd-user", Family: persist.FamilySystemdUnit,
	})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}

	mesh := newFakeMesh()
	mesh.on("peer-reconfigure-note-warn", "persist facts", persistwire.EncodeFactsReply("", "reconfigure-note-warn-host", "linux/amd64", ""), nil)

	// No --description: the reconfigure itself is expected to go on to
	// fail (this row has no recorded artefacts to reconfigure), but
	// persistWarnUnsetNoteParams runs before that failure, exactly like
	// the audit Log call TestPersistReconfigureAuditEntryCarriesTheEntrysTechniqueMITRE
	// already relies on being recorded regardless of the later outcome.
	out := captureStdout(t, func() {
		runPersistMesh(mesh, []string{"reconfigure", added.ID, "--payload=/opt/.other", "--accept-no-callback"})
	})
	if !strings.Contains(out, "description:") {
		t.Errorf("reconfigure with no --description did not surface the catalogue's own Note to the operator:\n%s", out)
	}
}
