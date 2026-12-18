//go:build linux

package main

// Ruling R105's own proof — see .superpowers/sdd/2026-11-04-persistence-card/
// task-5-dispatch.md for the full trace this test exists to reproduce. The
// brief's clause 4 claims a later revert of a claimed slot "deletes rather
// than restores" — that sentence is false of this codebase. What actually
// happens:
//
//   - shellProfileFamily.revert (pkg/command/persist_apply_linux.go) needs
//     TWO things out of Artefact.Previous via decodeShellProfilePrevious:
//     the exact line to strip, and the hash of the file MINUS that line as
//     it stood at install time. Neither is recoverable from a discovery:
//     scanHit carries only {Locator, Marker}, and for this family the
//     locator is the FILE, not the line.
//   - decodeShellProfilePrevious("") fails its three-part shape check
//     BEFORE os.ReadFile and before any write — removeEntry then reports
//     the row STRANDED and leaves the file untouched.
//
// This test takes the EXACT descriptor persist.ClaimFound writes for a
// KindSlot claim — PreviousExisted:true, Previous:"" — pushes it through
// the REAL `persist revert --exec=shell-profile --artefact=<descriptor>`
// verb (pkg/command.PersistCommand.Execute, the same in-process entry
// point persist_live_linux_test.go's localExecutor uses) and asserts (a)
// it refuses and (b) the file on disk is byte-unchanged.
//
// It needs both pkg/command and pkg/persist in one package — the one
// thing controller/ is allowed to do for a _test.go file (see
// TestPersistCommandPackageNotImportedByProductionController,
// persist_live_test.go) — and it needs an actual Linux kernel ($HOME-based
// shell-profile paths, real file semantics), so it is //go:build linux and
// was executed on the lab host (ssh benji@192.168.64.5), cross-compiled
// the way persist_live_linux_test.go's own live arms are
// (scripts/test/live-test-persist-linux.sh): `GOOS=linux GOARCH=arm64
// GOFLAGS=-mod=vendor go test -c -o /tmp/ctltest ./controller/`, scp'd
// over, run there with -test.run scoped to this test's name. Unlike that
// file's RD_LIVE-gated tests, this one needs no systemd, no session bus
// and no special live-host resource beyond $HOME and a writable
// filesystem — any Linux host would do — so it carries no RD_LIVE gate of
// its own (the same reasoning persist_kind_agreement_test.go and
// pkg/command/persist_apply_linux_test.go's own untagged-vs-linux-only
// split already follow).
import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/command"
	"internal/sync-mesh/pkg/persist"
	"internal/sync-mesh/pkg/persistwire"
)

func TestClaimedSlotRevertRefusesAndLeavesTheFileByteUnchanged(t *testing.T) {
	ctx := context.Background()

	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", home, err)
	}
	t.Setenv("HOME", home)

	// A customer's pre-existing .bashrc, with content around where our
	// own line would have gone had this ever actually been installed —
	// discover found this file at a catalogue-known position, but never
	// ran an install against it, so nothing here was ever written by
	// this tool.
	locator := filepath.Join(home, ".bashrc")
	original := []byte("# customer's own bashrc, never touched by this tool\nalias ll='ls -la'\nexport PATH=\"$HOME/bin:$PATH\"\n")
	if err := os.WriteFile(locator, original, 0o644); err != nil {
		t.Fatalf("writing %s: %v", locator, err)
	}

	ledgerPath := filepath.Join(dir, "persistence.json")
	openFile := func() (persist.Ledger, *persist.DamagedError, error) {
		return persist.OpenFileLedger(ledgerPath)
	}

	facts := persist.HostFacts{Hostname: "r105-claim-test-host"}
	found := persist.Found{
		Locator:     locator,
		TechniqueID: "bashrc", // KindSlot in the catalogue (pkg/persist/technique.go)
		Ownership:   persist.OwnOursConfirmed,
		Why:         "test fixture: treated as confirmed so ClaimFound proceeds",
	}

	result, err := persist.ClaimFound(ctx, persist.ClaimOpts{
		Found:      found,
		Engagement: "task5-r105-live",
		Facts:      facts,
		Peer:       "local",
		Target:     "r105-claim-test",
		ClaimedBy:  "task5-live-test",
		DBErr:      persist.ErrNoStore,
		OpenFile:   openFile,
	})
	if err != nil {
		t.Fatalf("ClaimFound: %v (damage=%v)", err, result.Damage)
	}
	if result.Entry.State != persist.StateInstalled {
		t.Fatalf("claimed entry state = %q, want %q", result.Entry.State, persist.StateInstalled)
	}
	wantArts := persistwire.Artefacts{{
		Kind:            persistwire.KindSlot,
		Locator:         locator,
		Previous:        "",
		PreviousExisted: true,
	}}
	if len(result.Entry.Artefacts) != 1 || result.Entry.Artefacts[0] != wantArts[0] {
		t.Fatalf("claimed entry artefacts = %+v, want %+v", result.Entry.Artefacts, wantArts)
	}

	// The claim itself must not have touched the file — ClaimOpts has no
	// executor field to call (TestClaimFoundNeverDispatchesToTheHost,
	// pkg/persist), and this proves that structural fact against the
	// real file too.
	afterClaim, err := os.ReadFile(locator)
	if err != nil {
		t.Fatalf("reading %s after claim: %v", locator, err)
	}
	if !bytes.Equal(original, afterClaim) {
		t.Fatalf("ClaimFound itself touched %s — a claim must dispatch nothing to the host", locator)
	}

	// Now the real revert() verb, driven exactly the way an operator's
	// `persist remove` would dispatch it — PersistCommand.Execute, the
	// exported entry point, never a direct call into the shell-profile
	// family's own internals.
	descriptor := result.Entry.Artefacts.Encode()
	flags, err := renderPersistFlags("shell-profile", map[string]string{"artefact": descriptor})
	if err != nil {
		t.Fatalf("renderPersistFlags: %v", err)
	}
	cmd := command.NewPersistCommand()
	reply, revertErr := cmd.Execute(ctx, "revert "+flags)

	// (a) it refuses.
	if revertErr == nil {
		t.Fatalf("persist revert on a claimed slot's descriptor succeeded (reply=%q) — "+
			"decodeShellProfilePrevious should have rejected the empty Previous before any file was touched", reply)
	}
	// Pinned to the EXACT failure mode the dispatch traces
	// (decodeShellProfilePrevious's three-part shape check), not merely
	// "some refusal happened": a bare err!=nil would also pass if a
	// later, unrelated revert path failed instead (a hash mismatch, a
	// locator check), which would prove nothing about THIS shape
	// specifically.
	const wantSubstring = "previous value is not in the expected shape"
	if !strings.Contains(revertErr.Error(), wantSubstring) {
		t.Fatalf("revert error %q does not name the expected failure (%q) — "+
			"this must fail at decodeShellProfilePrevious's shape check, before any file is opened", revertErr, wantSubstring)
	}
	t.Logf("revert refused, as R105 says it must: %v", revertErr)

	// (b) the file is byte-unchanged — decodeShellProfilePrevious fails
	// on Previous's three-part shape check BEFORE os.ReadFile is ever
	// called, so nothing about the file should differ, not even its
	// bytes being read and rewritten identically.
	afterRevert, err := os.ReadFile(locator)
	if err != nil {
		t.Fatalf("reading %s after the refused revert: %v", locator, err)
	}
	if !bytes.Equal(original, afterRevert) {
		t.Fatalf("%s changed after a revert that was supposed to refuse before touching it:\nbefore:\n%s\nafter:\n%s",
			locator, original, afterRevert)
	}
}
