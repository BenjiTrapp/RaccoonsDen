//go:build !nosqlite

package main

import (
	"database/sql"
	"encoding/hex"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/persistwire"
	"internal/sync-mesh/pkg/store"
)

// TestDiscoverPrintsLedgerDamageEvenOnAZeroHitSweep is the Minor finding
// that compounds C1: persistDiscoverCmd computed dbDamage (persistDBArgs)
// but never printed it, so a damaged store-backed ledger with a zero-hit
// sweep used to print ONLY "nothing found at any catalogue-known
// position" — an affirmative clean result with no mention that the
// ledger itself could not be fully trusted. Every other persist verb
// already prints *persist.DamagedError through printPersistDamage
// (Finding 2); discover was the one call site that dropped it.
//
// This plants one UNREADABLE row directly in the engagement store's
// persistence table (a corrupt artefacts descriptor decodePersistRow
// cannot parse — pkg/store/persistence.go), the same shape a hand-edited
// or partially-written row takes, and checks the damage notice appears
// even though the sweep itself finds nothing (both families scripted to
// "no locators found").
func TestDiscoverPrintsLedgerDamageEvenOnAZeroHitSweep(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MESH_PSK", "test-psk-for-discover-damage")

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 7)
	}
	dbPath := filepath.Join(t.TempDir(), "store.db")
	s, err := store.Open(dbPath, key)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { s.Close(false) })

	// A second raw connection to the SAME encrypted file, to insert a row
	// decodePersistRow cannot parse without going through persist ledger's
	// own validation (which would refuse to write anything this broken).
	q := url.Values{}
	q.Set("_pragma", "busy_timeout(5000)")
	q.Set("vfs", "adiantum")
	q.Set("hexkey", hex.EncodeToString(key))
	raw, err := sql.Open("sqlite3", "file:"+dbPath+"?"+q.Encode())
	if err != nil {
		t.Fatalf("sql.Open (raw): %v", err)
	}
	defer raw.Close()
	_, err = raw.Exec(`INSERT INTO persistence
		(id, engagement, fingerprint, peer, target, technique_id, family, params, artefacts, state, installed_at, installed_by, verified_at, removed_at)
		VALUES ('bad-row', 'eng-discover-damage', 'fp-discover-damage', 'peer-discover-damage', 'target-discover-damage',
		        'systemd-user', 'systemd-unit', '', 'not-a-valid-artefact-descriptor', 'installed', 0, '', 0, 0)`)
	if err != nil {
		t.Fatalf("inserting the unreadable row: %v", err)
	}
	raw.Close()

	mu.Lock()
	prevStore := engStore
	prevEng := activeEngagement
	prevPeer := selectedPeer
	engStore = s
	activeEngagement = "eng-discover-damage"
	selectedPeer = "peer-discover-damage"
	mu.Unlock()
	t.Cleanup(func() {
		mu.Lock()
		engStore = prevStore
		activeEngagement = prevEng
		selectedPeer = prevPeer
		mu.Unlock()
	})

	// Confirm the plant actually produced damage before trusting the rest
	// of the test on it — PersistLedger is the exact call persistDBArgs
	// makes.
	_, damage, perr := s.PersistLedger()
	if perr != nil {
		t.Fatalf("PersistLedger: %v", perr)
	}
	if damage == nil || len(damage.Rows) == 0 {
		t.Fatal("test setup: the planted row did not produce ledger damage — nothing for this test to prove")
	}

	mesh := newFakeMesh()
	mesh.on("peer-discover-damage", "persist facts",
		persistwire.EncodeFactsReply("", "discover-damage-host", "linux/amd64", ""), nil)
	mesh.on("peer-discover-damage", `persist scan --exec="systemd-unit"`,
		persistwire.NoLocatorsFoundReply("systemd-unit"), nil)
	mesh.on("peer-discover-damage", `persist scan --exec="shell-profile"`,
		persistwire.NoLocatorsFoundReply("shell-profile"), nil)
	// Discover sweeps every executor key the catalogue names (see
	// TestDiscoverThroughMeshScanSourceClassifiesARealScanReply's own
	// comment on the identical requirement) — all four proxy-library keys
	// need a script too, or the sweep is reported incomplete and this
	// test's own "zero hits" assertion below never gets a clean sweep to
	// check.
	mesh.on("peer-discover-damage", `persist scan --exec="dll-proxy"`, persistwire.NoLocatorsFoundReply("dll-proxy"), nil)
	mesh.on("peer-discover-damage", `persist scan --exec="dll-proxy-slot"`, persistwire.NoLocatorsFoundReply("dll-proxy-slot"), nil)
	mesh.on("peer-discover-damage", `persist scan --exec="dylib-proxy"`, persistwire.NoLocatorsFoundReply("dylib-proxy"), nil)
	mesh.on("peer-discover-damage", `persist scan --exec="dylib-proxy-slot"`, persistwire.NoLocatorsFoundReply("dylib-proxy-slot"), nil)
	mesh.on("peer-discover-damage", `persist scan --exec="vscode-extension"`, persistwire.NoLocatorsFoundReply("vscode-extension"), nil)

	out := captureStdout(t, func() {
		runPersistMesh(mesh, []string{"discover"})
	})
	if !strings.Contains(out, "unreadable") && !strings.Contains(out, "bad-row") {
		t.Errorf("discover on a damaged ledger with a zero-hit sweep did not mention the damage at all:\n%s", out)
	}
	lower := strings.ToLower(out)
	if !strings.Contains(lower, "nothing found at any catalogue-known position") {
		t.Errorf("sweep itself should still report zero hits (both families scripted clean):\n%s", out)
	}
}

// TestAdoptPrintsLedgerDamageOnAnUnmatchedLocatorRefusal is the review
// round's Finding 3: persist.ClaimFound is never reached when the
// operator's locator does not match anything the sweep classified, so
// adopt's own result.Damage print (which every claim that DOES reach
// ClaimFound gets for free) never runs — and the refusal "the sweep
// found nothing" would otherwise read as an affirmative clean result on
// a store the ledger itself could not fully trust. Same plant as the
// discover test above (one row in the engagement store's persistence
// table that decodePersistRow cannot parse), scripted so the sweep
// classifies zero hits at all, which routes through the match-is-nil
// early return rather than ever calling ClaimFound.
func TestAdoptPrintsLedgerDamageOnAnUnmatchedLocatorRefusal(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MESH_PSK", "test-psk-for-adopt-damage")

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 11)
	}
	dbPath := filepath.Join(t.TempDir(), "store.db")
	s, err := store.Open(dbPath, key)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { s.Close(false) })

	q := url.Values{}
	q.Set("_pragma", "busy_timeout(5000)")
	q.Set("vfs", "adiantum")
	q.Set("hexkey", hex.EncodeToString(key))
	raw, err := sql.Open("sqlite3", "file:"+dbPath+"?"+q.Encode())
	if err != nil {
		t.Fatalf("sql.Open (raw): %v", err)
	}
	defer raw.Close()
	_, err = raw.Exec(`INSERT INTO persistence
		(id, engagement, fingerprint, peer, target, technique_id, family, params, artefacts, state, installed_at, installed_by, verified_at, removed_at)
		VALUES ('bad-row-adopt', 'eng-adopt-damage', 'fp-adopt-damage', 'peer-adopt-damage', 'target-adopt-damage',
		        'systemd-user', 'systemd-unit', '', 'not-a-valid-artefact-descriptor', 'installed', 0, '', 0, 0)`)
	if err != nil {
		t.Fatalf("inserting the unreadable row: %v", err)
	}
	raw.Close()

	mu.Lock()
	prevStore := engStore
	prevEng := activeEngagement
	prevPeer := selectedPeer
	engStore = s
	activeEngagement = "eng-adopt-damage"
	selectedPeer = "peer-adopt-damage"
	mu.Unlock()
	t.Cleanup(func() {
		mu.Lock()
		engStore = prevStore
		activeEngagement = prevEng
		selectedPeer = prevPeer
		mu.Unlock()
	})

	_, damage, perr := s.PersistLedger()
	if perr != nil {
		t.Fatalf("PersistLedger: %v", perr)
	}
	if damage == nil || len(damage.Rows) == 0 {
		t.Fatal("test setup: the planted row did not produce ledger damage — nothing for this test to prove")
	}

	const locator = "/etc/systemd/system/not-actually-present.service"
	mesh := newFakeMesh()
	mesh.on("peer-adopt-damage", "persist facts",
		persistwire.EncodeFactsReply("", "adopt-damage-host", "linux/amd64", ""), nil)
	mesh.on("peer-adopt-damage", `persist scan --exec="systemd-unit"`,
		persistwire.NoLocatorsFoundReply("systemd-unit"), nil)
	mesh.on("peer-adopt-damage", `persist scan --exec="shell-profile"`,
		persistwire.NoLocatorsFoundReply("shell-profile"), nil)
	// Same requirement as the sibling discover test above: all four
	// proxy-library executor keys need a script too.
	mesh.on("peer-adopt-damage", `persist scan --exec="dll-proxy"`, persistwire.NoLocatorsFoundReply("dll-proxy"), nil)
	mesh.on("peer-adopt-damage", `persist scan --exec="dll-proxy-slot"`, persistwire.NoLocatorsFoundReply("dll-proxy-slot"), nil)
	mesh.on("peer-adopt-damage", `persist scan --exec="dylib-proxy"`, persistwire.NoLocatorsFoundReply("dylib-proxy"), nil)
	mesh.on("peer-adopt-damage", `persist scan --exec="dylib-proxy-slot"`, persistwire.NoLocatorsFoundReply("dylib-proxy-slot"), nil)
	mesh.on("peer-adopt-damage", `persist scan --exec="vscode-extension"`, persistwire.NoLocatorsFoundReply("vscode-extension"), nil)

	out := captureStdout(t, func() {
		runPersistMesh(mesh, []string{"adopt", locator})
	})
	if !strings.Contains(out, "unreadable") && !strings.Contains(out, "bad-row-adopt") {
		t.Errorf("adopt's unmatched-locator refusal did not mention the ledger damage at all:\n%s", out)
	}
	if !strings.Contains(out, "the sweep found nothing at any catalogue-known position") {
		t.Errorf("adopt should still refuse for lack of a match (zero hits scripted):\n%s", out)
	}
}
