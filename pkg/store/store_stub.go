//go:build nosqlite

// This is the graceful-degradation build of pkg/store, selected with the
// "nosqlite" build tag. It compiles without the embedded SQLite/WASM engine
// (smaller binary, no wazero) and every operation returns ErrNotAvailable.
// Callers detect that sentinel and fall back to the legacy JSON/JSONL model,
// so the controller keeps working — it just loses the unified encrypted DB.
//
// The shared value types live in types.go (no build tag); only the behaviour
// is stubbed here.
package store

import (
	"fmt"

	"internal/sync-mesh/pkg/persist"
)

// Store is the no-op stand-in. It holds only the path so Path() stays useful.
type Store struct{ path string }

// Open reports that persistence is unavailable in this build. It returns a
// non-nil *Store so callers can still read Path() for messaging, alongside the
// sentinel error.
func Open(path string, key []byte) (*Store, error) {
	return &Store{path: path}, ErrNotAvailable
}

func (s *Store) Close(vacuum bool) error { return nil }
func (s *Store) Path() string            { return s.path }

// ── Peers ──
func (s *Store) UpsertPeer(p Peer) error                     { return ErrNotAvailable }
func (s *Store) Peers() ([]Peer, error)                      { return nil, ErrNotAvailable }
func (s *Store) PeersWithHash(hash string) ([]string, error) { return nil, ErrNotAvailable }

// ── Audit ──
func (s *Store) LogEvent(e AuditEntry) error                    { return ErrNotAvailable }
func (s *Store) QueryAudit(f AuditFilter) ([]AuditEntry, error) { return nil, ErrNotAvailable }
func (s *Store) CountAudit() (int, error)                       { return 0, ErrNotAvailable }

// ── Notes ──
func (s *Store) AddNote(n Note) error                    { return ErrNotAvailable }
func (s *Store) QueryNotes(f NoteFilter) ([]Note, error) { return nil, ErrNotAvailable }

// ── BlueCheck ──
func (s *Store) UpsertBlueCheck(r BlueCheckRow) error { return ErrNotAvailable }
func (s *Store) BlueChecks() ([]BlueCheckRow, error)  { return nil, ErrNotAvailable }

// ── Canary trips ──
func (s *Store) UpsertCanaryTrip(r CanaryTripRow) error { return ErrNotAvailable }
func (s *Store) CanaryTrips() ([]CanaryTripRow, error)  { return nil, ErrNotAvailable }

// ── Transfers ──
func (s *Store) RecordTransfer(t Transfer) error           { return ErrNotAvailable }
func (s *Store) Transfers(peer string) ([]Transfer, error) { return nil, ErrNotAvailable }

// ── Findings ──
func (s *Store) SetPersistFull(on bool)                      {}
func (s *Store) PersistFull() bool                           { return false }
func (s *Store) AddFinding(f Finding) error                  { return ErrNotAvailable }
func (s *Store) Findings(f FindingFilter) ([]Finding, error) { return nil, ErrNotAvailable }
func (s *Store) CountFindings() (int, error)                 { return 0, ErrNotAvailable }

// ── Plan / clients / contacts ──
func (s *Store) SetPlan(key, value string) error             { return ErrNotAvailable }
func (s *Store) GetPlan() (map[string]string, error)         { return nil, ErrNotAvailable }
func (s *Store) UpsertClient(c Client) error                 { return ErrNotAvailable }
func (s *Store) Clients() ([]Client, error)                  { return nil, ErrNotAvailable }
func (s *Store) DeleteClient(id string) error                { return ErrNotAvailable }
func (s *Store) UpsertContact(c Contact) error               { return ErrNotAvailable }
func (s *Store) Contacts(clientID string) ([]Contact, error) { return nil, ErrNotAvailable }
func (s *Store) DeleteContact(id string) error               { return ErrNotAvailable }

// ── Report findings ──
func (s *Store) AddReportFinding(f ReportFinding) (int64, error) { return 0, ErrNotAvailable }
func (s *Store) UpdateReportFinding(f ReportFinding) error       { return ErrNotAvailable }
func (s *Store) DeleteReportFinding(id int64) error              { return ErrNotAvailable }
func (s *Store) ReportFindings() ([]ReportFinding, error)        { return nil, ErrNotAvailable }

// ── Threat profile ──
func (s *Store) UpsertThreatActor(a ThreatActor) error { return ErrNotAvailable }
func (s *Store) ThreatActors() ([]ThreatActor, error)  { return nil, ErrNotAvailable }
func (s *Store) DeleteThreatActor(id string) error     { return ErrNotAvailable }
func (s *Store) GetThreatGroup() (ThreatGroup, error)  { return ThreatGroup{}, ErrNotAvailable }
func (s *Store) SetThreatGroup(g ThreatGroup) error    { return ErrNotAvailable }

// ── Attack flow ──
func (s *Store) GetAttackFlow() (string, error) { return "", ErrNotAvailable }
func (s *Store) SetAttackFlow(doc string) error { return ErrNotAvailable }

// ── OSINT recon graph ──
func (s *Store) GetReconGraph() (string, error) { return "", ErrNotAvailable }
func (s *Store) SetReconGraph(doc string) error { return ErrNotAvailable }

// ── Pretext workbook (Pretext Designer) ──
func (s *Store) GetPretextDesigns() (string, error) { return "", ErrNotAvailable }
func (s *Store) SetPretextDesigns(doc string) error { return ErrNotAvailable }

// ── OSINT API keys (opt-in persisted service credentials) ──
func (s *Store) SetAPIKey(name, value string) error               { return ErrNotAvailable }
func (s *Store) GetAPIKey(name string) (string, error)            { return "", ErrNotAvailable }
func (s *Store) APIKeyMetas(names []string) ([]APIKeyMeta, error) { return nil, ErrNotAvailable }

// ── Meta ──
func (s *Store) SetMeta(key, value string) error    { return ErrNotAvailable }
func (s *Store) GetMeta(key string) (string, error) { return "", ErrNotAvailable }

// ── Report engine (docs/REPORT_ENGINE_BLUEPRINT.md) ──
// A report project lives only inside the encrypted store, so a nosqlite build
// has nowhere to put one. The API surfaces ErrNotAvailable as a 409 with the
// reason, the same way every other store-backed card does.
func (s *Store) ReportProjectGet() (ReportProject, error) {
	return ReportProject{}, ErrNotAvailable
}
func (s *Store) ReportProjectSetBranding(branding string) error { return ErrNotAvailable }
func (s *Store) ReportProjectMarkSynced() error                 { return ErrNotAvailable }
func (s *Store) ReportProjectMarkCompiled(engine string) error  { return ErrNotAvailable }
func (s *Store) ReportProjectDelete() error                     { return ErrNotAvailable }
func (s *Store) ReportFiles() ([]ReportFile, error)             { return nil, ErrNotAvailable }
func (s *Store) ReportFile(path string) (ReportFile, error)     { return ReportFile{}, ErrNotAvailable }
func (s *Store) ReportFileDelete(path string) error             { return ErrNotAvailable }
func (s *Store) ReportAssets() ([]ReportAsset, error)           { return nil, ErrNotAvailable }
func (s *Store) ReportAssetPut(a ReportAsset) error             { return ErrNotAvailable }
func (s *Store) ReportAssetDelete(path string) error            { return ErrNotAvailable }
func (s *Store) ReportAssetsDeleteBySource(source string) error { return ErrNotAvailable }
func (s *Store) ReportBuildPut(b ReportBuild) error             { return ErrNotAvailable }
func (s *Store) ReportBuildGet() (ReportBuild, error)           { return ReportBuild{}, ErrNotAvailable }
func (s *Store) ReportBuildPDF() ([]byte, error)                { return nil, ErrNotAvailable }
func (s *Store) ReportOpsHead(path string) (int64, error)       { return 0, ErrNotAvailable }
func (s *Store) ReportOpsDelete(path string) error              { return ErrNotAvailable }
func (s *Store) ReportOpsCount(path string) (int, error)        { return 0, ErrNotAvailable }
func (s *Store) ReportOpsFloor(path string) (int64, error)      { return 0, ErrNotAvailable }
func (s *Store) ReportOpsCompact(path, site, operator, text string) (int64, error) {
	return 0, ErrNotAvailable
}
func (s *Store) ReportOpsAppend(path, site, operator string, ops []string) (int64, error) {
	return 0, ErrNotAvailable
}
func (s *Store) ReportOpsSince(path string, since int64, limit int) ([]string, int64, error) {
	return nil, 0, ErrNotAvailable
}
func (s *Store) ReportFilePut(path, kind, body, operator string) (int64, error) {
	return 0, ErrNotAvailable
}
func (s *Store) ReportFilesPut(files []ReportFile, operator string) error { return ErrNotAvailable }
func (s *Store) ReportAssetBytes(path string) ([]byte, string, error) {
	return nil, "", ErrNotAvailable
}

// ── Migrate / import ──
func (s *Store) MigrateEngagementDir(dir string) (MigrateReport, error) {
	return MigrateReport{}, ErrNotAvailable
}
func (s *Store) Migrated() bool      { return false }
func (s *Store) MarkMigrated() error { return ErrNotAvailable }
func (s *Store) ImportScan(data []byte, format string) (ImportReport, error) {
	return ImportReport{}, ErrNotAvailable
}

// ── Persistence ledger ──
// A build without SQLite has no store by design, which SelectLedger treats as
// absent, not failed: it falls back to the file ledger without raising an
// alarm, so a nosqlite build still cannot install without a record.
func (s *Store) PersistLedger() (persist.Ledger, *persist.DamagedError, error) {
	return nil, nil, fmt.Errorf("%w: %w", persist.ErrNoStore, ErrNotAvailable)
}
