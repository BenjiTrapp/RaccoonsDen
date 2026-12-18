//go:build !nosqlite

package store

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// testKey is a deterministic 32-byte key for encrypted-store tests.
func testKey() []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i*7 + 1)
	}
	return k
}

// openTemp opens an encrypted store under t.TempDir() (auto-removed →
// leave-no-trace) and registers cleanup.
func openTemp(t *testing.T) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "store.db")
	s, err := Open(path, testKey())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { s.Close(false) })
	return s
}

func TestEncryptionAtRest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	s, err := Open(path, testKey())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := s.SetMeta("name", "acme-corp"); err != nil {
		t.Fatalf("setmeta: %v", err)
	}
	s.Close(false)

	// Same key → data survives.
	s2, err := Open(path, testKey())
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if v, _ := s2.GetMeta("name"); v != "acme-corp" {
		t.Fatalf("round-trip: got %q", v)
	}
	s2.Close(false)

	// On-disk: no SQLite magic, no plaintext.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if bytes.HasPrefix(raw, []byte("SQLite format 3\x00")) {
		t.Fatal("SQLite magic header on disk — not encrypted")
	}
	if bytes.Contains(raw, []byte("acme-corp")) {
		t.Fatal("plaintext leaked on disk")
	}

	// Wrong key → authenticated failure.
	wrong := make([]byte, 32)
	if _, err := Open(path, wrong); err == nil {
		t.Fatal("wrong key opened — not authenticated")
	}
}

func TestAuditRoundTripAndFilter(t *testing.T) {
	s := openTemp(t)
	entries := []AuditEntry{
		{Timestamp: "2026-01-01T00:00:00.000Z", Event: "command", Peer: "p1", Actor: "alice", Command: "whoami", Detail: "ok", Techniques: []string{"T1033"}},
		{Timestamp: "2026-01-02T00:00:00.000Z", Event: "command", Peer: "p2", Actor: "bob", Command: "ls", Detail: "listing"},
		{Timestamp: "2026-01-03T00:00:00.000Z", Event: "connect", Peer: "p1", Actor: "alice"},
	}
	for _, e := range entries {
		if err := s.LogEvent(e); err != nil {
			t.Fatalf("log: %v", err)
		}
	}
	if n, _ := s.CountAudit(); n != 3 {
		t.Fatalf("count: got %d want 3", n)
	}
	// Newest first.
	all, _ := s.QueryAudit(AuditFilter{})
	if len(all) != 3 || all[0].Timestamp != "2026-01-03T00:00:00.000Z" {
		t.Fatalf("order: %+v", all)
	}
	// Filter by peer.
	p1, _ := s.QueryAudit(AuditFilter{Peer: "p1"})
	if len(p1) != 2 {
		t.Fatalf("peer filter: got %d want 2", len(p1))
	}
	// Filter by technique substring.
	tt, _ := s.QueryAudit(AuditFilter{Technique: "T1033"})
	if len(tt) != 1 || len(tt[0].Techniques) != 1 || tt[0].Techniques[0] != "T1033" {
		t.Fatalf("technique filter: %+v", tt)
	}
	// Text filter over cmd/detail.
	txt, _ := s.QueryAudit(AuditFilter{Text: "listing"})
	if len(txt) != 1 || txt[0].Command != "ls" {
		t.Fatalf("text filter: %+v", txt)
	}
}

func TestNotesTagMatch(t *testing.T) {
	s := openTemp(t)
	notes := []Note{
		{ID: "a", Timestamp: "2026-01-01T00:00:00Z", Text: "found creds", Tags: []string{"Finding", "creds"}},
		{ID: "b", Timestamp: "2026-01-02T00:00:00Z", Text: "milestone", Tags: []string{"milestone"}},
		{ID: "c", Timestamp: "2026-01-03T00:00:00Z", Text: "another finding", Tags: []string{"creds", "finding", "web"}},
	}
	for _, n := range notes {
		if err := s.AddNote(n); err != nil {
			t.Fatalf("addnote: %v", err)
		}
	}
	// Tag match is case-insensitive and element-wise (not substring).
	fnd, _ := s.QueryNotes(NoteFilter{Tag: "finding"})
	if len(fnd) != 2 {
		t.Fatalf("tag finding: got %d want 2", len(fnd))
	}
	// A tag that is only a substring of another must NOT match.
	web, _ := s.QueryNotes(NoteFilter{Tag: "web"})
	if len(web) != 1 || web[0].ID != "c" {
		t.Fatalf("tag web: %+v", web)
	}
	// Oldest first (journal order).
	all, _ := s.QueryNotes(NoteFilter{})
	if all[0].ID != "a" {
		t.Fatalf("note order: %+v", all)
	}
	// Edit in place (INSERT OR REPLACE by id).
	s.AddNote(Note{ID: "a", Timestamp: "2026-01-01T00:00:00Z", Text: "edited", Edited: "2026-01-05T00:00:00Z"})
	if all, _ = s.QueryNotes(NoteFilter{}); len(all) != 3 {
		t.Fatalf("replace changed count: %d", len(all))
	}
}

func TestPeersUpsertPreservesFirstSeen(t *testing.T) {
	s := openTemp(t)
	s.UpsertPeer(Peer{PeerID: "p1", Hostname: "h1", BinaryHash: "deadbeef", FirstSeen: "t0", LastSeen: "t0"})
	s.UpsertPeer(Peer{PeerID: "p1", Hostname: "h1-new", BinaryHash: "deadbeef", FirstSeen: "IGNORED", LastSeen: "t1"})
	ps, _ := s.Peers()
	if len(ps) != 1 {
		t.Fatalf("peer count: %d", len(ps))
	}
	if ps[0].FirstSeen != "t0" || ps[0].LastSeen != "t1" || ps[0].Hostname != "h1-new" {
		t.Fatalf("upsert: %+v", ps[0])
	}
	who, _ := s.PeersWithHash("deadbeef")
	if len(who) != 1 || who[0] != "p1" {
		t.Fatalf("peers with hash: %+v", who)
	}
}

func TestFindingsPersistFullGate(t *testing.T) {
	s := openTemp(t)
	f := Finding{Collector: "ssh", Type: "ssh_key", Preview: "AAAA…", Value: "SECRET-PRIVATE-KEY"}

	// Gate OFF (default): Value must be dropped.
	if err := s.AddFinding(f); err != nil {
		t.Fatalf("add: %v", err)
	}
	got, _ := s.Findings(FindingFilter{})
	if len(got) != 1 {
		t.Fatalf("count: %d", len(got))
	}
	if got[0].Value != "" {
		t.Fatalf("cleartext leaked with gate off: %q", got[0].Value)
	}
	if got[0].Preview != "AAAA…" {
		t.Fatalf("preview lost: %q", got[0].Preview)
	}

	// Gate ON: Value persists.
	s.SetPersistFull(true)
	if !s.PersistFull() {
		t.Fatal("PersistFull not reflected")
	}
	s.AddFinding(f)
	got, _ = s.Findings(FindingFilter{Collector: "ssh"})
	var full int
	for _, g := range got {
		if g.Value == "SECRET-PRIVATE-KEY" {
			full++
		}
	}
	if full != 1 {
		t.Fatalf("expected exactly one full-material row, got %d", full)
	}
}

func TestClientsContactsCascade(t *testing.T) {
	s := openTemp(t)
	s.UpsertClient(Client{ID: "c1", Company: "Beta"})
	s.UpsertClient(Client{ID: "c2", Company: "Alpha"})
	s.UpsertContact(Contact{ID: "k1", ClientID: "c1", Name: "Jo"})
	s.UpsertContact(Contact{ID: "k2", ClientID: "c1", Name: "Al"})

	cs, _ := s.Clients()
	if len(cs) != 2 || cs[0].Company != "Alpha" { // alphabetical
		t.Fatalf("clients: %+v", cs)
	}
	ks, _ := s.Contacts("c1")
	if len(ks) != 2 {
		t.Fatalf("contacts: %d", len(ks))
	}
	// Cascade delete.
	if err := s.DeleteClient("c1"); err != nil {
		t.Fatalf("delete client: %v", err)
	}
	if ks, _ = s.Contacts("c1"); len(ks) != 0 {
		t.Fatalf("cascade failed: %d contacts remain", len(ks))
	}
}

func TestReportFindingsSeverityOrder(t *testing.T) {
	s := openTemp(t)
	for _, sev := range []string{"low", "critical", "medium", "info", "high"} {
		if _, err := s.AddReportFinding(ReportFinding{Title: sev + "-f", Severity: sev}); err != nil {
			t.Fatalf("add: %v", err)
		}
	}
	rf, _ := s.ReportFindings()
	want := []string{"critical", "high", "medium", "low", "info"}
	if len(rf) != 5 {
		t.Fatalf("count: %d", len(rf))
	}
	for i, w := range want {
		if rf[i].Severity != w {
			t.Fatalf("order[%d]: got %s want %s", i, rf[i].Severity, w)
		}
	}
}

func TestTransfersAggregate(t *testing.T) {
	s := openTemp(t)
	s.RecordTransfer(Transfer{Peer: "p1", Name: "tool.o", Count: 1, Bytes: 100, First: "t0", Last: "t0"})
	s.RecordTransfer(Transfer{Peer: "p1", Name: "tool.o", Count: 1, Bytes: 100, First: "t0", Last: "t1"})
	ts, _ := s.Transfers("p1")
	if len(ts) != 1 {
		t.Fatalf("count: %d", len(ts))
	}
	if ts[0].Count != 2 || ts[0].Bytes != 200 || ts[0].First != "t0" || ts[0].Last != "t1" {
		t.Fatalf("aggregate: %+v", ts[0])
	}
}
