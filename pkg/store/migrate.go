//go:build !nosqlite

package store

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// MigrateEngagementDir imports the legacy on-disk artifacts of an engagement
// directory into the store: audit/audit.jsonl, notes/notebook.jsonl, and a
// bluecheck.json state file if present. It is additive and idempotent-ish:
// notes and bluecheck rows key on stable IDs/hashes (INSERT OR REPLACE), while
// audit rows are append-only — re-running duplicates audit entries, so callers
// should migrate once (the controller stamps a meta flag; see MarkMigrated).
//
// Missing files are not errors: a fresh engagement simply has nothing to import.
// Malformed JSONL lines are skipped and counted, never fatal — matching the
// legacy loaders' corrupt-line tolerance.
func (s *Store) MigrateEngagementDir(dir string) (MigrateReport, error) {
	var rep MigrateReport

	// ── audit/audit.jsonl ──
	auditPath := filepath.Join(dir, "audit", "audit.jsonl")
	if n, skipped, ok, err := s.migrateAudit(auditPath); err != nil {
		return rep, err
	} else if ok {
		rep.AuditImported = n
		rep.Skipped += skipped
		rep.Sources = append(rep.Sources, auditPath)
	}

	// ── notes/notebook.jsonl ──
	notePath := filepath.Join(dir, "notes", "notebook.jsonl")
	if n, skipped, ok, err := s.migrateNotes(notePath); err != nil {
		return rep, err
	} else if ok {
		rep.NotesImported = n
		rep.Skipped += skipped
		rep.Sources = append(rep.Sources, notePath)
	}

	// ── bluecheck.json ──
	bcPath := filepath.Join(dir, "bluecheck.json")
	if n, ok, err := s.migrateBlueCheck(bcPath); err != nil {
		return rep, err
	} else if ok {
		rep.BlueCheckImported = n
		rep.Sources = append(rep.Sources, bcPath)
	}

	return rep, nil
}

func (s *Store) migrateAudit(path string) (imported, skipped int, present bool, err error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return 0, 0, false, nil
	}
	if err != nil {
		return 0, 0, false, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024) // notes may inline data; allow big lines
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var raw struct {
			Timestamp  string   `json:"ts"`
			Event      string   `json:"event"`
			Peer       string   `json:"peer"`
			Command    string   `json:"cmd"`
			Detail     string   `json:"detail"`
			Actor      string   `json:"actor"`
			Techniques []string `json:"ttps"`
		}
		if json.Unmarshal(line, &raw) != nil {
			skipped++
			continue
		}
		if err := s.LogEvent(AuditEntry{
			Timestamp: raw.Timestamp, Event: raw.Event, Peer: raw.Peer,
			Actor: raw.Actor, Command: raw.Command, Detail: raw.Detail,
			Techniques: raw.Techniques,
		}); err != nil {
			return imported, skipped, true, err
		}
		imported++
	}
	return imported, skipped, true, sc.Err()
}

func (s *Store) migrateNotes(path string) (imported, skipped int, present bool, err error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return 0, 0, false, nil
	}
	if err != nil {
		return 0, 0, false, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024) // screenshots inline as base64
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var n Note
		if json.Unmarshal(line, &n) != nil {
			skipped++
			continue
		}
		if err := s.AddNote(n); err != nil {
			return imported, skipped, true, err
		}
		imported++
	}
	return imported, skipped, true, sc.Err()
}

func (s *Store) migrateBlueCheck(path string) (imported int, present bool, err error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	var state struct {
		Results map[string]struct {
			Hash        string `json:"hash"`
			Label       string `json:"label"`
			Source      string `json:"source"`
			PresentInVT bool   `json:"present_in_vt"`
			Malicious   int    `json:"malicious"`
			Suspicious  int    `json:"suspicious"`
			FirstSeen   string `json:"first_seen"`
			Status      string `json:"status"`
			Err         string `json:"error"`
			LastChecked string `json:"last_checked"`
			Alerted     bool   `json:"alerted"`
		} `json:"results"`
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return 0, true, fmt.Errorf("bluecheck state parse: %w", err)
	}
	for _, r := range state.Results {
		if err := s.UpsertBlueCheck(BlueCheckRow{
			Hash: r.Hash, Label: r.Label, Source: r.Source, Status: r.Status,
			Malicious: r.Malicious, Suspicious: r.Suspicious, PresentInVT: r.PresentInVT,
			FirstSeen: r.FirstSeen, LastChecked: r.LastChecked, Alerted: r.Alerted, Err: r.Err,
		}); err != nil {
			return imported, true, err
		}
		imported++
	}
	return imported, true, nil
}

// Migrated reports whether MarkMigrated has been called for this store (a meta
// flag), letting the controller migrate exactly once per engagement.
func (s *Store) Migrated() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var v string
	s.db.QueryRow(`SELECT value FROM meta WHERE key = 'migrated'`).Scan(&v)
	return v == "1"
}

// MarkMigrated sets the one-shot migration flag.
func (s *Store) MarkMigrated() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(
		`INSERT INTO meta (key, value) VALUES ('migrated', '1')
		 ON CONFLICT(key) DO UPDATE SET value = '1'`)
	return err
}
