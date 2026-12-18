//go:build !nosqlite

// Package store is the controller-side, per-engagement persistence layer.
//
// It replaces five independent on-disk formats (audit JSONL, notebook JSONL,
// bluecheck full-rewrite JSON, an in-memory-only transfer ledger, and the
// transient harvest findings) with a single encrypted SQLite database per
// engagement — queryable, crash-safe (WAL), and encrypted at rest.
//
// The database lives at <engagement>/store.db and is encrypted with an
// adiantum-wrapped VFS keyed from the operator PSK (HKDF label "store/v1").
// The on-disk file has no "SQLite format 3" magic header and no readable
// strings — without the PSK it is an opaque blob. Encryption is pure-Go and
// CGO-free (wazero-hosted SQLite + a Go adiantum cipher), so it survives the
// framework's CGO_ENABLED=0 controller build.
//
// The store is controller-only. The rascal never gets a database — it stays
// ephemeral (in-memory, scrubbed at exit) as architecture principle P4 demands.
package store

import (
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/url"
	"sync"

	_ "github.com/ncruces/go-sqlite3/driver"       // database/sql driver ("sqlite3") — pulls in the embedded WASM build
	_ "github.com/ncruces/go-sqlite3/vfs/adiantum" // registers the "adiantum" encrypting VFS
)

// Store is the single access point to an engagement database. Thread-safe,
// WAL-mode, encrypted. No ORM, no query builder — raw parameterised SQL.
type Store struct {
	db          *sql.DB
	mu          sync.RWMutex
	path        string
	persistFull bool // gate for writing cleartext credential material (see findings.go)
}

// Open opens or creates the engagement database at path. key is the
// HKDF-derived 32-byte store key (keyderiv.Key32(psk, "store/v1")). When key
// is empty the database is opened unencrypted — for tests only; production
// callers always pass a key.
func Open(path string, key []byte) (*Store, error) {
	if len(key) != 0 && len(key) != 32 {
		return nil, fmt.Errorf("store: key must be 32 bytes, got %d", len(key))
	}

	// Build a file: URI. The adiantum VFS is selected with vfs=adiantum and
	// keyed with the hexkey URI parameter (page-level authenticated
	// encryption, including page 1 — no plaintext SQLite header on disk).
	q := url.Values{}
	q.Set("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "foreign_keys(on)")
	if len(key) == 32 {
		q.Set("vfs", "adiantum")
		q.Set("hexkey", hex.EncodeToString(key))
	}
	dsn := "file:" + path + "?" + q.Encode()

	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open: %w", err)
	}
	// A single connection avoids WAL contention on an engagement DB (one
	// operator, low concurrency) and keeps the encryption key on one handle.
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: open (bad key or corrupt db?): %w", err)
	}

	s := &Store{db: db, path: path}
	if err := s.initSchema(); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: schema: %w", err)
	}
	return s, nil
}

// Close flushes the WAL and closes the database. When vacuum is true (used at
// engagement close) it first securely overwrites freed pages and compacts the
// file, eliminating recoverable free-page content.
func (s *Store) Close(vacuum bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil
	}
	if vacuum {
		s.db.Exec("PRAGMA secure_delete = ON")
		s.db.Exec("VACUUM")
	}
	s.db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	err := s.db.Close()
	s.db = nil
	return err
}

// Path is the on-disk location of the database file.
func (s *Store) Path() string { return s.path }
