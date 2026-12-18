//go:build !nosqlite

package store

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// The pretext workbook is opaque to the store — it must round-trip
// byte-for-byte, upsert (single row), and return "" (not an error) before
// anything is written, so the Designer card opens on an empty list rather than
// an error banner.
func TestPretextDesignsRoundTrip(t *testing.T) {
	s := openTemp(t)

	got, err := s.GetPretextDesigns()
	if err != nil {
		t.Fatalf("GetPretextDesigns (empty): %v", err)
	}
	if got != "" {
		t.Fatalf("unset workbook should be empty, got %q", got)
	}

	doc := `{"designs":[{"id":"px-1","name":"IT callback","status":"draft",` +
		`"methods":["phone"],"flow":[{"key":"intro","label":"Introduce","say":"Hi {first_name}","arc":0}],` +
		`"objections":[{"says":"no","counter":"ok","risk":"burns the number"}]}]}`
	if err := s.SetPretextDesigns(doc); err != nil {
		t.Fatalf("SetPretextDesigns: %v", err)
	}
	got, err = s.GetPretextDesigns()
	if err != nil {
		t.Fatalf("GetPretextDesigns: %v", err)
	}
	if got != doc {
		t.Fatalf("round-trip mismatch:\n got %q\nwant %q", got, doc)
	}

	// Upsert replaces the single row rather than inserting a second.
	doc2 := `{"designs":[]}`
	if err := s.SetPretextDesigns(doc2); err != nil {
		t.Fatalf("SetPretextDesigns (update): %v", err)
	}
	got, _ = s.GetPretextDesigns()
	if got != doc2 {
		t.Fatalf("upsert did not replace: got %q want %q", got, doc2)
	}
}

// A pretext script is the one artefact in the store whose whole content is
// personal data about named humans. The encrypted-container guarantee is what
// makes persisting it defensible, so assert it the same way the store's own
// header comment claims it: no SQLite magic, and the script text is not
// recoverable from the raw file.
func TestPretextWorkbookIsNotReadableOnDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	s, err := Open(path, testKey())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	secret := "Hi Marion, it is Dave from IT — extension 4412"
	if err := s.SetPretextDesigns(`{"designs":[{"id":"px-1","flow":[{"say":"` + secret + `"}]}]}`); err != nil {
		t.Fatalf("SetPretextDesigns: %v", err)
	}
	s.Close(false)

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if bytes.Contains(raw, []byte(secret)) {
		t.Error("the pretext script is recoverable in cleartext from store.db — a workbook " +
			"names real employees and a script for deceiving them")
	}
	if bytes.HasPrefix(raw, []byte("SQLite format 3\x00")) {
		t.Error("store.db carries the SQLite magic header, so it is not the encrypted container " +
			"the package documents")
	}
}
