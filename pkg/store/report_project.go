//go:build !nosqlite

package store

// Report-project persistence: the engagement's LaTeX report as rows rather than
// files on disk.
//
// Everything lives inside the engagement's adiantum-encrypted store.db, and
// that is the point rather than an implementation detail. A report is the one
// artifact that deliberately contains the client's name, the unredacted finding
// text and the screenshots — a plaintext working tree beside the database would
// quietly undo the reason the database is encrypted. Files reach a filesystem
// only on an explicit export, which is an operator action with a named
// destination.
//
// Three tables, because they have three different lifetimes:
//
//	report_project  one pinned row: branding + sync/compile bookkeeping
//	report_files    text files; 'authored' is owned by the operator, 'generated'
//	                by Sync, and the distinction is enforced above this layer
//	report_assets   image bytes, tagged with where they came from
//
// This file deliberately holds no LaTeX knowledge. It stores and returns
// strings; pkg/reportdoc owns what they mean.

import (
	"database/sql"
	"encoding/json"
	"fmt"
)

// The value types (ReportProject, ReportFile, ReportAsset) live in types.go so
// the nosqlite build shares them.

// ── project header ──

// ReportProjectGet returns the project header. A missing project yields
// Exists=false and no error, so a caller can offer to create one.
func (s *Store) ReportProjectGet() (ReportProject, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var p ReportProject
	var updated, synced, engine sql.NullString
	row := s.db.QueryRow(`
		SELECT branding, created_at, updated_at, synced_at, engine
		FROM report_project WHERE id = 1`)
	if err := row.Scan(&p.Branding, &p.CreatedAt, &updated, &synced, &engine); err != nil {
		if err == sql.ErrNoRows {
			return ReportProject{}, nil
		}
		return ReportProject{}, err
	}
	p.UpdatedAt, p.SyncedAt, p.Engine = updated.String, synced.String, engine.String
	p.Exists = true
	return p, nil
}

// ReportProjectSetBranding upserts the project row's branding document and
// stamps updated_at. Creating the row here rather than requiring a separate
// "create" step means setting branding on a fresh engagement cannot fail with a
// foreign-key-shaped surprise.
func (s *Store) ReportProjectSetBranding(branding string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`
		INSERT INTO report_project (id, branding, updated_at)
		VALUES (1, ?, strftime('%Y-%m-%dT%H:%M:%fZ','now'))
		ON CONFLICT(id) DO UPDATE SET
			branding = excluded.branding,
			updated_at = excluded.updated_at`, branding)
	return err
}

// ReportProjectMarkSynced stamps synced_at.
func (s *Store) ReportProjectMarkSynced() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`
		UPDATE report_project
		SET synced_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id = 1`)
	return err
}

// ReportProjectMarkCompiled records which engine last produced a PDF.
func (s *Store) ReportProjectMarkCompiled(engine string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`UPDATE report_project SET engine = ? WHERE id = 1`, engine)
	return err
}

// ReportProjectDelete removes the project, its files and its assets. Used by
// "start over", and by a test that must not leak state into the next one.
func (s *Store) ReportProjectDelete() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{
		`DELETE FROM report_files`,
		`DELETE FROM report_assets`,
		`DELETE FROM report_build`,
		`DELETE FROM report_ops`,
		`DELETE FROM report_project`,
	} {
		if _, err := tx.Exec(q); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ── text files ──

// ReportFiles lists every text file, path-sorted. Bodies are included: the
// whole project is a few hundred kilobytes and the editor wants it in one round
// trip, which is also what makes an offline-capable client possible.
func (s *Store) ReportFiles() ([]ReportFile, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rows, err := s.db.Query(`
		SELECT path, kind, body, version, COALESCE(updated_at,''), COALESCE(updated_by,''),
		       COALESCE(tmpl_hash,'')
		FROM report_files ORDER BY path ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReportFile
	for rows.Next() {
		var f ReportFile
		if err := rows.Scan(&f.Path, &f.Kind, &f.Body, &f.Version, &f.UpdatedAt,
			&f.UpdatedBy, &f.TmplHash); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// ReportFile returns one file. A missing path is an error here (unlike the
// project header): the caller asked for a specific file and an empty body would
// be indistinguishable from an empty file.
func (s *Store) ReportFile(path string) (ReportFile, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var f ReportFile
	row := s.db.QueryRow(`
		SELECT path, kind, body, version, COALESCE(updated_at,''), COALESCE(updated_by,''),
		       COALESCE(tmpl_hash,'')
		FROM report_files WHERE path = ?`, path)
	if err := row.Scan(&f.Path, &f.Kind, &f.Body, &f.Version, &f.UpdatedAt,
		&f.UpdatedBy, &f.TmplHash); err != nil {
		if err == sql.ErrNoRows {
			return ReportFile{}, fmt.Errorf("report file %q does not exist", path)
		}
		return ReportFile{}, err
	}
	return f, nil
}

// ReportFilePut upserts a file body, bumping its version and stamping the
// author. Version is monotonic per file and never reset, so an editor can use
// it to detect that it is behind.
func (s *Store) ReportFilePut(path, kind, body, operator string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`
		INSERT INTO report_files (path, kind, body, version, updated_at, updated_by)
		VALUES (?, ?, ?, 1, strftime('%Y-%m-%dT%H:%M:%fZ','now'), ?)
		ON CONFLICT(path) DO UPDATE SET
			kind       = excluded.kind,
			body       = excluded.body,
			version    = report_files.version + 1,
			updated_at = excluded.updated_at,
			updated_by = excluded.updated_by`, path, kind, body, operator)
	if err != nil {
		return 0, err
	}
	var v int64
	if err := s.db.QueryRow(`SELECT version FROM report_files WHERE path = ?`, path).Scan(&v); err != nil {
		return 0, err
	}
	return v, nil
}

// ReportFilesPut writes many files in one transaction. Used by project creation
// and by Sync, where a partial write would leave a project that does not
// compile — an \input pointing at a file the previous step did not get to.
func (s *Store) ReportFilesPut(files []ReportFile, operator string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`
		INSERT INTO report_files
			(path, kind, body, version, updated_at, updated_by, tmpl_hash)
		VALUES (?, ?, ?, 1, strftime('%Y-%m-%dT%H:%M:%fZ','now'), ?, ?)
		ON CONFLICT(path) DO UPDATE SET
			kind       = excluded.kind,
			body       = excluded.body,
			version    = report_files.version + 1,
			updated_at = excluded.updated_at,
			updated_by = excluded.updated_by,
			tmpl_hash  = excluded.tmpl_hash`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, f := range files {
		if _, err := stmt.Exec(f.Path, f.Kind, f.Body, operator, f.TmplHash); err != nil {
			return fmt.Errorf("write %s: %w", f.Path, err)
		}
	}
	return tx.Commit()
}

// ReportFileDelete removes a file.
func (s *Store) ReportFileDelete(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`DELETE FROM report_files WHERE path = ?`, path)
	return err
}

// ── assets ──

// ReportAssets lists assets without their bytes, path-sorted.
func (s *Store) ReportAssets() ([]ReportAsset, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rows, err := s.db.Query(`
		SELECT path, mime, length(bytes), COALESCE(source,''), COALESCE(origin,''),
		       COALESCE(added_at,'')
		FROM report_assets ORDER BY path ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReportAsset
	for rows.Next() {
		var a ReportAsset
		if err := rows.Scan(&a.Path, &a.Mime, &a.Size, &a.Source, &a.Origin, &a.AddedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ReportAssetBytes returns one asset's content and MIME type.
func (s *Store) ReportAssetBytes(path string) ([]byte, string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var b []byte
	var mime string
	row := s.db.QueryRow(`SELECT bytes, mime FROM report_assets WHERE path = ?`, path)
	if err := row.Scan(&b, &mime); err != nil {
		if err == sql.ErrNoRows {
			return nil, "", fmt.Errorf("report asset %q does not exist", path)
		}
		return nil, "", err
	}
	return b, mime, nil
}

// ReportAssetPut upserts an asset.
func (s *Store) ReportAssetPut(a ReportAsset) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`
		INSERT INTO report_assets (path, mime, bytes, source, origin, added_at)
		VALUES (?, ?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ','now'))
		ON CONFLICT(path) DO UPDATE SET
			mime   = excluded.mime,
			bytes  = excluded.bytes,
			source = excluded.source,
			origin = excluded.origin`,
		a.Path, a.Mime, a.Bytes, nz(a.Source, "upload"), a.Origin)
	return err
}

// ReportAssetDelete removes an asset.
func (s *Store) ReportAssetDelete(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`DELETE FROM report_assets WHERE path = ?`, path)
	return err
}

// ReportAssetsDeleteBySource removes every asset a given source produced. Sync
// uses it to retire notepad screenshots whose notes are gone, without touching
// an operator's own uploads.
func (s *Store) ReportAssetsDeleteBySource(source string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`DELETE FROM report_assets WHERE source = ?`, source)
	return err
}

// ── compiled output ──

// ReportBuildPut replaces the stored PDF. One row, because a history of
// previews is not what an operator wants from a report engine: they want the
// current one, and the archive of what was actually delivered lives outside
// the console in whatever the engagement's delivery process is.
func (s *Store) ReportBuildPut(b ReportBuild) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`
		INSERT INTO report_build (id, pdf, engine, engine_ver, pages, log,
		                          source_hash, built_at, built_by)
		VALUES (1, ?, ?, ?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ','now'), ?)
		ON CONFLICT(id) DO UPDATE SET
			pdf         = excluded.pdf,
			engine      = excluded.engine,
			engine_ver  = excluded.engine_ver,
			pages       = excluded.pages,
			log         = excluded.log,
			source_hash = excluded.source_hash,
			built_at    = excluded.built_at,
			built_by    = excluded.built_by`,
		b.PDF, b.Engine, b.EngineVersion, b.Pages, b.Log, b.SourceHash, b.BuiltBy)
	return err
}

// ReportBuildGet returns the build's metadata WITHOUT the PDF bytes, so a
// status poll costs a few hundred bytes rather than the whole document.
func (s *Store) ReportBuildGet() (ReportBuild, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var b ReportBuild
	var ver, logs, hash, at, by sql.NullString
	row := s.db.QueryRow(`
		SELECT engine, engine_ver, pages, log, source_hash, built_at, built_by,
		       length(pdf)
		FROM report_build WHERE id = 1`)
	if err := row.Scan(&b.Engine, &ver, &b.Pages, &logs, &hash, &at, &by, &b.Size); err != nil {
		if err == sql.ErrNoRows {
			return ReportBuild{}, nil
		}
		return ReportBuild{}, err
	}
	b.EngineVersion, b.Log, b.SourceHash = ver.String, logs.String, hash.String
	b.BuiltAt, b.BuiltBy = at.String, by.String
	b.Exists = true
	return b, nil
}

// ReportBuildPDF returns the stored PDF bytes. A missing build is an error
// rather than empty bytes: a caller about to serve a download needs to know
// the difference between "no PDF yet" and "a zero-byte PDF".
func (s *Store) ReportBuildPDF() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var pdf []byte
	row := s.db.QueryRow(`SELECT pdf FROM report_build WHERE id = 1`)
	if err := row.Scan(&pdf); err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("no compiled PDF: run a compile first")
		}
		return nil, err
	}
	return pdf, nil
}

// ── CRDT operation log ──

// ReportOpsAppend records operations for a file and returns the log position of
// the last one.
//
// ONE TRANSACTION for the batch, and the position comes back so a caller can
// tell a client "you are now caught up to N". A partial append would leave a
// client's cursor pointing into a gap, which is worse than a failed append: it
// would look like success and silently skip an operation.
func (s *Store) ReportOpsAppend(path, site, operator string, ops []string) (int64, error) {
	if len(ops) == 0 {
		return s.reportOpsHead(path)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(
		`INSERT INTO report_ops (path, site, op, by) VALUES (?, ?, ?, ?)`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	var last int64
	for _, op := range ops {
		res, err := stmt.Exec(path, site, op, operator)
		if err != nil {
			return 0, err
		}
		if last, err = res.LastInsertId(); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return last, nil
}

// ReportOpsSince returns the operations after the given log position, oldest
// first, with the position of the last one. A cursor of 0 means "everything",
// which is what a client opening a file for the first time asks for.
//
// limit bounds one answer so a file with a long history cannot produce an
// unbounded frame; the caller pages by passing the returned position back.
func (s *Store) ReportOpsSince(path string, since int64, limit int) ([]string, int64, error) {
	if limit <= 0 {
		limit = 5000
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	rows, err := s.db.Query(
		`SELECT seq, op FROM report_ops WHERE path = ? AND seq > ? ORDER BY seq LIMIT ?`,
		path, since, limit)
	if err != nil {
		return nil, since, err
	}
	defer rows.Close()
	var out []string
	head := since
	for rows.Next() {
		var seq int64
		var op string
		if err := rows.Scan(&seq, &op); err != nil {
			return nil, since, err
		}
		out = append(out, op)
		head = seq
	}
	return out, head, rows.Err()
}

// reportOpsHead is the current log position for a file; 0 when it has none.
// Caller holds no lock.
func (s *Store) reportOpsHead(path string) (int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var head sql.NullInt64
	err := s.db.QueryRow(
		`SELECT MAX(seq) FROM report_ops WHERE path = ?`, path).Scan(&head)
	if err != nil {
		return 0, err
	}
	return head.Int64, nil
}

// ReportOpsHead is the current log position for a file.
func (s *Store) ReportOpsHead(path string) (int64, error) { return s.reportOpsHead(path) }

// ReportOpsDelete drops a file's log. Used when a file is deleted and when a
// project is replaced: an orphaned log would be replayed into a document that
// no longer exists.
func (s *Store) ReportOpsDelete(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`DELETE FROM report_ops WHERE path = ?`, path)
	return err
}

// ReportOpsCount is how many operations a file's log holds, for the UI's "this
// session has grown to N operations" — the visible face of the tombstone
// rest-gap.
func (s *Store) ReportOpsCount(path string) (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var n int
	err := s.db.QueryRow(
		`SELECT COUNT(*) FROM report_ops WHERE path = ?`, path).Scan(&n)
	return n, err
}

// ReportOpsFloor is the lowest log position a file still holds, or 0 when its
// log is empty.
//
// IT IS HOW A STALE CURSOR IS DETECTED. After a compaction the old operations
// are gone and the surviving seed carries a HIGHER position than any cursor a
// disconnected client was holding. Such a client must be told to start over
// rather than handed the seed, because merging a full-text insert into a
// replica that already has that text duplicates the whole document. The rule
// lives in one place (reportOpsSince's caller) and reads: a cursor is stale
// when the floor is above it.
func (s *Store) ReportOpsFloor(path string) (int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var floor sql.NullInt64
	err := s.db.QueryRow(
		`SELECT MIN(seq) FROM report_ops WHERE path = ?`, path).Scan(&floor)
	if err != nil {
		return 0, err
	}
	return floor.Int64, nil
}

// ReportOpsCompact replaces a file's whole log with a single insert of text.
//
// WHY THIS IS NOT TOMBSTONE GARBAGE COLLECTION, which is what the blueprint
// listed as the rest-gap. Removing a tombstone from a live CRDT is only safe
// once every replica has seen the deletion — a concurrent insert may still name
// that character as its parent, and dropping it would orphan the insert
// forever. Proving that needs causal stability: a version vector per replica
// and a barrier. That is a real mechanism and it is not this one.
//
// This is the cheaper half of the problem, and it is the half that actually
// hurts: the PERSISTENT growth. A chapter edited over a week accumulates
// thousands of operations whose only purpose was to be replayed by somebody who
// is no longer connected. When nobody is editing a file, its history has no
// reader, and one insert of the current text is an exactly equivalent log —
// equivalent because the text it produces is the text the old log produced.
//
// In-session tombstones still accumulate while editors are connected, and that
// is stated rather than hidden: the editor shows the count.
//
// The whole thing is one transaction. A half-compacted log — old operations
// gone, new seed missing — would be an empty document.
func (s *Store) ReportOpsCompact(path, site, operator, text string) (int64, error) {
	opJSON, err := json.Marshal(map[string]string{
		"t":  "ins",
		"id": site + ":1",
		"ch": text,
	})
	if err != nil {
		return 0, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM report_ops WHERE path = ?`, path); err != nil {
		return 0, err
	}
	if text == "" {
		// An empty file needs no seed at all; the next joiner seeds from the
		// stored body, which is the path loadSession already takes.
		return 0, tx.Commit()
	}
	res, err := tx.Exec(
		`INSERT INTO report_ops (path, site, op, by) VALUES (?, ?, ?, ?)`,
		path, site, string(opJSON), operator)
	if err != nil {
		return 0, err
	}
	head, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	return head, tx.Commit()
}
