//go:build !nosqlite

package store

// SetPersistFull toggles whether AddFinding is allowed to write the cleartext
// Value column. It is OFF by default: findings persist with a redacted Preview
// only, matching harvest's redacted-by-default posture. The operator opts in
// explicitly (controller `finding config --full` / API), and even then the
// material lands ONLY inside this adiantum-encrypted DB on the operator host.
//
// This gate is deliberately separate from harvest.Options.Full: a finding may
// arrive carrying full material (because the harvest ran with --full for a
// live decision) yet the operator may still not want it committed to disk.
func (s *Store) SetPersistFull(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.persistFull = on
}

// PersistFull reports the current gate state.
func (s *Store) PersistFull() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.persistFull
}

// AddFinding persists one harvested credential finding. The cleartext Value is
// written ONLY when SetPersistFull(true) has been called; otherwise it is
// dropped and the row keeps just the redacted Preview + metadata. An empty
// Timestamp lets SQLite stamp it.
func (s *Store) AddFinding(f Finding) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	value := f.Value
	if !s.persistFull {
		value = "" // fail-safe: never write cleartext unless explicitly enabled
	}

	if f.Timestamp != "" {
		_, err := s.db.Exec(`
			INSERT INTO findings (ts, peer, collector, type, path, encrypted, preview, detail, value, source)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			f.Timestamp, f.Peer, f.Collector, f.Type, f.Path, b2i(f.Encrypted),
			f.Preview, f.Detail, value, f.Source)
		return err
	}
	_, err := s.db.Exec(`
		INSERT INTO findings (peer, collector, type, path, encrypted, preview, detail, value, source)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		f.Peer, f.Collector, f.Type, f.Path, b2i(f.Encrypted),
		f.Preview, f.Detail, value, f.Source)
	return err
}

// Findings returns credential findings matching the filter, newest first.
func (s *Store) Findings(f FindingFilter) ([]Finding, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	q := `SELECT id, ts, peer, collector, type, path, encrypted, preview, detail, value, source
	      FROM findings WHERE 1=1`
	var args []any
	if f.Collector != "" {
		q += " AND collector = ?"
		args = append(args, f.Collector)
	}
	if f.Peer != "" {
		q += " AND peer = ?"
		args = append(args, f.Peer)
	}
	if f.Type != "" {
		q += " AND type = ?"
		args = append(args, f.Type)
	}
	if f.Text != "" {
		q += " AND (preview LIKE ? OR detail LIKE ?)"
		args = append(args, "%"+f.Text+"%", "%"+f.Text+"%")
	}
	q += " ORDER BY ts DESC, id DESC"
	if f.Limit > 0 {
		q += " LIMIT ?"
		args = append(args, f.Limit)
	}

	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Finding
	for rows.Next() {
		var fi Finding
		var enc int
		if err := rows.Scan(&fi.ID, &fi.Timestamp, &fi.Peer, &fi.Collector, &fi.Type,
			&fi.Path, &enc, &fi.Preview, &fi.Detail, &fi.Value, &fi.Source); err != nil {
			return nil, err
		}
		fi.Encrypted = enc != 0
		out = append(out, fi)
	}
	return out, rows.Err()
}

// CountFindings returns the total number of finding rows.
func (s *Store) CountFindings() (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM findings`).Scan(&n)
	return n, err
}
