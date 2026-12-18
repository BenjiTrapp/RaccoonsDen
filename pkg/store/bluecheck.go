//go:build !nosqlite

package store

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// UpsertBlueCheck records or updates a tracked-hash burn state.
func (s *Store) UpsertBlueCheck(r BlueCheckRow) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`
		INSERT OR REPLACE INTO bluecheck
			(hash, label, source, status, malicious, suspicious, present_vt,
			 first_seen, last_checked, alerted, error)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.Hash, r.Label, r.Source, r.Status, r.Malicious, r.Suspicious,
		b2i(r.PresentInVT), r.FirstSeen, r.LastChecked, b2i(r.Alerted), r.Err)
	return err
}

// BlueChecks returns all tracked hashes.
func (s *Store) BlueChecks() ([]BlueCheckRow, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rows, err := s.db.Query(`
		SELECT hash, label, source, status, malicious, suspicious, present_vt,
		       first_seen, last_checked, alerted, error
		FROM bluecheck ORDER BY last_checked DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BlueCheckRow
	for rows.Next() {
		var r BlueCheckRow
		var present, alerted int
		if err := rows.Scan(&r.Hash, &r.Label, &r.Source, &r.Status, &r.Malicious,
			&r.Suspicious, &present, &r.FirstSeen, &r.LastChecked, &alerted, &r.Err); err != nil {
			return nil, err
		}
		r.PresentInVT = present != 0
		r.Alerted = alerted != 0
		out = append(out, r)
	}
	return out, rows.Err()
}
