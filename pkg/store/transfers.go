//go:build !nosqlite

package store

// RecordTransfer records or updates a per-peer file-transfer ledger row. The
// primary key is (peer_id, name); repeat transfers refresh count/bytes/last_at
// while preserving first_at.
func (s *Store) RecordTransfer(t Transfer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`
		INSERT INTO transfers
			(peer_id, name, cache_id, source, size, signed, kind, count, bytes, first_at, last_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(peer_id, name) DO UPDATE SET
			cache_id = excluded.cache_id,
			source   = excluded.source,
			size     = excluded.size,
			signed   = excluded.signed,
			kind     = excluded.kind,
			count    = transfers.count + excluded.count,
			bytes    = transfers.bytes + excluded.bytes,
			last_at  = excluded.last_at`,
		t.Peer, t.Name, t.CacheID, t.Source, t.Size, b2i(t.Signed),
		t.Kind, t.Count, t.Bytes, t.First, t.Last)
	return err
}

// Transfers returns the ledger. If peer is non-empty, only that peer's rows.
func (s *Store) Transfers(peer string) ([]Transfer, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	q := `SELECT peer_id, name, cache_id, source, size, signed, kind, count, bytes, first_at, last_at FROM transfers`
	var args []any
	if peer != "" {
		q += " WHERE peer_id = ?"
		args = append(args, peer)
	}
	q += " ORDER BY last_at DESC"
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Transfer
	for rows.Next() {
		var t Transfer
		var signed int
		if err := rows.Scan(&t.Peer, &t.Name, &t.CacheID, &t.Source, &t.Size,
			&signed, &t.Kind, &t.Count, &t.Bytes, &t.First, &t.Last); err != nil {
			return nil, err
		}
		t.Signed = signed != 0
		out = append(out, t)
	}
	return out, rows.Err()
}
