//go:build !nosqlite

package store

// UpsertCanaryTrip records a burn-tripwire trip, deduped by
// (build_id, reason, token_id, host). A repeat trip bumps the hit counter and
// last_seen rather than inserting a new row, so the same burned build gossiping
// its alarm around the mesh does not spam the store. first_seen is set once.
func (s *Store) UpsertCanaryTrip(r CanaryTripRow) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`
		INSERT INTO canary_trips
			(build_id, source, reason, token_id, host, user, detail, reaction,
			 ts, first_seen, last_seen, count)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
		ON CONFLICT(build_id, reason, token_id, host) DO UPDATE SET
			source    = excluded.source,
			user      = excluded.user,
			detail    = excluded.detail,
			reaction  = excluded.reaction,
			ts        = excluded.ts,
			last_seen = excluded.last_seen,
			count     = canary_trips.count + 1`,
		r.BuildID, r.Source, r.Reason, r.TokenID, r.Host, r.User, r.Detail,
		r.Reaction, r.TS, r.FirstSeen, r.LastSeen)
	return err
}

// CanaryTrips returns all recorded trips, most-recently-seen first.
func (s *Store) CanaryTrips() ([]CanaryTripRow, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rows, err := s.db.Query(`
		SELECT build_id, source, reason, token_id, host, user, detail, reaction,
		       ts, first_seen, last_seen, count
		FROM canary_trips ORDER BY last_seen DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CanaryTripRow
	for rows.Next() {
		var r CanaryTripRow
		if err := rows.Scan(&r.BuildID, &r.Source, &r.Reason, &r.TokenID, &r.Host,
			&r.User, &r.Detail, &r.Reaction, &r.TS, &r.FirstSeen, &r.LastSeen, &r.Count); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
