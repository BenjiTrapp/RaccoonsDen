//go:build !nosqlite

package store

// Attack-flow persistence: a single free-form node/edge graph per engagement,
// backing the web-UI Attack Flow Designer (the operator-authored version of the
// report's "Attack Flow" appendix figure). The whole graph is stored as one
// opaque JSON document — the store never parses it, mirroring how threat
// needs/obstacles/ttps are treated. It lives only inside the engagement's
// adiantum-encrypted store.db.

// GetAttackFlow returns the engagement's attack-flow JSON document. An unset
// flow yields "" (not an error), so the UI can start from an empty canvas.
func (s *Store) GetAttackFlow() (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var doc string
	row := s.db.QueryRow(`SELECT doc FROM attack_flow WHERE id = 1`)
	if err := row.Scan(&doc); err != nil {
		return "", nil // no row yet ⇒ empty flow, not an error
	}
	return doc, nil
}

// SetAttackFlow upserts the single attack-flow document row.
func (s *Store) SetAttackFlow(doc string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`
		INSERT INTO attack_flow (id, doc) VALUES (1, ?)
		ON CONFLICT(id) DO UPDATE SET doc = excluded.doc`, doc)
	return err
}
