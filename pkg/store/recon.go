//go:build !nosqlite

package store

// OSINT recon-graph persistence: a single free-form entity/edge graph per
// engagement, backing the web-UI Recon card's Maltego-style canvas (the
// operator-curated record of externally-identified attack surface and OSINT
// targets). The whole graph is stored as one opaque JSON document — the store
// never parses it, mirroring the attack-flow document and how threat
// needs/obstacles/ttps are treated. It lives only inside the engagement's
// adiantum-encrypted store.db, and is NEVER synced over the mesh.

// GetReconGraph returns the engagement's OSINT recon-graph JSON document. An
// unset graph yields "" (not an error) so the UI can start from an empty canvas.
func (s *Store) GetReconGraph() (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var doc string
	row := s.db.QueryRow(`SELECT doc FROM recon_graph WHERE id = 1`)
	if err := row.Scan(&doc); err != nil {
		return "", nil // no row yet ⇒ empty graph, not an error
	}
	return doc, nil
}

// SetReconGraph upserts the single recon-graph document row.
func (s *Store) SetReconGraph(doc string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`
		INSERT INTO recon_graph (id, doc) VALUES (1, ?)
		ON CONFLICT(id) DO UPDATE SET doc = excluded.doc`, doc)
	return err
}
