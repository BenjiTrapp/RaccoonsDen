//go:build !nosqlite

package store

// Pretext workbook persistence: the operator's own social-engineering pretexts
// for this engagement, backing the web-UI Pretext Designer card.
//
// The whole workbook is stored as ONE opaque JSON document — the store never
// parses it, the same treatment attack_flow and recon_graph get, because the
// shape is owned by the designer and a schema duplicated in SQL is a schema that
// drifts. The library the designer adopts FROM is not in here: it is baked into
// pkg/pretext, so only what the operator actually wrote is persisted.
//
// It lives only inside the engagement's adiantum-encrypted store.db. That is not
// ceremony: a finished pretext names a real employee, their manager, their
// extension and a script for deceiving them.

// GetPretextDesigns returns the engagement's pretext workbook. An unset workbook
// yields "" (not an error), so the card can start from an empty list.
func (s *Store) GetPretextDesigns() (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var doc string
	row := s.db.QueryRow(`SELECT doc FROM pretext_designs WHERE id = 1`)
	if err := row.Scan(&doc); err != nil {
		return "", nil // no row yet ⇒ empty workbook, not an error
	}
	return doc, nil
}

// SetPretextDesigns upserts the single pretext-workbook row.
func (s *Store) SetPretextDesigns(doc string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`
		INSERT INTO pretext_designs (id, doc) VALUES (1, ?)
		ON CONFLICT(id) DO UPDATE SET doc = excluded.doc`, doc)
	return err
}
