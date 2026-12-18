//go:build !nosqlite

package store

// Opt-in persistence of third-party OSINT service credentials (Shodan / Censys
// / BreachDirectory) so the Recon module has a second key source besides the
// $RD_* environment. The environment ALWAYS takes precedence (this is the
// fallback); the controller resolves that ordering, not the store.
//
// OPSEC: these values are secrets. They live only inside the engagement's
// adiantum-encrypted store.db (encrypted at rest), are NEVER synced over the
// mesh, NEVER put on argv, and NEVER written to the audit log. The store hands
// the cleartext back only to the in-process controller that builds the scan
// options — the HTTP layer exposes solely "set/unset" + a timestamp, never the
// value (see controller/reconapi.go).

import "strings"

// APIKeyMeta is defined in types.go (untagged) so the nosqlite stub can name it.

// SetAPIKey upserts a named credential. An empty value DELETES the row (so the
// UI's "Clear" is just a save with an empty string) — we never keep an empty
// secret around.
func (s *Store) SetAPIKey(name, value string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.TrimSpace(value) == "" {
		_, err := s.db.Exec(`DELETE FROM api_keys WHERE name = ?`, name)
		return err
	}
	_, err := s.db.Exec(`
		INSERT INTO api_keys (name, value, updated_at)
		VALUES (?, ?, datetime('now'))
		ON CONFLICT(name) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		name, value)
	return err
}

// GetAPIKey returns the stored cleartext credential, or "" when unset. This is
// the ONLY path that yields the secret and is used server-side only.
func (s *Store) GetAPIKey(name string) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var v string
	row := s.db.QueryRow(`SELECT value FROM api_keys WHERE name = ?`, strings.TrimSpace(name))
	if err := row.Scan(&v); err != nil {
		return "", nil // no row ⇒ unset, not an error
	}
	return v, nil
}

// APIKeyMetas reports which of the given credential names are set (with the last
// update time) WITHOUT ever returning a value — this is what the UI status uses.
func (s *Store) APIKeyMetas(names []string) ([]APIKeyMeta, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]APIKeyMeta, 0, len(names))
	for _, n := range names {
		var v, upd string
		row := s.db.QueryRow(`SELECT value, COALESCE(updated_at,'') FROM api_keys WHERE name = ?`, n)
		if err := row.Scan(&v, &upd); err != nil {
			out = append(out, APIKeyMeta{Name: n, Set: false})
			continue
		}
		out = append(out, APIKeyMeta{Name: n, Set: strings.TrimSpace(v) != "", UpdatedAt: upd})
	}
	return out, nil
}
