//go:build !nosqlite

package store

// UpsertPeer records or updates a peer. first_seen is preserved on update;
// last_seen and the descriptive fields are refreshed.
func (s *Store) UpsertPeer(p Peer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`
		INSERT INTO peers (peer_id, hostname, os, arch, binary_hash, first_seen, last_seen)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(peer_id) DO UPDATE SET
			hostname    = excluded.hostname,
			os          = excluded.os,
			arch        = excluded.arch,
			binary_hash = excluded.binary_hash,
			last_seen   = excluded.last_seen`,
		p.PeerID, p.Hostname, p.OS, p.Arch, p.BinaryHash, p.FirstSeen, p.LastSeen)
	return err
}

// Peers returns all known peers, most recently seen first.
func (s *Store) Peers() ([]Peer, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rows, err := s.db.Query(`SELECT peer_id, hostname, os, arch, binary_hash, first_seen, last_seen FROM peers ORDER BY last_seen DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Peer
	for rows.Next() {
		var p Peer
		if err := rows.Scan(&p.PeerID, &p.Hostname, &p.OS, &p.Arch, &p.BinaryHash, &p.FirstSeen, &p.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// PeersWithHash returns the peer IDs that received a binary with the given hash
// — answering "welche Peers haben Hash xyz".
func (s *Store) PeersWithHash(hash string) ([]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rows, err := s.db.Query(`SELECT peer_id FROM peers WHERE binary_hash = ?`, hash)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
