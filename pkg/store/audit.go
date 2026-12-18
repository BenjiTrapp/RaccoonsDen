//go:build !nosqlite

package store

import "strings"

// LogEvent appends an audit entry. An empty Timestamp lets SQLite stamp it.
func (s *Store) LogEvent(e AuditEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ttps := strings.Join(e.Techniques, ",")
	if e.Timestamp != "" {
		_, err := s.db.Exec(
			`INSERT INTO audit (ts, event, peer, actor, cmd, detail, techniques)
			 VALUES (?, ?, ?, ?, ?, ?, ?)`,
			e.Timestamp, e.Event, e.Peer, e.Actor, e.Command, e.Detail, ttps)
		return err
	}
	_, err := s.db.Exec(
		`INSERT INTO audit (event, peer, actor, cmd, detail, techniques)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		e.Event, e.Peer, e.Actor, e.Command, e.Detail, ttps)
	return err
}

// QueryAudit returns audit entries matching the filter, newest first.
func (s *Store) QueryAudit(f AuditFilter) ([]AuditEntry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	q := `SELECT id, ts, event, peer, actor, cmd, detail, techniques FROM audit WHERE 1=1`
	var args []any
	if f.Event != "" {
		q += " AND event = ?"
		args = append(args, f.Event)
	}
	if f.Peer != "" {
		q += " AND peer = ?"
		args = append(args, f.Peer)
	}
	if f.Actor != "" {
		q += " AND actor = ?"
		args = append(args, f.Actor)
	}
	if f.Technique != "" {
		q += " AND techniques LIKE ?"
		args = append(args, "%"+f.Technique+"%")
	}
	if f.Since != "" {
		q += " AND ts >= ?"
		args = append(args, f.Since)
	}
	if f.Until != "" {
		q += " AND ts <= ?"
		args = append(args, f.Until)
	}
	if f.Text != "" {
		q += " AND (cmd LIKE ? OR detail LIKE ?)"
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

	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var ttps string
		if err := rows.Scan(&e.ID, &e.Timestamp, &e.Event, &e.Peer, &e.Actor, &e.Command, &e.Detail, &ttps); err != nil {
			return nil, err
		}
		if ttps != "" {
			e.Techniques = strings.Split(ttps, ",")
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// CountAudit returns the total number of audit rows.
func (s *Store) CountAudit() (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM audit`).Scan(&n)
	return n, err
}
