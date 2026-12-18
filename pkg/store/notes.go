//go:build !nosqlite

package store

import "strings"

// normTags trims, lowercases, drops empties and de-dups — matching
// engagement.normTags so the two stores stay consistent.
func normTags(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range in {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	return out
}

// AddNote inserts (or replaces, by ID) an operator note. The caller supplies a
// stable ID and timestamp (mirroring engagement.AddNote which stamps them).
func (s *Store) AddNote(n Note) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(
		`INSERT OR REPLACE INTO notes (id, ts, text, tags, screenshot, caption, operator, edited)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		n.ID, n.Timestamp, n.Text, strings.Join(normTags(n.Tags), ","),
		n.Screenshot, n.Caption, n.Operator, n.Edited)
	return err
}

// QueryNotes returns notes matching the filter, oldest first (journal order).
func (s *Store) QueryNotes(f NoteFilter) ([]Note, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	q := `SELECT id, ts, text, tags, screenshot, caption, operator, edited FROM notes WHERE 1=1`
	var args []any
	if f.Tag != "" {
		// tags is a comma-joined list; match the tag as a whole element.
		q += " AND (tags = ? OR tags LIKE ? OR tags LIKE ? OR tags LIKE ?)"
		t := strings.ToLower(strings.TrimSpace(f.Tag))
		args = append(args, t, t+",%", "%,"+t, "%,"+t+",%")
	}
	if f.Text != "" {
		q += " AND text LIKE ?"
		args = append(args, "%"+f.Text+"%")
	}
	if f.Since != "" {
		q += " AND ts >= ?"
		args = append(args, f.Since)
	}
	q += " ORDER BY ts ASC, id ASC"
	if f.Limit > 0 {
		q += " LIMIT ?"
		args = append(args, f.Limit)
	}

	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Note
	for rows.Next() {
		var n Note
		var tags string
		if err := rows.Scan(&n.ID, &n.Timestamp, &n.Text, &tags, &n.Screenshot, &n.Caption, &n.Operator, &n.Edited); err != nil {
			return nil, err
		}
		if tags != "" {
			n.Tags = strings.Split(tags, ",")
		}
		out = append(out, n)
	}
	return out, rows.Err()
}
