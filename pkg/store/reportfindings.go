//go:build !nosqlite

package store

// AddReportFinding inserts a report writeup and returns its new ID.
func (s *Store) AddReportFinding(f ReportFinding) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`
		INSERT INTO report_findings
			(title, category, severity, background, observation, affected,
			 remediation, evidence, peer, status, sort_order, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ','now'))`,
		f.Title, f.Category, nz(f.Severity, "medium"), f.Background, f.Observation,
		f.Affected, f.Remediation, f.Evidence, f.Peer, nz(f.Status, "draft"), f.SortOrder)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateReportFinding overwrites an existing writeup by ID.
func (s *Store) UpdateReportFinding(f ReportFinding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`
		UPDATE report_findings SET
			title = ?, category = ?, severity = ?, background = ?, observation = ?,
			affected = ?, remediation = ?, evidence = ?, peer = ?, status = ?,
			sort_order = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
		WHERE id = ?`,
		f.Title, f.Category, nz(f.Severity, "medium"), f.Background, f.Observation,
		f.Affected, f.Remediation, f.Evidence, f.Peer, nz(f.Status, "draft"),
		f.SortOrder, f.ID)
	return err
}

// DeleteReportFinding removes a writeup by ID.
func (s *Store) DeleteReportFinding(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`DELETE FROM report_findings WHERE id = ?`, id)
	return err
}

// ReportFindings returns all writeups ordered by severity weight then sort_order.
func (s *Store) ReportFindings() ([]ReportFinding, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rows, err := s.db.Query(`
		SELECT id, title, category, severity, background, observation, affected,
		       remediation, evidence, peer, status, sort_order, created_at, updated_at
		FROM report_findings
		ORDER BY
			CASE lower(severity)
				WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
				WHEN 'low' THEN 3 WHEN 'info' THEN 4 ELSE 5 END,
			sort_order ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReportFinding
	for rows.Next() {
		var f ReportFinding
		if err := rows.Scan(&f.ID, &f.Title, &f.Category, &f.Severity, &f.Background,
			&f.Observation, &f.Affected, &f.Remediation, &f.Evidence, &f.Peer,
			&f.Status, &f.SortOrder, &f.CreatedAt, &f.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func nz(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
