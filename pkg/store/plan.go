//go:build !nosqlite

package store

// ── Engagement plan (key/value) ──────────────────────────────────────────

// SetPlan sets a single engagement_plan key. Known keys are documented in the
// schema (client_id, charge_code, type, location, focus, objectives, targets,
// exclusions, phase, and the per-phase start_/end_ dates).
func (s *Store) SetPlan(key, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(
		`INSERT INTO engagement_plan (key, value) VALUES (?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// GetPlan returns the whole plan as a map. Absent keys are simply missing.
func (s *Store) GetPlan() (map[string]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rows, err := s.db.Query(`SELECT key, value FROM engagement_plan`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

// ── Clients ──────────────────────────────────────────────────────────────

// UpsertClient inserts or updates a client organisation by ID.
func (s *Store) UpsertClient(c Client) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`
		INSERT INTO clients (id, company, address, city, state, zip, phone, website, notes)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			company = excluded.company, address = excluded.address,
			city = excluded.city, state = excluded.state, zip = excluded.zip,
			phone = excluded.phone, website = excluded.website, notes = excluded.notes`,
		c.ID, c.Company, c.Address, c.City, c.State, c.Zip, c.Phone, c.Website, c.Notes)
	return err
}

// Clients returns all clients, alphabetical by company.
func (s *Store) Clients() ([]Client, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rows, err := s.db.Query(`
		SELECT id, company, address, city, state, zip, phone, website, notes
		FROM clients ORDER BY company COLLATE NOCASE ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Client
	for rows.Next() {
		var c Client
		if err := rows.Scan(&c.ID, &c.Company, &c.Address, &c.City, &c.State,
			&c.Zip, &c.Phone, &c.Website, &c.Notes); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// DeleteClient removes a client (cascading to its contacts via FK).
func (s *Store) DeleteClient(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`DELETE FROM clients WHERE id = ?`, id)
	return err
}

// ── Contacts ─────────────────────────────────────────────────────────────

// UpsertContact inserts or updates a client point of contact by ID.
func (s *Store) UpsertContact(c Contact) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	role := c.Role
	if role == "" {
		role = "contact"
	}
	_, err := s.db.Exec(`
		INSERT INTO contacts (id, client_id, name, title, email, phone, role, notes)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			client_id = excluded.client_id, name = excluded.name,
			title = excluded.title, email = excluded.email, phone = excluded.phone,
			role = excluded.role, notes = excluded.notes`,
		c.ID, c.ClientID, c.Name, c.Title, c.Email, c.Phone, role, c.Notes)
	return err
}

// Contacts returns contacts. If clientID is non-empty, only that client's.
func (s *Store) Contacts(clientID string) ([]Contact, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	q := `SELECT id, client_id, name, title, email, phone, role, notes FROM contacts`
	var args []any
	if clientID != "" {
		q += " WHERE client_id = ?"
		args = append(args, clientID)
	}
	q += " ORDER BY name COLLATE NOCASE ASC"
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Contact
	for rows.Next() {
		var c Contact
		if err := rows.Scan(&c.ID, &c.ClientID, &c.Name, &c.Title, &c.Email,
			&c.Phone, &c.Role, &c.Notes); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// DeleteContact removes a single contact.
func (s *Store) DeleteContact(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`DELETE FROM contacts WHERE id = ?`, id)
	return err
}
