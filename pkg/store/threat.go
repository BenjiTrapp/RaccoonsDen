//go:build !nosqlite

package store

// Threat profile persistence: modeled adversary personas (threat_actors) and
// the overarching group (threat_group), backing the web-UI Threat Profile
// editor and the Threat Box matrix. All rows live only inside the engagement's
// adiantum-encrypted store.db — portraits included.

// ── Threat actors ────────────────────────────────────────────────────────

// UpsertThreatActor inserts or updates a persona by ID.
func (s *Store) UpsertThreatActor(a ThreatActor) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`
		INSERT INTO threat_actors
			(id, name, alias, age, role, image, motto, details, needs, obstacles,
			 category, capability, intent, sort_order)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name, alias = excluded.alias, age = excluded.age,
			role = excluded.role, image = excluded.image, motto = excluded.motto,
			details = excluded.details, needs = excluded.needs,
			obstacles = excluded.obstacles, category = excluded.category,
			capability = excluded.capability, intent = excluded.intent,
			sort_order = excluded.sort_order`,
		a.ID, a.Name, a.Alias, a.Age, a.Role, a.Image, a.Motto, a.Details,
		a.Needs, a.Obstacles, a.Category, a.Capability, a.Intent, a.SortOrder)
	return err
}

// ThreatActors returns all personas ordered by sort_order then name.
func (s *Store) ThreatActors() ([]ThreatActor, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rows, err := s.db.Query(`
		SELECT id, name, alias, age, role, image, motto, details, needs,
		       obstacles, category, capability, intent, sort_order
		FROM threat_actors
		ORDER BY sort_order ASC, name COLLATE NOCASE ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ThreatActor
	for rows.Next() {
		var a ThreatActor
		if err := rows.Scan(&a.ID, &a.Name, &a.Alias, &a.Age, &a.Role, &a.Image,
			&a.Motto, &a.Details, &a.Needs, &a.Obstacles, &a.Category,
			&a.Capability, &a.Intent, &a.SortOrder); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DeleteThreatActor removes a persona by ID.
func (s *Store) DeleteThreatActor(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`DELETE FROM threat_actors WHERE id = ?`, id)
	return err
}

// ── Threat group (single row) ──────────────────────────────────────────────

// GetThreatGroup returns the engagement's group (zero-value when unset).
func (s *Store) GetThreatGroup() (ThreatGroup, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var g ThreatGroup
	row := s.db.QueryRow(`
		SELECT name, apr, modeled_after, image, overview, notable_ops,
		       aliases, origin, motivation, first_seen, confidence,
		       sectors, regions, tools, cves, ttps, modus, references_
		FROM threat_group WHERE id = 1`)
	if err := row.Scan(&g.Name, &g.APR, &g.ModeledAfter, &g.Image, &g.Overview, &g.NotableOps,
		&g.Aliases, &g.Origin, &g.Motivation, &g.FirstSeen, &g.Confidence,
		&g.Sectors, &g.Regions, &g.Tools, &g.CVEs, &g.TTPs, &g.Modus, &g.References); err != nil {
		// No row yet ⇒ empty group, not an error.
		return ThreatGroup{}, nil
	}
	return g, nil
}

// SetThreatGroup upserts the single group row.
func (s *Store) SetThreatGroup(g ThreatGroup) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`
		INSERT INTO threat_group
			(id, name, apr, modeled_after, image, overview, notable_ops,
			 aliases, origin, motivation, first_seen, confidence,
			 sectors, regions, tools, cves, ttps, modus, references_)
		VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name, apr = excluded.apr,
			modeled_after = excluded.modeled_after, image = excluded.image,
			overview = excluded.overview, notable_ops = excluded.notable_ops,
			aliases = excluded.aliases, origin = excluded.origin,
			motivation = excluded.motivation, first_seen = excluded.first_seen,
			confidence = excluded.confidence, sectors = excluded.sectors,
			regions = excluded.regions, tools = excluded.tools,
			cves = excluded.cves, ttps = excluded.ttps,
			modus = excluded.modus, references_ = excluded.references_`,
		g.Name, g.APR, g.ModeledAfter, g.Image, g.Overview, g.NotableOps,
		g.Aliases, g.Origin, g.Motivation, g.FirstSeen, g.Confidence,
		g.Sectors, g.Regions, g.Tools, g.CVEs, g.TTPs, g.Modus, g.References)
	return err
}
