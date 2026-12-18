//go:build !nosqlite

package intelfeed

// EnsureDefaults seeds an EMPTY corpus and does nothing otherwise.
//
// The emptiness check is the point: a refresh must never re-add a source the
// operator deleted, or re-enable one they switched off. It reports what it did
// so the caller can say "seeded 13 feeds" instead of leaving the operator to
// guess where the list came from.
func EnsureDefaults(db *DB) (feeds, keywords int, err error) {
	existing, err := db.Feeds()
	if err != nil {
		return 0, 0, err
	}
	kws, err := db.Keywords()
	if err != nil {
		return 0, 0, err
	}
	if len(existing) == 0 {
		for _, f := range DefaultFeeds() {
			if err := db.UpsertFeed(f); err != nil {
				return feeds, keywords, err
			}
			feeds++
		}
	}
	if len(kws) == 0 {
		for _, k := range DefaultKeywords() {
			if err := db.UpsertKeyword(k); err != nil {
				return feeds, keywords, err
			}
			keywords++
		}
	}
	return feeds, keywords, nil
}
