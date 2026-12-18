//go:build !nosqlite

package intelfeed

// The corpus: its OWN encrypted SQLite file, not a table in the engagement store.
//
// WHY ITS OWN FILE. The feed corpus is not engagement-specific — it is a rolling
// archive of public advisories that keeps accumulating across engagements. Three
// consequences made the separation the obvious choice: an engagement database
// would carry tens of thousands of rows that have nothing to do with that
// engagement, every new engagement would start by re-fetching the same feeds, and
// operator findings would sit in the same tables as unverified public text.
//
// WHY IT IS STILL ENCRYPTED. The feed CONTENT is public — but the keyword list is
// not. A watch list is a statement about what the operation cares about: a
// customer name, a product version, an unreleased CVE id. That belongs under the
// same adiantum VFS the engagement store uses, keyed from the PSK with its own
// HKDF label so a leaked intel corpus cannot open an engagement.
//
// SCHEMA NOTES THAT MATTER FOR HONESTY.
//   - items.first_seen is written by US and is the only timestamp this package
//     trusts; items.published is what the feed claimed, kept because an operator
//     wants to see when a source is backdating.
//   - alerts are keyed (item_id, keyword_id) so a re-fetch cannot duplicate one,
//     and acked is the operator's own mark — nothing sets it automatically.
//   - no ON DELETE CASCADE from feeds to items: removing a feed must not erase
//     the history it produced, because the alerts that referenced it are still
//     evidence of what was seen and when.

import (
	"database/sql"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	_ "github.com/ncruces/go-sqlite3/driver"       // "sqlite3" database/sql driver (CGO-free WASM build)
	_ "github.com/ncruces/go-sqlite3/vfs/adiantum" // the encrypting VFS
)

// DB is the intel corpus. Thread-safe, WAL, single connection — one operator.
type DB struct {
	db   *sql.DB
	mu   sync.RWMutex
	path string
}

// Open opens or creates the corpus at path. key is the 32-byte corpus key
// (keyderiv.Key32(psk, "intelfeed/v1")); an empty key opens unencrypted, which
// is for tests only.
func Open(path string, key []byte) (*DB, error) {
	if len(key) != 0 && len(key) != 32 {
		return nil, fmt.Errorf("intelfeed: key must be 32 bytes, got %d", len(key))
	}
	q := url.Values{}
	q.Set("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "foreign_keys(on)")
	if len(key) == 32 {
		q.Set("vfs", "adiantum")
		q.Set("hexkey", hexstr(key))
	}
	sdb, err := sql.Open("sqlite3", "file:"+path+"?"+q.Encode())
	if err != nil {
		return nil, fmt.Errorf("intelfeed: open: %w", err)
	}
	sdb.SetMaxOpenConns(1)
	if err := sdb.Ping(); err != nil {
		sdb.Close()
		return nil, fmt.Errorf("intelfeed: open (bad key or corrupt corpus?): %w", err)
	}
	d := &DB{db: sdb, path: path}
	if err := d.initSchema(); err != nil {
		sdb.Close()
		return nil, fmt.Errorf("intelfeed: schema: %w", err)
	}
	return d, nil
}

func hexstr(b []byte) string {
	const hexd = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[i*2], out[i*2+1] = hexd[c>>4], hexd[c&0x0f]
	}
	return string(out)
}

func (d *DB) Close() error { return d.db.Close() }
func (d *DB) Path() string { return d.path }

const schema = `
CREATE TABLE IF NOT EXISTS feeds (
  id            TEXT PRIMARY KEY,
  name          TEXT NOT NULL,
  url           TEXT NOT NULL UNIQUE,
  kind          TEXT NOT NULL DEFAULT 'auto',
  category      TEXT NOT NULL DEFAULT '',
  enabled       INTEGER NOT NULL DEFAULT 1,
  etag          TEXT NOT NULL DEFAULT '',
  last_modified TEXT NOT NULL DEFAULT '',
  last_fetch    INTEGER NOT NULL DEFAULT 0,
  last_status   TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS items (
  id         TEXT PRIMARY KEY,
  feed_id    TEXT NOT NULL,
  title      TEXT NOT NULL,
  link       TEXT NOT NULL DEFAULT '',
  summary    TEXT NOT NULL DEFAULT '',
  author     TEXT NOT NULL DEFAULT '',
  published  INTEGER NOT NULL DEFAULT 0,
  first_seen INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS items_feed    ON items(feed_id, first_seen DESC);
CREATE INDEX IF NOT EXISTS items_seen    ON items(first_seen DESC);

CREATE TABLE IF NOT EXISTS keywords (
  id         TEXT PRIMARY KEY,
  term       TEXT NOT NULL UNIQUE,
  crit       TEXT NOT NULL DEFAULT 'medium',
  is_regex   INTEGER NOT NULL DEFAULT 0,
  whole_word INTEGER NOT NULL DEFAULT 1,
  enabled    INTEGER NOT NULL DEFAULT 1,
  note       TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS alerts (
  id         TEXT PRIMARY KEY,
  item_id    TEXT NOT NULL,
  keyword_id TEXT NOT NULL,
  term       TEXT NOT NULL,
  crit       TEXT NOT NULL,
  where_     TEXT NOT NULL DEFAULT '',
  snippet    TEXT NOT NULL DEFAULT '',
  created    INTEGER NOT NULL,
  acked      INTEGER NOT NULL DEFAULT 0,
  UNIQUE(item_id, keyword_id)
);
CREATE INDEX IF NOT EXISTS alerts_open ON alerts(acked, created DESC);
`

func (d *DB) initSchema() error {
	_, err := d.db.Exec(schema)
	return err
}

// ── feeds ──────────────────────────────────────────────────────────────────

// UpsertFeed inserts or updates a feed by URL (the natural key — the same source
// added twice under two names is one source).
func (d *DB) UpsertFeed(f Feed) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if strings.TrimSpace(f.URL) == "" || strings.TrimSpace(f.Name) == "" {
		return fmt.Errorf("intelfeed: a feed needs a name and a url")
	}
	if f.ID == "" {
		f.ID = ItemID("feed", f.URL, f.Name)
	}
	if f.Kind == "" {
		f.Kind = KindAuto
	}
	_, err := d.db.Exec(`
		INSERT INTO feeds (id, name, url, kind, category, enabled, etag, last_modified, last_fetch, last_status)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(url) DO UPDATE SET
			name=excluded.name, kind=excluded.kind, category=excluded.category,
			enabled=excluded.enabled`,
		f.ID, f.Name, f.URL, string(f.Kind), f.Category, boolInt(f.Enabled),
		f.ETag, f.LastModified, unix(f.LastFetch), f.LastStatus)
	return err
}

// SaveFetchState records the validators and status of a fetch. Kept separate
// from UpsertFeed so a refresh cannot accidentally overwrite the operator's
// name/category edits with stale values.
func (d *DB) SaveFetchState(f Feed) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.db.Exec(`
		UPDATE feeds SET etag=?, last_modified=?, last_fetch=?, last_status=?, kind=?
		WHERE id=?`,
		f.ETag, f.LastModified, unix(f.LastFetch), f.LastStatus, string(f.Kind), f.ID)
	return err
}

func (d *DB) SetFeedEnabled(id string, on bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.db.Exec(`UPDATE feeds SET enabled=? WHERE id=?`, boolInt(on), id)
	return err
}

// DeleteFeed removes the source. Its items and alerts are LEFT IN PLACE: they
// are a record of what was seen, and deleting a feed is not a statement that the
// history was wrong.
func (d *DB) DeleteFeed(id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.db.Exec(`DELETE FROM feeds WHERE id=?`, id)
	return err
}

func (d *DB) Feeds() ([]Feed, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	rows, err := d.db.Query(`
		SELECT f.id, f.name, f.url, f.kind, f.category, f.enabled, f.etag, f.last_modified,
		       f.last_fetch, f.last_status,
		       (SELECT COUNT(*) FROM items i WHERE i.feed_id = f.id)
		FROM feeds f ORDER BY f.category, f.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Feed
	for rows.Next() {
		var f Feed
		var kind string
		var enabled, lastFetch int64
		if err := rows.Scan(&f.ID, &f.Name, &f.URL, &kind, &f.Category, &enabled,
			&f.ETag, &f.LastModified, &lastFetch, &f.LastStatus, &f.ItemCount); err != nil {
			return nil, err
		}
		f.Kind = Kind(kind)
		f.Enabled = enabled != 0
		f.LastFetch = fromUnix(lastFetch)
		out = append(out, f)
	}
	return out, rows.Err()
}

// ── items ──────────────────────────────────────────────────────────────────

// PutItems stores items and returns only the ones that were NEW, which is what
// matching should run over: re-matching the whole corpus on every refresh would
// re-raise every alert an operator already acknowledged.
func (d *DB) PutItems(items []Item, now time.Time) ([]Item, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	tx, err := d.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	st, err := tx.Prepare(`
		INSERT INTO items (id, feed_id, title, link, summary, author, published, first_seen)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO NOTHING`)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	var fresh []Item
	for _, it := range items {
		if strings.TrimSpace(it.Title) == "" {
			continue
		}
		it.FirstSeen = now.UTC()
		r, err := st.Exec(it.ID, it.FeedID, it.Title, it.Link, it.Summary, it.Author,
			unix(it.Published), unix(it.FirstSeen))
		if err != nil {
			return nil, err
		}
		if n, _ := r.RowsAffected(); n > 0 {
			fresh = append(fresh, it)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return fresh, nil
}

// Items returns the newest items, optionally restricted to one feed.
func (d *DB) Items(feedID string, limit int) ([]Item, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT id, feed_id, title, link, summary, author, published, first_seen FROM items`
	args := []any{}
	if feedID != "" {
		q += ` WHERE feed_id = ?`
		args = append(args, feedID)
	}
	q += ` ORDER BY first_seen DESC, published DESC LIMIT ?`
	args = append(args, limit)
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Item
	for rows.Next() {
		var it Item
		var pub, seen int64
		if err := rows.Scan(&it.ID, &it.FeedID, &it.Title, &it.Link, &it.Summary,
			&it.Author, &pub, &seen); err != nil {
			return nil, err
		}
		it.Published, it.FirstSeen = fromUnix(pub), fromUnix(seen)
		out = append(out, it)
	}
	return out, rows.Err()
}

// ── keywords ───────────────────────────────────────────────────────────────

func (d *DB) UpsertKeyword(k Keyword) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if strings.TrimSpace(k.Term) == "" {
		return fmt.Errorf("intelfeed: a keyword needs a term")
	}
	if !k.Crit.Valid() {
		k.Crit = CritMedium
	}
	if k.ID == "" {
		k.ID = ItemID("kw", "", strings.ToLower(k.Term))
	}
	// A bad pattern is refused at write time. A watch list with an uncompilable
	// regex in it is a watch list that silently stops covering that term.
	if k.Regex {
		if err := (&Keyword{Term: k.Term, Regex: true}).compile(); err != nil {
			return fmt.Errorf("intelfeed: %q is not a valid regex: %w", k.Term, err)
		}
	}
	_, err := d.db.Exec(`
		INSERT INTO keywords (id, term, crit, is_regex, whole_word, enabled, note)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(term) DO UPDATE SET
			crit=excluded.crit, is_regex=excluded.is_regex,
			whole_word=excluded.whole_word, enabled=excluded.enabled, note=excluded.note`,
		k.ID, k.Term, string(k.Crit), boolInt(k.Regex), boolInt(k.WholeWord),
		boolInt(k.Enabled), k.Note)
	return err
}

func (d *DB) DeleteKeyword(id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.db.Exec(`DELETE FROM keywords WHERE id=?`, id)
	return err
}

func (d *DB) Keywords() ([]Keyword, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	rows, err := d.db.Query(`
		SELECT id, term, crit, is_regex, whole_word, enabled, note FROM keywords
		ORDER BY CASE crit WHEN 'critical' THEN 0 WHEN 'high' THEN 1
		                   WHEN 'medium' THEN 2 ELSE 3 END, term`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Keyword
	for rows.Next() {
		var k Keyword
		var crit string
		var isRe, whole, en int64
		if err := rows.Scan(&k.ID, &k.Term, &crit, &isRe, &whole, &en, &k.Note); err != nil {
			return nil, err
		}
		k.Crit = Criticality(crit)
		k.Regex, k.WholeWord, k.Enabled = isRe != 0, whole != 0, en != 0
		out = append(out, k)
	}
	return out, rows.Err()
}

// ── alerts ─────────────────────────────────────────────────────────────────

// PutAlerts stores alerts, ignoring ones already present — so an operator's
// acknowledgement survives a re-fetch of the same item.
func (d *DB) PutAlerts(as []Alert) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	tx, err := d.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	st, err := tx.Prepare(`
		INSERT INTO alerts (id, item_id, keyword_id, term, crit, where_, snippet, created, acked)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
		ON CONFLICT(item_id, keyword_id) DO NOTHING`)
	if err != nil {
		return 0, err
	}
	defer st.Close()
	n := 0
	for _, a := range as {
		r, err := st.Exec(a.ID, a.ItemID, a.KeywordID, a.Term, string(a.Crit),
			a.Where, a.Snippet, unix(a.Created))
		if err != nil {
			return n, err
		}
		if k, _ := r.RowsAffected(); k > 0 {
			n++
		}
	}
	return n, tx.Commit()
}

// Alerts returns alerts newest-first, joined to their item and feed for display.
// openOnly restricts to unacknowledged ones.
func (d *DB) Alerts(openOnly bool, limit int) ([]Alert, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `
		SELECT a.id, a.item_id, a.keyword_id, a.term, a.crit, a.where_, a.snippet,
		       a.created, a.acked,
		       COALESCE(i.title,''), COALESCE(i.link,''), COALESCE(f.name,'')
		FROM alerts a
		LEFT JOIN items i ON i.id = a.item_id
		LEFT JOIN feeds f ON f.id = i.feed_id`
	if openOnly {
		q += ` WHERE a.acked = 0`
	}
	q += ` ORDER BY CASE a.crit WHEN 'critical' THEN 0 WHEN 'high' THEN 1
	                            WHEN 'medium' THEN 2 ELSE 3 END,
	                a.created DESC LIMIT ?`
	rows, err := d.db.Query(q, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Alert
	for rows.Next() {
		var a Alert
		var crit string
		var created, acked int64
		if err := rows.Scan(&a.ID, &a.ItemID, &a.KeywordID, &a.Term, &crit, &a.Where,
			&a.Snippet, &created, &acked, &a.ItemTitle, &a.ItemLink, &a.FeedName); err != nil {
			return nil, err
		}
		a.Crit = Criticality(crit)
		a.Created, a.Acked = fromUnix(created), acked != 0
		out = append(out, a)
	}
	return out, rows.Err()
}

// AckAlert marks one alert as handled. Only the operator sets this.
func (d *DB) AckAlert(id string, acked bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.db.Exec(`UPDATE alerts SET acked=? WHERE id=?`, boolInt(acked), id)
	return err
}

func (d *DB) Stats() (Stats, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	s := Stats{Path: d.path}
	var newest int64
	row := d.db.QueryRow(`
		SELECT (SELECT COUNT(*) FROM feeds),
		       (SELECT COUNT(*) FROM feeds WHERE enabled=1),
		       (SELECT COUNT(*) FROM items),
		       (SELECT COUNT(*) FROM keywords),
		       (SELECT COUNT(*) FROM alerts),
		       (SELECT COUNT(*) FROM alerts WHERE acked=0),
		       (SELECT COALESCE(MAX(first_seen),0) FROM items)`)
	if err := row.Scan(&s.Feeds, &s.FeedsEnabled, &s.Items, &s.Keywords,
		&s.Alerts, &s.AlertsOpen, &newest); err != nil {
		return s, err
	}
	s.NewestItem = fromUnix(newest)
	return s, nil
}

// Prune drops items older than keep, and the alerts that referenced them.
// Unacknowledged alerts are NEVER pruned: an alert nobody has looked at is the
// one thing in this corpus that still has work attached to it.
func (d *DB) Prune(keep time.Duration, now time.Time) (items, alerts int, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	cutoff := unix(now.Add(-keep))
	tx, err := d.db.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()
	ra, err := tx.Exec(`
		DELETE FROM alerts WHERE acked = 1 AND item_id IN
			(SELECT id FROM items WHERE first_seen < ?)`, cutoff)
	if err != nil {
		return 0, 0, err
	}
	na, _ := ra.RowsAffected()
	ri, err := tx.Exec(`
		DELETE FROM items WHERE first_seen < ? AND id NOT IN (SELECT item_id FROM alerts)`, cutoff)
	if err != nil {
		return 0, 0, err
	}
	ni, _ := ri.RowsAffected()
	return int(ni), int(na), tx.Commit()
}

func boolInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

func unix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UTC().Unix()
}

func fromUnix(v int64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	return time.Unix(v, 0).UTC()
}
