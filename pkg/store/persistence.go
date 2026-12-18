//go:build !nosqlite

package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"internal/sync-mesh/pkg/persist"
	"internal/sync-mesh/pkg/persistwire"
)

// The persistence teardown ledger, store-backed. It satisfies persist.Ledger
// and follows the file ledger in pkg/persist (ledger.go) in everything that
// is not storage; read that first for why the rules are what they are.
//
// Comments in this file citing a numbered `Ruling R<n>` resolve at
// docs/superpowers/rulings-persistence.md (see pkg/persist/technique.go's
// package doc for why that file, not the gitignored planning ledger, is the
// one to check).
//
// This is a per-engagement copy. The file ledger is cross-engagement and so
// can answer "what has any engagement put on this host"; this one can only
// answer for the rows in this engagement's database. List therefore returns
// rows from this DB alone, and an empty List for a fingerprint means "this
// engagement has recorded nothing there", never "nothing is there": rows from
// another engagement's DB, or from the file ledger used while no store was
// open, are invisible here.
//
// It is a type of its own rather than methods on Store because Add, Get and
// List are not names a Store should answer to, and because a caller should
// only be able to reach the ledger through PersistLedger, which hands back the
// damage report with it.

// PersistLedger returns the engagement's teardown ledger.
//
// The result has the shape of persist.OpenFileLedger's, for the same reason
// (Ruling R16): rows that exist but cannot be read come back in their own
// *persist.DamagedError rather than as an error, so an ordinary
// `if err != nil { return err }` neither stops on them (one bad row must not
// stop remove cleaning up the others) nor lets a caller use the ledger
// without having been handed the report. The error is for a store that cannot
// be read at all; the Ledger is nil then.
func (s *Store) PersistLedger() (persist.Ledger, *persist.DamagedError, error) {
	if s == nil {
		return nil, nil, persist.ErrNoStore
	}
	l := &persistLedger{s: s, now: func() time.Time { return time.Now().UTC() }}
	bad, err := l.Unreadable()
	if err != nil {
		return nil, nil, err
	}
	if len(bad) > 0 {
		return l, &persist.DamagedError{Path: s.path, Rows: bad}, nil
	}
	return l, nil, nil
}

type persistLedger struct {
	s   *Store
	now func() time.Time
}

const persistCols = `seq, id, engagement, fingerprint, peer, target, technique_id, family,
	params, artefacts, state, installed_at, installed_by, verified_at, removed_at`

type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// loaded is one table row after reading: an Entry when it can be trusted, or
// the reason it cannot. Unreadable rows are never dropped between the query
// and the caller; each caller either reports them or refuses to act on them.
type loaded struct {
	entry persist.Entry
	bad   *persist.Unreadable
}

func (l *persistLedger) check() error {
	if l.s.db == nil {
		return errors.New("persist ledger: the store is closed")
	}
	return nil
}

func loadPersistRows(ctx context.Context, q queryer, where string, args ...any) ([]loaded, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+persistCols+` FROM persistence `+where+` ORDER BY seq`, args...)
	if err != nil {
		return nil, fmt.Errorf("persist ledger: read: %w", err)
	}
	defer rows.Close()
	var out []loaded
	for rows.Next() {
		var seq int64
		// Every column goes through NullString, whatever it is declared as.
		// SQLite stores what it is given, so a NULL or a word in an INTEGER
		// column is possible in a row this version did not write, and a Scan
		// failure there would make one bad row fatal to all the good ones.
		var f [14]sql.NullString
		dest := make([]any, 0, 15)
		dest = append(dest, &seq)
		for i := range f {
			dest = append(dest, &f[i])
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, fmt.Errorf("persist ledger: read: %w", err)
		}
		out = append(out, decodePersistRow(seq, f))
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("persist ledger: read: %w", err)
	}
	return out, nil
}

// decodePersistRow takes the columns in persistCols order after seq.
func decodePersistRow(seq int64, f [14]sql.NullString) loaded {
	id, engagement, fingerprint, peer, target, technique, family := f[0].String, f[1].String, f[2].String, f[3].String, f[4].String, f[5].String, f[6].String
	params, descriptor, state := f[7].String, f[8].String, f[9].String

	unreadable := func(err error) loaded {
		return loaded{bad: &persist.Unreadable{ID: id, Index: int(seq), Reason: err.Error()}}
	}

	if err := persist.CheckStoredIdentity(id, persist.State(state), engagement, fingerprint, technique); err != nil {
		return unreadable(err)
	}
	e := persist.Entry{
		ID:          id,
		Engagement:  engagement,
		Fingerprint: fingerprint,
		Peer:        peer,
		Target:      target,
		TechniqueID: technique,
		Family:      persist.Family(family),
		State:       persist.State(state),
		InstalledBy: f[11].String,
	}
	if params != "" {
		if err := json.Unmarshal([]byte(params), &e.Values); err != nil {
			return unreadable(fmt.Errorf("params: %w", err))
		}
	}
	if descriptor != "" {
		arts, err := persistwire.DecodeArtefacts(descriptor)
		if err != nil {
			return unreadable(err)
		}
		e.Artefacts = arts
	}
	for _, c := range []struct {
		name string
		v    sql.NullString
		into *time.Time
	}{
		{"installed_at", f[10], &e.InstalledAt},
		{"verified_at", f[12], &e.VerifiedAt},
		{"removed_at", f[13], &e.RemovedAt},
	} {
		t, err := fromNanos(c.v)
		if err != nil {
			return unreadable(fmt.Errorf("%s: %w", c.name, err))
		}
		*c.into = t
	}
	return loaded{entry: e}
}

func fromNanos(v sql.NullString) (time.Time, error) {
	if !v.Valid || v.String == "" {
		return time.Time{}, nil
	}
	n, err := strconv.ParseInt(v.String, 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("%q is not a time", v.String)
	}
	if n == 0 {
		return time.Time{}, nil
	}
	return time.Unix(0, n).UTC(), nil
}

func toNanos(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

func unreadablePersist(id string, u *persist.Unreadable) error {
	return fmt.Errorf("%w: %s (row %d): %s", persist.ErrUnreadable, id, u.Index, u.Reason)
}

func (l *persistLedger) Add(e persist.Entry) (persist.Entry, error) {
	if err := persist.CheckNewEntry(e); err != nil {
		return persist.Entry{}, err
	}
	// Values are UTF-8 by now, which is what makes json.Marshal safe here; it
	// is the artefacts that are not, and those never go through it.
	var params string
	if len(e.Values) > 0 {
		b, err := json.Marshal(e.Values)
		if err != nil {
			return persist.Entry{}, fmt.Errorf("persist ledger: marshal values: %w", err)
		}
		params = string(b)
	}

	var added persist.Entry
	err := l.write(func(ctx context.Context, c *sql.Conn) error {
		// One statement, so it is atomic without a transaction. A clash on the
		// random ID inserts nothing and the loop draws another.
		for attempt := 0; attempt < 16; attempt++ {
			id, err := newPersistID()
			if err != nil {
				return err
			}
			res, err := c.ExecContext(ctx, `
				INSERT INTO persistence
					(id, engagement, fingerprint, peer, target, technique_id, family, params, state, installed_by)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(id) DO NOTHING`,
				id, e.Engagement, e.Fingerprint, e.Peer, e.Target, e.TechniqueID, string(e.Family), params,
				string(persist.StateIntent), e.InstalledBy)
			if err != nil {
				return fmt.Errorf("persist ledger: add: %w", err)
			}
			if n, _ := res.RowsAffected(); n == 0 {
				continue
			}
			var values map[string]string
			if len(e.Values) > 0 {
				values = make(map[string]string, len(e.Values))
				for k, v := range e.Values {
					values[k] = v
				}
			}
			added = persist.Entry{
				ID:          id,
				Engagement:  e.Engagement,
				Fingerprint: e.Fingerprint,
				Peer:        e.Peer,
				Target:      e.Target,
				TechniqueID: e.TechniqueID,
				Family:      e.Family,
				Values:      values,
				State:       persist.StateIntent,
				InstalledBy: e.InstalledBy,
			}
			return nil
		}
		return errors.New("persist ledger: could not assign an unused ID")
	})
	if err != nil {
		return persist.Entry{}, err
	}
	return added, nil
}

// write runs fn on the store's one connection with the store locked and
// synchronous=FULL for the duration.
//
// The file ledger fsyncs because the intent row has to be on disk before the
// install is dispatched. The store opens in WAL mode with synchronous=NORMAL,
// where a commit is not synced: a power cut a few seconds after dispatch could
// lose the intent row of an install that then completes, which is exactly the
// persistence-with-no-record case. FULL syncs the WAL at each commit. It is set
// here, for ledger writes only, and put back afterwards, because the setting
// belongs to the connection and raising it for good would make every audit
// write in the engagement pay an fsync for a guarantee only this table needs.
func (l *persistLedger) write(fn func(ctx context.Context, c *sql.Conn) error) error {
	l.s.mu.Lock()
	defer l.s.mu.Unlock()
	if err := l.check(); err != nil {
		return err
	}
	ctx := context.Background()
	// The pool is one connection (see Open), so a transaction held through
	// db.Begin would deadlock any db.Exec made inside it; work on the Conn.
	c, err := l.s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("persist ledger: %w", err)
	}
	defer c.Close()

	var was int
	if err := c.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&was); err != nil {
		return fmt.Errorf("persist ledger: read synchronous: %w", err)
	}
	if was < syncFull {
		if _, err := c.ExecContext(ctx, "PRAGMA synchronous = FULL"); err != nil {
			return fmt.Errorf("persist ledger: cannot make writes durable: %w", err)
		}
		defer c.ExecContext(ctx, "PRAGMA synchronous = "+strconv.Itoa(was))
	}
	return fn(ctx, c)
}

// syncFull is PRAGMA synchronous's value for FULL.
const syncFull = 2

func newPersistID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("persist ledger: generating ID: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// mutate is read-check-write as one transaction. BEGIN IMMEDIATE takes the
// write lock before the read: a plain BEGIN would read under a snapshot, and
// two consoles on the same engagement could both see "intent" and both record
// an answer, the second replacing the one the host acted on. The file ledger
// needs flock for this; the database gives it as a transaction.
func (l *persistLedger) mutate(id string, apply func(ctx context.Context, c *sql.Conn, cur persist.Entry) error) error {
	return l.write(func(ctx context.Context, c *sql.Conn) error {
		if _, err := c.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
			return fmt.Errorf("persist ledger: begin: %w", err)
		}
		err := func() error {
			rows, err := loadPersistRows(ctx, c, "WHERE id = ?", id)
			if err != nil {
				return err
			}
			if len(rows) == 0 {
				return fmt.Errorf("%w: %s", persist.ErrNotFound, id)
			}
			if rows[0].bad != nil {
				return unreadablePersist(id, rows[0].bad)
			}
			return apply(ctx, c, rows[0].entry)
		}()
		if err != nil {
			c.ExecContext(ctx, "ROLLBACK")
			return err
		}
		if _, err := c.ExecContext(ctx, "COMMIT"); err != nil {
			c.ExecContext(ctx, "ROLLBACK")
			return fmt.Errorf("persist ledger: commit: %w", err)
		}
		return nil
	})
}

func (l *persistLedger) Confirm(id string, artefacts persistwire.Artefacts) error {
	descriptor, err := persist.ConfirmDescriptor(artefacts)
	if err != nil {
		return err
	}
	return l.mutate(id, func(ctx context.Context, c *sql.Conn, cur persist.Entry) error {
		if cur.State != persist.StateIntent && cur.State != persist.StateUnknown {
			// A second answer must not replace the first: the first is the
			// one the host actually acted on.
			return fmt.Errorf("persist ledger: entry %s is %s, only an intent or unknown entry can be confirmed", id, cur.State)
		}
		_, err := c.ExecContext(ctx,
			`UPDATE persistence SET state = ?, artefacts = ?, installed_at = ? WHERE id = ?`,
			string(persist.StateInstalled), descriptor, toNanos(l.now()), id)
		return err
	})
}

func (l *persistLedger) MarkUnknown(id string) error {
	return l.mutate(id, func(ctx context.Context, c *sql.Conn, cur persist.Entry) error {
		if cur.State != persist.StateIntent && cur.State != persist.StateUnknown {
			return fmt.Errorf("persist ledger: entry %s is %s, only an entry still waiting on the host can become unknown", id, cur.State)
		}
		_, err := c.ExecContext(ctx, `UPDATE persistence SET state = ? WHERE id = ?`, string(persist.StateUnknown), id)
		return err
	})
}

// MarkUnknownWithArtefacts is this Ledger's answer to Ruling R31: Confirm's
// twin with one difference, it leaves the row at StateUnknown instead of
// advancing it to StateInstalled, because the artefacts it is given came
// back ALONGSIDE an error (R29) — real and removable, but not a confirmed
// success. It follows the file ledger's own MarkUnknownWithArtefacts
// (pkg/persist/ledger.go) exactly: same guard, same target state, same
// descriptor validation, so the two backends cannot disagree about which
// rows accept this.
func (l *persistLedger) MarkUnknownWithArtefacts(id string, artefacts persistwire.Artefacts) error {
	descriptor, err := persist.ConfirmDescriptor(artefacts)
	if err != nil {
		return err
	}
	return l.mutate(id, func(ctx context.Context, c *sql.Conn, cur persist.Entry) error {
		if cur.State != persist.StateIntent && cur.State != persist.StateUnknown {
			return fmt.Errorf("persist ledger: entry %s is %s, only an intent or unknown entry can record artefacts this way", id, cur.State)
		}
		_, err := c.ExecContext(ctx, `UPDATE persistence SET state = ?, artefacts = ? WHERE id = ?`,
			string(persist.StateUnknown), descriptor, id)
		return err
	})
}

// MarkRemovalUnverified mirrors the file ledger's own MarkRemovalUnverified
// (pkg/persist/ledger.go) exactly: same guard, same target state, for the
// same reason MarkUnknownWithArtefacts mirrors it above — the two backends
// must not disagree about which rows accept this.
func (l *persistLedger) MarkRemovalUnverified(id string) error {
	return l.mutate(id, func(ctx context.Context, c *sql.Conn, cur persist.Entry) error {
		if cur.State != persist.StateInstalled && cur.State != persist.StateUnknown {
			return fmt.Errorf("persist ledger: entry %s is %s, only an installed or unknown entry can have an attempted removal left unverified", id, cur.State)
		}
		_, err := c.ExecContext(ctx, `UPDATE persistence SET state = ? WHERE id = ?`, string(persist.StateUnknown), id)
		return err
	})
}

func (l *persistLedger) MarkRemoved(id string) error {
	return l.mutate(id, func(ctx context.Context, c *sql.Conn, cur persist.Entry) error {
		if cur.State == persist.StateRemoved {
			// A retried teardown keeps the original removal time.
			return nil
		}
		// Minor (re-rated MUST-NOT-SHIP): mirrors the file ledger's own
		// identical guard (pkg/persist/ledger.go) — the two backends
		// must not disagree about which rows accept this.
		if cur.State != persist.StateInstalled && cur.State != persist.StateUnknown {
			return fmt.Errorf("persist ledger: entry %s is %s, only an installed or unknown entry can be marked removed", id, cur.State)
		}
		_, err := c.ExecContext(ctx,
			`UPDATE persistence SET state = ?, removed_at = ? WHERE id = ?`,
			string(persist.StateRemoved), toNanos(l.now()), id)
		return err
	})
}

func (l *persistLedger) List(f persist.Filter) ([]persist.Entry, error) {
	l.s.mu.RLock()
	defer l.s.mu.RUnlock()
	if err := l.check(); err != nil {
		return nil, err
	}
	rows, err := loadPersistRows(context.Background(), l.s.db, "")
	if err != nil {
		return nil, err
	}
	var out []persist.Entry
	for _, r := range rows {
		if r.bad != nil {
			// Excluded so no caller can act on a row it cannot trust.
			// Unreadable and PersistLedger's report are how the operator
			// hears of it.
			continue
		}
		e := r.entry
		if f.Engagement != "" && e.Engagement != f.Engagement {
			continue
		}
		if f.Fingerprint != "" && e.Fingerprint != f.Fingerprint {
			continue
		}
		if len(f.States) > 0 && !stateIn(f.States, e.State) {
			continue
		}
		out = append(out, e)
	}
	return out, nil
}

func stateIn(states []persist.State, s persist.State) bool {
	for _, have := range states {
		if have == s {
			return true
		}
	}
	return false
}

func (l *persistLedger) Get(id string) (persist.Entry, error) {
	l.s.mu.RLock()
	defer l.s.mu.RUnlock()
	if err := l.check(); err != nil {
		return persist.Entry{}, err
	}
	rows, err := loadPersistRows(context.Background(), l.s.db, "WHERE id = ?", id)
	if err != nil {
		return persist.Entry{}, err
	}
	if len(rows) == 0 {
		return persist.Entry{}, fmt.Errorf("%w: %s", persist.ErrNotFound, id)
	}
	if rows[0].bad != nil {
		return persist.Entry{}, unreadablePersist(id, rows[0].bad)
	}
	return rows[0].entry, nil
}

// Location is the database file, for reports that merge backends.
func (l *persistLedger) Location() string { return l.s.path }

// Unreadable reads the table afresh, so it also catches damage that appeared
// after PersistLedger. Index is the row's seq, which unlike a position does
// not move when rows are added.
func (l *persistLedger) Unreadable() ([]persist.Unreadable, error) {
	l.s.mu.RLock()
	defer l.s.mu.RUnlock()
	if err := l.check(); err != nil {
		return nil, err
	}
	rows, err := loadPersistRows(context.Background(), l.s.db, "")
	if err != nil {
		return nil, err
	}
	var bad []persist.Unreadable
	for _, r := range rows {
		if r.bad != nil {
			bad = append(bad, *r.bad)
		}
	}
	return bad, nil
}
