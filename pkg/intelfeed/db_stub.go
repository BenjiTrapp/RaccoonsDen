//go:build nosqlite

// The graceful-degradation build of the intel corpus, selected with the
// "nosqlite" tag — the same arrangement pkg/store uses. Without the embedded
// SQLite/WASM engine there is nowhere to persist feeds, so every operation
// reports ErrNotAvailable and the caller disables the feature instead of
// pretending to have stored something.
//
// The value types (Feed, Item, Keyword, Alert) and the matcher live in the
// untagged files: parsing and matching work fine without a database, and a
// future caller that only wants to read a feed into memory can still do it.

package intelfeed

import (
	"context"
	"time"
)

// DB is the no-op stand-in. It keeps the path so messages can name it.
type DB struct{ path string }

func Open(path string, key []byte) (*DB, error) { return &DB{path: path}, ErrNotAvailable }

func (d *DB) Close() error { return nil }
func (d *DB) Path() string { return d.path }

func (d *DB) UpsertFeed(Feed) error             { return ErrNotAvailable }
func (d *DB) SaveFetchState(Feed) error         { return ErrNotAvailable }
func (d *DB) SetFeedEnabled(string, bool) error { return ErrNotAvailable }
func (d *DB) DeleteFeed(string) error           { return ErrNotAvailable }
func (d *DB) Feeds() ([]Feed, error)            { return nil, ErrNotAvailable }

func (d *DB) PutItems([]Item, time.Time) ([]Item, error) { return nil, ErrNotAvailable }
func (d *DB) Items(string, int) ([]Item, error)          { return nil, ErrNotAvailable }

func (d *DB) UpsertKeyword(Keyword) error  { return ErrNotAvailable }
func (d *DB) DeleteKeyword(string) error   { return ErrNotAvailable }
func (d *DB) Keywords() ([]Keyword, error) { return nil, ErrNotAvailable }

func (d *DB) PutAlerts([]Alert) (int, error)                   { return 0, ErrNotAvailable }
func (d *DB) Alerts(bool, int) ([]Alert, error)                { return nil, ErrNotAvailable }
func (d *DB) AckAlert(string, bool) error                      { return ErrNotAvailable }
func (d *DB) Stats() (Stats, error)                            { return Stats{Path: d.path}, ErrNotAvailable }
func (d *DB) Prune(time.Duration, time.Time) (int, int, error) { return 0, 0, ErrNotAvailable }

// Refresh has nothing to refresh into. Reported rather than silently doing the
// fetches and dropping the results — that would be egress for no benefit.
func Refresh(context.Context, *DB, *Client, RefreshOpts) (Summary, error) {
	return Summary{}, ErrNotAvailable
}

// EnsureDefaults likewise.
func EnsureDefaults(*DB) (int, int, error) { return 0, 0, ErrNotAvailable }
