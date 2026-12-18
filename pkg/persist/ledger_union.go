package persist

import (
	"errors"
	"fmt"

	"internal/sync-mesh/pkg/persistwire"
)

// ErrAmbiguousID is returned when two backends hold a row with the same id.
var ErrAmbiguousID = errors.New("persist ledger: the id is held by more than one backend")

type backend struct {
	name string
	l    Ledger
}

// unionLedger reads from every backend and writes new rows to the first.
//
// Ids: each backend assigns its own, 64 random bits, so two backends handing
// out the same one by accident is a 2^-64 event; but ids are also in files
// people copy and edit. A row cannot be told apart from its twin by anything
// but the id, so if two backends hold one, Get and every id-taking write
// return ErrAmbiguousID instead of choosing: marking the wrong row removed
// would record a teardown that never happened, and marking both would record
// one that may have happened for a row that is not the one asked about. List
// still returns both rows, so nothing is hidden from the operator; only the
// action that cannot be aimed is refused, and loudly.
//
// Writes that take an id act on the backend holding it, not the preferred
// one: an intent row written to the file last week has to be confirmable and
// removable now. Add goes to the first backend only. If that Add fails it is
// not retried on the other: the caller is told, and refuses the install.
type unionLedger struct {
	backends []backend

	// dead describes a backend that could not be opened at all. Its rows
	// cannot be listed, and Unreadable keeps saying so rather than letting
	// that vanish after the first report.
	dead []Unreadable
}

func (u *unionLedger) Add(e Entry) (Entry, error) {
	return u.backends[0].l.Add(e)
}

// locate finds the one backend holding id. Get on each backend is how it
// looks, so a damaged row counts as held: the id exists, the row just cannot
// be read, and that must not look like absence.
func (u *unionLedger) locate(id string) (Ledger, Entry, error) {
	var holder Ledger
	var entry Entry
	var held error
	n := 0
	for _, b := range u.backends {
		e, err := b.l.Get(id)
		switch {
		case err == nil:
			holder, entry, held = b.l, e, nil
			n++
		case errors.Is(err, ErrUnreadable):
			holder, entry, held = b.l, Entry{}, err
			n++
		case errors.Is(err, ErrNotFound):
		default:
			return nil, Entry{}, fmt.Errorf("persist ledger: %s ledger: %w", b.name, err)
		}
	}
	switch n {
	case 0:
		return nil, Entry{}, fmt.Errorf("%w: %s", ErrNotFound, id)
	case 1:
		return holder, entry, held
	}
	return nil, Entry{}, fmt.Errorf("%w: %s", ErrAmbiguousID, id)
}

func (u *unionLedger) Get(id string) (Entry, error) {
	_, e, err := u.locate(id)
	return e, err
}

func (u *unionLedger) Confirm(id string, artefacts persistwire.Artefacts) error {
	l, _, err := u.locate(id)
	if err != nil && !errors.Is(err, ErrUnreadable) {
		return err
	}
	return l.Confirm(id, artefacts)
}

func (u *unionLedger) MarkUnknown(id string) error {
	l, _, err := u.locate(id)
	if err != nil && !errors.Is(err, ErrUnreadable) {
		return err
	}
	return l.MarkUnknown(id)
}

// MarkUnknownWithArtefacts forwards to whichever backend holds id — the same
// backend Add wrote the row to, not a different one. The Ledger interface
// requires this method now (Ruling R31), so every backend in u.backends
// already implements it; there is nothing optional to check here, unlike
// locator below.
func (u *unionLedger) MarkUnknownWithArtefacts(id string, artefacts persistwire.Artefacts) error {
	l, _, err := u.locate(id)
	if err != nil && !errors.Is(err, ErrUnreadable) {
		return err
	}
	return l.MarkUnknownWithArtefacts(id, artefacts)
}

// MarkRemovalUnverified forwards to whichever backend holds id, the same
// pattern as MarkUnknown and MarkUnknownWithArtefacts.
func (u *unionLedger) MarkRemovalUnverified(id string) error {
	l, _, err := u.locate(id)
	if err != nil && !errors.Is(err, ErrUnreadable) {
		return err
	}
	return l.MarkRemovalUnverified(id)
}

func (u *unionLedger) MarkRemoved(id string) error {
	l, _, err := u.locate(id)
	if err != nil && !errors.Is(err, ErrUnreadable) {
		return err
	}
	return l.MarkRemoved(id)
}

// List is the preferred backend's rows, then the next's, so the order is
// stable between calls.
func (u *unionLedger) List(f Filter) ([]Entry, error) {
	var out []Entry
	for _, b := range u.backends {
		es, err := b.l.List(f)
		if err != nil {
			return nil, fmt.Errorf("persist ledger: %s ledger: %w", b.name, err)
		}
		out = append(out, es...)
	}
	return out, nil
}

func (u *unionLedger) Unreadable() ([]Unreadable, error) {
	var out []Unreadable
	for _, b := range u.backends {
		bad, err := b.l.Unreadable()
		if err != nil {
			return nil, fmt.Errorf("persist ledger: %s ledger: %w", b.name, err)
		}
		out = append(out, tagged(b.name, locationOf(b.l, nil), &DamagedError{Rows: bad})...)
	}
	return append(out, u.dead...), nil
}

// locator is implemented by ledgers that know where they live. It is optional
// so a Ledger written elsewhere still satisfies the interface.
type locator interface{ Location() string }

func locationOf(l Ledger, damage *DamagedError) string {
	if damage != nil && damage.Path != "" {
		return damage.Path
	}
	if lc, ok := l.(locator); ok {
		return lc.Location()
	}
	return ""
}

// tagged copies a backend's damaged rows with the backend they came from.
func tagged(name, path string, d *DamagedError) []Unreadable {
	if d == nil {
		return nil
	}
	out := make([]Unreadable, len(d.Rows))
	for i, r := range d.Rows {
		r.Backend, r.Path = name, path
		out[i] = r
	}
	return out
}
