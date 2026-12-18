package persist

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"internal/sync-mesh/pkg/persistwire"
)

// State is where one install stands. The ledger is written ahead of the
// install, so the states describe what the console knows, not what the host
// holds: a row in any state other than StateRemoved may have something on a
// host.
type State string

const (
	// StateIntent is written before the install is attempted. Dispatch is
	// asynchronous, so a peer command can time out and still complete on the
	// host; a row written only on success would leave that artefact with no
	// record at all.
	StateIntent State = "intent"

	// StateInstalled means the implant answered with the artefacts.
	StateInstalled State = "installed"

	// StateUnknown means the answer never came. The artefact may or may not be
	// on the host, so the row stays and teardown must treat it as present.
	StateUnknown State = "unknown"

	// StateRemoved means a revert was acknowledged.
	StateRemoved State = "removed"
)

// States returns the four State values — the one place this package
// enumerates every State constant, mirroring Tiers() (ruling R116) and
// Kinds() (ruling R117). The persistence card's per-state action table
// (static/graph.gohtml's PC_STATE_ACTIONS,
// TestEveryLedgerStateHasARenderedActionSet) ranges over this instead of
// keeping its own hand-written copy of the four strings, so a State added
// here and forgotten there fails loudly — rendering NO actions at all,
// identical to a genuine StateRemoved row — rather than silently. See
// TestStatesListsExactlyTheFourConstants for what this slice is pinned
// against, and for the one thing it still cannot catch (Go has no
// reflection over a const block, the same inherent limit Tiers()/Kinds()
// already document).
//
// A fifth state, StateOrphaned ("a row whose host can no longer be
// reached"), existed here through the spine and card plans and was
// deleted by I-8 (final review): it was documented as live in three
// places (this file, discover.go, fingerprint.go), enumerated here and
// rendered an actionable Remove by the card, yet BOTH ledger backends'
// MarkRemoved refused it, and nothing anywhere ever wrote it — the spine
// spec's own §3 intent for it ("marking them orphaned" on adoption) was
// superseded by Ruling C4, which has ClaimFound land every claimed row on
// StateInstalled instead. A state four sites treated four different ways,
// with zero writers, was deleted rather than patched: StateUnknown already
// covers "the host might be unreachable, treat the artefact as possibly
// present" end-to-end — write, render, and MarkRemoved all agree on it —
// so there was no distinct behaviour left for StateOrphaned to add, only
// a dead button a card could still have offered.
func States() []State {
	return []State{StateIntent, StateInstalled, StateUnknown, StateRemoved}
}

// Entry is one install and everything remove needs to undo it.
//
// Entry is not the on-disk shape and has no json tags on purpose. Artefacts
// holds bytes that are not always UTF-8, and marshalling the struct would
// replace them with U+FFFD without an error. The file stores the encoded
// descriptor instead (see row); anything else that serialises an Entry must
// go through Artefacts.Encode for that field too.
type Entry struct {
	ID          string
	Engagement  string
	Fingerprint string // host identity, which is what survives a peer being renamed

	// Peer is the peer that installed this row, as it was when Add was called.
	// It is not last-seen: nothing updates it, and the peer that reaches the
	// host now comes from the live mesh, not from here (see RepointToPeer).
	Peer        string
	Target      string
	TechniqueID string
	Family      Family

	// Values are the resolved, non-secret parameters. They are kept because
	// the artefacts say where things are, not which name the technique was
	// given, and technique names are randomised so they cannot be guessed.
	Values map[string]string

	// Artefacts is empty until Confirm.
	Artefacts persistwire.Artefacts

	State       State
	InstalledAt time.Time
	InstalledBy string
	VerifiedAt  time.Time
	RemovedAt   time.Time
}

// Filter selects rows. A zero field matches everything.
type Filter struct {
	Engagement  string
	Fingerprint string
	States      []State
}

// ErrNotFound is returned for an ID the ledger has no row for.
var ErrNotFound = errors.New("persist ledger: no such entry")

// Ledger is the console's record of what it has put on hosts. It is the only
// thing remove reads. The worst outcome of this tool is persistence nobody can
// take off a customer's host, and since names are randomised per engagement
// they cannot be rediscovered by guessing: if the ledger lacks the row, the
// artefact is there for good.
//
// The calling sequence is Add (intent), attempt the install, then one of
// three answers: Confirm with the artefacts (a full success), MarkUnknown
// (no answer came at all), or MarkUnknownWithArtefacts (an answer came, it
// was an error, but it carried artefacts that are real and on the host
// regardless — R29). Nothing in this interface deletes a row.
type Ledger interface {
	// Add records the intent to install and returns the entry with the ID the
	// ledger assigned. It forces StateIntent whatever the caller set.
	Add(e Entry) (Entry, error)

	// Confirm records the implant's answer and moves the row to StateInstalled.
	Confirm(id string, artefacts persistwire.Artefacts) error

	// MarkUnknown records that no answer came. The row is kept.
	MarkUnknown(id string) error

	// MarkUnknownWithArtefacts is MarkUnknown's sibling for a partial
	// success (R29/Ruling R31): the executor's Install returned an error
	// ALONGSIDE real artefacts — the write half of a two-step apply landed
	// before a later step (an activation, an enable) failed. The row ends
	// at StateUnknown, like MarkUnknown's, but with the artefacts recorded
	// on it, so remove still has a locator to act on instead of a row that
	// only says "something may have happened" with nothing to find it by.
	//
	// It is a REQUIRED method, not an optional add-on a backend may skip:
	// every Ledger that can lose this outcome loses the one thing the
	// ledger exists to keep — the locator of an artefact that is really on
	// a customer's host. A backend that cannot express it must not compile
	// as a Ledger at all, the same way Confirm and MarkUnknown cannot be
	// skipped.
	MarkUnknownWithArtefacts(id string, artefacts persistwire.Artefacts) error

	// MarkRemovalUnverified records that an executor's Remove ran against
	// this row and reported no error, but Verify could not then confirm
	// the artefact gone (Ruling R35). The row moves to StateUnknown from
	// either StateInstalled or StateUnknown — the two states a row
	// carrying artefacts can be in — so a later remove still finds it and
	// does not treat it as a confirmed success, and so the executor is not
	// run a second time against a locator that may by then be something
	// else's (the same hazard MarkRemoved's own idempotency guards against
	// on the other side of a confirmed removal).
	//
	// It is deliberately NOT MarkUnknown: MarkUnknown's own guard refuses
	// an installed row on purpose (TestMarkUnknownCannotDowngradeAnInstalledRow)
	// because "no answer ever came" must never downgrade a confirmed
	// install. This is a different fact — an answer came, the action was
	// attempted, and the result could not be confirmed either way — so it
	// gets its own verb rather than loosening MarkUnknown's guard and
	// losing the thing that guard protects.
	//
	// It is a REQUIRED method, not an optional one a backend may skip, for
	// the same reason MarkUnknownWithArtefacts is (Ruling R31): a backend
	// that cannot express it loses the one record of an attempted-but-
	// unconfirmed removal, which is exactly the uncertainty remove exists
	// to surface rather than hide.
	MarkRemovalUnverified(id string) error

	// MarkRemoved records an acknowledged revert. The row is kept as history.
	MarkRemoved(id string) error

	// List returns matching rows in the order they were added.
	List(f Filter) ([]Entry, error)

	Get(id string) (Entry, error)

	// Unreadable reports the rows in the file that could not be read. They
	// are kept in the file untouched but never appear in List, so an operator
	// who sees an empty or short list needs this to know why. It re-reads the
	// file, so it also catches damage that appeared after OpenFileLedger.
	Unreadable() ([]Unreadable, error)
}

// Unreadable names a row that is in the ledger file but cannot be trusted:
// enough to tell the operator which row and why. A row with no readable ID
// is identified by its position in the file.
//
// Backend and Path are empty from a single ledger, whose DamagedError already
// has the path. SelectLedger sets them when it merges the store's rows and the
// file's into one report, because an operator fixing a bad row needs to know
// which of the two to open.
type Unreadable struct {
	ID      string
	Index   int
	Reason  string
	Backend string
	Path    string
}

// ErrUnreadable is returned by Get and the Mark/Confirm methods for an ID
// whose row is damaged. It is distinct from ErrNotFound: "no record" and "a
// record we cannot read" call for different action, and the second one means
// something may still be on a host.
var ErrUnreadable = errors.New("persist ledger: entry is unreadable")

// DamagedError is the report OpenFileLedger returns, in its own result
// beside the Ledger, when the file holds rows that could not be read.
//
// Damage is three-state, as Verdict is: a damaged row is not "absent" (that
// would hide persistence still on a host) and not "present with these
// artefacts" (that would invent a record). It is retained and reported, and
// the Ledger serves every readable row, because one bad row must not stop
// remove from cleaning up the others.
//
// It is deliberately not delivered as the error. As the error, the ordinary
// `if err != nil { return err }` would stop every caller on a damaged ledger,
// so each one would have to remember errors.As to keep going, and the first to
// forget would bring back the bug this exists to prevent. As a separate
// result it cannot be reached past without being in front of the caller, and
// cannot be discarded without writing `_` on purpose.
type DamagedError struct {
	Path string
	Rows []Unreadable
}

func (e *DamagedError) Error() string {
	msg := fmt.Sprintf("persist ledger: %s has %d unreadable row(s), left in place and excluded from listings:", e.Path, len(e.Rows))
	for _, r := range e.Rows {
		id := r.ID
		if id == "" {
			id = "(no readable id)"
		}
		if r.Backend != "" {
			msg += fmt.Sprintf("\n  %s ledger %s, row %d, id %s: %s", r.Backend, r.Path, r.Index, id, r.Reason)
			continue
		}
		msg += fmt.Sprintf("\n  row %d, id %s: %s", r.Index, id, r.Reason)
	}
	return msg
}

// techniqueByID is a variable so a test can stand in a technique that has a
// Secret param; the shipped catalogue has none yet.
var techniqueByID = ByID

// DefaultFileLedgerPath is ~/.raccoons-den/persistence.json, beside the egress
// ledger's directory. It is cross-engagement, which is why rows carry an
// Engagement.
func DefaultFileLedgerPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("persist ledger: locate home: %w", err)
	}
	return filepath.Join(home, ".raccoons-den", "persistence.json"), nil
}

// OpenFileLedger opens the ledger at path, creating the parent directory. It
// parses an existing file immediately, so damage is reported before an install
// is dispatched rather than after.
//
// The error is for a genuine failure to open: an unusable path, or a file that
// is not a list of rows at all, where no row can be identified so nothing can
// safely be served or preserved. The Ledger is nil and the caller must stop.
// Whenever the error is nil the Ledger is usable. The *DamagedError is nil for
// a clean ledger; otherwise it lists the rows that were kept in the file but
// are excluded from List, and the caller must show it to the operator.
func OpenFileLedger(path string) (Ledger, *DamagedError, error) {
	if path == "" {
		return nil, nil, errors.New("persist ledger: no path")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, nil, fmt.Errorf("persist ledger: mkdir: %w", err)
	}
	l := &fileLedger{path: path, now: func() time.Time { return time.Now().UTC() }}
	slots, err := l.loadLocked()
	if err != nil {
		return nil, nil, err
	}
	if bad := unreadableOf(slots); len(bad) > 0 {
		return l, &DamagedError{Path: path, Rows: bad}, nil
	}
	return l, nil, nil
}

// row is Entry as it sits in the file. Descriptor is Artefacts.Encode output,
// which is base64url and therefore safe for encoding/json, unlike the raw
// strings in an Artefact.
type row struct {
	ID          string            `json:"id"`
	Engagement  string            `json:"engagement"`
	Fingerprint string            `json:"fingerprint"`
	Peer        string            `json:"peer,omitempty"`
	Target      string            `json:"target,omitempty"`
	TechniqueID string            `json:"technique_id"`
	Family      Family            `json:"family,omitempty"`
	Values      map[string]string `json:"values,omitempty"`
	Descriptor  string            `json:"artefacts,omitempty"`
	State       State             `json:"state"`
	InstalledAt time.Time         `json:"installed_at,omitzero"`
	InstalledBy string            `json:"installed_by,omitempty"`
	VerifiedAt  time.Time         `json:"verified_at,omitzero"`
	RemovedAt   time.Time         `json:"removed_at,omitzero"`
}

type fileLedger struct {
	path string
	mu   sync.Mutex
	now  func() time.Time
}

// slot is one row of the file. A readable row is held as a row; an unreadable
// one is held as the bytes it had, so a rewrite puts it back unchanged instead
// of dropping the only record of what may be on a host.
type slot struct {
	id  string
	row row
	raw json.RawMessage
	bad *Unreadable
}

// lock serialises a load-mutate-save across handles and processes. The mutex
// covers this handle; the file lock covers every other writer on the path.
// Without both, a second writer landing between another's load and rename
// drops that writer's row, and an intent row lost that way is persistence on a
// host that nothing records any more.
func (l *fileLedger) lock() (func(), error) {
	l.mu.Lock()
	release, err := lockFile(l.path + ".lock")
	if err != nil {
		l.mu.Unlock()
		return nil, err
	}
	return func() {
		release()
		l.mu.Unlock()
	}, nil
}

func (l *fileLedger) loadLocked() ([]slot, error) {
	b, err := os.ReadFile(l.path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("persist ledger: read: %w", err)
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	var raws []json.RawMessage
	if err := dec.Decode(&raws); err != nil {
		return nil, fmt.Errorf("persist ledger: parse %s: %w", l.path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("persist ledger: parse %s: data after the row list", l.path)
	}
	slots := make([]slot, len(raws))
	for i, raw := range raws {
		r, err := parseRow(raw)
		if err != nil {
			var named struct {
				ID string `json:"id"`
			}
			// Best effort: a row too damaged to name still gets reported by
			// position.
			_ = json.Unmarshal(raw, &named)
			slots[i] = slot{id: named.ID, raw: raw, bad: &Unreadable{ID: named.ID, Index: i, Reason: err.Error()}}
			continue
		}
		slots[i] = slot{id: r.ID, row: r}
	}
	return slots, nil
}

// parseRow is strict on purpose. A field this version does not know belongs to
// a newer one, and reading around it would drop it on the next rewrite; so
// such a row is treated as unreadable and kept as-is instead.
func parseRow(raw json.RawMessage) (row, error) {
	var r row
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return row{}, err
	}
	if err := CheckStoredIdentity(r.ID, r.State, r.Engagement, r.Fingerprint, r.TechniqueID); err != nil {
		return row{}, err
	}
	if r.Descriptor != "" {
		if _, err := persistwire.DecodeArtefacts(r.Descriptor); err != nil {
			return row{}, err
		}
	}
	return r, nil
}

func unreadableOf(slots []slot) []Unreadable {
	var out []Unreadable
	for _, s := range slots {
		if s.bad != nil {
			out = append(out, *s.bad)
		}
	}
	return out
}

// saveLocked writes through a temp file and rename so a crash leaves either
// the old ledger or the new one, never half of one. The file is synced first:
// the intent row has to be on disk before the install is dispatched, or a
// crash right after dispatch loses the record this ledger exists to keep.
func (l *fileLedger) saveLocked(slots []slot) error {
	out := make([]json.RawMessage, len(slots))
	for i, s := range slots {
		if s.bad != nil {
			out[i] = s.raw
			continue
		}
		raw, err := json.Marshal(s.row)
		if err != nil {
			return fmt.Errorf("persist ledger: marshal: %w", err)
		}
		out[i] = raw
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return fmt.Errorf("persist ledger: marshal: %w", err)
	}
	// A unique name in the target directory: a fixed one lets two writers
	// truncate each other's file, and the same directory keeps the rename on
	// one filesystem.
	f, err := os.CreateTemp(filepath.Dir(l.path), filepath.Base(l.path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("persist ledger: write tmp: %w", err)
	}
	tmp := f.Name()
	fail := func(format string, err error) error {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf(format, err)
	}
	if _, err := f.Write(b); err != nil {
		return fail("persist ledger: write tmp: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fail("persist ledger: sync tmp: %w", err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("persist ledger: close tmp: %w", err)
	}
	if err := os.Rename(tmp, l.path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("persist ledger: rename: %w", err)
	}
	// The temp file's own data was fsynced above; the RENAME that makes
	// it the ledger's real name is a separate durability fact — without
	// this, the directory entry pointing at the new inode can still be
	// lost to a crash even though the inode's bytes are safely on disk
	// (D4/D5: the file ledger exists precisely because there is no store
	// to fsync instead, so it must not be the weaker guarantee of the
	// two). Best-effort on platforms where a directory cannot be
	// fsynced at all (syncDir's own doc); the rename itself is still
	// atomic there, only this extra guarantee is unavailable.
	if err := syncDir(filepath.Dir(l.path)); err != nil {
		return fmt.Errorf("persist ledger: %w", err)
	}
	return nil
}

func (l *fileLedger) Add(e Entry) (Entry, error) {
	if err := CheckNewEntry(e); err != nil {
		return Entry{}, err
	}

	unlock, err := l.lock()
	if err != nil {
		return Entry{}, err
	}
	defer unlock()
	slots, err := l.loadLocked()
	if err != nil {
		return Entry{}, err
	}
	id, err := newID(slots)
	if err != nil {
		return Entry{}, err
	}
	r := row{
		ID:          id,
		Engagement:  e.Engagement,
		Fingerprint: e.Fingerprint,
		Peer:        e.Peer,
		Target:      e.Target,
		TechniqueID: e.TechniqueID,
		Family:      e.Family,
		Values:      copyValues(e.Values),
		State:       StateIntent,
		InstalledBy: e.InstalledBy,
	}
	if err := l.saveLocked(append(slots, slot{id: id, row: r})); err != nil {
		return Entry{}, err
	}
	return toEntry(r)
}

// CheckNewEntry is what every Ledger backend runs on Add before writing
// anything. It is exported so the store-backed ledger applies the same rules
// rather than a copy that could drift: each refusal here is a row nobody could
// later find, undo, or trust, and a backend that was laxer would be the one
// that happened to be selected on the day it mattered.
func CheckNewEntry(e Entry) error {
	switch {
	case e.ID != "":
		// A caller-chosen ID could collide with a row and replace its
		// teardown record.
		return errors.New("persist ledger: the ledger assigns the ID")
	case e.Engagement == "":
		return errors.New("persist ledger: an entry needs an engagement")
	case e.Fingerprint == "":
		return errors.New("persist ledger: an entry needs a host fingerprint, or remove cannot find it")
	case e.TechniqueID == "":
		return errors.New("persist ledger: an entry needs a technique")
	}
	if err := refuseInvalidUTF8(e); err != nil {
		return err
	}
	return refuseSecretValues(e)
}

// ConfirmDescriptor turns the implant's answer into the string a backend
// stores, or refuses it. Shared for the same reason as CheckNewEntry.
func ConfirmDescriptor(artefacts persistwire.Artefacts) (string, error) {
	if len(artefacts) == 0 {
		return "", errors.New("persist ledger: an installed entry with no artefacts has nothing for remove to act on")
	}
	descriptor := artefacts.Encode()
	// remove will decode this later, possibly long after the engagement's
	// console is gone. A descriptor the decoder rejects would be an artefact
	// that exists and cannot be reverted, so reject it now while the row can
	// still stay as intent.
	if _, err := persistwire.DecodeArtefacts(descriptor); err != nil {
		return "", fmt.Errorf("persist ledger: refusing artefacts that could not be reverted later: %w", err)
	}
	return descriptor, nil
}

// CheckStoredIdentity is the part of reading a stored row that does not depend
// on the backend's encoding: a row that parses but that no state or
// fingerprint filter can select is persistence remove never sees, so it is
// unreadable, not readable. The messages are the ones reported to the operator.
func CheckStoredIdentity(id string, state State, engagement, fingerprint, techniqueID string) error {
	if id == "" {
		return errors.New("row has no id")
	}
	switch state {
	case StateIntent, StateInstalled, StateUnknown, StateRemoved:
	default:
		return fmt.Errorf("row has unrecognised state %q", state)
	}
	switch {
	case engagement == "":
		return errors.New("row has no engagement")
	case fingerprint == "":
		return errors.New("row has no fingerprint")
	case techniqueID == "":
		return errors.New("row has no technique_id")
	}
	return nil
}

// refuseInvalidUTF8 stops a string that encoding/json would rewrite. Marshal
// swaps each invalid byte for U+FFFD without an error, and Resolve cannot
// catch it because the range loop decodes such a byte as U+FFFD, which is
// neither a control character nor a refused path. The stored value would then
// differ from what was installed, and remove would look in the wrong place.
// Refusing is right for these, unlike artefacts: they are identifiers the
// console constructs, not a captured copy of someone's file.
func refuseInvalidUTF8(e Entry) error {
	fields := []struct {
		name string
		v    string
	}{
		{"engagement", e.Engagement},
		{"fingerprint", e.Fingerprint},
		{"peer", e.Peer},
		{"target", e.Target},
		{"technique id", e.TechniqueID},
		{"family", string(e.Family)},
		{"installed by", e.InstalledBy},
	}
	for _, f := range fields {
		if !utf8.ValidString(f.v) {
			return fmt.Errorf("persist ledger: %s is not valid UTF-8 and would be stored altered", f.name)
		}
	}
	for k, v := range e.Values {
		if !utf8.ValidString(k) {
			return errors.New("persist ledger: a value name is not valid UTF-8 and would be stored altered")
		}
		if !utf8.ValidString(v) {
			return fmt.Errorf("persist ledger: value %q is not valid UTF-8 and would be stored altered", k)
		}
	}
	return nil
}

// refuseSecretValues is a second line behind Resolve. The error names the
// param, never the value.
func refuseSecretValues(e Entry) error {
	t, ok := techniqueByID(e.TechniqueID)
	if !ok {
		return nil
	}
	for _, p := range t.Params {
		if _, present := e.Values[p.Name]; p.Secret && present {
			return fmt.Errorf("persist ledger: %s param %q is secret and must not be stored", e.TechniqueID, p.Name)
		}
	}
	return nil
}

func (l *fileLedger) Confirm(id string, artefacts persistwire.Artefacts) error {
	descriptor, err := ConfirmDescriptor(artefacts)
	if err != nil {
		return err
	}
	return l.update(id, func(r *row) error {
		if r.State != StateIntent && r.State != StateUnknown {
			// A second answer must not replace the first: the first is the
			// one the host actually acted on.
			return fmt.Errorf("persist ledger: entry %s is %s, only an intent or unknown entry can be confirmed", id, r.State)
		}
		r.State = StateInstalled
		r.Descriptor = descriptor
		r.InstalledAt = l.now()
		return nil
	})
}

func (l *fileLedger) MarkUnknown(id string) error {
	return l.update(id, func(r *row) error {
		if r.State != StateIntent && r.State != StateUnknown {
			return fmt.Errorf("persist ledger: entry %s is %s, only an entry still waiting on the host can become unknown", id, r.State)
		}
		r.State = StateUnknown
		return nil
	})
}

// MarkUnknownWithArtefacts is this Ledger's answer to R31: Confirm's twin
// with one difference, it leaves the row at StateUnknown instead of
// advancing it to StateInstalled, because the artefacts it is given came
// back ALONGSIDE an error (R29) — real and removable, but not a confirmed
// success.
func (l *fileLedger) MarkUnknownWithArtefacts(id string, artefacts persistwire.Artefacts) error {
	descriptor, err := ConfirmDescriptor(artefacts)
	if err != nil {
		return err
	}
	return l.update(id, func(r *row) error {
		if r.State != StateIntent && r.State != StateUnknown {
			return fmt.Errorf("persist ledger: entry %s is %s, only an intent or unknown entry can record artefacts this way", id, r.State)
		}
		r.State = StateUnknown
		r.Descriptor = descriptor
		return nil
	})
}

func (l *fileLedger) MarkRemovalUnverified(id string) error {
	return l.update(id, func(r *row) error {
		if r.State != StateInstalled && r.State != StateUnknown {
			return fmt.Errorf("persist ledger: entry %s is %s, only an installed or unknown entry can have an attempted removal left unverified", id, r.State)
		}
		r.State = StateUnknown
		return nil
	})
}

func (l *fileLedger) MarkRemoved(id string) error {
	return l.update(id, func(r *row) error {
		if r.State == StateRemoved {
			// A retried teardown keeps the original removal time.
			return nil
		}
		// Minor (re-rated MUST-NOT-SHIP): every sibling write
		// (Confirm, MarkUnknown, MarkRemovalUnverified) guards which
		// states it accepts; this one did not. An intent/unknown row
		// with no artefacts marked removed erases the one signal
		// telling the operator to go look — removeEntry (lifecycle.go)
		// never reaches this on such a row today, but it is a method
		// on an EXPORTED interface with two implementations, and a
		// future or direct caller must not be able to do it by mistake.
		if r.State != StateInstalled && r.State != StateUnknown {
			return fmt.Errorf("persist ledger: entry %s is %s, only an installed or unknown entry can be marked removed", id, r.State)
		}
		r.State = StateRemoved
		r.RemovedAt = l.now()
		return nil
	})
}

func (l *fileLedger) update(id string, apply func(*row) error) error {
	unlock, err := l.lock()
	if err != nil {
		return err
	}
	defer unlock()
	slots, err := l.loadLocked()
	if err != nil {
		return err
	}
	for i := range slots {
		if slots[i].id != id {
			continue
		}
		if slots[i].bad != nil {
			return unreadableErr(slots[i])
		}
		if err := apply(&slots[i].row); err != nil {
			return err
		}
		return l.saveLocked(slots)
	}
	return fmt.Errorf("%w: %s", ErrNotFound, id)
}

func (l *fileLedger) List(f Filter) ([]Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	slots, err := l.loadLocked()
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, s := range slots {
		if s.bad != nil {
			// Excluded so no caller can act on a row it cannot trust.
			// Unreadable and the open error are how the operator hears of it.
			continue
		}
		r := s.row
		if f.Engagement != "" && r.Engagement != f.Engagement {
			continue
		}
		if f.Fingerprint != "" && r.Fingerprint != f.Fingerprint {
			continue
		}
		if len(f.States) > 0 && !hasState(f.States, r.State) {
			continue
		}
		e, err := toEntry(r)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

func (l *fileLedger) Get(id string) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	slots, err := l.loadLocked()
	if err != nil {
		return Entry{}, err
	}
	for _, s := range slots {
		if s.id != id {
			continue
		}
		if s.bad != nil {
			return Entry{}, unreadableErr(s)
		}
		return toEntry(s.row)
	}
	return Entry{}, fmt.Errorf("%w: %s", ErrNotFound, id)
}

// Location is where the ledger lives, for reports that merge backends.
func (l *fileLedger) Location() string { return l.path }

func (l *fileLedger) Unreadable() ([]Unreadable, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	slots, err := l.loadLocked()
	if err != nil {
		return nil, err
	}
	return unreadableOf(slots), nil
}

func unreadableErr(s slot) error {
	return fmt.Errorf("%w: %s (row %d): %s", ErrUnreadable, s.id, s.bad.Index, s.bad.Reason)
}

func toEntry(r row) (Entry, error) {
	e := Entry{
		ID:          r.ID,
		Engagement:  r.Engagement,
		Fingerprint: r.Fingerprint,
		Peer:        r.Peer,
		Target:      r.Target,
		TechniqueID: r.TechniqueID,
		Family:      r.Family,
		Values:      copyValues(r.Values),
		State:       r.State,
		InstalledAt: r.InstalledAt,
		InstalledBy: r.InstalledBy,
		VerifiedAt:  r.VerifiedAt,
		RemovedAt:   r.RemovedAt,
	}
	if r.Descriptor != "" {
		arts, err := persistwire.DecodeArtefacts(r.Descriptor)
		if err != nil {
			return Entry{}, fmt.Errorf("persist ledger: entry %s: %w", r.ID, err)
		}
		e.Artefacts = arts
	}
	return e, nil
}

func hasState(states []State, s State) bool {
	for _, have := range states {
		if have == s {
			return true
		}
	}
	return false
}

func copyValues(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func newID(existing []slot) (string, error) {
	for {
		b := make([]byte, 8)
		if _, err := rand.Read(b); err != nil {
			return "", fmt.Errorf("persist ledger: generating ID: %w", err)
		}
		id := hex.EncodeToString(b)
		taken := false
		for _, r := range existing {
			if r.id == id {
				taken = true
				break
			}
		}
		if !taken {
			return id, nil
		}
	}
}

// ErrNoStore is what a store-backed constructor returns when there is no store
// at all: no named engagement, or a build without SQLite. SelectLedger treats
// it as normal and says nothing. Any other error beside a missing Ledger means
// a store that should have been there failed, and is reported (Ruling R20).
var ErrNoStore = errors.New("persist ledger: no engagement store")

// Backend names, for telling the operator where the record is being kept.
const (
	BackendStore = "store"
	BackendFile  = "file"
)

// SelectLedger returns the one Ledger an install and a teardown both use. It
// writes new records to the preferred backend and reads from every backend that
// is available.
//
// Preference: the store is encrypted and sits with the engagement, but it only
// exists for a named engagement with the PSK set, and the house posture for an
// absent store is to carry on without it. That posture is wrong here: carrying
// on means installing with no record, and since technique names are randomised
// per engagement an unrecorded artefact is on the customer's host for good. So
// an absent or unusable store falls back to the file ledger, and only when that
// also fails does SelectLedger return an error, which the caller must treat as
// a refusal to install.
//
// Reading both is what makes that fallback safe to take. An install recorded
// in the file last week, while no store was open, must still be listed and
// removable today when the store is. If selection chose one backend, rows in
// the other would be persistence nobody removes, and every caller (status,
// remove, discover) would have to remember to merge. Doing it here means no
// caller can forget. See unionLedger for how ids and damage are handled.
//
// db, dbDamage and dbErr are the store-backed constructor's three results,
// passed through as they came. The result mirrors OpenFileLedger's for the same
// reason as Ruling R16: damage comes back as its own value beside the Ledger,
// so a caller cannot take the ledger without being handed the report, and
// cannot drop it without writing `_`. Wrapping it in a struct with the ledger
// would let `sel.Ledger` be used without ever touching `sel.Damage`. The
// string names the backend new records go to.
//
// openFile is a func because the store lives in pkg/store, which imports this
// package, so it is handed in already built, and the file ledger is opened
// here on the same terms. Opening it creates its directory but not the file.
//
// The file failing to open while the store works does not stop the store: it
// would block removing the store's rows because of an unrelated file. It is
// reported in the damage instead, since the rows in that file are unlisted
// until it is fixed. The same goes for a store that failed to open: any error
// other than ErrNoStore means a store that should have been there is not, its
// rows are unlisted, and the install falls back to the file with that reported
// in the damage. Only a store that is genuinely absent (ErrNoStore, or no
// error and no ledger) is silent, because there is nothing in it to lose.
//
// A damaged store is still the store: damage is the operator's to see, not a
// reason to split the record across two backends.
func SelectLedger(db Ledger, dbDamage *DamagedError, dbErr error, openFile func() (Ledger, *DamagedError, error)) (Ledger, *DamagedError, string, error) {
	storeOK := db != nil && dbErr == nil
	// Absent and failed are different: with no named engagement there is no
	// store and nothing in it to lose, but a store that errored may hold rows
	// this console can no longer list.
	storeFailed := !storeOK && dbErr != nil && !errors.Is(dbErr, ErrNoStore)
	if !storeOK && dbErr == nil {
		dbErr = ErrNoStore
	}
	if openFile == nil {
		if storeOK {
			return db, dbDamage, BackendStore, nil
		}
		return nil, nil, "", fmt.Errorf("persist ledger: no usable ledger, so the install is refused: store: %w", dbErr)
	}

	file, fileDamage, fileErr := openFile()
	if fileErr == nil && file == nil {
		fileErr = errors.New("no ledger returned")
	}

	switch {
	case !storeOK && fileErr != nil:
		return nil, nil, "", fmt.Errorf("persist ledger: no usable ledger, so the install is refused: store: %v; file: %w", dbErr, fileErr)
	case !storeOK && !storeFailed:
		return file, fileDamage, BackendFile, nil
	}

	u := &unionLedger{}
	var rows []Unreadable
	var paths []string
	name := BackendStore
	if storeOK {
		u.backends = append(u.backends, backend{BackendStore, db})
		rows = append(rows, tagged(BackendStore, locationOf(db, dbDamage), dbDamage)...)
		paths = append(paths, locationOf(db, dbDamage))
	} else {
		// A pseudo-row, as for a file that cannot be parsed: the rows in the
		// store are unlisted until it is fixed, and that must not look like
		// "nothing recorded here". The install itself still goes to the file.
		u.dead = append(u.dead, Unreadable{
			Reason:  "the engagement store could not be opened, so none of its rows are listed: " + dbErr.Error(),
			Backend: BackendStore,
		})
		name = BackendFile
	}
	if fileErr != nil {
		u.dead = append(u.dead, Unreadable{
			Reason:  "the whole file ledger could not be read, so none of its rows are listed: " + fileErr.Error(),
			Backend: BackendFile,
		})
	} else {
		u.backends = append(u.backends, backend{BackendFile, file})
		rows = append(rows, tagged(BackendFile, locationOf(file, fileDamage), fileDamage)...)
		paths = append(paths, locationOf(file, fileDamage))
	}
	rows = append(rows, u.dead...)
	if len(rows) == 0 {
		return u, nil, name, nil
	}
	return u, &DamagedError{Path: strings.Join(paths, " and "), Rows: rows}, name, nil
}
