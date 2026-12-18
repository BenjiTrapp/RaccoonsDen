package egress

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

// Ledger is the local record of deployed egress proxies. It is authoritative for
// teardown — the cloud List calls are best-effort, but a resource written here can
// always be destroyed, so an interrupted session never silently orphans billable
// infrastructure. Writes are atomic (temp file + rename).
type Ledger struct {
	path string
	mu   sync.Mutex
}

// DefaultLedgerPath is $RD_EGRESS_STATE, else ~/.raccoons-den/egress/state.json.
func DefaultLedgerPath() (string, error) {
	if p := os.Getenv("RD_EGRESS_STATE"); p != "" {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("egress ledger: locate home: %w", err)
	}
	return filepath.Join(home, ".raccoons-den", "egress", "state.json"), nil
}

// OpenLedger opens (creating the parent dir as needed) the ledger at path. An
// empty path uses DefaultLedgerPath.
func OpenLedger(path string) (*Ledger, error) {
	if path == "" {
		p, err := DefaultLedgerPath()
		if err != nil {
			return nil, err
		}
		path = p
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("egress ledger: mkdir: %w", err)
	}
	return &Ledger{path: path}, nil
}

// loadLocked reads the on-disk set; a missing file is an empty set.
func (l *Ledger) loadLocked() ([]Endpoint, error) {
	b, err := os.ReadFile(l.path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("egress ledger: read: %w", err)
	}
	if len(b) == 0 {
		return nil, nil
	}
	var eps []Endpoint
	if err := json.Unmarshal(b, &eps); err != nil {
		return nil, fmt.Errorf("egress ledger: parse %s: %w", l.path, err)
	}
	return eps, nil
}

// saveLocked writes the set atomically with 0600 perms (it holds a shared secret).
func (l *Ledger) saveLocked(eps []Endpoint) error {
	b, err := json.MarshalIndent(eps, "", "  ")
	if err != nil {
		return fmt.Errorf("egress ledger: marshal: %w", err)
	}
	tmp := l.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return fmt.Errorf("egress ledger: write tmp: %w", err)
	}
	if err := os.Rename(tmp, l.path); err != nil {
		return fmt.Errorf("egress ledger: rename: %w", err)
	}
	return nil
}

// Add records the given endpoints, replacing any existing entry with the same ID.
func (l *Ledger) Add(eps ...Endpoint) error {
	if len(eps) == 0 {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	cur, err := l.loadLocked()
	if err != nil {
		return err
	}
	byID := make(map[string]Endpoint, len(cur)+len(eps))
	for _, e := range cur {
		byID[e.ID] = e
	}
	for _, e := range eps {
		byID[e.ID] = e
	}
	return l.saveLocked(flatten(byID))
}

// Remove drops the given IDs from the ledger. Unknown IDs are ignored.
func (l *Ledger) Remove(ids ...string) error {
	if len(ids) == 0 {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	cur, err := l.loadLocked()
	if err != nil {
		return err
	}
	drop := make(map[string]bool, len(ids))
	for _, id := range ids {
		drop[id] = true
	}
	kept := cur[:0]
	for _, e := range cur {
		if !drop[e.ID] {
			kept = append(kept, e)
		}
	}
	return l.saveLocked(kept)
}

// All returns every recorded endpoint, sorted by provider+region+id for stable output.
func (l *Ledger) All() ([]Endpoint, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	eps, err := l.loadLocked()
	if err != nil {
		return nil, err
	}
	sortEndpoints(eps)
	return eps, nil
}

// ByProvider returns recorded endpoints for one provider ("gcp"/"azure").
func (l *Ledger) ByProvider(provider string) ([]Endpoint, error) {
	all, err := l.All()
	if err != nil {
		return nil, err
	}
	var out []Endpoint
	for _, e := range all {
		if e.Provider == provider {
			out = append(out, e)
		}
	}
	return out, nil
}

func flatten(m map[string]Endpoint) []Endpoint {
	out := make([]Endpoint, 0, len(m))
	for _, e := range m {
		out = append(out, e)
	}
	sortEndpoints(out)
	return out
}

func sortEndpoints(eps []Endpoint) {
	sort.Slice(eps, func(i, j int) bool {
		if eps[i].Provider != eps[j].Provider {
			return eps[i].Provider < eps[j].Provider
		}
		if eps[i].Region != eps[j].Region {
			return eps[i].Region < eps[j].Region
		}
		return eps[i].ID < eps[j].ID
	})
}
