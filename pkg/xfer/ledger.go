// Package xfer records which BOF objects the controller has transferred to which
// peer during a session, so the operator's `cache` command can report per-peer
// cached/re-sent state without having to round-trip every peer.
//
// Honesty scope: this ledger reflects what THIS controller sent this session —
// it is not a live view of a rascal's in-memory cache (query that with
// `bof list` / `bof-list` on the peer), and it deliberately does NOT track
// rascal binaries: those are delivered once (staging/memfd or SSH lateral
// deploy) and are never cached or relayed over the mesh.
package xfer

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Kind classifies how an artifact reached a peer.
type Kind string

const (
	// Cached: transferred once and kept in the peer's in-memory BOF cache
	// (bof-preload / armory push). bof-run re-executes it with no re-transfer.
	Cached Kind = "cached"
	// Resent: re-transferred in full on every invocation, never cached
	// (ad-hoc `bof <file>`).
	Resent Kind = "resent"
)

// Record is the aggregated transfer state of one artifact on one peer.
type Record struct {
	Peer    string
	Name    string // human label (armory name or file base name)
	CacheID string // rascal cache id (hex sha256 of the plaintext object), if known
	Source  string // armory source, "file", ...
	Size    int    // plaintext object size in bytes
	Signed  bool   // sent inside a verified operator-signed envelope
	Kind    Kind
	Count   int   // number of times transferred to this peer
	Bytes   int64 // cumulative bytes put on the wire (Size summed per send)
	First   time.Time
	Last    time.Time
}

// Event is a single transfer to record.
type Event struct {
	Peer    string
	Name    string
	CacheID string
	Source  string
	Size    int
	Signed  bool
	Kind    Kind
}

// Totals is an aggregate summary over a (possibly filtered) set of peers.
type Totals struct {
	Peers   int
	Objects int   // distinct records
	Cached  int   // records with Kind==Cached
	Resent  int   // records with Kind==Resent
	Sends   int   // sum of Count (transfers, including re-sends)
	Bytes   int64 // sum of Bytes on the wire
}

// Ledger is a thread-safe, in-memory transfer ledger keyed by peer then artifact.
type Ledger struct {
	mu     sync.Mutex
	byPeer map[string]map[string]*Record // peer -> key -> record
	now    func() time.Time
}

// NewLedger returns an empty ledger using the wall clock.
func NewLedger() *Ledger {
	return &Ledger{byPeer: make(map[string]map[string]*Record), now: time.Now}
}

// SetClock overrides the time source. Intended for tests.
func (l *Ledger) SetClock(f func() time.Time) {
	l.mu.Lock()
	l.now = f
	l.mu.Unlock()
}

// key groups sends of the same object: by content-addressed cache id when known,
// otherwise by name (so an unidentified object still aggregates sanely).
func (ev Event) key() string {
	if ev.CacheID != "" {
		return ev.CacheID
	}
	return "name:" + ev.Name
}

// Record folds one transfer event into the ledger. Empty-peer events are ignored.
// Re-sending the same object increments Count and adds its size to Bytes (the
// wire carried it again); a later signed send upgrades an earlier unsigned entry
// but never the reverse.
func (l *Ledger) Record(ev Event) {
	if ev.Peer == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	m := l.byPeer[ev.Peer]
	if m == nil {
		m = make(map[string]*Record)
		l.byPeer[ev.Peer] = m
	}
	now := l.now()
	k := ev.key()
	r := m[k]
	if r == nil {
		r = &Record{Peer: ev.Peer, CacheID: ev.CacheID, Kind: ev.Kind, First: now}
		m[k] = r
	}
	if ev.Name != "" {
		r.Name = ev.Name
	}
	if ev.Source != "" {
		r.Source = ev.Source
	}
	if ev.Size > 0 {
		r.Size = ev.Size
	}
	if ev.Signed {
		r.Signed = true
	}
	if ev.Kind != "" {
		r.Kind = ev.Kind
	}
	r.Count++
	r.Bytes += int64(ev.Size)
	r.Last = now
}

// matchPeer reports whether peer passes the filter (exact or prefix; "" = all).
func matchPeer(peer, filter string) bool {
	return filter == "" || peer == filter || strings.HasPrefix(peer, filter)
}

// Peers returns every peer with at least one recorded transfer, sorted.
func (l *Ledger) Peers() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, 0, len(l.byPeer))
	for p := range l.byPeer {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// ByPeer returns a stable, sorted snapshot of the records for one peer.
func (l *Ledger) ByPeer(peer string) []Record {
	l.mu.Lock()
	defer l.mu.Unlock()
	m := l.byPeer[peer]
	out := make([]Record, 0, len(m))
	for _, r := range m {
		out = append(out, *r)
	}
	sortRecords(out)
	return out
}

func sortRecords(out []Record) {
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].CacheID < out[j].CacheID
	})
}

// Totals aggregates over the peers matching peerFilter ("" = all).
func (l *Ledger) Totals(peerFilter string) Totals {
	l.mu.Lock()
	defer l.mu.Unlock()
	var t Totals
	for p, m := range l.byPeer {
		if !matchPeer(p, peerFilter) {
			continue
		}
		t.Peers++
		for _, r := range m {
			t.Objects++
			t.Sends += r.Count
			t.Bytes += r.Bytes
			switch r.Kind {
			case Cached:
				t.Cached++
			case Resent:
				t.Resent++
			}
		}
	}
	return t
}

// Format renders a plain-text (color-free) report for the operator. peerFilter
// "" shows all peers; otherwise only peers matching it (exact or prefix).
func (l *Ledger) Format(peerFilter string) string {
	l.mu.Lock()
	peers := make([]string, 0, len(l.byPeer))
	for p := range l.byPeer {
		if matchPeer(p, peerFilter) {
			peers = append(peers, p)
		}
	}
	l.mu.Unlock()
	sort.Strings(peers)

	var sb strings.Builder
	sb.WriteString("Controller BOF transfer ledger — what this controller sent to peers this session\n")
	sb.WriteString("(a peer's live in-memory cache is `bof list` / `bof-list` on that peer)\n\n")

	if len(peers) == 0 {
		if peerFilter != "" {
			sb.WriteString("  no transfers recorded for peer " + peerFilter + "\n")
		} else {
			sb.WriteString("  no BOF transfers recorded yet — `armory push <name>` caches one on the\n")
			sb.WriteString("  selected peer; `bof <file.o>` sends one ad-hoc (re-sent on every call)\n")
		}
	} else {
		for _, p := range peers {
			sb.WriteString("  peer " + p + "\n")
			for _, r := range l.ByPeer(p) {
				id := r.CacheID
				if len(id) > 12 {
					id = id[:12] + "…"
				}
				if id == "" {
					id = "-"
				}
				sig := "unsigned"
				if r.Signed {
					sig = "signed"
				}
				wire := ""
				if r.Kind == Resent && r.Count > 1 {
					wire = fmt.Sprintf("  (%s on wire)", humanBytes(r.Bytes))
				}
				fmt.Fprintf(&sb, "    %-6s %-22s %-13s %8d B  %-8s ×%d%s  last %s\n",
					r.Kind, truncName(r.Name, 22), id, r.Size, sig, r.Count, wire,
					r.Last.Format("2006-01-02 15:04:05"))
			}
		}
		t := l.Totals(peerFilter)
		fmt.Fprintf(&sb, "\n  %d peer(s), %d object(s): %d cached, %d re-sent · %d send(s), %s on the wire\n",
			t.Peers, t.Objects, t.Cached, t.Resent, t.Sends, humanBytes(t.Bytes))
	}

	sb.WriteString("\n  Rascal binaries are delivered once (staging/memfd or SSH lateral-deploy) and are\n")
	sb.WriteString("  not cached or relayed over the mesh — they are not tracked here.")
	return sb.String()
}

// truncName shortens s to at most n display columns with an ellipsis.
func truncName(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 1 {
		return s[:n]
	}
	return s[:n-1] + "…"
}

// humanBytes renders a byte count as B/KB/MB/... with one decimal above KB.
func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for x := n / unit; x >= unit; x /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}
