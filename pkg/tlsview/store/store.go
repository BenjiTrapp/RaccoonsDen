// Package store holds live capture state: sessions, their connections, and a
// bounded ring of decoded messages. It is the single writer into the parse
// layer and the single source the API reads from.
package store

import (
	"sync"
	"time"

	"internal/sync-mesh/pkg/tlsview/parse"
	"internal/sync-mesh/pkg/tlsview/wire"
)

// DefaultCapacity is how many decoded messages are kept before the oldest are
// evicted. A process pushing WebSocket video will blow through this in
// seconds, which is the intended behaviour: this is a live view, not an
// archive.
const DefaultCapacity = 50000

// MaxStoredRaw caps the plaintext retained per message. Anything larger is
// clipped for display; the size fields still report the true length.
const MaxStoredRaw = 512 << 10

// Session is one hooked process.
type Session struct {
	ID        string    `json:"id"`
	PID       uint32    `json:"pid"`
	Process   string    `json:"process"`
	Hostname  string    `json:"hostname"`
	Engines   string    `json:"engines"`
	StartedAt time.Time `json:"startedAt"`
	LastSeen  time.Time `json:"lastSeen"`
	Live      bool      `json:"live"`
	Captures  int       `json:"captures"`
	Bytes     int64     `json:"bytes"`
	Conns     int       `json:"conns"`
	// Dropped is reported by the agent when its queue overflowed. A non-zero
	// value means the view is incomplete and the operator needs to know.
	Dropped uint64 `json:"dropped"`
	// Malformed counts frames the viewer could not decode. Anything above zero
	// means the agent and the viewer disagree about the wire format, and the
	// capture list is missing data as a result.
	Malformed uint64 `json:"malformed"`
}

// Row is the lightweight projection pushed to the UI list.
type Row struct {
	Seq       uint64    `json:"seq"`
	SessionID string    `json:"sessionId"`
	ConnID    uint64    `json:"connId"`
	PID       uint32    `json:"pid"`
	TID       uint32    `json:"tid"`
	Dir       string    `json:"dir"`
	Proto     string    `json:"proto"`
	Host      string    `json:"host"`
	TS        time.Time `json:"ts"`
	Size      int       `json:"size"`
	OrigSize  int       `json:"origSize"`
	Modified  bool      `json:"modified"`
	Summary   string    `json:"summary"`
	PairID    uint64    `json:"pairId,omitempty"`
	Process   string    `json:"process"`
}

// Capture is a Row plus everything needed by the detail pane.
type Capture struct {
	Row
	Raw          []byte `json:"raw,omitempty"`
	RawTruncated bool   `json:"rawTruncated,omitempty"`
	Detail       any    `json:"detail,omitempty"`
	// Original holds the pre-tamper bytes when a rule rewrote this message,
	// so the UI can show a before and after.
	Original []byte `json:"original,omitempty"`
}

// Held is a segment the agent is BLOCKING on, waiting for the operator to
// Forward/Drop/Replace it. It is the interactive-intercept counterpart to Row:
// a projection the UI can render and act on. The agent fails open after
// TimeoutMS, so a Held is a best-effort invitation — it may vanish (auto-forward
// on the target) before the operator resolves it.
type Held struct {
	HoldID    uint32    `json:"holdId"`
	SessionID string    `json:"sessionId"`
	ConnID    uint64    `json:"connId"`
	PID       uint32    `json:"pid"`
	TID       uint32    `json:"tid"`
	Dir       string    `json:"dir"`
	Host      string    `json:"host"`
	Process   string    `json:"process"`
	Seq       uint64    `json:"seq"`
	TS        time.Time `json:"ts"`
	// TimeoutMS is how long the agent will wait before forwarding unmodified.
	TimeoutMS uint32 `json:"timeoutMs"`
	// Data is the plaintext the agent is about to forward (post HOLD-rule
	// transform). The operator edits this and sends it back as a replacement.
	Data []byte `json:"data,omitempty"`
}

// Event is what subscribers receive.
type Event struct {
	Kind string `json:"kind"` // "row", "session", "cleared", "held", "heldGone"
	Row  *Row   `json:"row,omitempty"`
	// Held carries the segment for "held"; for "heldGone" only HoldID and
	// SessionID are meaningful (so the UI can drop the queued item).
	Session *Session `json:"session,omitempty"`
	Held    *Held    `json:"held,omitempty"`
}

type connState struct {
	sessionID string
	parser    *parse.Conn
	process   string
	// lastOriginal carries the pre-tamper bytes from the frame currently being
	// decoded, so messages assembled from a modified record can show a diff.
	lastOriginal []byte
	lastModified bool
}

type Store struct {
	mu       sync.RWMutex
	capacity int

	sessions map[string]*Session
	order    []string

	conns map[uint64]*connState

	ring  []*Capture
	start int // index of the oldest entry
	count int
	seq   uint64

	// held is the interactive-intercept queue: segments an agent is blocking on.
	// Volume is bounded by how fast an operator resolves them, so a slice is
	// enough — no ring needed.
	held []*Held

	subs   map[int]chan Event
	nextID int
}

func New(capacity int) *Store {
	if capacity <= 0 {
		capacity = DefaultCapacity
	}
	return &Store{
		capacity: capacity,
		sessions: make(map[string]*Session),
		conns:    make(map[uint64]*connState),
		ring:     make([]*Capture, capacity),
		subs:     make(map[int]chan Event),
	}
}

// Subscribe returns a channel of events and a cancel function. The channel is
// buffered; a subscriber that cannot keep up loses events rather than blocking
// the ingest path.
func (s *Store) Subscribe() (<-chan Event, func()) {
	ch := make(chan Event, 512)
	s.mu.Lock()
	id := s.nextID
	s.nextID++
	s.subs[id] = ch
	s.mu.Unlock()

	return ch, func() {
		s.mu.Lock()
		if c, ok := s.subs[id]; ok {
			delete(s.subs, id)
			close(c)
		}
		s.mu.Unlock()
	}
}

// publish must be called with the lock held.
func (s *Store) publish(ev Event) {
	for _, ch := range s.subs {
		select {
		case ch <- ev:
		default:
			// Subscriber is behind. Dropping a live update is preferable to
			// stalling every agent feeding this store.
		}
	}
}

func (s *Store) Sessions() []Session {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Session, 0, len(s.order))
	for _, id := range s.order {
		if sess, ok := s.sessions[id]; ok {
			out = append(out, *sess)
		}
	}
	return out
}

// Rows returns up to limit rows ending at the newest, optionally filtered to
// one session.
func (s *Store) Rows(sessionID string, limit int) []Row {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if limit <= 0 || limit > s.count {
		limit = s.count
	}
	out := make([]Row, 0, limit)
	// Walk newest to oldest, then reverse, so a filter still yields the most
	// recent matches rather than the oldest.
	for i := s.count - 1; i >= 0 && len(out) < limit; i-- {
		c := s.ring[(s.start+i)%s.capacity]
		if c == nil {
			continue
		}
		if sessionID != "" && c.SessionID != sessionID {
			continue
		}
		out = append(out, c.Row)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

func (s *Store) Capture(seq uint64) (*Capture, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := 0; i < s.count; i++ {
		c := s.ring[(s.start+i)%s.capacity]
		if c != nil && c.Seq == seq {
			return c, true
		}
	}
	return nil, false
}

// Pair finds the counterpart of a request or response within its connection.
func (s *Store) Pair(seq uint64) (*Capture, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var self *Capture
	for i := 0; i < s.count; i++ {
		c := s.ring[(s.start+i)%s.capacity]
		if c != nil && c.Seq == seq {
			self = c
			break
		}
	}
	if self == nil || self.PairID == 0 {
		return nil, false
	}
	for i := 0; i < s.count; i++ {
		c := s.ring[(s.start+i)%s.capacity]
		if c == nil || c.Seq == seq {
			continue
		}
		if c.ConnID == self.ConnID && c.PairID == self.PairID {
			return c, true
		}
	}
	return nil, false
}

func (s *Store) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.ring {
		s.ring[i] = nil
	}
	s.start, s.count = 0, 0
	for _, sess := range s.sessions {
		sess.Captures = 0
		sess.Bytes = 0
	}
	s.publish(Event{Kind: "cleared"})
}

// appendCapture stores a capture and notifies subscribers. Caller holds the lock.
func (s *Store) appendCapture(c *Capture) {
	idx := (s.start + s.count) % s.capacity
	if s.count == s.capacity {
		// Full: overwrite the oldest and advance the window.
		s.ring[s.start] = c
		s.start = (s.start + 1) % s.capacity
	} else {
		s.ring[idx] = c
		s.count++
	}
	row := c.Row
	s.publish(Event{Kind: "row", Row: &row})
}

func engineLabel(e uint8) string { return wire.EngineName(e) }
