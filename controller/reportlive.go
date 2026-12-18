package main

// Live co-editing for the report: the WebSocket half of Layer 4.
//
// WHAT THIS IS AND IS NOT. The convergence lives in pkg/rga and does not depend
// on this file being correct about ordering — that is the whole reason a CRDT
// was chosen over operational transformation. What this file owns is more
// modest and still worth getting right: it keeps one authoritative replica per
// file so the stored text stays compilable, it persists every operation so a
// reconnect is a replay rather than a reload, it fans operations out to the
// other editors, and it carries presence.
//
// THE SERVER IS NOT AN AUTHORITY ON ORDER. It applies what it is sent and
// rebroadcasts it. A client that was offline for a minute replays the log from
// its cursor and merges; nothing is rebased, nothing is rejected for being
// late. The blueprint's §2 argument is that this is what lets the same
// structure later converge over GossipSub with no server at all, and a design
// where the server resolved conflicts would have to be rewritten for that.
//
// WHY THE TEXT IS STILL WRITTEN BACK. report_files.body remains the readable
// truth: sync, compile and export all read it, and a project that only existed
// as an operation log would be unusable by every other part of this engine.
// So the session writes the rendered text back, debounced — the log is the
// collaboration medium, the body is the artifact.

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"internal/sync-mesh/pkg/reportdoc"
	"internal/sync-mesh/pkg/rga"
)

// rwUpgrader matches the posture of the console's other sockets: loopback-only
// by virtue of where the server listens, so the origin check is not the control
// that protects this.
var rwUpgrader = websocket.Upgrader{
	ReadBufferSize:  16 << 10,
	WriteBufferSize: 16 << 10,
	CheckOrigin:     func(r *http.Request) bool { return true },
}

// Limits. A collaborative editor is a thing an operator leaves open for hours,
// so every unbounded quantity here is one an idle mistake would grow.
const (
	// rwMaxFrame bounds one client frame. A paste of a whole chapter is one
	// operation of a few tens of kilobytes; a megabyte is pathological.
	rwMaxFrame = 1 << 20
	// rwFlushDelay is how long the session waits before writing the rendered
	// text back to the store. Typing produces an operation per keystroke, and
	// a store write per keystroke would be the only expensive thing in the
	// loop.
	rwFlushDelay = 900 * time.Millisecond
	// rwIdleTimeout closes a socket that has stopped answering pings.
	rwIdleTimeout = 70 * time.Second
	rwPingEvery   = 25 * time.Second
	// rwCatchUpPage bounds one replay answer; the client asks again with the
	// cursor it received.
	rwCatchUpPage = 4000
)

// rwClientMsg is what the browser sends.
type rwClientMsg struct {
	// Type is "open", "ops", "cursor" or "bye".
	Type string `json:"type"`
	// Path is the project file. Required on "open".
	Path string `json:"path,omitempty"`
	// Since is the client's log cursor on "open": 0 for "send me everything".
	Since int64 `json:"since,omitempty"`
	// Site is the client's replica label, so its own operations can be
	// recognised when they come back.
	Site string `json:"site,omitempty"`
	// Ops is a batch of CRDT operations in pkg/rga wire form.
	Ops []rga.Op `json:"ops,omitempty"`
	// Caret is a visible-character offset, for presence.
	Caret int `json:"caret,omitempty"`
}

// rwServerMsg is what the browser receives.
type rwServerMsg struct {
	Type string `json:"type"`
	Path string `json:"path,omitempty"`
	// Seq is the log position this message brings the client up to.
	Seq int64 `json:"seq,omitempty"`
	// Ops is a batch to merge.
	Ops []rga.Op `json:"ops,omitempty"`
	// Text is the full rendered document, sent only on "open" when the client
	// asked for everything — cheaper than replaying a long log into a fresh
	// replica in the browser, and the client seeds its replica from the
	// accompanying Ops rather than from this string.
	Text string `json:"text,omitempty"`
	// Peers is the presence list.
	Peers []rwPeer `json:"peers,omitempty"`
	// Error explains a refusal. The client shows it and falls back to
	// single-operator editing rather than silently diverging.
	Error string `json:"error,omitempty"`
	// ReadOnly marks a generated file: the session refuses operations on it
	// for the same reason the REST API does.
	ReadOnly bool `json:"readonly,omitempty"`
	// Ops counts the file's whole log, which is the visible face of the
	// in-session tombstone rest-gap.
	LogLen int `json:"loglen,omitempty"`
	// Reset tells the client to THROW ITS REPLICA AWAY and rebuild from the
	// operations in this message.
	//
	// It is set when the client's cursor points below the log's floor, which
	// happens after a compaction: the old operations are gone and the surviving
	// seed carries a higher position. Handing such a client the seed to merge
	// would duplicate the entire document, because its replica already holds
	// that text under different identifiers.
	Reset bool `json:"reset,omitempty"`
}

// rwPeer is one other editor, for presence.
type rwPeer struct {
	Site     string `json:"site"`
	Operator string `json:"operator,omitempty"`
	Caret    int    `json:"caret"`
}

// rwSession is the authoritative replica of ONE file plus its editors.
type rwSession struct {
	path string

	mu    sync.Mutex
	doc   *rga.Doc
	head  int64 // log position
	conns map[*rwConn]struct{}

	// dirty and flushTimer debounce the write-back of the rendered text.
	dirty      bool
	flushTimer *time.Timer
}

// rwConn is one editor's socket.
type rwConn struct {
	ws       *websocket.Conn
	site     string
	operator string
	caret    int

	writeMu sync.Mutex
}

// reportHub holds one session per open file.
type reportHub struct {
	mu       sync.Mutex
	sessions map[string]*rwSession
}

var rwHub = &reportHub{sessions: map[string]*rwSession{}}

// registerReportLiveAPI mounts the co-editing socket.
func registerReportLiveAPI(mux *http.ServeMux) {
	mux.HandleFunc("/ws/report", handleReportLive)
}

// handleReportLive serves one editor.
func handleReportLive(w http.ResponseWriter, r *http.Request) {
	// The gates are the REST API's, deliberately: a socket that could edit a
	// closed engagement's report would be a way around the read-only rule
	// rather than a feature.
	if _, err := reportEngagementOpen(); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if getStore() == nil {
		http.Error(w, "engagement store unavailable", http.StatusConflict)
		return
	}

	ws, err := rwUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return // Upgrade already answered
	}
	ws.SetReadLimit(rwMaxFrame)

	c := &rwConn{ws: ws, operator: operatorName}
	defer func() {
		leaveAllSessions(c)
		ws.Close()
	}()

	// Keep-alive. A console left open overnight behind a sleeping laptop
	// otherwise holds a session and a presence entry forever.
	ws.SetReadDeadline(time.Now().Add(rwIdleTimeout))
	ws.SetPongHandler(func(string) error {
		return ws.SetReadDeadline(time.Now().Add(rwIdleTimeout))
	})
	stopPing := make(chan struct{})
	defer close(stopPing)
	go func() {
		t := time.NewTicker(rwPingEvery)
		defer t.Stop()
		for {
			select {
			case <-stopPing:
				return
			case <-t.C:
				c.writeMu.Lock()
				_ = ws.WriteControl(websocket.PingMessage, nil,
					time.Now().Add(5*time.Second))
				c.writeMu.Unlock()
			}
		}
	}()

	for {
		_, raw, err := ws.ReadMessage()
		if err != nil {
			return
		}
		var msg rwClientMsg
		if err := json.Unmarshal(raw, &msg); err != nil {
			c.send(rwServerMsg{Type: "error", Error: "malformed frame: " + err.Error()})
			continue
		}
		if err := c.handle(msg); err != nil {
			c.send(rwServerMsg{Type: "error", Path: msg.Path, Error: err.Error()})
		}
	}
}

// handle dispatches one client frame.
func (c *rwConn) handle(msg rwClientMsg) error {
	switch msg.Type {
	case "open":
		return c.open(msg)
	case "ops":
		return c.ops(msg)
	case "cursor":
		c.caret = msg.Caret
		if s := sessionFor(msg.Path); s != nil {
			s.broadcastPresence()
		}
		return nil
	case "bye":
		leaveAllSessions(c)
		return nil
	}
	return fmt.Errorf("unknown frame type %q", msg.Type)
}

// open joins a file's session and catches the client up.
func (c *rwConn) open(msg rwClientMsg) error {
	// The SAME validators the REST API uses. A socket with its own idea of
	// what a project path is would be a second implementation of the rule that
	// keeps paths inside the project, and the two would drift.
	path := strings.TrimSpace(msg.Path)
	if err := reportdoc.ValidPath(path); err != nil {
		return err
	}
	site := strings.TrimSpace(msg.Site)
	if site == "" || len(site) > 32 || strings.ContainsAny(site, ":\x00") {
		// The colon is the identifier separator in pkg/rga, so a site label
		// containing one could forge another site's identifiers.
		return fmt.Errorf("invalid site label")
	}
	c.site = site

	s, err := joinSession(path, c)
	if err != nil {
		return err
	}

	// Generated files are read-only here for the same reason as in the REST
	// API: the next sync discards an edit, so accepting one is a lie.
	readOnly := reportdoc.IsGenerated(path)

	// A cursor below the log's floor is stale: the operations it refers to were
	// compacted away. Such a client is told to start over rather than merge,
	// and "start over" means it is handed the whole log from zero.
	since := msg.Since
	reset := false
	if since > 0 {
		floor, err := reportOpsFloor(path)
		if err != nil {
			return err
		}
		if floor > since {
			since, reset = 0, true
		}
	}

	s.mu.Lock()
	ops, head, listErr := reportOpsSince(path, since)
	text := s.doc.Text()
	logLen := s.logLenLocked()
	s.mu.Unlock()
	if listErr != nil {
		return listErr
	}

	c.send(rwServerMsg{
		Type: "opened", Path: path, Seq: head, Ops: ops,
		Text: text, ReadOnly: readOnly, LogLen: logLen, Reset: reset,
	})
	s.broadcastPresence()
	return nil
}

// ops merges a client's batch, persists it and fans it out.
func (c *rwConn) ops(msg rwClientMsg) error {
	path := strings.TrimSpace(msg.Path)
	if err := reportdoc.ValidPath(path); err != nil {
		return err
	}
	if reportdoc.IsGenerated(path) {
		return fmt.Errorf("%s is generated — a sync would discard this edit", path)
	}
	if len(msg.Ops) == 0 {
		return nil
	}
	s := sessionFor(path)
	if s == nil {
		return fmt.Errorf("%s is not open on this socket", path)
	}

	// An operation must claim the site it came from. Not a security control —
	// the socket is already trusted — but it stops a bug in one client from
	// corrupting another's identifier space, which would diverge the document
	// in a way that looks like a CRDT fault.
	for _, op := range msg.Ops {
		if op.Kind == rga.OpInsert {
			id, err := rga.ParseID(op.ID)
			if err != nil {
				return err
			}
			if id.Site != c.site {
				return fmt.Errorf("operation claims site %q on a socket for %q",
					id.Site, c.site)
			}
		}
	}

	s.mu.Lock()
	if err := s.doc.ApplyAll(msg.Ops); err != nil {
		s.mu.Unlock()
		return err
	}
	encoded := make([]string, 0, len(msg.Ops))
	for _, op := range msg.Ops {
		b, err := json.Marshal(op)
		if err != nil {
			s.mu.Unlock()
			return err
		}
		encoded = append(encoded, string(b))
	}
	s.mu.Unlock()

	head, err := appendReportOps(path, c.site, encoded)
	if err != nil {
		return err
	}

	s.mu.Lock()
	if head > s.head {
		s.head = head
	}
	s.markDirtyLocked()
	s.mu.Unlock()

	// Fan out to the others. The sender already applied its own operations
	// locally — a collaborative editor that waits for the server to echo a
	// keystroke feels broken on a slow link.
	s.broadcast(c, rwServerMsg{Type: "ops", Path: path, Seq: head, Ops: msg.Ops})
	return nil
}

// ── sessions ──

func joinSession(path string, c *rwConn) (*rwSession, error) {
	rwHub.mu.Lock()
	s := rwHub.sessions[path]
	if s == nil {
		var err error
		s, err = loadSession(path)
		if err != nil {
			rwHub.mu.Unlock()
			return nil, err
		}
		rwHub.sessions[path] = s
	}
	rwHub.mu.Unlock()

	s.mu.Lock()
	s.conns[c] = struct{}{}
	s.mu.Unlock()
	return s, nil
}

// loadSession builds the authoritative replica for a file.
//
// THE SEEDING RULE, which decides whether a first edit can lose work: if the
// file has an operation log, the replica is the log. If it has none, the
// replica is seeded from the stored text as a single insert, and THAT INSERT IS
// PERSISTED — otherwise the first operation a client sends would reference
// identifiers no other replica has, and every later joiner would park it
// forever waiting for a parent that was never written down.
func loadSession(path string) (*rwSession, error) {
	s := getStore()
	if s == nil {
		return nil, fmt.Errorf("engagement store unavailable")
	}
	raw, head, err := s.ReportOpsSince(path, 0, 1<<20)
	if err != nil {
		return nil, err
	}

	sess := &rwSession{path: path, doc: rga.New("server"), conns: map[*rwConn]struct{}{}}

	if len(raw) == 0 {
		file, err := s.ReportFile(path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if file.Body != "" {
			seed := rga.OpsForText("origin", file.Body)
			if err := sess.doc.ApplyAll(seed); err != nil {
				return nil, err
			}
			encoded := make([]string, 0, len(seed))
			for _, op := range seed {
				b, _ := json.Marshal(op)
				encoded = append(encoded, string(b))
			}
			if head, err = s.ReportOpsAppend(path, "origin", operatorName, encoded); err != nil {
				return nil, err
			}
		}
		sess.head = head
		return sess, nil
	}

	ops := make([]rga.Op, 0, len(raw))
	for _, r := range raw {
		var op rga.Op
		if err := json.Unmarshal([]byte(r), &op); err != nil {
			return nil, fmt.Errorf("%s: corrupt operation in the log: %w", path, err)
		}
		ops = append(ops, op)
	}
	if err := sess.doc.ApplyAll(ops); err != nil {
		return nil, err
	}
	sess.head = head
	return sess, nil
}

func sessionFor(path string) *rwSession {
	path = strings.TrimSpace(path)
	if reportdoc.ValidPath(path) != nil {
		return nil
	}
	rwHub.mu.Lock()
	defer rwHub.mu.Unlock()
	return rwHub.sessions[path]
}

// leaveAllSessions removes a connection everywhere and drops sessions nobody
// is editing — after flushing, because a session that dropped its text on the
// way out would lose the last keystrokes.
func leaveAllSessions(c *rwConn) {
	rwHub.mu.Lock()
	var empty []string
	for path, s := range rwHub.sessions {
		s.mu.Lock()
		if _, ok := s.conns[c]; ok {
			delete(s.conns, c)
		}
		if len(s.conns) == 0 {
			empty = append(empty, path)
		}
		s.mu.Unlock()
	}
	for _, path := range empty {
		if s := rwHub.sessions[path]; s != nil {
			s.flush()
			s.compact()
			delete(rwHub.sessions, path)
		}
	}
	rwHub.mu.Unlock()

	for _, s := range rwHub.snapshot() {
		s.broadcastPresence()
	}
}

func (h *reportHub) snapshot() []*rwSession {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]*rwSession, 0, len(h.sessions))
	for _, s := range h.sessions {
		out = append(out, s)
	}
	return out
}

// ── write-back ──

// markDirtyLocked schedules the rendered text to be written to the store.
// Caller holds s.mu.
func (s *rwSession) markDirtyLocked() {
	s.dirty = true
	if s.flushTimer != nil {
		s.flushTimer.Stop()
	}
	s.flushTimer = time.AfterFunc(rwFlushDelay, s.flush)
}

// flush writes the rendered text back. The log is the collaboration medium;
// report_files.body is the artifact every other part of the engine reads.
func (s *rwSession) flush() {
	s.mu.Lock()
	if !s.dirty {
		s.mu.Unlock()
		return
	}
	s.dirty = false
	text := s.doc.Text()
	path := s.path
	s.mu.Unlock()

	st := getStore()
	if st == nil {
		return
	}
	if _, err := st.ReportFilePut(path, string(reportdoc.KindAuthored), text, operatorName); err != nil {
		log.Printf("[report-live] %s: write-back failed: %v", path, err)
	}
}

// rwCompactAbove is the log length past which a closing session is worth
// compacting. Below it the history is small enough that replacing it buys
// nothing and only costs a write.
const rwCompactAbove = 200

// compact replaces the file's log with a single insert of its current text,
// when the last editor has left and the log has grown.
//
// WHEN NOBODY IS EDITING, THE HISTORY HAS NO READER. Every operation in the log
// exists to be replayed by a replica catching up; with no connections there is
// none, and a disconnected client that comes back with an old cursor is told to
// start over (see the Reset field) rather than handed a partial log. So one
// insert of the current text is an exactly equivalent log — equivalent because
// it renders the same text.
//
// It runs AFTER flush, so the text being written is the text being compacted.
// The reverse order would compact a document and then overwrite it with the
// pre-compaction body, which renders the same but leaves the log and the body
// describing different histories.
func (s *rwSession) compact() {
	st := getStore()
	if st == nil {
		return
	}
	n, err := st.ReportOpsCount(s.path)
	if err != nil || n <= rwCompactAbove {
		return
	}
	s.mu.Lock()
	if len(s.conns) > 0 {
		// Somebody joined between the decision and here: their replica's
		// identifiers are in the old log, so leave it alone.
		s.mu.Unlock()
		return
	}
	text := s.doc.Text()
	path := s.path
	s.mu.Unlock()

	head, err := st.ReportOpsCompact(path, "compact", operatorName, text)
	if err != nil {
		log.Printf("[report-live] %s: compaction failed: %v", path, err)
		return
	}
	log.Printf("[report-live] %s: compacted %d operations into 1 (log position %d)",
		path, n, head)
}

func (s *rwSession) logLenLocked() int {
	st := getStore()
	if st == nil {
		return 0
	}
	n, err := st.ReportOpsCount(s.path)
	if err != nil {
		return 0
	}
	return n
}

// ── fan-out ──

func (s *rwSession) broadcast(except *rwConn, msg rwServerMsg) {
	s.mu.Lock()
	conns := make([]*rwConn, 0, len(s.conns))
	for c := range s.conns {
		if c != except {
			conns = append(conns, c)
		}
	}
	s.mu.Unlock()
	for _, c := range conns {
		c.send(msg)
	}
}

func (s *rwSession) broadcastPresence() {
	s.mu.Lock()
	peers := make([]rwPeer, 0, len(s.conns))
	for c := range s.conns {
		peers = append(peers, rwPeer{Site: c.site, Operator: c.operator, Caret: c.caret})
	}
	conns := make([]*rwConn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	path := s.path
	s.mu.Unlock()
	for _, c := range conns {
		c.send(rwServerMsg{Type: "presence", Path: path, Peers: peers})
	}
}

// send writes one frame. Serialised per connection, because gorilla/websocket
// permits exactly one concurrent writer and the fan-out plus the ping ticker
// are two.
func (c *rwConn) send(msg rwServerMsg) {
	b, err := json.Marshal(msg)
	if err != nil {
		return
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_ = c.ws.WriteMessage(websocket.TextMessage, b)
}

// ── store helpers ──

func reportOpsSince(path string, since int64) ([]rga.Op, int64, error) {
	st := getStore()
	if st == nil {
		return nil, since, fmt.Errorf("engagement store unavailable")
	}
	raw, head, err := st.ReportOpsSince(path, since, rwCatchUpPage)
	if err != nil {
		return nil, since, err
	}
	ops := make([]rga.Op, 0, len(raw))
	for _, r := range raw {
		var op rga.Op
		if err := json.Unmarshal([]byte(r), &op); err != nil {
			return nil, head, fmt.Errorf("corrupt operation in the log: %w", err)
		}
		ops = append(ops, op)
	}
	return ops, head, nil
}

func reportOpsFloor(path string) (int64, error) {
	st := getStore()
	if st == nil {
		return 0, fmt.Errorf("engagement store unavailable")
	}
	return st.ReportOpsFloor(path)
}

func appendReportOps(path, site string, encoded []string) (int64, error) {
	st := getStore()
	if st == nil {
		return 0, fmt.Errorf("engagement store unavailable")
	}
	return st.ReportOpsAppend(path, site, operatorName, encoded)
}

// reportLiveStats is what the REST API reports about a file's live state, so
// the editor can show "3 operators, 412 operations" without opening a socket.
func reportLiveStats(path string) map[string]interface{} {
	out := map[string]interface{}{"editors": 0}
	if s := sessionFor(path); s != nil {
		s.mu.Lock()
		out["editors"] = len(s.conns)
		out["seq"] = s.head
		s.mu.Unlock()
	}
	if st := getStore(); st != nil {
		if n, err := st.ReportOpsCount(path); err == nil {
			out["ops"] = n
		}
	}
	return out
}

// parseSince reads a cursor from a query string, tolerating absence.
func parseSince(s string) int64 {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}
