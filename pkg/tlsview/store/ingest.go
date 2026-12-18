package store

import (
	"strconv"
	"time"

	"internal/sync-mesh/pkg/tlsview/parse"
	"internal/sync-mesh/pkg/tlsview/wire"
)

// OnHello registers or refreshes a session and returns its id. The boot time
// is part of the key so a restarted process becomes a new session instead of
// silently continuing the old one's counters.
func (s *Store) OnHello(h wire.Hello) string {
	id := strconv.FormatUint(uint64(h.PID), 10) + "-" +
		strconv.FormatUint(h.BootNS, 36)

	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	sess, ok := s.sessions[id]
	if !ok {
		sess = &Session{
			ID:        id,
			StartedAt: now,
		}
		s.sessions[id] = sess
		s.order = append(s.order, id)
	}
	sess.PID = h.PID
	sess.Process = h.Process
	sess.Hostname = h.Hostname
	sess.Engines = h.Engines
	sess.LastSeen = now
	sess.Live = true

	copy := *sess
	s.publish(Event{Kind: "session", Session: &copy})
	return id
}

func (s *Store) OnConnOpen(sessionID string, o wire.ConnOpen) {
	s.mu.Lock()
	defer s.mu.Unlock()

	remote := o.Remote
	if remote == "" {
		remote = o.SNI
	}
	parser := parse.NewConn(o.ConnID, remote, o.SNI)
	// The agent reports the negotiated protocol from the handshake. Passing it
	// on matters for HTTP/2: the server's first frame has no preface to sniff.
	if o.ALPN != "" {
		parser.SetALPN(o.ALPN)
	}
	s.conns[o.ConnID] = &connState{
		sessionID: sessionID,
		parser:    parser,
	}
	if sess, ok := s.sessions[sessionID]; ok {
		sess.Conns++
		sess.LastSeen = time.Now()
		copy := *sess
		s.publish(Event{Kind: "session", Session: &copy})
	}
}

// OnData feeds one plaintext segment through the parsers and stores whatever
// complete messages result.
func (s *Store) OnData(sessionID string, d wire.Data, modified bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cs, ok := s.conns[d.ConnID]
	if !ok {
		// The agent connected mid-stream, or we missed the CONN_OPEN. Start
		// tracking anyway rather than discarding the traffic.
		cs = &connState{
			sessionID: sessionID,
			parser:    parse.NewConn(d.ConnID, "", ""),
		}
		s.conns[d.ConnID] = cs
	}

	process := ""
	if sess, ok := s.sessions[sessionID]; ok {
		process = sess.Process
	}

	if modified && len(d.Original) > 0 {
		// Hold the pre-tamper bytes for the next message emitted from this
		// connection. A rewritten record usually produces exactly one message,
		// which is the case the diff view is for.
		cs.lastOriginal = d.Original
		cs.lastModified = true
	}

	// A drop rule leaves nothing to parse, but the operator still needs a row
	// showing what was suppressed.
	if len(d.Plaintext) == 0 && modified && len(d.Original) > 0 {
		s.storeCapture(sessionID, process, d, parse.Message{
			Proto:   parse.ProtoData,
			Summary: "dropped by rule (" + strconv.Itoa(len(d.Original)) + "B suppressed)",
			Raw:     nil,
			TS:      time.Unix(0, int64(d.TS)),
		}, cs)
		return
	}

	msgs := cs.parser.Feed(d.Dir == wire.DirOut, d.Plaintext, time.Unix(0, int64(d.TS)))
	for _, m := range msgs {
		s.storeCapture(sessionID, process, d, m, cs)
	}
}

func (s *Store) storeCapture(sessionID, process string, d wire.Data, m parse.Message, cs *connState) {
	s.seq++

	dir := "in"
	if d.Dir == wire.DirOut {
		dir = "out"
	}

	host := m.Host
	if host == "" {
		host = cs.parser.Remote
	}

	ts := m.TS
	if ts.IsZero() {
		ts = time.Unix(0, int64(d.TS))
	}

	c := &Capture{
		Row: Row{
			Seq:       s.seq,
			SessionID: sessionID,
			ConnID:    d.ConnID,
			PID:       d.PID,
			TID:       d.TID,
			Dir:       dir,
			Proto:     m.Proto,
			Host:      host,
			TS:        ts,
			Size:      len(m.Raw),
			OrigSize:  len(m.Raw),
			Summary:   m.Summary,
			PairID:    m.PairID,
			Process:   process,
		},
		Detail: m.Detail,
	}

	if len(m.Raw) > MaxStoredRaw {
		c.Raw = append([]byte(nil), m.Raw[:MaxStoredRaw]...)
		c.RawTruncated = true
	} else if len(m.Raw) > 0 {
		c.Raw = append([]byte(nil), m.Raw...)
	}

	// Attach the pre-tamper bytes to the first message produced after a
	// modified record, then clear so later messages are not mislabelled.
	if cs.lastModified {
		c.Modified = true
		c.OrigSize = len(cs.lastOriginal)
		if len(cs.lastOriginal) > MaxStoredRaw {
			c.Original = append([]byte(nil), cs.lastOriginal[:MaxStoredRaw]...)
		} else {
			c.Original = append([]byte(nil), cs.lastOriginal...)
		}
		cs.lastModified = false
		cs.lastOriginal = nil
	}

	if sess, ok := s.sessions[sessionID]; ok {
		sess.Captures++
		sess.Bytes += int64(len(m.Raw))
		sess.LastSeen = ts
	}

	s.appendCapture(c)
}

func (s *Store) OnConnClose(sessionID string, cc wire.ConnClose) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cs, ok := s.conns[cc.ConnID]
	if !ok {
		return
	}

	// Emit anything the parsers were still holding, such as a response body
	// that was delimited by the close itself.
	process := ""
	if sess, ok := s.sessions[sessionID]; ok {
		process = sess.Process
	}
	ts := time.Unix(0, int64(cc.TS))
	for _, m := range cs.parser.Flush(ts) {
		d := wire.Data{ConnID: cc.ConnID, TS: cc.TS}
		if m.Request {
			d.Dir = wire.DirOut
		} else {
			d.Dir = wire.DirIn
		}
		s.storeCapture(sessionID, process, d, m, cs)
	}

	delete(s.conns, cc.ConnID)
	if sess, ok := s.sessions[sessionID]; ok && sess.Conns > 0 {
		sess.Conns--
		copy := *sess
		s.publish(Event{Kind: "session", Session: &copy})
	}
}

func (s *Store) OnStats(sessionID string, st wire.Stats) {
	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.sessions[sessionID]
	if !ok {
		return
	}
	sess.Dropped = st.FramesDrop
	sess.LastSeen = time.Now()
	copy := *sess
	s.publish(Event{Kind: "session", Session: &copy})
}

// OnMalformed records that the viewer failed to decode a frame from this
// session. Surfaced in the UI because it means captures are being lost.
func (s *Store) OnMalformed(sessionID string, count uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.sessions[sessionID]
	if !ok {
		return
	}
	sess.Malformed = count
	copy := *sess
	s.publish(Event{Kind: "session", Session: &copy})
}

// OnHeld records a segment the agent is blocking on and notifies the UI. The
// host is looked up from the connection so the operator sees where the request
// is going. The agent is fail-open: if the operator never resolves this, the
// target forwards it unmodified after TimeoutMS, and a later OnAgentGone or a
// resolve clears it.
func (s *Store) OnHeld(sessionID string, h wire.Held) {
	s.mu.Lock()
	defer s.mu.Unlock()

	dir := "in"
	if h.Dir == wire.DirOut {
		dir = "out"
	}

	host := ""
	if cs, ok := s.conns[h.ConnID]; ok && cs.parser != nil {
		host = cs.parser.Remote
	}
	process := ""
	if sess, ok := s.sessions[sessionID]; ok {
		process = sess.Process
		sess.LastSeen = time.Now()
	}

	item := &Held{
		HoldID:    h.HoldID,
		SessionID: sessionID,
		ConnID:    h.ConnID,
		PID:       h.PID,
		TID:       h.TID,
		Dir:       dir,
		Host:      host,
		Process:   process,
		Seq:       h.Seq,
		TS:        time.Unix(0, int64(h.TS)),
		TimeoutMS: h.TimeoutMS,
	}
	if len(h.Data) > MaxStoredRaw {
		item.Data = append([]byte(nil), h.Data[:MaxStoredRaw]...)
	} else if len(h.Data) > 0 {
		item.Data = append([]byte(nil), h.Data...)
	}

	// A reconnecting agent may resend a hold id; replace rather than duplicate.
	for i, ex := range s.held {
		if ex.SessionID == sessionID && ex.HoldID == h.HoldID {
			s.held[i] = item
			cp := *item
			s.publish(Event{Kind: "held", Held: &cp})
			return
		}
	}
	s.held = append(s.held, item)
	cp := *item
	s.publish(Event{Kind: "held", Held: &cp})
}

// PendingHeld returns a snapshot of the held queue, optionally filtered to one
// session. Oldest first, so the UI shows them in arrival order.
func (s *Store) PendingHeld(sessionID string) []Held {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Held, 0, len(s.held))
	for _, h := range s.held {
		if sessionID != "" && h.SessionID != sessionID {
			continue
		}
		out = append(out, *h)
	}
	return out
}

// ResolveHeld removes a held item from the queue and reports whether it was
// found. The caller is responsible for actually sending the RESOLVE frame to
// the agent; this only updates the shared view so other operators see it leave
// the queue. A miss means the segment already timed out (auto-forwarded) and
// its item was cleared, which the caller surfaces honestly.
func (s *Store) ResolveHeld(sessionID string, holdID uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, h := range s.held {
		if h.SessionID == sessionID && h.HoldID == holdID {
			s.held = append(s.held[:i], s.held[i+1:]...)
			s.publish(Event{Kind: "heldGone", Held: &Held{HoldID: holdID, SessionID: sessionID}})
			return true
		}
	}
	return false
}

// OnAgentGone marks a session as no longer live and releases its connections.
func (s *Store) OnAgentGone(sessionID string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for id, cs := range s.conns {
		if cs.sessionID == sessionID {
			delete(s.conns, id)
		}
	}
	// Any held segments for this session have already failed open on the target
	// (the connection carrying their RESOLVE is gone), so drop them from the
	// queue and tell the UI.
	kept := s.held[:0]
	for _, h := range s.held {
		if h.SessionID == sessionID {
			s.publish(Event{Kind: "heldGone", Held: &Held{HoldID: h.HoldID, SessionID: sessionID}})
			continue
		}
		kept = append(kept, h)
	}
	s.held = kept

	sess, ok := s.sessions[sessionID]
	if !ok {
		return
	}
	sess.Live = false
	sess.Conns = 0
	copy := *sess
	s.publish(Event{Kind: "session", Session: &copy})
}
