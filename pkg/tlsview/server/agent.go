// Package server accepts agent connections, serves the HTTP API, and pushes
// live updates to the browser.
package server

import (
	"errors"
	"io"
	"log"
	"net"
	"strconv"
	"sync"
	"time"

	"internal/sync-mesh/pkg/tlsview/auth"
	"internal/sync-mesh/pkg/tlsview/rules"
	"internal/sync-mesh/pkg/tlsview/store"
	"internal/sync-mesh/pkg/tlsview/wire"
)

// AgentHub owns every agent connection and the rule set they share.
type AgentHub struct {
	store *store.Store
	rules *rules.Set
	auth  *auth.Guard

	mu     sync.Mutex
	agents map[int]*agentConn
	nextID int
}

type agentConn struct {
	id   int
	conn net.Conn
	// writeMu serialises frames to this agent. Rule pushes come from the API
	// goroutine while the reader runs elsewhere. It also guards the malformed
	// counters, which only the reader touches but the log path reads.
	writeMu   sync.Mutex
	sessionID string
	// malformed counts frames we could not decode, so a protocol mismatch is
	// visible instead of silent.
	malformed       uint64
	malformedLogged int
}

// maxMalformedLogs bounds how many decode failures one agent may log before we
// stop repeating ourselves.
const maxMalformedLogs = 3

func NewAgentHub(st *store.Store, rs *rules.Set, g *auth.Guard) *AgentHub {
	return &AgentHub{
		store:  st,
		rules:  rs,
		auth:   g,
		agents: make(map[int]*agentConn),
	}
}

// Listen accepts agents until the listener is closed.
func (h *AgentHub) Listen(ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go h.serve(conn)
	}
}

// ServeConn drives one agent over an already-established connection, running the
// same authenticate-then-decode loop as Listen but without owning a listener. It
// is the entry point for transports that hand the hub a single duplex byte stream
// (e.g. a mesh stream bridged in over IPC) rather than accepting sockets itself.
// It blocks until the connection ends.
func (h *AgentHub) ServeConn(conn net.Conn) { h.serve(conn) }

func (h *AgentHub) serve(conn net.Conn) {
	ac := &agentConn{conn: conn}

	h.mu.Lock()
	ac.id = h.nextID
	h.nextID++
	h.agents[ac.id] = ac
	h.mu.Unlock()

	defer func() {
		h.mu.Lock()
		delete(h.agents, ac.id)
		sessionID := ac.sessionID
		h.mu.Unlock()
		conn.Close()
		if sessionID != "" {
			h.store.OnAgentGone(sessionID)
		}
	}()

	if tc, ok := conn.(*net.TCPConn); ok {
		tc.SetNoDelay(true)
	}

	log.Printf("agent connected from %s", conn.RemoteAddr())

	/*
	 * An agent must authenticate before anything it says is believed.
	 *
	 * Without this gate a client could simply skip HELLO and send DATA frames
	 * straight into the store: the token check only ran on HELLO, so every other
	 * frame type was accepted unauthenticated. The agent's own reconnect logic
	 * exposed it by replaying queued frames from a dropped connection ahead of
	 * the new HELLO.
	 */
	authenticated := false

	rd := wire.NewReader(conn)
	for {
		f, err := rd.ReadFrame()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				log.Printf("agent %s: %v", conn.RemoteAddr(), err)
			}
			return
		}

		if !authenticated && f.Type != wire.TypeHello {
			log.Printf("agent %s: sent a %s frame before authenticating, closing",
				conn.RemoteAddr(), frameName(f.Type))
			return
		}

		switch f.Type {
		case wire.TypeHello:
			hello, err := wire.DecodeHello(f.Payload)
			if err != nil {
				log.Printf("agent %s: bad hello: %v", conn.RemoteAddr(), err)
				return
			}
			// Authenticate before the session exists, so an unauthorised
			// agent leaves no trace in the UI beyond the log line.
			if !h.auth.Check(hello.Token) {
				log.Printf("agent %s: rejected, token missing or wrong "+
					"(pid=%d process=%q). Pass TLSI_TOKEN to the target process.",
					conn.RemoteAddr(), hello.PID, hello.Process)
				return
			}

			authenticated = true
			sid := h.store.OnHello(hello)

			h.mu.Lock()
			ac.sessionID = sid
			h.mu.Unlock()

			log.Printf("agent %s: pid=%d process=%q engines=%q",
				conn.RemoteAddr(), hello.PID, hello.Process, hello.Engines)

			// A reconnecting agent starts with an empty rule set, so send the
			// current one immediately rather than waiting for the next edit.
			if err := ac.writeRules(h.rules.Encode()); err != nil {
				log.Printf("agent %s: initial rule push failed: %v", conn.RemoteAddr(), err)
				return
			}

		case wire.TypeConnOpen:
			o, err := wire.DecodeConnOpen(f.Payload)
			if err != nil {
				ac.reportMalformed(h, "CONN_OPEN", err)
				continue
			}
			h.store.OnConnOpen(ac.session(), o)

		case wire.TypeData:
			d, err := wire.DecodeData(f.Payload)
			if err != nil {
				ac.reportMalformed(h, "DATA", err)
				continue
			}
			// Attribute the change before storing, so the counter beside each
			// rule in the UI reflects what the agent actually applied.
			for _, id := range d.RuleIDs {
				h.rules.RecordHit(id)
			}
			h.store.OnData(ac.session(), d, f.Flags&wire.FlagModified != 0)

		case wire.TypeConnClose:
			cc, err := wire.DecodeConnClose(f.Payload)
			if err != nil {
				ac.reportMalformed(h, "CONN_CLOSE", err)
				continue
			}
			h.store.OnConnClose(ac.session(), cc)

		case wire.TypeStats:
			st, err := wire.DecodeStats(f.Payload)
			if err != nil {
				ac.reportMalformed(h, "STATS", err)
				continue
			}
			h.store.OnStats(ac.session(), st)

		case wire.TypeHeld:
			held, err := wire.DecodeHeld(f.Payload)
			if err != nil {
				ac.reportMalformed(h, "HELD", err)
				continue
			}
			h.store.OnHeld(ac.session(), held)

		case wire.TypePing:
			// Liveness only.
		}
	}
}

func (ac *agentConn) session() string { return ac.sessionID }

// frameName labels a frame type for log messages.
func frameName(t uint8) string {
	switch t {
	case wire.TypeHello:
		return "HELLO"
	case wire.TypeConnOpen:
		return "CONN_OPEN"
	case wire.TypeData:
		return "DATA"
	case wire.TypeConnClose:
		return "CONN_CLOSE"
	case wire.TypeStats:
		return "STATS"
	case wire.TypeRules:
		return "RULES"
	case wire.TypePing:
		return "PING"
	case wire.TypeHeld:
		return "HELD"
	case wire.TypeResolve:
		return "RESOLVE"
	case wire.TypeReplay:
		return "REPLAY"
	default:
		return "type " + strconv.Itoa(int(t))
	}
}

/*
 * reportMalformed makes a protocol mismatch loud.
 *
 * These paths used to swallow decode errors with a bare continue. When the DATA
 * frame layout gained a field and one encoder was not updated, the result was a
 * viewer that connected, greeted the agent, and then silently recorded nothing
 * at all. Total silence is the worst possible response to a version skew, so
 * every failure is now logged and counted into the session the UI shows.
 *
 * The log is rate limited: a genuinely desynced agent would otherwise produce a
 * line per frame.
 */
func (ac *agentConn) reportMalformed(h *AgentHub, kind string, err error) {
	ac.writeMu.Lock()
	ac.malformed++
	n := ac.malformed
	first := ac.malformedLogged < maxMalformedLogs
	if first {
		ac.malformedLogged++
	}
	ac.writeMu.Unlock()

	if first {
		log.Printf("agent %s: malformed %s frame (#%d): %v. "+
			"The agent and viewer protocol versions do not agree.",
			ac.conn.RemoteAddr(), kind, n, err)
		if n == maxMalformedLogs {
			log.Printf("agent %s: further malformed frames will not be logged",
				ac.conn.RemoteAddr())
		}
	}
	if sid := ac.session(); sid != "" {
		h.store.OnMalformed(sid, n)
	}
}

// writeRules sends one TLSI_FRAME_RULES frame.
func (ac *agentConn) writeRules(payload []byte) error {
	return ac.writeFrame(wire.EncodeFrame(wire.TypeRules, 0, payload))
}

// writeFrame sends one fully-built frame under the per-agent write lock with a
// bounded deadline, so a stuck socket cannot pin the caller (the API goroutine).
func (ac *agentConn) writeFrame(frame []byte) error {
	ac.writeMu.Lock()
	defer ac.writeMu.Unlock()
	if err := ac.conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	_, err := ac.conn.Write(frame)
	ac.conn.SetWriteDeadline(time.Time{})
	return err
}

// BroadcastRules pushes the current rule set to every connected agent.
func (h *AgentHub) BroadcastRules() {
	payload := h.rules.Encode()

	h.mu.Lock()
	targets := make([]*agentConn, 0, len(h.agents))
	for _, ac := range h.agents {
		targets = append(targets, ac)
	}
	h.mu.Unlock()

	for _, ac := range targets {
		if err := ac.writeRules(payload); err != nil {
			log.Printf("rule push to %s failed: %v", ac.conn.RemoteAddr(), err)
		}
	}
}

// SendResolve delivers a pre-built RESOLVE frame to the agent that owns
// sessionID. It is a targeted counterpart to BroadcastRules: a held segment
// belongs to exactly one agent connection, so a broadcast would be both wrong
// (other agents would see an unknown hold id) and wasteful. Returns an error if
// no live agent matches — the segment has almost certainly already failed open
// by the time that happens, which the caller surfaces to the operator.
func (h *AgentHub) SendResolve(sessionID string, frame []byte) error {
	return h.sendToSession(sessionID, frame,
		"(the held segment may have already timed out and been forwarded)")
}

// SendReplay delivers a pre-built REPLAY frame (Repeater) to the agent that owns
// sessionID. Like SendResolve it is targeted, not broadcast: a replay belongs to
// exactly one forward-proxy session (the only agent that can dial an upstream).
// Returns an error if no live agent matches — the proxy session has ended.
func (h *AgentHub) SendReplay(sessionID string, frame []byte) error {
	return h.sendToSession(sessionID, frame,
		"(no active proxy session — Repeater needs a running `proxy` agent)")
}

// sendToSession writes a fully-built server->agent frame to the single agent
// connection that owns sessionID. hint is appended to the not-found error so the
// caller can explain why delivery failed for the specific frame kind.
func (h *AgentHub) sendToSession(sessionID string, frame []byte, hint string) error {
	h.mu.Lock()
	var target *agentConn
	for _, ac := range h.agents {
		if ac.sessionID == sessionID {
			target = ac
			break
		}
	}
	h.mu.Unlock()

	if target == nil {
		return errors.New("no live agent for session " + sessionID + " " + hint)
	}
	return target.writeFrame(frame)
}

func (h *AgentHub) AgentCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.agents)
}
