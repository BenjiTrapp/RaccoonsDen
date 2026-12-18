package relay

import (
	"fmt"
	"sync"
)

// Manager holds authenticated relay sessions available for hijack. The SOCKS
// layer picks a session (auto-select when there is exactly one, else the
// operator chooses) and routes browser traffic through its Hijacker.
type Manager struct {
	mu       sync.Mutex
	sessions map[string]*RelaySession
	seq      int
}

// NewManager creates an empty session manager.
func NewManager() *Manager {
	return &Manager{sessions: map[string]*RelaySession{}}
}

// nextID returns a short monotonic session id. Caller holds mu.
func (m *Manager) nextID() string {
	m.seq++
	return fmt.Sprintf("s%d", m.seq)
}

// Add registers an authenticated session and returns its id. Non-authenticated
// sessions are rejected — the manager only tracks hijackable relays.
func (m *Manager) Add(s *RelaySession) (string, error) {
	if !s.Authenticated() {
		return "", fmt.Errorf("relay: refusing to track non-authenticated session")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if s.ID == "" {
		s.ID = m.nextID()
	}
	m.sessions[s.ID] = s
	return s.ID, nil
}

// Get returns a session by id.
func (m *Manager) Get(id string) (*RelaySession, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	return s, ok
}

// Auto returns the sole session when exactly one is tracked (GhostSurf's
// auto-select). With zero or several, ok is false and the caller must pick.
func (m *Manager) Auto() (*RelaySession, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.sessions) == 1 {
		for _, s := range m.sessions {
			return s, true
		}
	}
	return nil, false
}

// SessionInfo is a redacted view for listing (no token material is ever stored).
type SessionInfo struct {
	ID         string
	VictimHint string
	Challenge  string // hex of the relayed server challenge (for audit correlation)
}

// List returns redacted metadata for all tracked sessions.
func (m *Manager) List() []SessionInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]SessionInfo, 0, len(m.sessions))
	for id, s := range m.sessions {
		c := s.Challenge()
		out = append(out, SessionInfo{
			ID:         id,
			VictimHint: s.VictimHint,
			Challenge:  fmt.Sprintf("%x", c),
		})
	}
	return out
}

// Remove drops and closes a session.
func (m *Manager) Remove(id string) {
	m.mu.Lock()
	s := m.sessions[id]
	delete(m.sessions, id)
	m.mu.Unlock()
	if s != nil {
		s.Close()
	}
}

// CloseAll tears down every tracked session (post-engagement scrub).
func (m *Manager) CloseAll() {
	m.mu.Lock()
	all := m.sessions
	m.sessions = map[string]*RelaySession{}
	m.mu.Unlock()
	for _, s := range all {
		s.Close()
	}
}
