package relay

import (
	"errors"
	"testing"
)

// fakeTarget is an in-memory Target for driving the RelaySession state machine
// without any network. It records the tokens it was handed and returns a
// canned Type-2 challenge.
type fakeTarget struct {
	challenge      []byte
	negErr         error
	authErr        error
	gotType1       []byte
	gotType3       []byte
	closed         bool
	returnNonType2 bool
}

func (f *fakeTarget) Negotiate(type1 []byte) ([]byte, error) {
	f.gotType1 = type1
	if f.negErr != nil {
		return nil, f.negErr
	}
	if f.returnNonType2 {
		return buildNTLM(MsgAuthenticate, nil), nil // wrong type on purpose
	}
	return buildNTLM(MsgChallenge, f.challenge), nil
}

func (f *fakeTarget) Authenticate(type3 []byte) error {
	f.gotType3 = type3
	return f.authErr
}

func (f *fakeTarget) Hijacker() (Hijacker, error) { return nil, errors.New("no hijack in fake") }

func (f *fakeTarget) Close() error { f.closed = true; return nil }

func TestRelaySessionHappyPath(t *testing.T) {
	want := []byte{9, 9, 9, 9, 8, 8, 8, 8}
	ft := &fakeTarget{challenge: want}
	s := NewRelaySession("s1", ft)

	type1 := buildNTLM(MsgNegotiate, nil)
	type2, err := s.OfferChallenge(type1)
	if err != nil {
		t.Fatalf("OfferChallenge: %v", err)
	}
	if mt, _ := MessageType(type2); mt != MsgChallenge {
		t.Fatalf("relayed token is not a CHALLENGE (type %d)", mt)
	}
	if s.Authenticated() {
		t.Fatal("session authenticated before Type-3")
	}
	if got := s.Challenge(); got != [8]byte{9, 9, 9, 9, 8, 8, 8, 8} {
		t.Fatalf("stored challenge = %x, want %x", got, want)
	}

	if err := s.CompleteAuth(buildNTLM(MsgAuthenticate, nil)); err != nil {
		t.Fatalf("CompleteAuth: %v", err)
	}
	if !s.Authenticated() {
		t.Fatal("session not authenticated after Type-3")
	}
	if !bytesEqual(ft.gotType1, type1) {
		t.Fatal("target did not receive the victim's Type-1 verbatim")
	}
}

func TestRelaySessionOrderingEnforced(t *testing.T) {
	s := NewRelaySession("s1", &fakeTarget{challenge: make([]byte, 8)})
	// CompleteAuth before OfferChallenge must be rejected.
	if err := s.CompleteAuth(buildNTLM(MsgAuthenticate, nil)); err == nil {
		t.Fatal("CompleteAuth accepted in init state")
	}
}

func TestRelaySessionRejectsWrongMessageTypes(t *testing.T) {
	s := NewRelaySession("s1", &fakeTarget{challenge: make([]byte, 8)})
	// A Type-3 where a Type-1 is expected.
	if _, err := s.OfferChallenge(buildNTLM(MsgAuthenticate, nil)); err == nil {
		t.Fatal("OfferChallenge accepted a non-NEGOTIATE token")
	}
	// Session must now be in a failed (non-init) state: a subsequent correct
	// Type-1 is refused.
	if _, err := s.OfferChallenge(buildNTLM(MsgNegotiate, nil)); err == nil {
		t.Fatal("OfferChallenge succeeded after a prior failure")
	}
}

func TestRelaySessionTargetNonChallenge(t *testing.T) {
	s := NewRelaySession("s1", &fakeTarget{returnNonType2: true})
	if _, err := s.OfferChallenge(buildNTLM(MsgNegotiate, nil)); err == nil {
		t.Fatal("OfferChallenge accepted a non-CHALLENGE from the target")
	}
}

func TestRelaySessionAuthRejected(t *testing.T) {
	ft := &fakeTarget{challenge: make([]byte, 8), authErr: errors.New("401")}
	s := NewRelaySession("s1", ft)
	if _, err := s.OfferChallenge(buildNTLM(MsgNegotiate, nil)); err != nil {
		t.Fatalf("OfferChallenge: %v", err)
	}
	if err := s.CompleteAuth(buildNTLM(MsgAuthenticate, nil)); err == nil {
		t.Fatal("CompleteAuth masked a target auth rejection")
	}
	if s.Authenticated() {
		t.Fatal("session reported authenticated after target rejection")
	}
}

func TestManagerRejectsUnauthenticated(t *testing.T) {
	m := NewManager()
	s := NewRelaySession("", &fakeTarget{challenge: make([]byte, 8)})
	if _, err := m.Add(s); err == nil {
		t.Fatal("Manager tracked a non-authenticated session")
	}
	if _, ok := m.Auto(); ok {
		t.Fatal("Auto returned a session from an empty manager")
	}
}

func TestManagerAutoSelect(t *testing.T) {
	m := NewManager()
	s := authedSession(t, "s1")
	id, err := m.Add(s)
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	got, ok := m.Auto()
	if !ok || got.ID != id {
		t.Fatalf("Auto did not return the sole session (ok=%v)", ok)
	}
	// A second session disables auto-select.
	if _, err := m.Add(authedSession(t, "s2")); err != nil {
		t.Fatalf("Add second: %v", err)
	}
	if _, ok := m.Auto(); ok {
		t.Fatal("Auto returned a session when several are tracked")
	}
	if got := m.List(); len(got) != 2 {
		t.Fatalf("List = %d sessions, want 2", len(got))
	}
}

// authedSession returns a session already driven to the authenticated state.
func authedSession(t *testing.T, id string) *RelaySession {
	t.Helper()
	s := NewRelaySession(id, &fakeTarget{challenge: make([]byte, 8)})
	if _, err := s.OfferChallenge(buildNTLM(MsgNegotiate, nil)); err != nil {
		t.Fatalf("OfferChallenge: %v", err)
	}
	if err := s.CompleteAuth(buildNTLM(MsgAuthenticate, nil)); err != nil {
		t.Fatalf("CompleteAuth: %v", err)
	}
	return s
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
