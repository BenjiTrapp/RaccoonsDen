//go:build !relayalt

package rlymesh

// WHAT THE RELAY MESH DOES IN A BUILD WITHOUT THE TAG.
//
// Every entry point that would reach for a TURN allocation, a QUIC session
// over one, or the multiaddr protocol that addresses one must answer
// ErrNotCompiled. Not a zero value a caller might use, not a panic, and not
// silence: a kit that reported itself healthy while being reachable by nobody
// is the failure this half exists to prevent.
//
// The refusal an OPERATOR sees does not land here. pkg/node calls Register
// before it builds anything, so `-transport rly` on an untagged kit fails at
// startup with the capability-unavailable prefix intact —
// pkg/node/rly_off_test.go asserts that, and its header records why the
// position matters: fx wraps an error returned from a libp2p constructor, and
// the wrapping puts its own text in front of the prefix. These tests are the
// layer below that: they say that every other door is shut too, for the caller
// that reaches one directly.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	ma "github.com/multiformats/go-multiaddr"
)

func TestStubsReturnErrNotCompiled(t *testing.T) {
	ctx := context.Background()
	relayed := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 7), Port: 55105}

	if err := Register("a-psk"); !errors.Is(err, ErrNotCompiled) {
		t.Errorf("Register error = %v, want ErrNotCompiled", err)
	}
	if m, err := Multiaddr(relayed); !errors.Is(err, ErrNotCompiled) || m != nil {
		t.Errorf("Multiaddr = (%v, %v), want (nil, ErrNotCompiled)", m, err)
	}
	if m, err := FullMultiaddr(relayed, "12D3KooWAbc"); !errors.Is(err, ErrNotCompiled) || m != nil {
		t.Errorf("FullMultiaddr = (%v, %v), want (nil, ErrNotCompiled)", m, err)
	}
	if a, err := RelayedFromMultiaddr(nil); !errors.Is(err, ErrNotCompiled) || a != nil {
		t.Errorf("RelayedFromMultiaddr = (%v, %v), want (nil, ErrNotCompiled)", a, err)
	}

	for name, cfg := range map[string]Config{
		"zero": {},
		"fully populated": {
			PSK:       "a-psk",
			Host:      "relay.example",
			Lifetime:  Persistent,
			SelfLabel: "0123456789ab",
		},
	} {
		m, err := New(ctx, cfg, make(ed25519.PrivateKey, ed25519.PrivateKeySize))
		if !errors.Is(err, ErrNotCompiled) {
			t.Errorf("New(%s config) error = %v, want ErrNotCompiled", name, err)
		}
		if m != nil {
			t.Errorf("New(%s config) returned a Mesh alongside its error", name)
		}
	}

	if a, err := Allocate(ctx, "relay.example", &Creds{Username: "u", Password: "p"}); !errors.Is(err, ErrNotCompiled) || a != nil {
		t.Errorf("Allocate = (%v, %v), want (nil, ErrNotCompiled)", a, err)
	}
	if s, err := NewSession(nil, make(ed25519.PrivateKey, ed25519.PrivateKeySize), time.Minute); !errors.Is(err, ErrNotCompiled) || s != nil {
		t.Errorf("NewSession = (%v, %v), want (nil, ErrNotCompiled)", s, err)
	}
}

// The methods, which a caller reaches on a value it already holds —
// NodeConfig.RlyMeshFunc returns a *Mesh in untagged code, so a nil one is
// ordinary rather than exotic. Each must refuse, and none may panic, on both
// the nil pointer and the zero value.
func TestStubMethodsRefuseAndNeverPanic(t *testing.T) {
	ctx := context.Background()
	key := make(ed25519.PublicKey, ed25519.PublicKeySize)

	for name, m := range map[string]*Mesh{"nil": nil, "zero": {}} {
		t.Run("mesh/"+name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panicked: %v", r)
				}
			}()
			if err := m.Open(ctx, "0123456789ab"); !errors.Is(err, ErrNotCompiled) {
				t.Errorf("Open error = %v, want ErrNotCompiled", err)
			}
			if a, ok := m.Addr(); ok || a != nil {
				t.Errorf("Addr = (%v, %v), want (nil, false)", a, ok)
			}
			if m.Signaled("0123456789ab") {
				t.Error("Signaled is true in a build with no signaling")
			}
			if a, ok := m.Learned("0123456789ab"); ok || a != nil {
				t.Errorf("Learned = (%v, %v), want (nil, false)", a, ok)
			}
			m.Invalidate("0123456789ab")
			m.PreWarm("0123456789ab")
			if c, err := m.Dial(ctx, "0123456789ab", nil, key); !errors.Is(err, ErrNotCompiled) || c != nil {
				t.Errorf("Dial = (%v, %v), want (nil, ErrNotCompiled)", c, err)
			}
			// A listener rather than nil, so a caller that ignored New's
			// error meets ErrNotCompiled in Accept instead of dereferencing
			// nil. pkg/yggmesh/mesh_off.go's deadListener is the precedent.
			l := m.Listener()
			if l == nil {
				t.Fatal("Listener() is nil; a caller would dereference it")
			}
			if c, err := l.Accept(); !errors.Is(err, ErrNotCompiled) || c != nil {
				t.Errorf("Listener().Accept = (%v, %v), want (nil, ErrNotCompiled)", c, err)
			}
			if l.Addr() == nil {
				t.Error("Listener().Addr() is nil; net/http-shaped callers print it")
			}
			if err := l.Close(); err != nil {
				t.Errorf("Listener().Close = %v, want nil: closing nothing succeeds", err)
			}
			if err := m.Close(); err != nil {
				t.Errorf("Close = %v, want nil: closing a mesh that was never opened succeeds", err)
			}
		})
	}

	for name, a := range map[string]*Alloc{"nil": nil, "zero": {}} {
		t.Run("alloc/"+name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panicked: %v", r)
				}
			}()
			if r := a.Relayed(); r != nil {
				t.Errorf("Relayed = %v, want nil", r)
			}
			pc := a.PacketConn()
			if pc == nil {
				t.Fatal("PacketConn() is nil; a caller would dereference it")
			}
			if _, _, err := pc.ReadFrom(make([]byte, 1)); !errors.Is(err, ErrNotCompiled) {
				t.Errorf("PacketConn().ReadFrom error = %v, want ErrNotCompiled", err)
			}
			if _, err := pc.WriteTo([]byte("x"), &net.UDPAddr{}); !errors.Is(err, ErrNotCompiled) {
				t.Errorf("PacketConn().WriteTo error = %v, want ErrNotCompiled", err)
			}
			if err := a.Permit(&net.UDPAddr{}); !errors.Is(err, ErrNotCompiled) {
				t.Errorf("Permit error = %v, want ErrNotCompiled", err)
			}
			if err := a.Close(); err != nil {
				t.Errorf("Close = %v, want nil", err)
			}
		})
	}

	for name, s := range map[string]*Session{"nil": nil, "zero": {}} {
		t.Run("session/"+name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panicked: %v", r)
				}
			}()
			if c, err := s.Dial(ctx, &net.UDPAddr{}, key); !errors.Is(err, ErrNotCompiled) || c != nil {
				t.Errorf("Dial = (%v, %v), want (nil, ErrNotCompiled)", c, err)
			}
			if c, err := s.Accept(ctx); !errors.Is(err, ErrNotCompiled) || c != nil {
				t.Errorf("Accept = (%v, %v), want (nil, ErrNotCompiled)", c, err)
			}
			if err := s.Close(); err != nil {
				t.Errorf("Close = %v, want nil", err)
			}
		})
	}
}

// The two predicates that have no error to refuse with. Both must answer the
// state of a build that has no relay, and "no" is that state: there is no
// address this node could reach over a relay it does not have, so no address
// is a relay address. pkg/transport/rly_off.go's IsRlyAddr says the same for
// the same reason, and pkg/node's exclusivity logic is built on both: a stub
// answering true would hand a relay-only node a peerstore full of addresses
// nothing can dial.
func TestTheAddressPredicatesAnswerNo(t *testing.T) {
	addr, err := ma.NewMultiaddr("/ip4/203.0.113.7/udp/55105/quic-v1")
	if err != nil {
		t.Fatal(err)
	}
	if IsRelayAddr(addr) {
		t.Error("IsRelayAddr is true in a build with no relay transport")
	}
	if IsRelayAddr(nil) {
		t.Error("IsRelayAddr(nil) is true")
	}
	if n := ProtocolName("a-psk"); n != "" {
		t.Errorf("ProtocolName = %q, want \"\": there is no protocol in this build's table to name, and a name that cannot be parsed back is worse than none", n)
	}
}

// The two pure value types, which are the one place in this half where a stub
// echoes rather than refuses — and the place where that choice needs pinning,
// because nothing else in the tree consumes them untagged (the only use of
// rlymesh.Lifetime outside this package is in pkg/transport's TAGGED test), so
// a drifted answer would be noticed by nobody.
//
// WorkWindow echoes its own two integers, because an operator printing a
// configuration should get its configuration back in either build and there is
// nothing of the relay in "22-6". Lifetime does not: its two names describe
// postures this build cannot take, so String renders the numeric form the
// tagged String gives a value it does not recognise. Contains and Until are
// refusals wearing a non-error signature — see their docs for why 0 is the
// right "no window to wait for".
func TestTheValueTypesEchoRatherThanInvent(t *testing.T) {
	night := WorkWindow{Start: 22, End: 6}
	if got, want := night.String(), "22-6"; got != want {
		t.Errorf("WorkWindow.String = %q, want %q: the caller's own window, echoed", got, want)
	}
	noon := time.Date(2026, 11, 7, 12, 0, 0, 0, time.Local)
	for _, w := range []WorkWindow{{Start: 8, End: 20}, night} {
		if w.Contains(noon) {
			t.Errorf("WorkWindow%v.Contains(noon) is true; this build may run the relay in no hour at all", w)
		}
		if d := w.Until(noon); d != 0 {
			t.Errorf("WorkWindow%v.Until(noon) = %v, want 0: nothing here is waiting for a window to open, and a sleep would end with the transport still missing", w, d)
		}
	}
	for l, want := range map[Lifetime]string{Burst: "Lifetime(0)", Persistent: "Lifetime(1)"} {
		if got := l.String(); got != want {
			t.Errorf("Lifetime(%d).String = %q, want %q: naming a posture this build cannot take would be the stub asserting one", int(l), got, want)
		}
	}
}

// DefaultRelayHost is the one declaration whose VALUE deliberately differs
// between the halves, and this is the assertion that it does. The name is here
// so callers compile; the hostname is not, because carrying it is exactly what
// the relayalt tag exists to avoid and the whole justification for the tag is
// the string table rather than the binary size.
//
// Narrow by construction: it reads this build's constant, so it cannot see a
// literal arriving from elsewhere. The artefact gate that reads a built
// binary's strings is a separate task's.
func TestDefaultRelayHostIsEmptyHere(t *testing.T) {
	if DefaultRelayHost != "" {
		t.Errorf("DefaultRelayHost = %q in an untagged build; the name is for parity, the value is the detection signal the tag withholds", DefaultRelayHost)
	}
}

// Nothing this half produces may name the technique. The errors are the one
// thing from this package that reaches an operator's console and a controller's
// log in an untagged build, so they are the one thing an untagged artefact
// definitely carries.
func TestTheStubErrorsNameNoRelayAPI(t *testing.T) {
	for _, e := range []error{ErrNotCompiled, ErrAlreadyRegistered, ErrNoPSK, ErrNoAllocation, ErrNotSignaled} {
		for _, bad := range relayAPIStrings {
			if strings.Contains(e.Error(), bad) {
				t.Errorf("%q contains %q", e, bad)
			}
		}
	}
}
