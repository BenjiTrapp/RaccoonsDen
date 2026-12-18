//go:build meshalt

package yggmesh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"slices"
	"sync"
	"testing"
	"time"
)

// acceptAndClose drains m's listener for the life of the test.
func acceptAndClose(m *Mesh) {
	ln := m.Listener()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
}

// sortedPrivs is three private keys in ascending order of public key.
func sortedPrivs(t *testing.T) []ed25519.PrivateKey {
	t.Helper()
	privs := []ed25519.PrivateKey{newPriv(t), newPriv(t), newPriv(t)}
	slices.SortFunc(privs, func(x, y ed25519.PrivateKey) int {
		return bytes.Compare(x.Public().(ed25519.PublicKey), y.Public().(ed25519.PublicKey))
	})
	return privs
}

// A dial to a node two hops away must not depend on the path to it being known
// when the dial starts. The overlay tree root is the node with the smallest
// key, and a dial from the root was the case that lost its handshake: A holds
// the smallest key here, and reaches B only through H.
//
// This test guards the overlay's debug lookup logger. That is the unstable
// upstream API that newSession hooks so a responder looks up its way back
// (lookupForCallers). The guard has two parts:
//   - It first asserts that B's real hook recorded a lookup for B sent by A.
//     That fails every time the hook stops firing, or stops reporting the
//     sender and target.
//   - The dial then shows what the hook buys: 0/40 failures with the hook,
//     about 25/40 without it.
//
// If it starts failing, suspect the hook's behaviour after an upstream change
// before the dial path. Do not weaken it, retry it, or skip it to make it pass.
func TestDial_TwoHopsFromTheRoot(t *testing.T) {
	privs := sortedPrivs(t)
	h := newMesh(t, Config{PrivKey: privs[1], Listen: []string{"tls://127.0.0.1:0"}})
	a := newMesh(t, Config{PrivKey: privs[0], Peers: []string{peeringTo(t, h, "")}})
	b := newMesh(t, Config{PrivKey: privs[2], Peers: []string{peeringTo(t, h, "")}})
	heardA := make(chan struct{})
	var once sync.Once
	aKey := a.PublicKey()
	onCaller := func(from ed25519.PublicKey) {
		if from.Equal(aKey) {
			once.Do(func() { close(heardA) })
		}
	}
	b.sess.recorded.Store(&onCaller)
	if !waitPeered(t, h, a, 10*time.Second) || !waitPeered(t, h, b, 10*time.Second) {
		t.Fatal("A and B never both peered with H")
	}
	for _, m := range []*Mesh{h, a, b} {
		acceptAndClose(m)
	}

	dial := func(from, to *Mesh) (time.Duration, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		start := time.Now()
		c, err := from.DialContext(ctx, to.PublicKey())
		if err == nil {
			_ = c.Close()
		}
		return time.Since(start).Round(time.Millisecond), err
	}
	for _, d := range []struct {
		name     string
		from, to *Mesh
	}{{"A->H", a, h}, {"B->H", b, h}} {
		if took, err := dial(d.from, d.to); err != nil {
			t.Fatalf("%s: DialContext after %v: %v", d.name, took, err)
		}
	}
	took, err := dial(a, b)
	// Checked before the dial's result, so that a dead hook is reported
	// whatever the routing did.
	select {
	case <-heardA:
	case <-time.After(2 * time.Second):
		t.Error("B's lookup hook never recorded a lookup for B from A: the overlay's debug lookup logger no longer fires, or no longer reports sender and target")
	}
	if err != nil {
		t.Fatalf("A->B: DialContext after %v: %v", took, err)
	}
}

// The wait for a path is bounded by the caller's context and nothing else, and
// leaves no waiter behind.
func TestDial_PathWaitEndsWithTheCallersContext(t *testing.T) {
	m := newMesh(t, Config{})
	const budget = 700 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	start := time.Now()
	_, err := m.DialContext(ctx, newKey(t))
	took := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("dial to a key with no path: err = %v, want the context's deadline", err)
	}
	if took < budget-50*time.Millisecond || took > budget+time.Second {
		t.Fatalf("dial returned after %v, want about the caller's %v", took, budget)
	}
	m.sess.pathMu.Lock()
	n := len(m.sess.pathWait)
	m.sess.pathMu.Unlock()
	if n != 0 {
		t.Fatalf("%d path waiters left behind after the dial returned", n)
	}
}

// Close ends a dial that is waiting for a path, rather than leaving it to the
// caller's context.
func TestDial_PathWaitEndsAtClose(t *testing.T) {
	m := newMesh(t, Config{})
	key := newKey(t)
	errc := make(chan error, 1)
	go func() {
		_, err := m.DialContext(context.Background(), key)
		errc <- err
	}()
	waiting := func() bool {
		m.sess.pathMu.Lock()
		defer m.sess.pathMu.Unlock()
		return len(m.sess.pathWait) > 0
	}
	for deadline := time.Now().Add(5 * time.Second); !waiting(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the dial never started waiting for a path")
		}
	}
	_ = m.Close()
	select {
	case err := <-errc:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("dial waiting for a path, then Close: err = %v, want net.ErrClosed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a dial waiting for a path outlived Close")
	}
}

// Only a lookup for this node, sent by another, makes its sender a caller.
func TestLookupCalled_RecordsOnlyLookupsForThisNode(t *testing.T) {
	m := newMesh(t, Config{})
	self, other, third := m.PublicKey(), newKey(t), newKey(t)
	m.sess.lookupCalled(self, other)  // our own lookup
	m.sess.lookupCalled(other, third) // one we only forward
	m.sess.lookupCalled(self, self)
	m.sess.lookupCalled(other, self) // a node looking for us
	m.sess.pathMu.Lock()
	defer m.sess.pathMu.Unlock()
	if len(m.sess.callers) != 1 {
		t.Fatalf("callers = %d keys, want only the node that looked this one up", len(m.sess.callers))
	}
	if _, ok := m.sess.callers[string(other)]; !ok {
		t.Fatal("the node that looked this one up is not recorded")
	}
}

// The set of callers is capped: a lookup's source is unsigned, so a group
// member could otherwise make this node look up any number of keys.
func TestLookupCalled_CapsTheCallers(t *testing.T) {
	m := newMesh(t, Config{})
	self := m.PublicKey()
	first := newKey(t)
	m.sess.lookupCalled(first, self)
	for range maxCallers + 10 {
		m.sess.lookupCalled(newKey(t), self)
	}
	m.sess.pathMu.Lock()
	n := len(m.sess.callers)
	before := m.sess.callers[string(first)]
	m.sess.pathMu.Unlock()
	if n != maxCallers {
		t.Fatalf("callers = %d, want the cap %d", n, maxCallers)
	}
	// A caller already recorded is still refreshed when the set is full.
	time.Sleep(time.Millisecond)
	m.sess.lookupCalled(first, self)
	m.sess.pathMu.Lock()
	after := m.sess.callers[string(first)]
	m.sess.pathMu.Unlock()
	if !after.After(before) {
		t.Fatal("a known caller was not refreshed once the set was full")
	}
}
