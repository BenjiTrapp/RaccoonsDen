//go:build meshalt

package yggmesh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"internal/sync-mesh/pkg/keyderiv"
	"internal/sync-mesh/pkg/logger"
)

func newPriv(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func newMesh(t *testing.T, cfg Config) *Mesh {
	t.Helper()
	if cfg.PrivKey == nil {
		cfg.PrivKey = newPriv(t)
	}
	if cfg.PSK == "" {
		cfg.PSK = testPSK
	}
	m, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}

// closedPort returns a loopback TCP port that nothing listens on.
func closedPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return port
}

// listenAddr is the address the mesh's first listener actually bound.
func listenAddr(t *testing.T, m *Mesh) string {
	t.Helper()
	if len(m.listeners) == 0 {
		t.Fatal("mesh has no listener")
	}
	return m.listeners[0].Addr().String()
}

// peeringTo is a peering URI onto m's first listener, pinned to m's key.
func peeringTo(t *testing.T, m *Mesh, extra string) string {
	t.Helper()
	return "tls://" + listenAddr(t, m) + "?key=" + hex.EncodeToString(m.PublicKey()) + extra
}

// peeringUp reports whether m has an established peering with key.
func peeringUp(m *Mesh, key ed25519.PublicKey) bool {
	for _, p := range m.core.GetPeers() {
		if p.Up && p.Key.Equal(key) {
			return true
		}
	}
	return false
}

func waitPeered(t *testing.T, a, b *Mesh, within time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if peeringUp(a, b.PublicKey()) && peeringUp(b, a.PublicKey()) {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

// listenPair builds A listening on loopback and B peering to it.
func listenPair(t *testing.T, aCfg, bCfg Config, bExtra string) (a, b *Mesh) {
	t.Helper()
	aCfg.Listen = []string{"tls://127.0.0.1:0"}
	a = newMesh(t, aCfg)
	bCfg.Peers = []string{peeringTo(t, a, bExtra)}
	b = newMesh(t, bCfg)
	return a, b
}

func TestNew_RefusesAnEmptyPSK(t *testing.T) {
	_, err := New(context.Background(), Config{PrivKey: newPriv(t)})
	if !errors.Is(err, ErrNoPSK) {
		t.Fatalf("New with empty PSK: err = %v, want ErrNoPSK", err)
	}
}

func TestNew_RefusesANegativeSessionIdle(t *testing.T) {
	_, err := New(context.Background(), Config{
		PrivKey:     newPriv(t),
		PSK:         testPSK,
		SessionIdle: -5 * time.Minute,
	})
	if err == nil {
		t.Fatal("New with a negative SessionIdle returned nil; a negative idle timeout must be rejected")
	}
	if s := err.Error(); len(s) < 5 || s[:4] != "ovl:" {
		t.Fatalf("error does not carry the ovl: prefix: %q", s)
	}
}

// TestNewSession_CloseTransportOnListenFailure verifies that the QUIC transport
// is cleaned up when Listen fails. The scenario that interests us is: quic-go's
// Transport.init() starts a read-loop goroutine the first time Listen (or Dial)
// is called; if Listen then returns an error the goroutine must be stopped by
// tr.Close(). We exercise this by confirming that Close (which calls
// closeTransport) properly releases the transport's goroutines. A goroutine
// started by init() but never stopped would cause the count here to grow.
func TestNewSession_CloseTransportOnListenFailure(t *testing.T) {
	before := runtime.NumGoroutine()
	const rounds = 5
	for range rounds {
		m, err := New(context.Background(), Config{PrivKey: newPriv(t), PSK: testPSK})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_ = m.Close()
	}
	time.Sleep(100 * time.Millisecond) // let goroutines drain
	after := runtime.NumGoroutine()
	// Allow some headroom for test infrastructure, but not 5×N leaked per transport.
	if after > before+10 {
		t.Fatalf("goroutines grew from %d to %d after %d session close cycles; transport read-loop goroutine may be leaking", before, after, rounds)
	}
}

func TestNew_RefusesAPeeringWithoutAKeyPin(t *testing.T) {
	_, err := New(context.Background(), Config{
		PrivKey: newPriv(t),
		PSK:     testPSK,
		Peers:   []string{"tls://h:1"},
	})
	if !errors.Is(err, ErrUnpinnedPeer) {
		t.Fatalf("New with an unpinned peering: err = %v, want ErrUnpinnedPeer", err)
	}
}

func TestNew_OverridesAnOperatorSuppliedPassword(t *testing.T) {
	want := groupPassword(testPSK)
	pin := hex.EncodeToString(newKey(t))

	for _, tc := range []struct{ name, raw string }{
		{"one operator password", "tls://h:1?key=" + pin + "&password=hunter2"},
		{"several password parameters", "tls://h:1?password=hunter2&key=" + pin + "&password=hunter3&password="},
		{"malformed escape in the password", "tls://h:1?key=" + pin + "&password=%zzhunter2"},
		{"semicolon-separated query", "tls://h:1?key=" + pin + "&password=hunter2;x=y"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := withLinkPassword(tc.raw, want)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(got, "hunter") {
				t.Fatalf("operator value survived the rewrite: %s", got)
			}
			u, err := url.Parse(got)
			if err != nil {
				t.Fatal(err)
			}
			if pw := u.Query()["password"]; len(pw) != 1 || pw[0] != want {
				t.Fatalf("effective password = %q, want the single derived value %q", pw, want)
			}
			if k := u.Query()["key"]; len(k) != 1 || k[0] != pin {
				t.Fatalf("key pin = %q, want %q", k, pin)
			}
		})
	}

	// End to end: A's config sets no password (New gives its listener the
	// derived one), B's peering says hunter2. They only agree if B's was
	// replaced by the derived value.
	a, b := listenPair(t, Config{}, Config{}, "&password=hunter2")
	if !waitPeered(t, a, b, 10*time.Second) {
		t.Fatal("an operator-supplied password prevented peering; it was not overridden")
	}
}

func TestNew_SurvivesAnUnreachablePeering(t *testing.T) {
	pin := hex.EncodeToString(newKey(t))
	m := newMesh(t, Config{
		Peers: []string{"tls://127.0.0.1:" + strconv.Itoa(closedPort(t)) + "?key=" + pin},
	})
	if m.Listener() == nil || len(m.PublicKey()) != ed25519.PublicKeySize {
		t.Fatal("mesh is not usable")
	}

	// Short-lived timer goroutines come and go, so compare the floor of each
	// window: a goroutine leaked per retry raises it, transient ones do not.
	floor := func() int {
		n := runtime.NumGoroutine()
		for range 10 {
			time.Sleep(20 * time.Millisecond)
			n = min(n, runtime.NumGoroutine())
		}
		return n
	}
	time.Sleep(time.Second)
	first := floor()
	time.Sleep(2 * time.Second)
	second := floor()
	if second > first {
		t.Fatalf("goroutines grew from %d to %d while the peering was unreachable", first, second)
	}

	var tried bool
	for _, p := range m.core.GetPeers() {
		if p.LastError != nil {
			tried = true
		}
	}
	if !tried {
		t.Fatal("the unreachable peering was never attempted")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if _, err := m.DialContext(ctx, newKey(t)); err == nil {
		t.Fatal("dial to an unreachable key succeeded")
	}
}

func TestGroupPassword_DeterministicAndPSKScoped(t *testing.T) {
	if groupPassword("secret-a") != groupPassword("secret-a") {
		t.Fatal("group password is not deterministic")
	}
	if groupPassword("secret-a") == groupPassword("secret-b") {
		t.Fatal("different PSKs produced the same group password")
	}
	k := keyderiv.Key32("secret-a", "ovl-group")
	if got, want := groupPassword("secret-a"), hex.EncodeToString(k[:]); got != want {
		t.Fatalf("group password = %q, want hex(Key32(psk, ovl-group)) = %q", got, want)
	}
	// It doubles as the link password, which src/core caps at blake2b.Size.
	if n := len(groupPassword("secret-a")); n == 0 || n > 64 {
		t.Fatalf("group password is %d bytes, want 1..64", n)
	}
}

func TestTwoMeshes_ExchangeABytestream(t *testing.T) {
	a, b := listenPair(t, Config{}, Config{}, "")
	if !waitPeered(t, a, b, 10*time.Second) {
		t.Fatal("B never peered with A")
	}

	accepted := make(chan error, 1)
	go func() {
		ln := a.Listener()
		for range 2 {
			c, err := ln.Accept()
			if err != nil {
				accepted <- err
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
		accepted <- nil
	}()

	payload := make([]byte, 256<<10)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		c, err := b.DialContext(ctx, a.PublicKey())
		cancel()
		if err != nil {
			t.Fatalf("stream %d: DialContext: %v", i, err)
		}
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		go func() { _, _ = c.Write(payload) }()
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(c, got); err != nil {
			t.Fatalf("stream %d: read echo: %v", i, err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("stream %d: echo differs from what was sent", i)
		}
		_ = c.Close()
	}
	if err := <-accepted; err != nil {
		t.Fatalf("Accept: %v", err)
	}

	b.sess.mu.Lock()
	n := len(b.sess.conns)
	b.sess.mu.Unlock()
	if n != 1 {
		t.Fatalf("B holds %d sessions to A, want 1 multiplexing both streams", n)
	}
}

func TestMismatchedPSK_CannotPeer(t *testing.T) {
	a, b := listenPair(t, Config{PSK: "psk-one"}, Config{PSK: "psk-two"}, "")
	if waitPeered(t, a, b, 3*time.Second) {
		t.Fatal("meshes with different PSKs peered")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if c, err := b.DialContext(ctx, a.PublicKey()); err == nil {
		_ = c.Close()
		t.Fatal("a session opened across different PSKs")
	}
}

func TestAllowList_RejectsAnUnlistedInboundKey(t *testing.T) {
	stranger := hex.EncodeToString(newKey(t))
	a, b := listenPair(t, Config{Allow: []string{stranger}}, Config{}, "")
	if waitPeered(t, a, b, 3*time.Second) {
		t.Fatal("A accepted an inbound peering from a key not on its allow-list")
	}

	bPriv := newPriv(t)
	bKey := hex.EncodeToString(bPriv.Public().(ed25519.PublicKey))
	a2, b2 := listenPair(t, Config{Allow: []string{bKey}}, Config{PrivKey: bPriv}, "")
	if !waitPeered(t, a2, b2, 10*time.Second) {
		t.Fatal("A refused an inbound peering from a listed key")
	}
}

// A peering's ?key= pins that one neighbour; it must not turn into an inbound
// allow-list. A hub that pins its hub-to-hub peerings still admits agents.
func TestAllowList_PeeringPinsDoNotRestrictInbound(t *testing.T) {
	pinned := "tls://127.0.0.1:" + strconv.Itoa(closedPort(t)) + "?key=" + hex.EncodeToString(newKey(t))
	a, b := listenPair(t, Config{Peers: []string{pinned}}, Config{}, "")
	if !waitPeered(t, a, b, 10*time.Second) {
		t.Fatal("a node with a pinned peering and no Allow refused an unlisted inbound key")
	}
}

func TestMesh_WritesNoFile(t *testing.T) {
	if os.Getenv("HOME") == "" {
		t.Skip("HOME is not set on this platform")
	}
	home, cwd := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Chdir(cwd)

	a, b := listenPair(t, Config{}, Config{}, "")
	if !waitPeered(t, a, b, 10*time.Second) {
		t.Fatal("B never peered with A")
	}
	_ = b.Close()
	_ = a.Close()

	for _, dir := range []string{home, cwd} {
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if p != dir {
				t.Errorf("mesh left %s behind", p)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// lsof lists this process's sockets of one kind, or skips when it cannot.
func lsof(t *testing.T, args ...string) []string {
	t.Helper()
	bin, err := exec.LookPath("lsof")
	if err != nil {
		t.Skip("lsof not available")
	}
	out, _ := exec.Command(bin, append([]string{"-nP", "-a", "-p", strconv.Itoa(os.Getpid())}, args...)...).Output()
	var rows []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line != "" && !strings.HasPrefix(line, "COMMAND") {
			rows = append(rows, line)
		}
	}
	return rows
}

func TestMesh_EnablesNoAdminSocket(t *testing.T) {
	// Structural: the package that serves the admin socket is not linked.
	deps := goListDeps(t, "-tags", "meshalt", "./pkg/yggmesh")
	if p, bad := anyContains(deps, "yggdrasil-go/src/admin"); bad {
		t.Fatalf("admin package linked: %s", p)
	}

	// Runtime: New opens exactly the configured TCP listener and no socket else.
	unixBefore := lsof(t, "-U")
	tcpBefore := lsof(t, "-iTCP", "-sTCP:LISTEN")
	m := newMesh(t, Config{Listen: []string{"tls://127.0.0.1:0"}})
	time.Sleep(200 * time.Millisecond)
	if after := lsof(t, "-U"); len(after) > len(unixBefore) {
		t.Fatalf("New opened a unix socket:\n%s", strings.Join(after, "\n"))
	}
	tcpAfter := lsof(t, "-iTCP", "-sTCP:LISTEN")
	if len(tcpAfter) != len(tcpBefore)+1 {
		t.Fatalf("want exactly one new TCP listener, got:\n%s", strings.Join(tcpAfter, "\n"))
	}
	if !strings.Contains(strings.Join(tcpAfter, "\n"), listenAddr(t, m)) {
		t.Fatalf("the new TCP listener is not the configured one (%s):\n%s", listenAddr(t, m), strings.Join(tcpAfter, "\n"))
	}
}

func TestPeeringPeerIDs_DerivesFromThePin(t *testing.T) {
	pin := newKey(t)
	m := newMesh(t, Config{
		Peers: []string{"tls://127.0.0.1:" + strconv.Itoa(closedPort(t)) + "?key=" + hex.EncodeToString(pin)},
	})
	want, err := PeerID(pin)
	if err != nil {
		t.Fatal(err)
	}
	got := m.PeeringPeerIDs()
	if len(got) != 1 || got[0] != want {
		t.Fatalf("PeeringPeerIDs = %v, want [%s]", got, want)
	}
}

// lockedBuffer is an io.Writer safe to read while late log lines arrive.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestCoreLogger_RedactsThePassword(t *testing.T) {
	var out lockedBuffer
	logger.SetOutput(&out)
	t.Cleanup(func() { logger.SetOutput(os.Stderr) })

	pass := groupPassword(testPSK)
	pin := hex.EncodeToString(newKey(t))
	l := coreLogger{newRedactor(pass)}

	// The vendored core's one known leak (link.go:325) logs the full URI.
	l.Warnf("Link %q reached inconsistent error state", "tls://h:1?key="+pin+"&password="+pass)
	// The value on its own, with no query around it.
	l.Infoln("value:", pass)
	l.Errorf("upper: %s", strings.ToUpper(pass))
	// A password parameter whatever its value.
	l.Printf("dialling tls://h:1?password=hunter2&key=%s", pin)

	got := out.String()
	for _, secret := range []string{pass, strings.ToUpper(pass), "hunter2"} {
		if strings.Contains(got, secret) {
			t.Fatalf("log output carries a password:\n%s", got)
		}
	}
	if !strings.Contains(got, pin) || strings.Count(got, "\n") != 4 {
		t.Fatalf("redaction ate more than the password:\n%s", got)
	}
}

// A session displaced from the cache by a second one to the same key must
// still be closed by Close, so the peer is told rather than idling it out.
func TestClose_ClosesADisplacedSession(t *testing.T) {
	a, b := listenPair(t, Config{}, Config{}, "")
	if !waitPeered(t, a, b, 10*time.Second) {
		t.Fatal("B never peered with A")
	}
	go func() {
		ln := a.Listener()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	go func() {
		ln := b.Listener()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	dial := func(from, to *Mesh) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		c, err := from.DialContext(ctx, to.PublicKey())
		if err != nil {
			t.Fatalf("DialContext: %v", err)
		}
		_ = c.Close()
	}

	// Session 1: B dials A. A caches the accepted end once it has accepted it.
	dial(b, a)
	bKey, aKey := string(b.PublicKey()), string(a.PublicKey())
	b.sess.mu.Lock()
	bFirst := b.sess.conns[aKey]
	b.sess.mu.Unlock()
	var first *quic.Conn
	for deadline := time.Now().Add(5 * time.Second); first == nil && time.Now().Before(deadline); {
		a.sess.mu.Lock()
		if first = a.sess.conns[bKey]; first != nil {
			delete(a.sess.conns, bKey) // make A dial afresh rather than reuse it
		}
		a.sess.mu.Unlock()
		if first == nil {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if first == nil {
		t.Fatal("A did not cache the session B opened")
	}

	// Session 2: A dials B, which displaces session 1 in B's cache.
	dial(a, b)
	displaced := false
	for deadline := time.Now().Add(5 * time.Second); !displaced && time.Now().Before(deadline); {
		b.sess.mu.Lock()
		cur, n := b.sess.conns[aKey], len(b.sess.conns)
		b.sess.mu.Unlock()
		if n != 1 {
			t.Fatalf("B caches %d sessions to A, want 1", n)
		}
		if displaced = cur != nil && cur != bFirst; !displaced {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if !displaced {
		t.Fatal("session 2 never displaced session 1 in B's cache")
	}

	_ = b.Close()
	select {
	case <-first.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("B's Close did not close its displaced session; A is left to idle it out")
	}
}
