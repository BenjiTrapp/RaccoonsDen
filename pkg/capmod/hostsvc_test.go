package capmod_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"reflect"
	"runtime"
	"sync"
	"testing"
	"time"

	"internal/sync-mesh/pkg/capmod"
)

// fakeHost records every call so a test can prove what the service layer did —
// and, as important, what it did NOT do.
type fakeHost struct {
	mu       sync.Mutex
	allow    map[string]bool
	loot     []lootItem
	lootErr  error
	progress []string
	dialConn net.Conn // handed out by MeshDial
	dialErr  error
	dials    []dialRec
	calls    int // every Host method invocation
}

type dialRec struct {
	hops []string
	addr string
}

type lootItem struct {
	kind string
	data []byte
}

func (f *fakeHost) ScopeCheck(target string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.allow[target]
}

func (f *fakeHost) LootWrite(kind string, data []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.lootErr != nil {
		return f.lootErr
	}
	f.loot = append(f.loot, lootItem{kind, data})
	return nil
}

func (f *fakeHost) MeshDial(hops []string, addr string) (net.Conn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.dials = append(f.dials, dialRec{append([]string(nil), hops...), addr})
	if f.dialErr != nil {
		return nil, f.dialErr
	}
	return f.dialConn, nil
}

func (f *fakeHost) Progress(text string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.progress = append(f.progress, text)
}

func (f *fakeHost) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// serve runs ServeHost on one end of a net.Pipe and returns the module's end
// plus a channel carrying ServeHost's return value.
func serve(t *testing.T, ctx context.Context, h capmod.Host) (net.Conn, <-chan error) {
	t.Helper()
	c, s := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- capmod.ServeHost(ctx, s, h) }()
	t.Cleanup(func() { c.Close() })
	return c, done
}

func waitDone(t *testing.T, done <-chan error, what string) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatalf("ServeHost did not return after %s; the agent would hold the module's pipe and a goroutine forever", what)
		return nil
	}
}

func rawFrame(t *testing.T, c net.Conn, body string) {
	t.Helper()
	if err := capmod.WriteFrame(c, []byte(body)); err != nil {
		t.Fatal(err)
	}
}

func readResponse(t *testing.T, c net.Conn) (resp struct {
	OK  bool            `json:"ok"`
	Err string          `json:"err"`
	Val json.RawMessage `json:"val"`
}) {
	t.Helper()
	b, err := capmod.ReadFrame(c)
	if err != nil {
		t.Fatalf("no response frame: %v", err)
	}
	if err := json.Unmarshal(b, &resp); err != nil {
		t.Fatalf("response %q is not JSON: %v", b, err)
	}
	return resp
}

func TestEachServiceRoundTrips(t *testing.T) {
	t.Run("scope.check", func(t *testing.T) {
		h := &fakeHost{allow: map[string]bool{"10.0.0.5": true}}
		c, _ := serve(t, context.Background(), h)
		var ok bool
		if err := capmod.CallHost(c, capmod.SvcScopeCheck, "10.0.0.5", &ok); err != nil || !ok {
			t.Fatalf("in-scope target came back (%v, %v); a module would refuse work it is allowed to do", ok, err)
		}
	})

	t.Run("loot.write", func(t *testing.T) {
		h := &fakeHost{}
		c, _ := serve(t, context.Background(), h)
		payload := []byte{0x00, 0xff, 'x', 0x80}
		err := capmod.CallHost(c, capmod.SvcLootWrite, capmod.LootWriteArg{Kind: "creds", Data: payload}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(h.loot) != 1 || h.loot[0].kind != "creds" || !bytes.Equal(h.loot[0].data, payload) {
			t.Fatalf("ledger got %+v; collected data was altered or lost on the way to the agent's ledger", h.loot)
		}
	})

	t.Run("progress", func(t *testing.T) {
		h := &fakeHost{}
		c, _ := serve(t, context.Background(), h)
		if err := capmod.CallHost(c, capmod.SvcProgress, "scanned 40%", nil); err != nil {
			t.Fatal(err)
		}
		if len(h.progress) != 1 || h.progress[0] != "scanned 40%" {
			t.Fatalf("progress got %q; a long-running module would look hung", h.progress)
		}
	})

	t.Run("mesh.dial", func(t *testing.T) {
		agentSide, remote := net.Pipe()
		defer remote.Close()
		h := &fakeHost{dialConn: agentSide}
		c, _ := serve(t, context.Background(), h)

		var id uint32
		err := capmod.CallHost(c, capmod.SvcMeshDial, capmod.MeshDialArg{Hops: []string{"peer-1", "peer-2"}, Addr: "10.1.1.1:445"}, &id)
		if err != nil {
			t.Fatal(err)
		}
		if id == 0 {
			t.Fatal("dial id 0 is reserved as 'no dial'")
		}
		if len(h.dials) != 1 || !reflect.DeepEqual(h.dials[0], dialRec{[]string{"peer-1", "peer-2"}, "10.1.1.1:445"}) {
			t.Fatalf("host dialed %v; the --via chain reached the host reordered or truncated, so the connection would leave by the wrong route", h.dials)
		}
		dc := capmod.NewDialConn(c, id)

		// module -> remote
		go dc.Write([]byte("hello remote"))
		got := make([]byte, 12)
		if _, err := io.ReadFull(remote, got); err != nil || string(got) != "hello remote" {
			t.Fatalf("remote received %q, %v; bytes the module wrote did not cross the dial", got, err)
		}
		// remote -> module
		go remote.Write([]byte("hello module"))
		got = make([]byte, 12)
		if _, err := io.ReadFull(dc, got); err != nil || string(got) != "hello module" {
			t.Fatalf("module received %q, %v; bytes from the remote did not cross the dial", got, err)
		}
		// remote hangs up -> module sees EOF, not an endless wait
		remote.Close()
		if _, err := dc.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("after the remote closed, the module read %v, want io.EOF", err)
		}
	})
}

// Review Focus 3 — a service the core lacks must error, not vanish.
func TestUnknownServiceReturnsAnError(t *testing.T) {
	h := &fakeHost{allow: map[string]bool{"x": true}}
	c, _ := serve(t, context.Background(), h)

	var out bool
	err := capmod.CallHost(c, capmod.SvcName("scope.ignore"), "x", &out)
	if err == nil {
		t.Fatal("an unknown host service was silently accepted — a dropped scope.check turns P5 default-deny into default-allow")
	}
	if !errors.Is(err, capmod.ErrUnknownService) {
		t.Fatalf("unknown service gave %v; the module cannot tell 'agent lacks this service' from a transport fault", err)
	}
	if out {
		t.Fatal("out was set to true by a service that does not exist")
	}
	if n := h.callCount(); n != 0 {
		t.Fatalf("an unknown service reached %d Host methods", n)
	}

	// The conversation survives: a module that probes for an optional service
	// must still be able to ask scope.check afterwards.
	var ok bool
	if err := capmod.CallHost(c, capmod.SvcScopeCheck, "x", &ok); err != nil || !ok {
		t.Fatalf("scope.check after an unknown service gave (%v, %v); one bad name must not break the pipe", ok, err)
	}
}

func TestScopeCheckDenialReachesTheModule(t *testing.T) {
	h := &fakeHost{allow: map[string]bool{"in": true}}
	c, _ := serve(t, context.Background(), h)

	out := true // start true: a denial that never writes out would leave it true
	err := capmod.CallHost(c, capmod.SvcScopeCheck, "elsewhere", &out)
	if err != nil {
		t.Fatalf("a denial surfaced as a transport error (%v); a module might treat that as 'unknown, carry on'", err)
	}
	if out {
		t.Fatal("a denied target reported as allowed")
	}
}

func TestScopeCheckWithBadArgumentIsAnError(t *testing.T) {
	h := &fakeHost{allow: map[string]bool{"": true}}
	c, _ := serve(t, context.Background(), h)
	for name, arg := range map[string]any{"number": 5, "object": map[string]string{"a": "b"}, "null": nil, "empty string": ""} {
		var out bool
		if err := capmod.CallHost(c, capmod.SvcScopeCheck, arg, &out); err == nil {
			t.Fatalf("%s target was answered (%v); a scope question the agent could not parse must not get an answer", name, out)
		}
	}
	if n := h.callCount(); n != 0 {
		t.Fatalf("scope was consulted %d times for unparseable targets", n)
	}
}

func TestHostErrorsAreNotSuccess(t *testing.T) {
	h := &fakeHost{lootErr: errors.New("disk full"), dialErr: errors.New("no route")}
	c, _ := serve(t, context.Background(), h)
	if err := capmod.CallHost(c, capmod.SvcLootWrite, capmod.LootWriteArg{Kind: "k", Data: []byte("d")}, nil); err == nil {
		t.Fatal("a failed ledger write reported success; the module would believe its loot was saved")
	}
	var id uint32
	if err := capmod.CallHost(c, capmod.SvcMeshDial, capmod.MeshDialArg{Hops: []string{"p"}, Addr: "a"}, &id); err == nil || id != 0 {
		t.Fatalf("a failed dial reported (%d, %v)", id, err)
	}
}

// Task 3's envelope accepts an operator-signed empty payload, so an empty
// collection can legitimately arrive here. It is accepted on purpose (an empty
// ledger entry says "ran, found nothing"), but only when it is stated.
func TestLootWriteEmptyIsHandledDeliberately(t *testing.T) {
	h := &fakeHost{}
	c, _ := serve(t, context.Background(), h)

	// nil and empty both mean "zero bytes"; the client must not turn nil into
	// something the agent refuses.
	for name, data := range map[string][]byte{"nil": nil, "empty": {}} {
		if err := capmod.CallHost(c, capmod.SvcLootWrite, capmod.LootWriteArg{Kind: "k-" + name, Data: data}, nil); err != nil {
			t.Fatalf("%s data refused: %v", name, err)
		}
	}
	if len(h.loot) != 2 {
		t.Fatalf("%d ledger entries, want 2", len(h.loot))
	}
	for _, it := range h.loot {
		if it.data == nil || len(it.data) != 0 {
			t.Fatalf("%s reached the ledger as %#v; Host implementations must see the same empty value either way", it.kind, it.data)
		}
	}

	// An *absent* data field is a module bug, not an empty collection.
	rawFrame(t, c, `{"svc":"loot.write","arg":{"kind":"k"}}`)
	if r := readResponse(t, c); r.OK {
		t.Fatal("loot.write with no data field succeeded; a module that forgot to send data would be recorded as having found nothing")
	}
	rawFrame(t, c, `{"svc":"loot.write","arg":{"kind":"","data":""}}`)
	if r := readResponse(t, c); r.OK {
		t.Fatal("loot.write with no kind succeeded; the ledger cannot file it")
	}
	if len(h.loot) != 2 {
		t.Fatalf("rejected writes still reached the ledger: %d entries", len(h.loot))
	}
}

func TestOnlyOneDialMayBeOpen(t *testing.T) {
	a, remote := net.Pipe()
	defer remote.Close()
	h := &fakeHost{dialConn: a}
	c, _ := serve(t, context.Background(), h)
	var id uint32
	if err := capmod.CallHost(c, capmod.SvcMeshDial, capmod.MeshDialArg{Hops: []string{"p"}, Addr: "a"}, &id); err != nil {
		t.Fatal(err)
	}
	var id2 uint32
	if err := capmod.CallHost(c, capmod.SvcMeshDial, capmod.MeshDialArg{Hops: []string{"p"}, Addr: "b"}, &id2); err == nil {
		t.Fatalf("a second concurrent dial was granted (id %d); the minimal multiplexer supports exactly one", id2)
	}
	if len(h.dials) != 1 {
		t.Fatalf("the refused dial was still made: %v", h.dials)
	}
}

func TestFrameForNoOpenDialIsRefusedVisibly(t *testing.T) {
	h := &fakeHost{}
	c, _ := serve(t, context.Background(), h)
	rawFrame(t, c, `{"dial":9,"data":"aGk="}`)
	b, err := capmod.ReadFrame(c)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Dial  uint32 `json:"dial"`
		Close bool   `json:"close"`
		Err   string `json:"err"`
	}
	if err := json.Unmarshal(b, &f); err != nil || f.Dial != 9 || !f.Close || f.Err == "" {
		t.Fatalf("data for a dial that does not exist got %s; the module would believe its bytes were delivered", b)
	}
}

func TestMalformedFrameIsNotSuccess(t *testing.T) {
	for name, body := range map[string]string{
		"not json":        `not json at all`,
		"null":            `null`,
		"empty object":    `{}`,
		"empty frame":     ``,
		"svc and dial":    `{"svc":"scope.check","arg":"x","dial":1}`,
		"dial id too big": `{"dial":99999999999}`,
		"json array":      `["scope.check"]`,
		"svc wrong type":  `{"svc":5}`,
	} {
		h := &fakeHost{allow: map[string]bool{"x": true}}
		c, done := serve(t, context.Background(), h)
		rawFrame(t, c, body)
		r := readResponse(t, c)
		if r.OK {
			t.Fatalf("%s: a malformed request was answered ok", name)
		}
		err := waitDone(t, done, name)
		if !errors.Is(err, capmod.ErrMalformedRequest) {
			t.Fatalf("%s: ServeHost returned %v; the agent kept serving a peer that has lost frame sync", name, err)
		}
		if n := h.callCount(); n != 0 {
			t.Fatalf("%s: malformed request reached the host (%d calls)", name, n)
		}
	}
}

func TestTruncatedRequestIsAnErrorNotAnEnd(t *testing.T) {
	h := &fakeHost{}
	c, done := serve(t, context.Background(), h)
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], 40)
	c.Write(hdr[:])
	c.Write([]byte(`{"svc":"progre`)) // module dies mid-request
	c.Close()
	err := waitDone(t, done, "a mid-request disconnect")
	if !errors.Is(err, capmod.ErrShortFrame) {
		t.Fatalf("mid-request disconnect returned %v; a cut-off request looked like a normal finish", err)
	}
	if n := h.callCount(); n != 0 {
		t.Fatalf("a truncated request reached the host (%d calls)", n)
	}
}

func TestOversizedRequestIsAnError(t *testing.T) {
	c, done := serve(t, context.Background(), &fakeHost{})
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], capmod.MaxFrame+1)
	c.Write(hdr[:])
	if err := waitDone(t, done, "an oversize header"); !errors.Is(err, capmod.ErrFrameTooLarge) {
		t.Fatalf("oversize header returned %v", err)
	}
}

func TestCleanDisconnectBetweenRequestsIsNormal(t *testing.T) {
	c, done := serve(t, context.Background(), &fakeHost{})
	c.Close()
	if err := waitDone(t, done, "a clean disconnect"); err != nil {
		t.Fatalf("a module that simply finished produced %v", err)
	}
}

func TestDisconnectClosesTheOpenDial(t *testing.T) {
	a, remote := net.Pipe()
	defer remote.Close()
	h := &fakeHost{dialConn: a}
	c, done := serve(t, context.Background(), h)
	var id uint32
	if err := capmod.CallHost(c, capmod.SvcMeshDial, capmod.MeshDialArg{Hops: []string{"p"}, Addr: "a"}, &id); err != nil {
		t.Fatal(err)
	}
	c.Close() // module dies with the dial open
	waitDone(t, done, "the module disconnecting")
	remote.SetReadDeadline(time.Now().Add(5 * time.Second))
	// io.EOF exactly: a read deadline on net.Pipe fails with os.ErrDeadlineExceeded,
	// which is also "an error", so a bare err != nil would pass for a hop left open.
	if _, err := remote.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("remote read %v, want io.EOF; the agent's hop stayed open after its module died, a connection leaked into the mesh", err)
	}
}

func TestHostGoneBeforeAnswerIsAnError(t *testing.T) {
	c, s := net.Pipe()
	go func() { capmod.ReadFrame(s); s.Close() }() // agent reads the request, then dies
	var ok bool
	if err := capmod.CallHost(c, capmod.SvcScopeCheck, "x", &ok); err == nil {
		t.Fatalf("CallHost returned success (%v) though the agent never answered; a dead agent would read as an allow or a deny", ok)
	}
}

func TestCallHostRefusesAnEmptyAnswerWhereOneIsExpected(t *testing.T) {
	c, s := net.Pipe()
	go func() { capmod.ReadFrame(s); capmod.WriteFrame(s, []byte(`{"ok":true}`)) }()
	var ok bool
	if err := capmod.CallHost(c, capmod.SvcScopeCheck, "x", &ok); err == nil {
		t.Fatal("a scope.check answered ok with no value was accepted; the module would act on a default false/true it never received")
	}
}

func TestCallHostRefusesDialTrafficInPlaceOfAnAnswer(t *testing.T) {
	c, s := net.Pipe()
	go func() { capmod.ReadFrame(s); capmod.WriteFrame(s, []byte(`{"dial":1,"data":"aGk="}`)) }()
	var ok bool
	if err := capmod.CallHost(c, capmod.SvcScopeCheck, "x", &ok); err == nil {
		t.Fatal("dial data was consumed as a service answer; bytes from the remote were silently dropped")
	}
}

func goroutinesSettle(t *testing.T, base int) int {
	t.Helper()
	n := 0
	for i := 0; i < 100; i++ {
		runtime.GC()
		n = runtime.NumGoroutine()
		if n <= base {
			return n
		}
		time.Sleep(20 * time.Millisecond)
	}
	return n
}

func TestServeHostStopsOnContextCancel(t *testing.T) {
	base := runtime.NumGoroutine()
	for _, withDial := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		h := &fakeHost{}
		var remote net.Conn
		if withDial {
			h.dialConn, remote = net.Pipe()
			defer remote.Close()
		}
		c, done := serve(t, ctx, h)
		if withDial {
			var id uint32
			if err := capmod.CallHost(c, capmod.SvcMeshDial, capmod.MeshDialArg{Hops: []string{"p"}, Addr: "a"}, &id); err != nil {
				t.Fatal(err)
			}
		}
		cancel()
		err := waitDone(t, done, "context cancellation")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("withDial=%v: cancellation returned %v, want context.Canceled", withDial, err)
		}
		c.Close()
	}
	if n := goroutinesSettle(t, base); n > base {
		buf := make([]byte, 1<<16)
		t.Fatalf("%d goroutines before, %d after ServeHost was cancelled: it leaks one per module run\n%s", base, n, buf[:runtime.Stack(buf, true)])
	}
}

func TestServeHostWithACancelledContextDoesNotServe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	h := &fakeHost{allow: map[string]bool{"x": true}}
	c, done := serve(t, ctx, h)
	_ = c
	if err := waitDone(t, done, "a pre-cancelled context"); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if n := h.callCount(); n != 0 {
		t.Fatalf("served %d requests after cancellation", n)
	}
}

// A peer that speaks first (an SSH/SMTP/FTP banner, an SMB negotiate) must not
// be able to get its bytes ahead of the mesh.dial answer: the module is still
// waiting for the dial id and would read the banner as a malformed answer,
// nondeterministically, leaving the dial open on the agent side.
func TestPeerThatSpeaksFirstCannotPreemptTheDialAnswer(t *testing.T) {
	for i := 0; i < 2000; i++ {
		agentSide, remote := net.Pipe()
		// The banner is already waiting in the conn the moment it is handed
		// out, so the pump's very first Read returns data: the worst case for
		// the ordering, with no scheduling luck needed.
		h := &fakeHost{dialConn: &chattyConn{Conn: agentSide, pending: []byte("SSH-2.0-banner\r\n")}}
		c, done := serve(t, context.Background(), h)

		var id uint32
		if err := capmod.CallHost(c, capmod.SvcMeshDial, capmod.MeshDialArg{Hops: []string{"p"}, Addr: "a"}, &id); err != nil {
			t.Fatalf("iteration %d: dial failed: %v; a chatty peer's first bytes overtook the dial answer, so --via to such a service fails at random", i, err)
		}
		dc := capmod.NewDialConn(c, id)
		got := make([]byte, 16)
		if _, err := io.ReadFull(dc, got); err != nil || string(got) != "SSH-2.0-banner\r\n" {
			t.Fatalf("iteration %d: banner arrived as %q, %v", i, got, err)
		}
		c.Close()
		remote.Close()
		waitDone(t, done, "cleanup")
	}
}

// chattyConn has bytes ready to read from the moment it exists.
type chattyConn struct {
	net.Conn
	pending []byte
}

func (c *chattyConn) Read(p []byte) (int, error) {
	if len(c.pending) > 0 {
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// If the module vanishes before the dial answer can be delivered, the dial the
// agent already opened must not outlive it, and ServeHost must not wait for a
// pump that was deliberately never started.
func TestDialAnswerThatCannotBeSentClosesTheDial(t *testing.T) {
	agentSide, remote := net.Pipe()
	defer remote.Close()
	h := &fakeHost{dialConn: agentSide}
	c, done := serve(t, context.Background(), h)
	rawFrame(t, c, `{"svc":"mesh.dial","arg":{"hops":["p"],"addr":"a"}}`)
	c.Close() // never reads the answer
	if err := waitDone(t, done, "an undeliverable dial answer"); err == nil {
		t.Fatal("ServeHost reported success though its answer could not be delivered")
	}
	remote.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := remote.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("remote read %v, want io.EOF; the agent left a mesh hop open for a module that never learned its id", err)
	}
}
