package capmod

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// This file is the module's side of mesh.dial: a net.Conn over tagged frames
// (DialConn) and Agent, the client that owns the pipe and keeps host-service
// calls and an open dial from stepping on each other.
//
// It is a net.Conn and not just an io.ReadWriteCloser because what --via feeds
// is a TLS client, an LDAP connection, an SMB session or an HTTP transport, all
// of which want one. Close has to be able to wake a Read that another goroutine
// is blocked in (tls.Conn closes the conn to abandon a handshake), and a Read
// deadline has to work; neither is possible against a bare blocking ReadFrame,
// so frames are read by a goroutine whose in-flight read outlives an abandoned
// wait and is handed to the next reader.

// frameRes is the outcome of one ReadFrame.
type frameRes struct {
	b   []byte
	err error
}

// frameReader reads frames for whoever is waiting, one at a time. If the waiter
// gives up (deadline, close), the read it started is kept and answers the next
// waiter: a frame is never lost, and two reads never race for the stream.
type frameReader struct {
	r    io.Reader
	mu   sync.Mutex
	pend chan frameRes
}

// next waits for a frame, or for done to close (net.ErrClosed) or for the
// deadline to pass (os.ErrDeadlineExceeded). dl may be nil.
func (f *frameReader) next(done <-chan struct{}, dl *deadline) ([]byte, error) {
	f.mu.Lock()
	if f.pend == nil {
		ch := make(chan frameRes, 1)
		f.pend = ch
		go func() {
			b, err := ReadFrame(f.r)
			ch <- frameRes{b, err}
		}()
	}
	ch := f.pend
	f.mu.Unlock()

	for {
		var expired <-chan time.Time
		var changed <-chan struct{}
		var timer *time.Timer
		if dl != nil {
			at, ch2 := dl.get()
			changed = ch2
			if !at.IsZero() {
				d := time.Until(at)
				if d <= 0 {
					return nil, os.ErrDeadlineExceeded
				}
				timer = time.NewTimer(d)
				expired = timer.C
			}
		}
		select {
		case r := <-ch:
			if timer != nil {
				timer.Stop()
			}
			f.mu.Lock()
			f.pend = nil
			f.mu.Unlock()
			return r.b, r.err
		case <-done:
			if timer != nil {
				timer.Stop()
			}
			return nil, net.ErrClosed
		case <-expired:
			return nil, os.ErrDeadlineExceeded
		case <-changed:
			if timer != nil {
				timer.Stop()
			}
		}
	}
}

// deadline is a settable time that wakes a waiter when it changes.
type deadline struct {
	mu     sync.Mutex
	t      time.Time
	notify chan struct{}
}

func (d *deadline) get() (time.Time, <-chan struct{}) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.notify == nil {
		d.notify = make(chan struct{})
	}
	return d.t, d.notify
}

func (d *deadline) set(t time.Time) {
	d.mu.Lock()
	d.t = t
	if d.notify != nil {
		close(d.notify)
		d.notify = nil
	}
	d.mu.Unlock()
}

func (d *deadline) expired() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return !d.t.IsZero() && !time.Now().Before(d.t)
}

type dialAddr string

func (dialAddr) Network() string  { return "capmod-dial" }
func (a dialAddr) String() string { return string(a) }

// DialConn is the module's end of an open mesh.dial: a net.Conn over tagged
// frames on the pipe. Obtain the id from CallHost(SvcMeshDial), or let Agent do
// the whole thing. Read and Write may run on separate goroutines; neither is
// safe for concurrent use with itself. Close may be called from anywhere, and
// wakes a blocked Read.
//
// Deadlines: SetReadDeadline is honoured, including for a Read already blocked.
// SetWriteDeadline is checked before each Write and cannot interrupt one that
// is already writing to the pipe, which is a local pipe the agent is reading.
type DialConn struct {
	w  io.Writer
	fr *frameReader
	id uint32

	wmu     sync.Mutex
	wclosed bool

	done     chan struct{}
	doneOnce sync.Once
	onClose  func()

	rdl, wdl      deadline
	local, remote net.Addr

	rbuf []byte
	rerr error
}

func NewDialConn(rw io.ReadWriter, id uint32) *DialConn {
	return newDialConn(rw, &frameReader{r: rw}, id, nil, "")
}

func newDialConn(w io.Writer, fr *frameReader, id uint32, onClose func(), remote string) *DialConn {
	if remote == "" {
		remote = fmt.Sprintf("dial-%d", id)
	}
	return &DialConn{
		w: w, fr: fr, id: id, done: make(chan struct{}), onClose: onClose,
		local: dialAddr("module"), remote: dialAddr(remote),
	}
}

func (c *DialConn) LocalAddr() net.Addr  { return c.local }
func (c *DialConn) RemoteAddr() net.Addr { return c.remote }

func (c *DialConn) SetDeadline(t time.Time) error {
	c.rdl.set(t)
	c.wdl.set(t)
	return nil
}
func (c *DialConn) SetReadDeadline(t time.Time) error  { c.rdl.set(t); return nil }
func (c *DialConn) SetWriteDeadline(t time.Time) error { c.wdl.set(t); return nil }

func (c *DialConn) Read(p []byte) (int, error) {
	for len(c.rbuf) == 0 {
		if c.rerr != nil {
			return 0, c.rerr
		}
		b, err := c.fr.next(c.done, &c.rdl)
		if err == net.ErrClosed || err == os.ErrDeadlineExceeded {
			// Not sticky: a deadline can be moved, and the frame still in
			// flight belongs to the next Read.
			return 0, err
		}
		if err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF // the pipe died; the peer did not say goodbye
			}
			c.rerr = err
			continue
		}
		var f dialFrame
		id, isDial := dialIDOf(b)
		if !isDial || json.Unmarshal(b, &f) != nil {
			c.rerr = fmt.Errorf("capmod: dial %d: got a non-dial frame while a dial is open", c.id)
			continue
		}
		if id < c.id {
			// Left over from an earlier dial: ids are never reused, so a
			// frame for a lower one cannot be for this connection. See Agent.
			continue
		}
		if id != c.id {
			c.rerr = fmt.Errorf("capmod: dial %d: traffic for dial %d", c.id, id)
			continue
		}
		c.rbuf = f.Data
		if f.Close {
			if f.Err != "" {
				c.rerr = errors.New(f.Err)
			} else {
				c.rerr = io.EOF
			}
		}
	}
	n := copy(p, c.rbuf)
	c.rbuf = c.rbuf[n:]
	return n, nil
}

func (c *DialConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.wclosed {
		return 0, io.ErrClosedPipe
	}
	if c.wdl.expired() {
		return 0, os.ErrDeadlineExceeded
	}
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > 256<<10 {
			n = 256 << 10
		}
		b, err := json.Marshal(dialFrame{Dial: c.id, Data: p[:n]})
		if err != nil {
			return total, err
		}
		if err := WriteFrame(c.w, b); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

// Close tells the agent the module is done with the dial, and wakes a Read
// blocked on it. Closing twice is fine.
func (c *DialConn) Close() error {
	c.wmu.Lock()
	if c.wclosed {
		c.wmu.Unlock()
		return nil
	}
	c.wclosed = true
	b, _ := json.Marshal(dialFrame{Dial: c.id, Close: true})
	err := WriteFrame(c.w, b)
	c.wmu.Unlock()

	c.doneOnce.Do(func() { close(c.done) })
	if c.onClose != nil {
		c.onClose()
	}
	return err
}

// Agent is the module's client of the four host services over one pipe.
//
// Calls and an open dial share one stream, and a frame on it belongs to
// whichever of them is waiting. Agent therefore lets only one use the pipe at a
// time, and says so when a module asks for both: a host-service call made while
// a dial is open fails at once (it cannot be answered without interleaving with
// the peer's bytes), and a second dial waits for the first to be closed. That
// matches the host, which also allows one outstanding dial.
//
// A dial that is closed leaves frames behind: the peer's last bytes, or the
// agent's "no such open dial" for a close that crossed its own hang-up. They
// are all addressed to a dial id that is over, and ids are never reused, so
// they are recognised and dropped rather than mistaken for the next answer.
type Agent struct {
	w  io.Writer
	fr *frameReader

	callMu sync.Mutex    // one request/answer at a time
	slot   chan struct{} // held by a call in flight, or by an open dial for its whole life

	mu      sync.Mutex
	retired uint32 // highest dial id known to be over
	broken  error  // set when the conversation can no longer be trusted
}

// NewAgent returns the client for the pipe rw: the module's stdin and stdout.
// Nothing else may read rw afterwards, or frames will be split between readers.
func NewAgent(rw io.ReadWriter) *Agent {
	return &Agent{w: rw, fr: &frameReader{r: rw}, slot: make(chan struct{}, 1)}
}

// ScopeCheck asks the agent whether target is inside the engagement scope. An
// error means the question was not answered, which is never "yes".
func (a *Agent) ScopeCheck(target string) (bool, error) {
	var in bool
	err := a.call(SvcScopeCheck, target, &in)
	return in && err == nil, err
}

// LootWrite hands collected bytes to the agent's ledger.
func (a *Agent) LootWrite(kind string, data []byte) error {
	return a.call(SvcLootWrite, LootWriteArg{Kind: kind, Data: data}, nil)
}

// Progress sends a status line.
func (a *Agent) Progress(text string) error { return a.call(SvcProgress, text, nil) }

func (a *Agent) call(svc SvcName, arg, out any) error {
	a.callMu.Lock()
	defer a.callMu.Unlock()
	select {
	case a.slot <- struct{}{}:
	default:
		return fmt.Errorf("capmod: %s: a mesh.dial is open and the pipe is carrying its traffic; close the connection first", svc)
	}
	defer func() { <-a.slot }()
	return a.exchange(context.Background(), svc, arg, out)
}

// MeshDial connects to addr through hops, in order, and returns the connection.
// hops must be non-empty (see MeshDialArg). The connection must be closed:
// until it is, no other dial and no host-service call can use the pipe. ctx
// bounds the wait for an earlier dial to be closed and the wait for the answer.
func (a *Agent) MeshDial(ctx context.Context, hops []string, addr string) (net.Conn, error) {
	select {
	case a.slot <- struct{}{}:
	case <-ctx.Done():
		return nil, fmt.Errorf("capmod: mesh.dial: another dial is still open, and only one can be at a time: %w", ctx.Err())
	}
	a.callMu.Lock()
	defer a.callMu.Unlock()

	var id uint32
	if err := a.exchange(ctx, SvcMeshDial, MeshDialArg{Hops: hops, Addr: addr}, &id); err != nil {
		<-a.slot
		return nil, err
	}
	return newDialConn(a.w, a.fr, id, func() {
		a.mu.Lock()
		if id > a.retired {
			a.retired = id
		}
		a.mu.Unlock()
		<-a.slot
	}, strings.Join(hops, ",")+"->"+addr), nil
}

// exchange sends one request and reads its answer, dropping frames of dials
// that are over. A failure that leaves a request unanswered poisons the Agent:
// the answer may still arrive and would be taken for the next call's.
func (a *Agent) exchange(ctx context.Context, svc SvcName, arg, out any) error {
	a.mu.Lock()
	broken := a.broken
	a.mu.Unlock()
	if broken != nil {
		return fmt.Errorf("capmod: %s: the conversation with the agent is out of step: %w", svc, broken)
	}

	req, err := encodeRequest(svc, arg)
	if err != nil {
		return err
	}
	fail := func(err error) error {
		a.mu.Lock()
		a.broken = err
		a.mu.Unlock()
		return err
	}
	if err := WriteFrame(a.w, req); err != nil {
		return fail(fmt.Errorf("capmod: %s: send: %w", svc, err))
	}
	for {
		b, err := a.fr.next(ctx.Done(), nil)
		if err == net.ErrClosed {
			return fail(fmt.Errorf("capmod: %s: gave up waiting for the agent's answer: %w", svc, ctx.Err()))
		}
		if err == io.EOF {
			return fail(fmt.Errorf("capmod: %s: agent closed the pipe before answering: %w", svc, io.ErrUnexpectedEOF))
		}
		if err != nil {
			return fail(fmt.Errorf("capmod: %s: read answer: %w", svc, err))
		}
		if id, isDial := dialIDOf(b); isDial {
			a.mu.Lock()
			over := id <= a.retired
			a.mu.Unlock()
			if over {
				continue
			}
			return fail(fmt.Errorf("capmod: %s: got traffic for dial %d where an answer was expected", svc, id))
		}
		return decodeAnswer(svc, b, out)
	}
}
