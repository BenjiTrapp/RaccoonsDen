package capmod

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
)

// SvcName names one of the four things a module may ask the agent to do. The
// set is closed on purpose and is part of the contract a second-language
// implementation must match: each service exists because the module, as a
// separate process, cannot do the thing itself.
type SvcName string

const (
	// SvcScopeCheck asks the agent's mandatory default-deny target allowlist
	// (pkg/scope). The allowlist must live in one place; copying it into each
	// module is how it would drift.
	SvcScopeCheck SvcName = "scope.check"
	// SvcLootWrite hands collected bytes to the agent's ledger, so a module
	// never writes its own files on the target.
	SvcLootWrite SvcName = "loot.write"
	// SvcMeshDial is the agent's --via forwarding: connect to an address through
	// an ordered chain of mesh peers. A module has no mesh identity of its own.
	SvcMeshDial SvcName = "mesh.dial"
	// SvcProgress is a status line. A long-running capability that prints
	// nothing cannot be told from a hung one.
	SvcProgress SvcName = "progress"
)

var (
	// ErrUnknownService is what a caller gets when the agent does not
	// implement the service it named. It must be an error and never silence:
	// a scope.check that is dropped would let the module proceed as if the
	// target were allowed.
	ErrUnknownService = errors.New("capmod: unknown host service")
	// ErrMalformedRequest: the module sent a frame that is not a request the
	// agent can parse. The conversation cannot be trusted to still be in step,
	// so ServeHost ends it rather than guessing at the next frame.
	ErrMalformedRequest = errors.New("capmod: malformed host request")
)

// unknownServiceMsg is the exact text on the wire for an unrecognised service.
// CallHost recognises it to wrap ErrUnknownService, so the string is part of
// the protocol, not a log line.
const unknownServiceMsg = "unknown host service"

// svcRequest is one module->agent request, as JSON inside one frame. JSON
// because the in-tree precedent (pkg/command/filehandler.go) already does that
// for a stream header: self-describing, debuggable, and trivial to match from
// another language.
type svcRequest struct {
	Svc SvcName         `json:"svc"`
	Arg json.RawMessage `json:"arg"`
}

// svcResponse is the agent's single answer to a svcRequest. OK is the
// zero-value-false on purpose: a response that lacks it is a refusal.
// "Denied by scope" is OK:true with Val:false — a *successful* answer — so a
// denial can never be mistaken for a transport failure, nor the reverse.
type svcResponse struct {
	OK  bool            `json:"ok"`
	Err string          `json:"err,omitempty"`
	Val json.RawMessage `json:"val,omitempty"`
}

// dialFrame is the traffic of an open mesh.dial, tagged with its id. It shares
// the stream with svcRequest/svcResponse and is told apart by having a "dial"
// field, which requests and responses never have. This is not a fifth service:
// it is what a dial id means.
//
//	module -> agent: {"dial":N,"data":"<base64>"}  bytes to send to the peer
//	                 {"dial":N,"close":true}       module is done with the dial
//	agent -> module: {"dial":N,"data":"<base64>"}  bytes the peer sent
//	                 {"dial":N,"close":true}       peer hung up (Err set if it was a failure)
//
// A frame for an id that is not open is answered with a close carrying an Err,
// never dropped: otherwise the module would believe bytes were delivered.
type dialFrame struct {
	Dial  uint32 `json:"dial"`
	Data  []byte `json:"data,omitempty"`
	Close bool   `json:"close,omitempty"`
	Err   string `json:"err,omitempty"`
}

// LootWriteArg is the argument of SvcLootWrite. Nil Data is sent as an empty
// string, not null: the agent treats an absent/null data field as a module bug
// and an empty one as "ran, collected nothing" (the envelope layer accepts an
// operator-signed empty payload, so empty is a legitimate thing to carry).
type LootWriteArg struct {
	Kind string
	Data []byte
}

func (a LootWriteArg) MarshalJSON() ([]byte, error) {
	d := a.Data
	if d == nil {
		d = []byte{}
	}
	return json.Marshal(struct {
		Kind string `json:"kind"`
		Data []byte `json:"data"`
	}{a.Kind, d})
}

// MaxDialHops is the longest chain mesh.dial accepts. It is pkg/via's own cap
// (a test in that package holds the two equal), written into the contract so
// that the bound on the argument is not a property of one implementation.
const MaxDialHops = 8

// MeshDialArg is the argument of SvcMeshDial. The answer is a dial id (uint32).
//
// Hops is the --via chain, in order: the connection is opened at Hops[0], each
// hop passes it to the next, and the last hop makes the real connection to Addr.
// It carries a chain and not one peer because that is what --via is
// (pkg/via.Dial takes []peer.ID); a single peer cannot say "through A, then B".
//
// Hops must name at least one peer. An empty list is refused and does NOT mean
// "dial directly": a direct connection is the module's own to make, and an
// agent that dialled on request with no chain would be an open proxy for
// whatever the module asked it to reach. The Go agent additionally requires
// every hop to be a peer id; the contract only requires it to be non-empty.
type MeshDialArg struct {
	Hops []string `json:"hops"`
	Addr string   `json:"addr"`
}

func (a MeshDialArg) validate() error {
	if len(a.Hops) == 0 {
		return errors.New("mesh.dial: hops must name at least one peer (a direct connection is the module's own to make)")
	}
	if len(a.Hops) > MaxDialHops {
		return fmt.Errorf("mesh.dial: too many hops (%d, the most allowed is %d)", len(a.Hops), MaxDialHops)
	}
	for _, h := range a.Hops {
		if h == "" {
			return errors.New("mesh.dial: a hop is empty")
		}
	}
	if a.Addr == "" {
		return errors.New("mesh.dial: argument must be {hops, addr}")
	}
	return nil
}

// Host is what the agent implements on behalf of a module. Four methods and no
// more; a convenient fifth is a change to the module contract.
//
// Implementations should treat everything a module passes (target, kind, data,
// progress text) as untrusted input — progress text in particular may contain
// terminal control sequences.
type Host interface {
	ScopeCheck(target string) bool
	LootWrite(kind string, data []byte) error
	// MeshDial connects to addr through hops, in order; hops is never empty,
	// holds no empty string and is at most MaxDialHops long.
	MeshDial(hops []string, addr string) (net.Conn, error)
	Progress(text string)
}

// dialChunk is how much of a dialed connection is read per frame. Well under
// MaxFrame even after base64 and JSON overhead.
const dialChunk = 32 << 10

// activeDial is the one outstanding dial of an invocation. One is all --via
// needs; a general multiplexer is not built because nothing needs it.
type activeDial struct {
	id   uint32
	conn net.Conn
}

type hostServer struct {
	rw io.ReadWriteCloser
	h  Host

	wmu sync.Mutex // one frame at a time on the wire: responses and pump traffic interleave

	mu     sync.Mutex
	dial   *activeDial
	nextID uint32
	closed bool

	closeRW sync.Once
	pumps   sync.WaitGroup
}

// ServeHost answers a module's requests until the pipe closes, the context is
// cancelled, or the conversation breaks.
//
// What each ending returns:
//   - the module disconnects cleanly between requests: nil
//   - the module disconnects inside a frame: ErrShortFrame; an oversize header:
//     ErrFrameTooLarge; a frame that is not a request: ErrMalformedRequest
//   - ctx cancelled: ctx.Err()
//
// An unrecognised or invalid *service call* is not one of these: it is
// answered with ok:false and the conversation continues.
//
// ServeHost owns rw and closes it on every return path, so the caller must
// not use it afterwards. That is why the parameter is an io.ReadWriteCloser:
// ownership is in the type, and cancellation can always interrupt the blocking
// read by closing the stream. It also means a module blocked on a reply sees
// the pipe close instead of waiting forever.
// Likewise a Host method that blocks is not interrupted by cancellation.
//
// Limitation: because replies and dial traffic share one stream, a module that
// writes to a dial without ever reading can stall against a synchronous pipe.
// Real OS pipes buffer enough that --via does not hit this.
func ServeHost(ctx context.Context, rw io.ReadWriteCloser, h Host) error {
	s := &hostServer{rw: rw, h: h}

	stop := make(chan struct{})
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		select {
		case <-ctx.Done():
			s.shutdown()
		case <-stop:
		}
	}()

	err := s.loop(ctx)

	close(stop)
	<-watched
	s.shutdown()
	s.pumps.Wait()

	if err != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func (s *hostServer) loop(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		b, err := ReadFrame(s.rw)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}

		var probe struct {
			Svc  *SvcName `json:"svc"`
			Dial *uint32  `json:"dial"`
		}
		if err := json.Unmarshal(b, &probe); err != nil || (probe.Svc == nil) == (probe.Dial == nil) {
			s.sendResponse(svcResponse{Err: "malformed request"})
			return fmt.Errorf("%w: neither a service request nor dial traffic", ErrMalformedRequest)
		}

		if probe.Dial != nil {
			var f dialFrame
			if err := json.Unmarshal(b, &f); err != nil {
				s.sendResponse(svcResponse{Err: "malformed request"})
				return fmt.Errorf("%w: bad dial frame: %v", ErrMalformedRequest, err)
			}
			if err := s.handleDial(f); err != nil {
				return err
			}
			continue
		}

		var req svcRequest
		if err := json.Unmarshal(b, &req); err != nil {
			s.sendResponse(svcResponse{Err: "malformed request"})
			return fmt.Errorf("%w: %v", ErrMalformedRequest, err)
		}
		val, after, serr := s.dispatch(req)
		resp := svcResponse{OK: serr == nil}
		if serr != nil {
			resp.Err = serr.Error()
		} else if val != nil {
			v, merr := json.Marshal(val)
			if merr != nil {
				resp = svcResponse{Err: "internal: cannot encode result"}
			} else {
				resp.Val = v
			}
		}
		if err := s.sendResponse(resp); err != nil {
			return err
		}
		if after != nil && resp.OK {
			after()
		}
	}
}

// dispatch runs one request. Anything it does not positively recognise is an
// error; there is no default-allow branch. The returned func, if any, must run
// only after the answer has been written (see openDial).
func (s *hostServer) dispatch(req svcRequest) (any, func(), error) {
	switch req.Svc {
	case SvcScopeCheck:
		var target string
		if err := json.Unmarshal(req.Arg, &target); err != nil || target == "" {
			return nil, nil, errors.New("scope.check: argument must be a non-empty string")
		}
		return s.h.ScopeCheck(target), nil, nil

	case SvcLootWrite:
		var a struct {
			Kind string  `json:"kind"`
			Data *[]byte `json:"data"`
		}
		if err := json.Unmarshal(req.Arg, &a); err != nil {
			return nil, nil, errors.New("loot.write: argument must be {kind, data}")
		}
		if a.Kind == "" {
			return nil, nil, errors.New("loot.write: kind is required")
		}
		if a.Data == nil {
			return nil, nil, errors.New("loot.write: data is required (send an empty string for an empty collection)")
		}
		data := *a.Data
		if data == nil {
			data = []byte{}
		}
		if err := s.h.LootWrite(a.Kind, data); err != nil {
			return nil, nil, err
		}
		return nil, nil, nil

	case SvcProgress:
		var text string
		if err := json.Unmarshal(req.Arg, &text); err != nil {
			return nil, nil, errors.New("progress: argument must be a string")
		}
		s.h.Progress(text)
		return nil, nil, nil

	case SvcMeshDial:
		var a MeshDialArg
		if err := json.Unmarshal(req.Arg, &a); err != nil {
			return nil, nil, errors.New("mesh.dial: argument must be {hops, addr}")
		}
		if err := a.validate(); err != nil {
			return nil, nil, err
		}
		return s.openDial(a)

	default:
		return nil, nil, errors.New(unknownServiceMsg)
	}
}

// openDial registers the dial but does not start its pump: it returns the
// start func for dispatch to hand back, and the loop runs it only after the
// {"ok":true,"val":id} answer is on the wire. A peer that speaks first (an SSH
// or SMTP banner) would otherwise get its bytes in ahead of the answer, and
// the module, still waiting for its dial id, would read them as a malformed
// reply. If the answer cannot be sent the pump never starts and shutdown
// closes the registered conn.
func (s *hostServer) openDial(a MeshDialArg) (any, func(), error) {
	s.mu.Lock()
	busy := s.dial != nil
	s.mu.Unlock()
	if busy {
		return nil, nil, errors.New("mesh.dial: a dial is already open (one per invocation)")
	}
	conn, err := s.h.MeshDial(a.Hops, a.Addr)
	if err != nil {
		return nil, nil, err
	}
	if conn == nil {
		return nil, nil, errors.New("mesh.dial: host returned no connection")
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		conn.Close()
		return nil, nil, errors.New("mesh.dial: host is shutting down")
	}
	s.nextID++
	d := &activeDial{id: s.nextID, conn: conn}
	s.dial = d
	s.mu.Unlock()

	// pumps.Add happens in the start func, on the ServeHost goroutine that
	// later calls pumps.Wait: if the answer is never sent, nothing waits for a
	// pump that was never started.
	return d.id, func() { s.pumps.Add(1); go s.pump(d) }, nil
}

// pump copies the peer's bytes to the module as tagged frames until the peer
// hangs up or the dial is torn down.
func (s *hostServer) pump(d *activeDial) {
	defer s.pumps.Done()
	defer d.conn.Close()
	buf := make([]byte, dialChunk)
	for {
		n, err := d.conn.Read(buf)
		if n > 0 {
			if s.sendJSON(dialFrame{Dial: d.id, Data: buf[:n]}) != nil {
				s.release(d)
				return
			}
		}
		if err != nil {
			// Only announce the hang-up if we are the one ending the dial; if
			// the module closed it first, it already knows.
			if s.release(d) {
				f := dialFrame{Dial: d.id, Close: true}
				if err != io.EOF {
					f.Err = err.Error()
				}
				s.sendJSON(f)
			}
			return
		}
	}
}

// release frees the dial slot. It reports whether d was still the open dial.
func (s *hostServer) release(d *activeDial) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dial != d {
		return false
	}
	s.dial = nil
	return true
}

func (s *hostServer) handleDial(f dialFrame) error {
	s.mu.Lock()
	d := s.dial
	s.mu.Unlock()
	if d == nil || d.id != f.Dial {
		return s.sendJSON(dialFrame{Dial: f.Dial, Close: true, Err: "no such open dial"})
	}
	if f.Close {
		s.release(d)
		d.conn.Close()
		return nil
	}
	if len(f.Data) == 0 {
		return nil
	}
	if _, err := d.conn.Write(f.Data); err != nil {
		if s.release(d) {
			d.conn.Close()
			return s.sendJSON(dialFrame{Dial: d.id, Close: true, Err: err.Error()})
		}
	}
	return nil
}

func (s *hostServer) sendResponse(r svcResponse) error { return s.sendJSON(r) }

func (s *hostServer) sendJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return WriteFrame(s.rw, b)
}

// shutdown closes the open dial and, if it can, the pipe. Idempotent; called
// by the cancellation watcher and again on the way out.
func (s *hostServer) shutdown() {
	s.mu.Lock()
	s.closed = true
	d := s.dial
	s.dial = nil
	s.mu.Unlock()
	if d != nil {
		d.conn.Close()
	}
	s.closeRW.Do(func() { s.rw.Close() })
}

// CallHost is the module's side of one service call: send a request, wait for
// the one answer. out may be nil for services with no result.
//
// Any failure is an error: a refusal, an unknown service (errors.Is
// ErrUnknownService), an agent that vanished before answering, or an answer
// without the value the caller asked for. A scope denial is NOT an error — it
// is ok with out=false.
//
// While a mesh.dial is open, do not call CallHost on the same stream: the
// answer would be interleaved with the peer's bytes. CallHost fails closed on
// a dial frame rather than swallow it. A module that makes calls and dials
// should use Agent, which keeps the two apart.
func CallHost(rw io.ReadWriter, svc SvcName, arg, out any) error {
	req, err := encodeRequest(svc, arg)
	if err != nil {
		return err
	}
	if err := WriteFrame(rw, req); err != nil {
		return fmt.Errorf("capmod: %s: send: %w", svc, err)
	}
	b, err := ReadFrame(rw)
	if err == io.EOF {
		return fmt.Errorf("capmod: %s: agent closed the pipe before answering: %w", svc, io.ErrUnexpectedEOF)
	}
	if err != nil {
		return fmt.Errorf("capmod: %s: read answer: %w", svc, err)
	}
	if _, isDial := dialIDOf(b); isDial {
		return fmt.Errorf("capmod: %s: got dial traffic where an answer was expected", svc)
	}
	return decodeAnswer(svc, b, out)
}

func encodeRequest(svc SvcName, arg any) ([]byte, error) {
	a, err := json.Marshal(arg)
	if err != nil {
		return nil, fmt.Errorf("capmod: %s: cannot encode argument: %w", svc, err)
	}
	return json.Marshal(svcRequest{Svc: svc, Arg: a})
}

// dialIDOf reports whether b is dial traffic, and for which dial.
func dialIDOf(b []byte) (uint32, bool) {
	var probe struct {
		Dial *uint32 `json:"dial"`
	}
	if json.Unmarshal(b, &probe) == nil && probe.Dial != nil {
		return *probe.Dial, true
	}
	return 0, false
}

func decodeAnswer(svc SvcName, b []byte, out any) error {
	var resp svcResponse
	if err := json.Unmarshal(b, &resp); err != nil {
		return fmt.Errorf("capmod: %s: unreadable answer: %w", svc, err)
	}
	if !resp.OK {
		if resp.Err == unknownServiceMsg {
			return fmt.Errorf("capmod: %s: %w", svc, ErrUnknownService)
		}
		if resp.Err == "" {
			return fmt.Errorf("capmod: %s: refused without a reason", svc)
		}
		return fmt.Errorf("capmod: %s: %s", svc, resp.Err)
	}
	if out == nil {
		return nil
	}
	if len(resp.Val) == 0 {
		return fmt.Errorf("capmod: %s: answer carried no value", svc)
	}
	if err := json.Unmarshal(resp.Val, out); err != nil {
		return fmt.Errorf("capmod: %s: answer has the wrong shape: %w", svc, err)
	}
	return nil
}
