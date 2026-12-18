package main

// A command that dials through the mesh, driven end to end: the real module
// executable, its real capmod.Agent, and the real capmod.ServeHost on the other
// side of the child's pipes. Only the Host is a test double. This is the path
// the ruling that made mesh.dial take a chain exists for: winrm --via A,B has to
// reach the host as the chain [A B], and the bytes the command writes have to
// arrive on the connection the host returned.
//
// It runs on every platform (the pipes are the child's stdin/stdout, not the
// Linux/Windows runner).

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"internal/sync-mesh/pkg/capmod"
)

// frameSplitter is the child's stdout as ServeHost wants to read it: service
// requests and dial traffic pass through, and the module's one result frame,
// which is not a request, ends the stream and is kept.
type frameSplitter struct {
	src    io.Reader
	dst    io.WriteCloser
	pend   []byte
	result []byte
	// badFrame holds a frame that could not be parsed at all. It is NOT a
	// result: see Read.
	badFrame []byte
}

// errNotAFrame says the module wrote something that is not a JSON frame. It is
// returned instead of being promoted to a result — see Read.
var errNotAFrame = errors.New("the module sent a frame that is not JSON")

// benignPipeCloseAfterResult reports whether a ServeHost error is the module
// finishing rather than a fault. ALL THREE conditions are required, and
// via_tolerance_test.go holds each one:
//
//   - there is an error at all (a nil error is nothing to forgive, and the
//     caller must not read this as "tolerated"),
//   - the result frame arrived — without it the module died mid-exchange,
//     which is exactly what the via test exists to catch,
//   - and the error is specifically a closed pipe. ServeHost shuts its pumps
//     down and waits for them (pkg/capmod's ServeHost: shutdown, then
//     pumps.Wait), so a pump still flushing into a pipe whose far end the
//     exiting module just closed gets EPIPE. CI run 44757076361 reported
//     exactly that while the module had exited 0 with its result delivered.
//
// errors.Is rather than a string match, because ServeHost returns it wrapped
// ("write |1: broken pipe"). EPIPE and os.ErrClosed cover the unix runners this
// test runs on; Windows' ERROR_BROKEN_PIPE is deliberately not matched, since
// no CI leg runs ./cmd/... there — test-windows runs four pkg/ packages only.
// If one ever does, this comment is the explanation rather than a mystery.
func benignPipeCloseAfterResult(serveErr error, result []byte) bool {
	if serveErr == nil || result == nil {
		return false
	}
	return errors.Is(serveErr, syscall.EPIPE) || errors.Is(serveErr, os.ErrClosed)
}

func (s *frameSplitter) Read(p []byte) (int, error) {
	for len(s.pend) == 0 {
		b, err := capmod.ReadFrame(s.src)
		if err != nil {
			return 0, err
		}
		var probe struct {
			Svc  *string `json:"svc"`
			Dial *uint32 `json:"dial"`
		}
		// THREE OUTCOMES, NOT TWO, and the third one is a measured defect in
		// this classifier rather than a refinement.
		//
		// This used to read `if json.Unmarshal(...) != nil || (no svc and no
		// dial)` and treat BOTH as "that was the result". So a frame that did
		// not parse at all became the result, and the only symptom was the
		// test's own json.Unmarshal(rw.result) failing far below with
		// something like `invalid character '\x00' looking for beginning of
		// value` — observed in CI run 44715772520. That message names the
		// wrong culprit: the module had sent a frame this test could not
		// read, and the test reported it as a malformed result.
		//
		// Unparseable and "a result" are different claims. A corrupt or
		// partial frame is an error here, named at the point it is detected.
		if err := json.Unmarshal(b, &probe); err != nil {
			s.badFrame = b
			return 0, errNotAFrame
		}
		if probe.Svc == nil && probe.Dial == nil {
			s.result = b
			return 0, io.EOF
		}
		var buf strings.Builder
		_ = capmod.WriteFrame(writerFunc(func(p []byte) (int, error) { return buf.Write(p) }), b)
		s.pend = []byte(buf.String())
	}
	n := copy(p, s.pend)
	s.pend = s.pend[n:]
	return n, nil
}

func (s *frameSplitter) Write(p []byte) (int, error) { return s.dst.Write(p) }
func (s *frameSplitter) Close() error                { return s.dst.Close() }

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// viaHost records the dials a module asks for and plays the WinRM server at the
// far end of each: it reads one HTTP request and answers 401.
type viaHost struct {
	mu    sync.Mutex
	dials []dialRecord
	reqs  []string
	wg    sync.WaitGroup
}

type dialRecord struct {
	Hops []string
	Addr string
}

func (h *viaHost) ScopeCheck(string) bool         { return true }
func (h *viaHost) LootWrite(string, []byte) error { return nil }
func (h *viaHost) Progress(string)                {}
func (h *viaHost) MeshDial(hops []string, addr string) (net.Conn, error) {
	h.mu.Lock()
	h.dials = append(h.dials, dialRecord{append([]string(nil), hops...), addr})
	h.mu.Unlock()

	near, far := net.Pipe()
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		defer far.Close()
		far.SetDeadline(time.Now().Add(30 * time.Second))
		req, err := http.ReadRequest(bufio.NewReader(far))
		if err != nil {
			return
		}
		h.mu.Lock()
		h.reqs = append(h.reqs, req.Method+" "+req.URL.Path)
		h.mu.Unlock()
		io.WriteString(far, "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	}()
	return near, nil
}

func TestWinRMVIAThroughTheAgentClientDialsTheChain(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, moduleExe)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	task, _ := json.Marshal(capmod.Task{
		Command: "winrm",
		Args:    "10.0.0.7 user pw --port 5985 --timeout 20 --via peer-a,peer-b -- whoami",
	})
	if err := capmod.WriteFrame(stdin, task); err != nil {
		t.Fatal(err)
	}

	h := &viaHost{}
	rw := &frameSplitter{src: stdout, dst: stdin}
	serveErr := capmod.ServeHost(ctx, rw, h)
	if err := cmd.Wait(); err != nil {
		t.Fatalf("module exited with %v (stderr %q)", err, stderr.String())
	}
	h.wg.Wait()
	if rw.badFrame != nil {
		t.Fatalf("the module sent a frame this test could not parse as JSON: %q (stderr %q)",
			rw.badFrame, stderr.String())
	}
	// A BROKEN PIPE AFTER THE MODULE FINISHED IS THE MODULE FINISHING, NOT A
	// FAILURE — and only in that case.
	//
	// ServeHost shuts its pumps down and waits for them (pkg/capmod's own
	// ServeHost: shutdown, then pumps.Wait). The module sends its result frame
	// and exits, which closes the far end of the pipe this test writes into,
	// so a pump still flushing gets EPIPE. Whether that lands before or after
	// the child exits is a scheduling coin flip: CI run 44757076361 reported
	// `ServeHost: write |1: broken pipe` here while the module itself had
	// exited 0 and the result had arrived, and 30 consecutive local runs never
	// hit it.
	//
	// The three conditions below are what make it benign, and all three are
	// required: cmd.Wait() returned nil (the module did its job and exited
	// cleanly — checked above, it is fatal otherwise), the result frame
	// arrived, and the error is specifically a closed pipe. Anything else,
	// including a closed pipe with NO result, still fails: that would be the
	// module dying mid-exchange, which is what this test is for.
	//
	// EPIPE and os.ErrClosed cover the unix runners this test runs on; on
	// Windows the equivalent is ERROR_BROKEN_PIPE and is deliberately not
	// matched, because no CI leg runs ./cmd/... there (test-windows runs four
	// pkg/ packages only). If one ever does, this is the line that explains
	// the gap rather than a mystery failure.
	benignPipeClose := benignPipeCloseAfterResult(serveErr, rw.result)
	if serveErr != nil && !benignPipeClose {
		t.Fatalf("ServeHost: %v (stderr %q)", serveErr, stderr.String())
	}
	if benignPipeClose {
		t.Logf("ServeHost returned %v after the module had exited 0 with its result "+
			"delivered — the pipe closing under a flushing pump, tolerated deliberately",
			serveErr)
	}
	if rw.result == nil {
		t.Fatalf("the module sent no result (stderr %q)", stderr.String())
	}
	var res capmod.Result
	if err := json.Unmarshal(rw.result, &res); err != nil {
		t.Fatal(err)
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	want := []dialRecord{{Hops: []string{"peer-a", "peer-b"}, Addr: "10.0.0.7:5985"}}
	if !reflect.DeepEqual(h.dials, want) {
		t.Fatalf("host was asked to dial %+v, want %+v: --via A,B must reach the agent as the ordered chain (result %+v, stderr %q)",
			h.dials, want, res, stderr.String())
	}
	if len(h.reqs) != 1 || !strings.HasPrefix(h.reqs[0], "POST ") {
		t.Errorf("the far end of the dial saw %q, want one HTTP POST: the command's bytes did not cross the chained dial", h.reqs)
	}
	// The command reports a failure inside its own output rather than as Err;
	// naming the 401 shows the reply came back across the dial too.
	if !strings.Contains(res.Output, "authentication failed (401)") {
		t.Errorf("the 401 the far end sent did not come back through the dial: %+v", res)
	}
}
