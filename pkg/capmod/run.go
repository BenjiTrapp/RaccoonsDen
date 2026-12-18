package capmod

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	// ErrModuleTimeout: the module did not finish in time and was killed. The
	// error always names the module (RunOptions.Argv0). That is the point of the
	// type: this project has already lost twenty minutes to a job that blocked
	// "forever with no output and no error", which from the operator's chair is
	// indistinguishable from a dead agent. "Something timed out" is not
	// actionable; "module recon-sidecar was still running after 2m0s" is.
	ErrModuleTimeout = errors.New("capmod: module did not answer in time")

	// ErrUnsupportedPlatform: this build cannot run a module here. It is an
	// error and never a quiet no-op, because a no-op reads as "the module ran
	// and found nothing".
	ErrUnsupportedPlatform = errors.New("capmod: running a module is not supported on this platform")

	// ErrArtifactLeft: the module ran, but the file it was staged in could not
	// be removed afterwards. See RunModule for what accompanies it.
	ErrArtifactLeft = errors.New("capmod: module file left on disk")

	// ErrHostAbandoned: a Host method was still running when the module had
	// ended and the runner stopped waiting for it. The goroutine running it is
	// not stopped (ServeHost cannot interrupt a blocked Host method), so after
	// RunModule returns, host code is STILL running against the Host the caller
	// passed in. See RunModule for the shape this travels in.
	ErrHostAbandoned = errors.New("capmod: a Host call outlived the module and was abandoned")
)

// DefaultModuleTimeout bounds a whole invocation (process start to reaped).
const DefaultModuleTimeout = 120 * time.Second

const (
	defaultArgv0 = "capmod-module"

	// stderrKeep is how much of a module's stderr is retained, and stderrShow
	// how much of that goes into an error. The module is untrusted: it must not
	// be able to fill the agent's memory, nor bury the agent's log in an error.
	stderrKeep = 64 << 10
	stderrShow = 2 << 10

	// waitDelay bounds how long the runner waits, after the module has exited,
	// for pipes a descendant may still hold open.
	waitDelay = 2 * time.Second
)

// hostPatience is how long the runner waits for the host-service side after
// the module is gone. ServeHost cannot interrupt a Host method that blocks
// (its own documented limitation); without this bound, one stuck LootWrite
// would turn a correctly-detected hang back into a hang. A variable so a test
// need not sit through the real 5s.
var hostPatience = 5 * time.Second

// RunOptions tunes one invocation.
type RunOptions struct {
	// Timeout bounds the whole invocation. Zero means DefaultModuleTimeout.
	Timeout time.Duration
	// Argv0 is the name the module appears under (argv[0], and on Linux the
	// in-memory file's name in /proc/<pid>/exe). It is also what every error
	// calls the module, so give each module a distinct one. Empty means
	// "capmod-module". On Windows only the command line carries it: the process
	// takes the staged file's name.
	Argv0 string
	// PSK is passed to the module in the environment variable PSKEnv, never in
	// argv. Empty means the variable is not set (an inherited value is removed).
	PSK string
}

// preparedModule is what a platform file hands the shared runner: a command
// that is ready to Start, and the things only that platform can do.
type preparedModule struct {
	cmd *exec.Cmd
	// release frees parent-side resources the child no longer needs once it
	// has started (the memfd, on Linux). It is called exactly once, after Start
	// whether or not Start succeeded.
	release func()
	// signal ends the module and, where the platform allows, everything it
	// started. Callers use kill, never signal: kill refuses once the module has
	// been reaped.
	signal func()
	// awaitExit, if set, blocks until the module has exited WITHOUT reaping it
	// (Linux: waitid with WNOWAIT), so the module's pid, and with it its
	// process-group id, is still held by the zombie. Nil where the platform has
	// no process group to sweep.
	awaitExit func() error
	// cleanup runs once the module has been reaped. A non-nil error means
	// something was left on the target and is REPORTED to the caller, not
	// swallowed (see run_windows.go).
	cleanup func() error

	mu     sync.Mutex
	reaped bool
}

// kill signals the module, but only while it has not been reaped. After a reap
// its pid is free for reuse, and on Unix a signal sent to "the module's group"
// would go to whatever owns that id by then. kill is reached from several
// goroutines for as long as the post-exit waits run (the deadline, the stdout
// reader, ServeHost), up to ~12s after the module is gone, so the guard has to
// be a property of the process and not a matter of timing. It is safe to call
// repeatedly.
func (p *preparedModule) kill() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.reaped {
		p.signal()
	}
}

// reap waits for the module and returns cmd.Wait's result. Where the platform
// supports it the module's group is swept first, while the exited module is
// still an unreaped zombie holding its pid; then the module is marked reaped
// (so no later kill can touch the id) and only then actually reaped.
//
// If awaitExit fails the group is NOT swept: signalling a group whose leader we
// can no longer prove we hold is the very thing this ordering exists to avoid.
// A descendant that survives that (one that outlived the module and did not
// exit with it) would be left running; awaitExit failing is not expected on a
// live child.
func (p *preparedModule) reap(cmd *exec.Cmd) error {
	if p.awaitExit != nil {
		if err := p.awaitExit(); err == nil {
			p.kill()
		}
	}
	p.mu.Lock()
	p.reaped = true
	p.mu.Unlock()
	return cmd.Wait()
}

// RunModule runs one Class II module: a signed executable that the agent
// fetched, as a short-lived child process. It hands the child one task, serves
// its host-service requests, reads one result, and reaps it. Nothing is
// compiled into the agent for this; the child is the isolation.
//
// The transport is in transport.go. In short: the task is the first frame on
// the child's stdin, host-service traffic follows on the same two streams, and
// the result is the last frame on its stdout.
//
// An error means the invocation failed, and then the Result is zero. Every
// error names the module. The cases that matter most never look like success:
// a module that never exits is killed and reported as ErrModuleTimeout; one
// that exits, even with status 0, without a result is an error; one that
// crashes, is cut off mid-frame, or sends a frame over the 2 MiB cap is an
// error that carries its exit status and the start of its stderr.
//
// A module that ran and reported its own failure (Result.Err set) is NOT an
// error here: that is the module's answer, and the caller reads it from the
// Result.
//
// The one exception to "error means zero Result" is ErrArtifactLeft. A
// platform that stages the module in a file (Windows) removes it after the
// module is reaped, and if it cannot, that is returned rather than swallowed:
// RunModule returns the genuine Result AND an error wrapping ErrArtifactLeft
// that names the path. The work succeeded and the Result is valid; the target
// has a module image on its disk the operator must know about. A caller that
// only tests err != nil sees a failure, which is the safe default.
//
// A second exception of the same shape is ErrHostAbandoned. ServeHost cannot
// interrupt a Host method that blocks, so when one is still running five seconds
// after the module has ended the runner stops waiting for it. The call is NOT
// stopped: its goroutine keeps running host code against h after RunModule has
// returned, and the caller must not tear h down as though the run were over.
// It is reported on success too (the Result is still returned) and on failure
// (joined to the failure), never silently.
//
// Cancelling ctx kills the module. exe must be an executable image for this
// platform, already verified (OpenModule). It may be empty only by operator
// mistake — OpenModule accepts a signed empty payload — so emptiness is
// refused here, by name.
func RunModule(ctx context.Context, exe []byte, t Task, h Host, o RunOptions) (Result, error) {
	name := o.Argv0
	if name == "" {
		name = defaultArgv0
	}
	refuse := func(format string, args ...any) (Result, error) {
		return Result{}, fmt.Errorf("capmod: module %q: refused: %s", name, fmt.Sprintf(format, args...))
	}
	if t.Command == "" {
		return refuse("the task has no command")
	}
	if h == nil {
		// A nil Host would be a nil dereference inside the agent the first time
		// the module made a service call.
		return refuse("no Host to serve the module's requests (Host is nil)")
	}
	if len(exe) == 0 {
		return refuse("the executable is empty (an operator-signed empty payload opens fine but cannot run)")
	}
	taskJSON, err := json.Marshal(t)
	if err != nil {
		return refuse("cannot encode the task: %v", err)
	}
	if len(taskJSON) > MaxFrame {
		return Result{}, fmt.Errorf("capmod: module %q: refused: the task is %d bytes, over the %d-byte frame cap: %w",
			name, len(taskJSON), MaxFrame, ErrFrameTooLarge)
	}
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = DefaultModuleTimeout
	}
	if err := ctx.Err(); err != nil {
		return Result{}, fmt.Errorf("capmod: module %q: not started: %w", name, err)
	}

	p, err := prepareModule(exe, name)
	if err != nil {
		if errors.Is(err, ErrUnsupportedPlatform) {
			return Result{}, fmt.Errorf("%w: cannot run module %q on %s/%s", ErrUnsupportedPlatform, name, runtime.GOOS, runtime.GOARCH)
		}
		return Result{}, fmt.Errorf("capmod: module %q: refused: %w", name, err)
	}
	return runPrepared(ctx, p, name, taskJSON, h, timeout, o.PSK)
}

// moduleRun is the state of one invocation, shared by its goroutines.
type moduleRun struct {
	name string
	p    *preparedModule

	mu      sync.Mutex
	failErr error // the FIRST thing that went wrong; it is the cause, the rest are consequences
	result  Result
	have    bool
}

// fail records the first cause of failure and kills the module. Later causes
// are consequences of the kill (a read error on a pipe we just broke) and must
// not replace it.
func (m *moduleRun) fail(err error) {
	m.mu.Lock()
	first := m.failErr == nil
	if first {
		m.failErr = err
	}
	m.mu.Unlock()
	if first {
		m.p.kill()
	}
}

func (m *moduleRun) setResult(r Result) {
	m.mu.Lock()
	m.result, m.have = r, true
	m.mu.Unlock()
}

func runPrepared(ctx context.Context, p *preparedModule, name string, taskJSON []byte, h Host, timeout time.Duration, psk string) (Result, error) {
	startFailed := func(format string, args ...any) (Result, error) {
		p.release()
		err := fmt.Errorf("capmod: module %q: "+format, append([]any{name}, args...)...)
		if cerr := p.cleanup(); cerr != nil {
			err = errors.Join(err, fmt.Errorf("capmod: module %q: %w", name, cerr))
		}
		return Result{}, err
	}

	inR, inW, err := os.Pipe()
	if err != nil {
		return startFailed("cannot create a pipe: %w", err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		return startFailed("cannot create a pipe: %w", err)
	}

	stderr := &cappedBuffer{max: stderrKeep}
	cmd := p.cmd
	cmd.Stdin, cmd.Stdout, cmd.Stderr = inR, outW, stderr
	cmd.Env = moduleEnv(psk)
	cmd.WaitDelay = waitDelay

	start := time.Now()
	err = cmd.Start()
	inR.Close() // the child has its own copies; ours would keep its stdin open forever
	outW.Close()
	if err != nil {
		inW.Close()
		outR.Close()
		return startFailed("cannot start: %w", err)
	}
	p.release()

	m := &moduleRun{name: name, p: p}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Reap. The module's process group is swept too, BEFORE the module is
	// reaped (see preparedModule.reap): nothing a module started may outlive
	// its invocation.
	exited := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = p.reap(cmd)
		// If a descendant escaped the group and still holds stdout, don't wait
		// on it forever.
		time.AfterFunc(waitDelay, func() { outR.Close() })
		close(exited)
	}()

	// The deadline. fail records the context's error as the cause; the message
	// is built at the end, once the exit status and stderr are known.
	finished := make(chan struct{})
	go func() {
		select {
		case <-rctx.Done():
			m.fail(rctx.Err())
		case <-finished:
		}
	}()

	hostR, hostW := io.Pipe()
	conn := &moduleConn{r: hostR, w: inW}

	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		// The task is the first frame, before ServeHost can write anything. If
		// the module is slow to read a large task this blocks, and the deadline
		// kill breaks the pipe and unblocks it.
		if err := WriteFrame(inW, taskJSON); err != nil && rctx.Err() == nil {
			m.fail(fmt.Errorf("could not send the task: %w", err))
		}
		// ServeHost closes conn (the module's stdin) on every return path.
		if err := ServeHost(rctx, conn, h); err != nil && rctx.Err() == nil {
			m.fail(err)
		}
	}()

	demuxDone := make(chan struct{})
	go func() {
		defer close(demuxDone)
		m.demux(outR, hostW)
	}()

	<-exited
	unstick := time.AfterFunc(hostPatience, func() { conn.Close() })
	<-demuxDone
	hostAbandoned := false
	select {
	case <-serveDone:
	case <-time.After(hostPatience):
		hostAbandoned = true
	}
	unstick.Stop()
	close(finished)
	elapsed := time.Since(start).Round(time.Millisecond)

	conn.Close()
	outR.Close()
	cleanupErr := p.cleanup()

	m.mu.Lock()
	failErr, res, have := m.failErr, m.result, m.have
	m.mu.Unlock()

	runErr := m.verdict(failErr, have, waitErr, stderr, elapsed)
	var abandoned error
	if hostAbandoned {
		abandoned = fmt.Errorf("%w: module %q: a Host method was still blocked %s after the module ended; the runner stopped waiting, but that call is STILL RUNNING against the Host that was passed in",
			ErrHostAbandoned, name, hostPatience)
	}
	if cleanupErr != nil {
		cleanupErr = fmt.Errorf("capmod: module %q: %w", name, cleanupErr)
	}
	if runErr != nil {
		return Result{}, allOf(runErr, abandoned, cleanupErr)
	}
	// The module's work succeeded and the Result is genuine, but something the
	// caller must know about was left behind: the same shape for both (a real
	// Result and an error wrapping a sentinel). A caller that only tests
	// err != nil sees a failure, the safe default.
	if extra := allOf(abandoned, cleanupErr); extra != nil {
		return res, fmt.Errorf("capmod: module %q ran and returned its result, but: %w", name, extra)
	}
	return res, nil
}

// multiError reports several errors on one line and unwraps to each, so
// errors.Is finds every sentinel in it. errors.Join would put them on separate
// lines, which reads badly in an agent log.
type multiError []error

func (m multiError) Error() string {
	parts := make([]string, len(m))
	for i, e := range m {
		parts[i] = e.Error()
	}
	return strings.Join(parts, "; ")
}
func (m multiError) Unwrap() []error { return m }

// allOf returns the non-nil errors as one error, or nil if there are none.
func allOf(errs ...error) error {
	var out multiError
	for _, e := range errs {
		if e != nil {
			out = append(out, e)
		}
	}
	switch len(out) {
	case 0:
		return nil
	case 1:
		return out[0]
	}
	return out
}

// verdict turns what happened into the one error (or nil) RunModule returns.
// Every branch names the module and, where there is one, attaches the exit
// status and stderr: the operator must be able to act on it.
func (m *moduleRun) verdict(failErr error, have bool, waitErr error, stderr *cappedBuffer, elapsed time.Duration) error {
	detail := exitDetail(waitErr, stderr)

	switch {
	case errors.Is(failErr, context.DeadlineExceeded):
		wrote := ""
		if have {
			wrote = " (it had written its result but never exited)"
		}
		return fmt.Errorf("%w: module %q was still running after %s%s and was killed%s", ErrModuleTimeout, m.name, elapsed, wrote, detail)
	case errors.Is(failErr, context.Canceled):
		return fmt.Errorf("capmod: module %q: cancelled after %s and killed: %w%s", m.name, elapsed, failErr, detail)
	case failErr != nil:
		return fmt.Errorf("capmod: module %q: %w%s", m.name, failErr, detail)
	case !have:
		return fmt.Errorf("capmod: module %q exited without writing a result%s", m.name, detail)
	case waitErr != nil:
		return fmt.Errorf("capmod: module %q wrote a result but then failed%s", m.name, detail)
	}
	return nil
}

// exitDetail renders ` (exit status 2; stderr: "...")`, or "" if there is
// nothing to say. stderr is quoted, not printed: it is untrusted bytes from the
// target's process and a raw escape sequence in an error would be played on the
// operator's terminal.
func exitDetail(waitErr error, stderr *cappedBuffer) string {
	var parts []string
	if waitErr != nil {
		parts = append(parts, waitErr.Error())
	}
	if s := stderr.quoted(stderrShow); s != "" {
		parts = append(parts, "stderr: "+s)
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, "; ") + ")"
}

// demux reads the module's stdout and sorts it: the result is taken out,
// everything else is passed to ServeHost through host. host is closed on every
// return, so ServeHost sees the end of the conversation and returns.
func (m *moduleRun) demux(stdout io.Reader, host *io.PipeWriter) {
	defer host.Close()
	for {
		b, err := ReadFrame(stdout)
		if err == io.EOF {
			return // stdout closed between frames
		}
		if err != nil {
			// A cut-off frame, or a header over the cap. Either way the stream
			// can no longer be trusted, and the module is killed rather than
			// waited on for bytes that are not coming.
			m.fail(fmt.Errorf("stdout: %w", err))
			host.CloseWithError(err)
			return
		}

		res, isResult, rerr := isResultFrame(b)
		if isResult {
			if rerr != nil {
				m.fail(rerr)
				return
			}
			m.setResult(res)
			host.Close() // no more host traffic; ServeHost returns and closes the module's stdin

			// The result is the last frame. Anything after it means the module
			// is not following the protocol, and which of two results is the real
			// one cannot be known.
			extra, err := ReadFrame(stdout)
			switch {
			case err == io.EOF || errors.Is(err, os.ErrClosed):
			case err != nil:
				m.fail(fmt.Errorf("stdout: after its result the module sent a broken frame: %w", err))
			default:
				m.fail(fmt.Errorf("stdout: the module sent another frame (%d bytes) after its result", len(extra)))
			}
			return
		}

		if err := WriteFrame(host, b); err != nil {
			// ServeHost has ended and closed its side. Its reason (or the
			// deadline's) is already recorded; reading on would only block.
			return
		}
	}
}

// moduleConn is the ReadWriteCloser ServeHost owns: reads are the frames demux
// let through, writes go to the module's stdin, and Close ends both, so a
// module blocked on a reply sees stdin close and demux stops forwarding.
type moduleConn struct {
	r    *io.PipeReader
	w    *os.File
	once sync.Once
}

func (c *moduleConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *moduleConn) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *moduleConn) Close() error {
	c.once.Do(func() {
		c.r.Close()
		c.w.Close()
	})
	return nil
}

// moduleEnv is the agent's own environment plus the PSK. The agent's
// environment is inherited on purpose: a module that enumerates a cloud account
// needs the host's ambient credentials, and stripping them would make such a
// module useless. The cost is that the module sees everything the agent's
// environment holds; a module is operator-signed code, not a sandboxed guest.
// A stale PSKEnv in the agent's environment is removed first, so a module given
// no key cannot receive an inherited one.
func moduleEnv(psk string) []string {
	prefix := PSKEnv + "="
	env := make([]string, 0, len(os.Environ())+1)
	for _, e := range os.Environ() {
		if len(e) >= len(prefix) && strings.EqualFold(e[:len(prefix)], prefix) {
			continue
		}
		env = append(env, e)
	}
	if psk != "" {
		env = append(env, prefix+psk)
	}
	return env
}

// cappedBuffer keeps the first max bytes written to it and discards the rest.
// Write always reports success: a module that writes more than we keep must
// not block on a full pipe or get a spurious error.
type cappedBuffer struct {
	mu      sync.Mutex
	max     int
	buf     []byte
	dropped bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	room := max(c.max-len(c.buf), 0)
	c.buf = append(c.buf, p[:min(room, len(p))]...)
	if len(p) > room {
		c.dropped = true
	}
	return len(p), nil
}

// quoted returns up to show bytes of what was kept as a Go-quoted string, or ""
// if the module wrote nothing. Quoting escapes control bytes, so the result is
// safe to print and stays on one line.
func (c *cappedBuffer) quoted(show int) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.buf) == 0 {
		return ""
	}
	b := c.buf
	more := c.dropped
	if len(b) > show {
		b, more = b[:show], true
	}
	s := strconv.Quote(strings.ToValidUTF8(string(b), "\ufffd"))
	if more {
		s += "…(truncated)"
	}
	return s
}

// head returns the first few bytes of an image, for an error that has to say
// what a rejected file actually started with.
func head(b []byte) []byte {
	if len(b) > 8 {
		return b[:8]
	}
	return b
}
