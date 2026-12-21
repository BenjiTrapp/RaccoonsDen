package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/websocket"
	"internal/sync-mesh/pkg/logger"
)

type CDPClient struct {
	wsConn    *websocket.Conn
	debugPort int
	targetID  string
	msgID     atomic.Int64
	mu        sync.Mutex
	pending   map[int64]chan cdpReply
	// onEvent receives CDP EVENTS (messages with a method and no id). readLoop
	// dropped those entirely, which is fine for request/response work and makes
	// anything observational impossible — Network.requestWillBeSent is how a
	// crawler learns what a page fetched at runtime. Guarded by mu.
	onEvent func(method string, params json.RawMessage)
	// closed is set, under mu, once the connection is finished with: by Close
	// or by the read loop ending. From then on no call waits for a reply, and
	// closeErr is what every call still waiting, or made later, is told.
	closed   bool
	closeErr error
}

// ErrClosed is in the chain of every error a call gets because the client was
// closed or its connection ended, whether it was waiting for a reply then or
// made afterwards.
var ErrClosed = errors.New("CDP connection closed")

// ErrNotSent is in the chain of an error for a command that never reached the
// browser: the client was already closed, or the frame could not be written.
// A command that WAS written and then lost its reply does not carry it, so a
// caller that must account for what it handed the browser can tell the two
// apart.
var ErrNotSent = errors.New("the command was not sent to the browser")

type notSentError struct {
	method string
	err    error
}

func (e *notSentError) Error() string   { return fmt.Sprintf("%s was not sent: %v", e.method, e.err) }
func (e *notSentError) Unwrap() []error { return []error{e.err, ErrNotSent} }

// SetEventHandler installs a callback for CDP events. It is called from the read
// loop, so it must not block and must not call back into the client.
func (c *CDPClient) SetEventHandler(fn func(method string, params json.RawMessage)) {
	c.mu.Lock()
	c.onEvent = fn
	c.mu.Unlock()
}

type cdpTarget struct {
	ID                string `json:"id"`
	Type              string `json:"type"`
	Title             string `json:"title"`
	URL               string `json:"url"`
	WebSocketDebugURL string `json:"webSocketDebuggerUrl"`
}

type cdpMessage struct {
	ID     int64           `json:"id"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *cdpError       `json:"error,omitempty"`
}

type cdpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *cdpError) Error() string {
	return fmt.Sprintf("%s (CDP error %d)", e.Message, e.Code)
}

// cdpReply is what the read loop hands the waiting caller: the result, or the
// error frame Chrome sent in its place. The two used to share one channel of raw
// JSON, with an error frame rewritten as {"error":"..."} and delivered as a
// success, so a failed Page.captureScreenshot read as an empty result and
// cmd/uishot wrote a zero-byte PNG and reported it saved.
type cdpReply struct {
	result json.RawMessage
	err    error
}

func NewCDPClient(debugPort int) *CDPClient {
	return &CDPClient{
		debugPort: debugPort,
		pending:   make(map[int64]chan cdpReply),
	}
}

func (c *CDPClient) Connect(ctx context.Context) error {
	targets, err := c.listTargets()
	if err != nil {
		return fmt.Errorf("list targets: %w", err)
	}

	var wsURL string
	for _, t := range targets {
		if strings.HasPrefix(t.URL, "isolated-app://") || t.Type == "page" {
			wsURL = t.WebSocketDebugURL
			c.targetID = t.ID
			break
		}
	}
	if wsURL == "" && len(targets) > 0 {
		wsURL = targets[0].WebSocketDebugURL
		c.targetID = targets[0].ID
	}
	if wsURL == "" {
		return errors.New("no debuggable target found")
	}

	conn, err := websocket.Dial(wsURL, "", fmt.Sprintf("http://localhost:%d", c.debugPort))
	if err != nil {
		return fmt.Errorf("websocket dial: %w", err)
	}
	c.wsConn = conn

	go c.readLoop()
	return nil
}

// Close is CloseWithCause(nil).
func (c *CDPClient) Close() error { return c.CloseWithCause(nil) }

// CloseWithCause closes the connection and fails every call still waiting for
// a reply at once, with an error that carries cause (when given) and ErrClosed.
// Without it a call in flight when its owner finished with the browser waited
// out its whole context deadline for a reply that could no longer come. Calls
// made afterwards fail the same way, without being sent. Only the first close
// sets the cause.
func (c *CDPClient) CloseWithCause(cause error) error {
	err := ErrClosed
	if cause != nil {
		err = fmt.Errorf("%w (%w)", cause, ErrClosed)
	}
	c.finish(err)
	if c.wsConn != nil {
		return c.wsConn.Close()
	}
	return nil
}

// finish marks the client closed with err, unless it already is, and hands
// every waiting call its error.
func (c *CDPClient) finish(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		c.closed, c.closeErr = true, err
	}
	for id, ch := range c.pending {
		delete(c.pending, id)
		ch <- cdpReply{err: c.closeErr}
	}
}

func (c *CDPClient) Execute(ctx context.Context, expression string) (string, error) {
	params := map[string]any{
		"expression":    expression,
		"returnByValue": true,
		"awaitPromise":  true,
	}
	raw, err := json.Marshal(params)
	if err != nil {
		return "", err
	}

	result, err := c.send(ctx, "Runtime.evaluate", raw)
	if err != nil {
		return "", err
	}

	var evalResult struct {
		Result struct {
			Type  string          `json:"type"`
			Value json.RawMessage `json:"value"`
		} `json:"result"`
		// THE USEFUL PART IS NOT Text. Chrome sets exceptionDetails.text to the
		// literal string "Uncaught" for every thrown error, so reporting only
		// that made every in-page failure in this repository look identical and
		// undiagnosable — "JS exception: Uncaught" and nothing else. The message
		// and the stack live in exception.description; the position is in
		// lineNumber/columnNumber, which are what locate a fault in a 7 KB
		// injected script.
		ExceptionDetails *struct {
			Text         string `json:"text"`
			LineNumber   int    `json:"lineNumber"`
			ColumnNumber int    `json:"columnNumber"`
			Exception    *struct {
				Description string `json:"description"`
				ClassName   string `json:"className"`
			} `json:"exception"`
		} `json:"exceptionDetails"`
	}
	if err := json.Unmarshal(result, &evalResult); err != nil {
		return "", fmt.Errorf("unmarshal result: %w", err)
	}
	if ed := evalResult.ExceptionDetails; ed != nil {
		msg := ed.Text
		if ed.Exception != nil && ed.Exception.Description != "" {
			// The description already carries the class name and the stack.
			msg = ed.Exception.Description
		} else if ed.Exception != nil && ed.Exception.ClassName != "" {
			msg = ed.Text + ": " + ed.Exception.ClassName
		}
		return "", fmt.Errorf("JS exception at %d:%d: %s", ed.LineNumber, ed.ColumnNumber, msg)
	}

	if evalResult.Result.Type == "string" {
		var s string
		json.Unmarshal(evalResult.Result.Value, &s)
		return s, nil
	}
	return string(evalResult.Result.Value), nil
}

// NavigateTo loads url in the attached page. Chrome answers Page.navigate with
// success even when the load itself failed (DNS, refused connection, a TLS
// error) and puts the reason in errorText, so the reply is read rather than
// trusted: otherwise every caller would go on to inspect Chrome's error page as
// if it were the site.
func (c *CDPClient) NavigateTo(ctx context.Context, url string) error {
	params := map[string]any{"url": url}
	raw, _ := json.Marshal(params)
	resp, err := c.send(ctx, "Page.navigate", raw)
	if err != nil {
		return err
	}
	var nav struct {
		ErrorText string `json:"errorText"`
	}
	if err := json.Unmarshal(resp, &nav); err != nil {
		return fmt.Errorf("Page.navigate to %s: unreadable reply: %w", url, err)
	}
	if nav.ErrorText != "" {
		return fmt.Errorf("Page.navigate to %s: %s", url, nav.ErrorText)
	}
	return nil
}

// Call issues one CDP command and returns its raw result.
//
// Exported because Runtime.evaluate (Execute) cannot reach everything a browser can: the
// DOM and Input domains are what pierce a CLOSED shadow root, which page script by
// definition cannot — see scripts/overlay-drive, which uses it to type into a
// browser-hook overlay the way a victim would. Keeping that out of the package would mean
// a second CDP client in the repo, which is the drift this codebase keeps avoiding.
func (c *CDPClient) Call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	var raw json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return nil, fmt.Errorf("marshal params for %s: %w", method, err)
		}
		raw = b
	}
	return c.send(ctx, method, raw)
}

func (c *CDPClient) send(ctx context.Context, method string, params json.RawMessage) (json.RawMessage, error) {
	id := c.msgID.Add(1)
	msg := cdpMessage{
		ID:     id,
		Method: method,
		Params: params,
	}

	// Buffered for the one reply it can receive: whoever takes the entry out
	// of pending (the read loop, or finish) is its only sender.
	ch := make(chan cdpReply, 1)
	c.mu.Lock()
	if c.closed {
		err := c.closeErr
		c.mu.Unlock()
		return nil, &notSentError{method: method, err: err}
	}
	c.pending[id] = ch
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
	}()

	data, _ := json.Marshal(msg)
	if _, err := c.wsConn.Write(data); err != nil {
		// CloseWithCause marks the client closed BEFORE closing the socket, so
		// a write racing with a close can fail with "use of closed network
		// connection" even though finish already handed this call its close
		// error on ch. Report that error rather than a bare write failure: the
		// call was waiting when the client closed and must be told why. A write
		// failure on an open client is a genuine not-sent error.
		c.mu.Lock()
		closed, closeErr := c.closed, c.closeErr
		c.mu.Unlock()
		if closed {
			return nil, fmt.Errorf("%s: %w", method, closeErr)
		}
		// A frame that failed to write is not one Chrome acts on: it reads
		// whole frames.
		return nil, &notSentError{method: method, err: fmt.Errorf("write: %w", err)}
	}

	select {
	case reply := <-ch:
		if reply.err != nil {
			return nil, fmt.Errorf("%s: %w", method, reply.err)
		}
		return reply.result, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *CDPClient) readLoop() {
	for {
		var data []byte
		if err := websocket.Message.Receive(c.wsConn, &data); err != nil {
			if err != io.EOF {
				logger.Debug("CDP read error: %v", err)
			}
			// Nothing more will be read, so nothing waiting will be answered.
			// After Close this keeps Close's cause; otherwise the browser went
			// away on its own and that is what the callers are told.
			c.finish(fmt.Errorf("%w: the browser's DevTools connection ended (%v)", ErrClosed, err))
			return
		}

		var msg cdpMessage
		if err := json.Unmarshal(data, &msg); err != nil {
			continue
		}

		if msg.ID > 0 {
			c.mu.Lock()
			ch, ok := c.pending[msg.ID]
			delete(c.pending, msg.ID)
			c.mu.Unlock()
			if ok {
				if msg.Error != nil {
					ch <- cdpReply{err: msg.Error}
				} else {
					ch <- cdpReply{result: msg.Result}
				}
			}
			continue
		}
		// An EVENT: no id, a method. Previously discarded.
		if msg.Method != "" {
			c.mu.Lock()
			fn := c.onEvent
			c.mu.Unlock()
			if fn != nil {
				fn(msg.Method, msg.Params)
			}
		}
	}
}

func (c *CDPClient) listTargets() ([]cdpTarget, error) {
	url := fmt.Sprintf("http://localhost:%d/json/list", c.debugPort)
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var targets []cdpTarget
	if err := json.NewDecoder(resp.Body).Decode(&targets); err != nil {
		return nil, err
	}
	return targets, nil
}

// FindBrowser locates Chrome or Edge on the system.
func FindBrowser() (path string, browser string, err error) {
	if p, e := FindChrome(); e == nil {
		return p, "chrome", nil
	}
	if p, e := findEdge(); e == nil {
		return p, "edge", nil
	}
	return "", "", errors.New("no Chromium-based browser found")
}

func findEdge() (string, error) {
	if runtime.GOOS == "windows" {
		candidates := []string{
			filepath.Join(os.Getenv("PROGRAMFILES(X86)"), "Microsoft", "Edge", "Application", "msedge.exe"),
			filepath.Join(os.Getenv("PROGRAMFILES"), "Microsoft", "Edge", "Application", "msedge.exe"),
			filepath.Join(os.Getenv("LOCALAPPDATA"), "Microsoft", "Edge", "Application", "msedge.exe"),
		}
		for _, p := range candidates {
			if _, err := os.Stat(p); err == nil {
				return p, nil
			}
		}
	} else {
		for _, name := range []string{"microsoft-edge", "microsoft-edge-stable"} {
			if p, err := exec.LookPath(name); err == nil {
				return p, nil
			}
		}
	}
	return "", errors.New("Edge not found")
}

// LaunchHeadless starts a headless Chromium with a throwaway profile and a
// DevTools port, and returns that port. extraArgs are appended after the
// baseline flags.
//
// Extracted from LaunchHeadlessIWA so there is ONE launcher: the flag set below
// carries details that cost real debugging (notably --remote-allow-origins),
// and a second copy would eventually lose one of them.
// LaunchHeadless starts headless Chrome/Chromium with a throwaway profile,
// auto-discovering the browser binary via FindBrowser. Use
// LaunchHeadlessWithBrowser to pin a specific binary (an operator -chrome
// override must actually reach the exec.Command, not just be resolved and
// discarded — see pitfall in pkg/loginclone).
func LaunchHeadless(profilePrefix string, extraArgs ...string) (debugPort int, proc *os.Process, profileDir string, err error) {
	return LaunchHeadlessWithBrowser("", profilePrefix, extraArgs...)
}

// HeadlessArgs is the one list of flags every headless, CDP-driven browser in this
// repository is launched with, against the given profile directory. It is exported so a
// caller that must place the profile itself (the rider puts it under the engagement)
// does not keep a second copy: several of these fail invisibly when missing, and two
// copies of such a list drift.
func HeadlessArgs(profileDir string) []string {
	return []string{
		"--user-data-dir=" + profileDir,
		"--remote-debugging-port=0",
		// REQUIRED since Chrome 111, which started rejecting a DevTools WebSocket
		// upgrade carrying a disallowed Origin header. x/net/websocket ALWAYS
		// sends one and cannot be made to omit it (NewConfig rejects an empty
		// origin), so without this the upgrade fails with a bare "bad status" and
		// every CDP call after Connect is unreachable. The wildcard is acceptable
		// here and only here: a browser we just launched ourselves, headless, on
		// loopback, with a throwaway profile.
		"--remote-allow-origins=*",
		"--headless=new",
		"--disable-gpu",
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-background-networking",
		"--disable-sync",
		// The console frequently runs as root in a container, where Chrome
		// refuses to start without this.
		"--no-sandbox",
	}
}

// LaunchHeadlessWithBrowser is LaunchHeadless with an explicit browser path.
// An empty browserPath falls back to FindBrowser, so LaunchHeadless is just
// this with "" — there is exactly one place that resolves the browser path
// for the actual launch, instead of every caller re-deriving it and some of
// them never handing it over.
func LaunchHeadlessWithBrowser(browserPath, profilePrefix string, extraArgs ...string) (debugPort int, proc *os.Process, profileDir string, err error) {
	if browserPath == "" {
		var berr error
		browserPath, _, berr = FindBrowser()
		if berr != nil {
			return 0, nil, "", berr
		}
	}
	if profilePrefix == "" {
		profilePrefix = "rd-cdp"
	}
	profileDir, err = os.MkdirTemp("", profilePrefix+"-*")
	if err != nil {
		return 0, nil, "", fmt.Errorf("create temp profile: %w", err)
	}

	args := append(HeadlessArgs(profileDir), extraArgs...)

	cmd := exec.Command(browserPath, args...)
	cmd.Stdout, cmd.Stderr = nil, nil
	if err := cmd.Start(); err != nil {
		os.RemoveAll(profileDir)
		return 0, nil, "", fmt.Errorf("start browser: %w", err)
	}
	port, perr := waitForDebugPort(profileDir, 15*time.Second)
	if perr != nil {
		_ = cmd.Process.Kill()
		os.RemoveAll(profileDir)
		return 0, nil, "", fmt.Errorf("wait for debug port: %w", perr)
	}
	return port, cmd.Process, profileDir, nil
}

// LaunchHeadlessIWA starts a Chromium-based browser in headless mode with CDP
// and returns the CDP debug port and the process.
func LaunchHeadlessIWA(swbnPath string) (debugPort int, proc *os.Process, profileDir string, err error) {
	browserPath, _, berr := FindBrowser()
	if berr != nil {
		return 0, nil, "", berr
	}

	absSwbn, err := filepath.Abs(swbnPath)
	if err != nil {
		return 0, nil, "", err
	}

	profileDir, err = os.MkdirTemp("", "iwa-cdp-*")
	if err != nil {
		return 0, nil, "", fmt.Errorf("create temp profile: %w", err)
	}

	debugPort = 0 // let OS pick a port via --remote-debugging-port=0
	args := []string{
		"--user-data-dir=" + profileDir,
		"--enable-features=IsolatedWebApps,IsolatedWebAppDevMode",
		"--install-isolated-web-app-from-file=" + absSwbn,
		"--remote-debugging-port=0",
		// REQUIRED since Chrome 111, which started rejecting a DevTools WebSocket upgrade
		// that carries a disallowed Origin header. x/net/websocket ALWAYS sends one and
		// cannot be made to omit it (NewConfig rejects an empty origin), so without this
		// the upgrade fails with a bare "bad status" and every CDP call after Connect is
		// unreachable — which is exactly what `iwa exec` did before this line existed. The
		// wildcard is acceptable here and only here: this is a browser we just launched
		// ourselves, headless, on loopback, with a throwaway profile.
		"--remote-allow-origins=*",
		"--headless=new",
		"--disable-gpu",
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-background-networking",
		"--disable-sync",
	}

	cmd := exec.Command(browserPath, args...)
	cmd.Stdout = nil
	cmd.Stderr = nil
	if err := cmd.Start(); err != nil {
		os.RemoveAll(profileDir)
		return 0, nil, "", fmt.Errorf("start browser: %w", err)
	}

	// Read the DevTools port from the DevToolsActivePort file
	port, perr := waitForDebugPort(profileDir, 10*time.Second)
	if perr != nil {
		cmd.Process.Kill()
		os.RemoveAll(profileDir)
		return 0, nil, "", fmt.Errorf("wait for debug port: %w", perr)
	}

	return port, cmd.Process, profileDir, nil
}

func waitForDebugPort(profileDir string, timeout time.Duration) (int, error) {
	portFile := filepath.Join(profileDir, "DevToolsActivePort")
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(portFile)
		if err == nil {
			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			if len(lines) >= 1 {
				var port int
				if _, err := fmt.Sscanf(lines[0], "%d", &port); err == nil && port > 0 {
					return port, nil
				}
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	return 0, errors.New("timeout waiting for DevToolsActivePort")
}

// IWASession manages a headless IWA browser session with CDP control.
type IWASession struct {
	CDP        *CDPClient
	Process    *os.Process
	ProfileDir string
	Port       int
}

func NewIWASession(swbnPath string) (*IWASession, error) {
	port, proc, profileDir, err := LaunchHeadlessIWA(swbnPath)
	if err != nil {
		return nil, err
	}

	cdp := NewCDPClient(port)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := cdp.Connect(ctx); err != nil {
		proc.Kill()
		os.RemoveAll(profileDir)
		return nil, fmt.Errorf("CDP connect: %w", err)
	}

	return &IWASession{
		CDP:        cdp,
		Process:    proc,
		ProfileDir: profileDir,
		Port:       port,
	}, nil
}

func (s *IWASession) Execute(ctx context.Context, command string) (string, error) {
	return s.CDP.Execute(ctx, command)
}

func (s *IWASession) Close() error {
	s.CDP.Close()
	if s.Process != nil {
		s.Process.Kill()
		s.Process.Wait()
	}
	if s.ProfileDir != "" {
		os.RemoveAll(s.ProfileDir)
	}
	return nil
}

func (s *IWASession) Status() string {
	if s.Process == nil {
		return "not running"
	}
	return fmt.Sprintf("running (PID %d, CDP port %d)", s.Process.Pid, s.Port)
}
