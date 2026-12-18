package ipc

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"internal/sync-mesh/pkg/logger"
	"internal/sync-mesh/pkg/safego"
)

// Internal message format
type message struct {
	Cmd      string   `json:"cmd"`
	Args     []string `json:"args,omitempty"`
	Response string   `json:"response,omitempty"`
	CmdID    string   `json:"cmd_id,omitempty"` // Originating command ID for response correlation
	IsAsync  bool     `json:"async,omitempty"`
	Event    string   `json:"event,omitempty"` // peer_connected, peer_disconnected
	Data     string   `json:"data,omitempty"`  // event data
}

// ============================================================================
// RASCAL SERVER
// ============================================================================

type CommandHandler func(cmd string, args []string) string

type RascalServer struct {
	listener    net.Listener
	handler     CommandHandler
	connections map[net.Conn]bool
	connMu      sync.RWMutex
	done        chan struct{}
	wg          sync.WaitGroup

	// slots bounds how many commands run at once. See maxConcurrentCommands.
	slots chan struct{}
}

// maxConcurrentCommands caps the commands a rascal runs at the same time.
//
// There IS a cap, deliberately. The reason to dispatch concurrently is that a
// three-second topology collection should not hold up an auth-status check; the
// reason not to do it without a ceiling is that a command on this side can
// spawn a process, open a socket or read a file, and an implant that suddenly
// has forty of those in flight is a louder signature than one that has one. A
// bounded pool keeps the worst case equal to today's — requests wait — while
// the normal case stops queueing.
//
// Eight because that is what the console actually asks for: a page load fires
// topology, peers, chat, auth-status and sightings at once, and an operator
// typing a command alongside them makes six. Eight leaves headroom without
// inventing a number.
const maxConcurrentCommands = 8

func NewRascalServer(handler CommandHandler) (*RascalServer, error) {
	listener, err := CreateListener()
	if err != nil {
		return nil, fmt.Errorf("failed to create socket: %w", err)
	}

	s := &RascalServer{
		listener:    listener,
		handler:     handler,
		connections: make(map[net.Conn]bool),
		done:        make(chan struct{}),
		slots:       make(chan struct{}, maxConcurrentCommands),
	}

	s.wg.Add(1)
	safego.GoOnce("ipc-accept", s.acceptLoop)

	logger.Debug("IPC server started on %s", SocketPath)
	return s, nil
}

func (s *RascalServer) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			select {
			case <-s.done:
				return
			default:
				continue
			}
		}
		s.wg.Add(1)
		safego.GoOnce("ipc-conn", func() { s.handleConn(conn) })
	}
}

func (s *RascalServer) handleConn(conn net.Conn) {
	defer s.wg.Done()
	defer conn.Close()

	s.connMu.Lock()
	s.connections[conn] = true
	s.connMu.Unlock()
	logger.Debug("Controller connected")

	defer func() {
		s.connMu.Lock()
		delete(s.connections, conn)
		s.connMu.Unlock()
		logger.Debug("Controller disconnected")
	}()

	reader := bufio.NewReader(conn)

	// In-flight commands for THIS connection. The deferred Wait is registered
	// after the deferred Close above, so it runs BEFORE it: a command still
	// writing its answer must not have the socket pulled out from under it.
	var inflight sync.WaitGroup
	defer inflight.Wait()

	for {
		data, err := reader.ReadBytes('\n')
		if err != nil {
			return
		}

		var msg message
		if json.Unmarshal(data, &msg) != nil {
			continue
		}

		// quit stays on this goroutine: it answers and then ends the
		// connection, and the deferred Wait above lets the commands that are
		// still running finish their writes first.
		if msg.Cmd == "quit" {
			s.reply(conn, msg, s.handler(msg.Cmd, msg.Args))
			return
		}

		// ONE COMMAND NO LONGER BLOCKS THE NEXT. The handler used to run inline
		// here, so every request queued behind the one before it — a topology
		// collection sleeps three seconds by design, and the console's other
		// panels sat behind it. Responses carry the originating CmdID, so the
		// controller does not care what order they come back in.
		//
		// Bounded by s.slots (see maxConcurrentCommands). When the pool is
		// full the read loop waits, which is exactly the behaviour this
		// replaces — so the worst case is no worse than before.
		select {
		case s.slots <- struct{}{}:
		case <-s.done:
			return
		}

		inflight.Add(1)
		req := msg
		safego.GoOnce("ipc-command", func() {
			defer inflight.Done()
			defer func() { <-s.slots }()

			// A PANICKING COMMAND MUST STILL ANSWER. safego recovers and logs,
			// but a recovered panic with no reply leaves the controller's Send
			// waiting out the full 30-second timeout for a response that will
			// never come — the operator sees a dead panel instead of an error.
			answered := false
			defer func() {
				if r := recover(); r != nil {
					if !answered {
						s.reply(conn, req, fmt.Sprintf("command %q failed: %v", req.Cmd, r))
					}
					panic(r)
				}
			}()

			response := s.handler(req.Cmd, req.Args)
			answered = true
			s.reply(conn, req, response)
		})
	}
}

// reply writes one response line, echoing the originating CmdID so the
// controller can correlate it to the exact request that produced it. Without
// that the controller matched synchronous responses positionally through a
// single shared channel, so concurrent callers — the web UI's background
// topology/peers polls racing an interactive command — received each other's
// responses.
//
// One message is ONE Write, which is what keeps the newline framing intact now
// that several goroutines write to the same connection; see framing_test.go.
func (s *RascalServer) reply(conn net.Conn, req message, response string) {
	data, _ := json.Marshal(message{Response: response, CmdID: req.CmdID})
	conn.Write(append(data, '\n'))
}

// Push sends async text to all controllers
func (s *RascalServer) Push(text string) {
	s.broadcast(message{Response: text, IsAsync: true})
}

// PushWithCmdID sends async text to all controllers with a command ID for correlation
func (s *RascalServer) PushWithCmdID(text, cmdID string) {
	s.broadcast(message{Response: text, CmdID: cmdID, IsAsync: true})
}

// PushEvent sends an event notification to all controllers
func (s *RascalServer) PushEvent(event, data string) {
	s.broadcast(message{Event: event, Data: data, IsAsync: true})
}

func (s *RascalServer) broadcast(msg message) {
	s.connMu.RLock()
	defer s.connMu.RUnlock()

	data, _ := json.Marshal(msg)
	data = append(data, '\n')

	for conn := range s.connections {
		conn.Write(data)
	}
}

func (s *RascalServer) Stop() {
	close(s.done)
	s.listener.Close()
	CleanupSocket()
	s.wg.Wait()
}

// ============================================================================
// CONTROLLER CLIENT
// ============================================================================

type Event struct {
	Type string // peer_connected, peer_disconnected
	Data string // peer ID
}

// AsyncMessage carries a response with optional command ID for correlation
type AsyncMessage struct {
	Text  string // response text
	CmdID string // originating command ID (may be empty)
}

type ControllerClient struct {
	conn             net.Conn
	reader           *bufio.Reader
	responseCh       chan string
	asyncCh          chan AsyncMessage
	eventCh          chan Event
	pendingResponses map[string]chan string
	mu               sync.Mutex
	reqSeq           uint64        // monotonic source of per-request correlation IDs
	closed           chan struct{} // closed when readLoop exits (connection lost)
}

func NewControllerClient() (*ControllerClient, error) {
	if !SocketExists() {
		return nil, fmt.Errorf("no rascal running")
	}

	conn, err := ConnectToRascal()
	if err != nil {
		return nil, fmt.Errorf("failed to connect: %w", err)
	}

	c := &ControllerClient{
		conn:             conn,
		reader:           bufio.NewReader(conn),
		responseCh:       make(chan string, 1),
		asyncCh:          make(chan AsyncMessage, 100),
		eventCh:          make(chan Event, 100),
		pendingResponses: make(map[string]chan string),
		closed:           make(chan struct{}),
	}

	safego.GoOnce("ipc-readloop", c.readLoop)
	return c, nil
}

func (c *ControllerClient) readLoop() {
	defer func() {
		close(c.closed)
		close(c.asyncCh)
		close(c.eventCh)
		// Close responseCh so any blocked Send() unblocks
		close(c.responseCh)
	}()

	for {
		data, err := c.reader.ReadBytes('\n')
		if err != nil {
			return
		}

		var msg message
		if json.Unmarshal(data, &msg) != nil {
			continue
		}

		if msg.Event != "" {
			c.eventCh <- Event{Type: msg.Event, Data: msg.Data}
			continue
		}

		// A CmdID-tagged message (whether the synchronous reply to a Send or an
		// async/streaming push) is routed to its registered waiter. This is the
		// correlation that keeps concurrent requests from crossing responses.
		if msg.CmdID != "" {
			c.mu.Lock()
			ch, ok := c.pendingResponses[msg.CmdID]
			c.mu.Unlock()
			if ok {
				select {
				case ch <- msg.Response:
				default:
				}
				continue
			}
		}

		if msg.IsAsync {
			c.asyncCh <- AsyncMessage{Text: msg.Response, CmdID: msg.CmdID}
			continue
		}

		// Legacy fallback: an untagged synchronous response. Post-fix the server
		// always echoes a CmdID, so this should not occur; keep it non-blocking
		// so an unexpected stray line can never wedge the read loop.
		select {
		case c.responseCh <- msg.Response:
		default:
		}
	}
}

const sendTimeout = 30 * time.Second

func (c *ControllerClient) Send(cmd string, args ...string) (string, error) {
	// Tag every request with a unique ID and wait for the response carrying the
	// SAME ID (delivered by readLoop). This lets multiple callers have requests
	// in flight concurrently without their responses crossing — the bug that
	// made the web UI's radar/topology panels render each other's output.
	reqID := fmt.Sprintf("req-%d", atomic.AddUint64(&c.reqSeq, 1))
	ch := make(chan string, 1)

	c.mu.Lock()
	c.pendingResponses[reqID] = ch
	msg := message{Cmd: cmd, Args: args, CmdID: reqID}
	data, _ := json.Marshal(msg)
	_, werr := c.conn.Write(append(data, '\n'))
	c.mu.Unlock()

	if werr != nil {
		c.mu.Lock()
		delete(c.pendingResponses, reqID)
		c.mu.Unlock()
		return "", werr
	}
	defer func() {
		c.mu.Lock()
		delete(c.pendingResponses, reqID)
		c.mu.Unlock()
	}()

	select {
	case resp := <-ch:
		return resp, nil
	case <-c.closed:
		return "", fmt.Errorf("connection lost")
	case <-time.After(sendTimeout):
		return "", fmt.Errorf("timeout waiting for response")
	}
}

func (c *ControllerClient) WaitAsync(cmdID string, timeout time.Duration) (string, error) {
	ch := make(chan string, 1)

	c.mu.Lock()
	c.pendingResponses[cmdID] = ch
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		delete(c.pendingResponses, cmdID)
		c.mu.Unlock()
	}()

	select {
	case resp := <-ch:
		return resp, nil
	case <-time.After(timeout):
		return "", fmt.Errorf("timeout")
	}
}

// SubscribeStream registers a multi-value channel for streaming responses
// with the given cmdID. Returns the channel and a cleanup function.
func (c *ControllerClient) SubscribeStream(cmdID string) (<-chan string, func()) {
	ch := make(chan string, 32)
	c.mu.Lock()
	c.pendingResponses[cmdID] = ch
	c.mu.Unlock()
	return ch, func() {
		c.mu.Lock()
		delete(c.pendingResponses, cmdID)
		c.mu.Unlock()
	}
}

func (c *ControllerClient) AsyncMessages() <-chan AsyncMessage { return c.asyncCh }
func (c *ControllerClient) Events() <-chan Event               { return c.eventCh }
func (c *ControllerClient) Close()                             { c.conn.Close() }

// ============================================================================
// HELPERS
// ============================================================================

func ParseInput(input string) (cmd string, args []string) {
	if input == "" {
		return "", nil
	}

	var parts []string
	var current strings.Builder
	inQuotes := false
	quoteChar := rune(0)

	runes := []rune(input)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if inQuotes {
			if r == quoteChar {
				inQuotes = false
			} else {
				current.WriteRune(r)
			}
		} else {
			if r == '"' || r == '\'' {
				inQuotes = true
				quoteChar = r
			} else if r == ' ' || r == '\t' {
				if current.Len() > 0 {
					parts = append(parts, current.String())
					current.Reset()
				}
			} else {
				current.WriteRune(r)
			}
		}
	}
	if current.Len() > 0 {
		parts = append(parts, current.String())
	}

	if len(parts) == 0 {
		return "", nil
	}
	return parts[0], parts[1:]
}
