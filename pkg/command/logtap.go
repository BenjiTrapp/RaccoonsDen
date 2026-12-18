//go:build !nocap_tap

package command

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"internal/sync-mesh/pkg/logger"
	"internal/sync-mesh/pkg/node"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/protocol"
)

// logtap streams a host's telemetry — Windows ETW, macOS Unified Logging, Linux
// journald — up to the operator's controller, where it is scanned for secrets,
// hashes and threat-intel indicators (pkg/logmark) and shown in the Log Explorer.
//
// Like `intercept`, the rascal shuttles OPAQUE bytes only: the target wraps each
// native event in a neutral NDJSON envelope {"s":source,"t":ms,"d":native} and
// copies it up a mesh stream. No secret-scanning, no marking and none of the
// framework/detection strings live on the implant — all of that is controller-side
// (pkg/logmark + controller/logexplorer.go). The platform collectors are split by
// build tag (logtap_{darwin,linux,windows,other}.go).
//
// Roles on one binary:
//   - TARGET  : LogtapCommand starts the platform collector and bridges its
//     newline-delimited output to a mesh stream to the operator.
//   - OPERATOR: LogtapRelay accepts that stream and pushes the bytes to the local
//     controller over IPC (keyed by the target peer id).

// LogtapStreamProtocolID is the no-PSK fallback for the log-relay stream. With a
// PSK set the real ID is PSK-derived (node.DeriveProtocolID), so this shared
// literal never appears on the wire.
const LogtapStreamProtocolID = "/app/lt/1.0.0"

func logtapProtocolID(n *node.Node) protocol.ID {
	return protocol.ID(node.DeriveProtocolID(n.Config().PSK, "logtap", LogtapStreamProtocolID))
}

// logtapUpBuf bounds the copy loop on the operator side.
const logtapUpBuf = 64 * 1024

// Flood guards. A chatty host can emit thousands of events a second; we bound the
// in-flight buffer and the max single line, dropping (and counting) rather than
// blocking the collector or ballooning memory.
const (
	logtapQueueDepth = 2048
	logtapMaxLine    = 256 * 1024
)

// logtapOpts carries the parsed knobs for a collector. Which fields matter is
// platform-specific (predicate→macOS, providers→Windows ETW, units→journald).
type logtapOpts struct {
	source    string   // "uls" | "jrn" | "etw" | "file"; "" = platform default
	predicate string   // macOS `log` --predicate
	providers []string // Windows ETW providers: {GUID}s, curated aliases/names, or the 'creds' preset
	units     []string // journald -u units
	since     string   // historical window ("1h", "2026-09-29 10:00", …); file: "all"/"start" = whole file
	path      string   // source "file": absolute path of the log file to tail
	debug     bool
}

// logSource is a running platform collector: a reader of newline-delimited native
// event JSON, the source tag to stamp envelopes with, and a stop hook.
type logSource struct {
	reader io.ReadCloser
	label  string // "uls" | "jrn" | "etw"
	stop   func()
}

// logEnvelope is the neutral wire shape. Field names are deliberately opaque
// single letters so nothing attributable rides the stream.
type logEnvelope struct {
	S string          `json:"s"`           // source tag
	T int64           `json:"t"`           // unix millis (target clock)
	D json.RawMessage `json:"d,omitempty"` // native event JSON
	N string          `json:"n,omitempty"` // notice (e.g. dropped-count), when D is absent
}

// LogtapCommand runs on the TARGET.
type LogtapCommand struct {
	node     *node.Node
	mu       sync.Mutex
	sessions map[string]*logtapSession // keyed by operator (source) peer id
}

type logtapSession struct {
	cancel  context.CancelFunc
	source  string
	started time.Time
}

func NewLogtapCommand(n *node.Node) *LogtapCommand {
	return &LogtapCommand{node: n, sessions: make(map[string]*logtapSession)}
}

func (c *LogtapCommand) Name() string { return "logtap" }
func (c *LogtapCommand) Description() string {
	return "Stream host telemetry (ETW/Unified-Logging/journald) to the operator's Log Explorer (start|stop|status)"
}

func (c *LogtapCommand) Execute(ctx context.Context, rawArgs string) (string, error) {
	sourcePeer, _ := ctx.Value("source_peer").(string)
	// QUOTE-AWARE, because strings.Fields was not and that silently broke every
	// multi-word value. MEASURED on macOS: `--predicate 'process == "logger"'`
	// matched 3 events when run directly against `log stream` and produced ZERO
	// rows through this path — the predicate had been shredded into
	// `--predicate` + `process` + `==` + `"logger"`, so `log` received a
	// one-word predicate and silently matched nothing. No error anywhere: the
	// session started, stayed healthy and reported 0 rows.
	//
	// splitArgs (pkg/command/reident.go) already existed for exactly this, with
	// its own quoting test. Reusing it rather than adding a second tokeniser.
	fields, splitErr := splitArgs(rawArgs)
	if splitErr != nil {
		return "", splitErr
	}
	if len(fields) == 0 {
		return "", fmt.Errorf("usage: logtap <start|stop|status> ...")
	}

	switch fields[0] {
	case "start":
		if sourcePeer == "" {
			return "", fmt.Errorf("logtap: no source peer (who should receive the stream?)")
		}
		opts, err := parseLogtapStart(fields[1:])
		if err != nil {
			return "", err
		}

		// One collector per operator at a time.
		c.stop(sourcePeer)

		sessCtx, cancel := context.WithCancel(c.node.Context())
		// "file" is a portable source (tail any log file) handled here, so it works
		// on hosts that have no OS logging pipeline (no journald/ETW/ULS) — the
		// platform collector (startLogSource) owns the native sources.
		var src *logSource
		if opts.source == "file" {
			src, err = startFileSource(sessCtx, opts)
		} else {
			src, err = startLogSource(sessCtx, opts)
		}
		if err != nil {
			cancel()
			return "", err
		}
		go bridgeLogSource(sessCtx, c.node, sourcePeer, src)

		c.mu.Lock()
		c.sessions[sourcePeer] = &logtapSession{cancel: cancel, source: src.label, started: time.Now()}
		c.mu.Unlock()
		return fmt.Sprintf("logtap started (source=%s) — streaming to operator", src.label), nil

	case "stop":
		if sourcePeer == "" {
			return "", fmt.Errorf("logtap: no source peer")
		}
		if c.stop(sourcePeer) {
			return "logtap stopped", nil
		}
		return "no active logtap session", nil

	case "status":
		c.mu.Lock()
		defer c.mu.Unlock()
		if len(c.sessions) == 0 {
			return "no active logtap sessions", nil
		}
		var b strings.Builder
		for op, s := range c.sessions {
			fmt.Fprintf(&b, "%s\t%s\t%s ago\n", op, s.source, time.Since(s.started).Round(time.Second))
		}
		return strings.TrimRight(b.String(), "\n"), nil

	default:
		return "", fmt.Errorf("usage: logtap <start|stop|status> ...")
	}
}

// stop tears a collector down and reports whether one existed.
func (c *LogtapCommand) stop(sourcePeer string) bool {
	c.mu.Lock()
	s, ok := c.sessions[sourcePeer]
	if ok {
		delete(c.sessions, sourcePeer)
	}
	c.mu.Unlock()
	if ok {
		s.cancel()
	}
	return ok
}

// Stop lets the IPC layer cancel a session out-of-band (parallels InterceptCommand.Stop).
func (c *LogtapCommand) Stop(sourcePeer string) { c.stop(sourcePeer) }

// RestGaps states honestly what this capability does NOT do, per the honesty
// contract. Platform-specific caveats are appended by the collector build.
func (c *LogtapCommand) RestGaps() string {
	base := []string{
		"marking (creds/hashes/TI) happens on the controller, not here — the raw stream is unfiltered",
		"a chatty host is rate-limited: events beyond the in-flight cap are dropped and only counted",
		"no on-disk trace parsing (.tracev3 / .etl); this is a live tail of the OS logging pipeline",
		"source 'file' --path <f> tails any newline-delimited text log (portable fallback); it shows a bounded tail then follows, '--since all' reads the whole file",
	}
	base = append(base, logtapPlatformGaps()...)
	return "logtap rest-gaps:\n  - " + strings.Join(base, "\n  - ")
}

// parseLogtapStart parses: [source] [--predicate P] [--providers a,b] [--unit u]... [--since S] [--path F] [--dbg]
func parseLogtapStart(args []string) (logtapOpts, error) {
	var o logtapOpts
	i := 0
	// Optional leading positional source.
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		o.source = strings.ToLower(args[0])
		i = 1
	}
	need := func(flag string) (string, error) {
		if i+1 >= len(args) {
			return "", fmt.Errorf("logtap: %s needs a value", flag)
		}
		v := args[i+1]
		i += 2
		return v, nil
	}
	for i < len(args) {
		var err error
		switch args[i] {
		case "--predicate":
			o.predicate, err = need("--predicate")
		case "--providers":
			var v string
			if v, err = need("--providers"); err == nil {
				o.providers = splitCSV(v)
			}
		case "--unit", "-u":
			var v string
			if v, err = need(args[i]); err == nil {
				o.units = append(o.units, v)
			}
		case "--since":
			o.since, err = need("--since")
		case "--path":
			o.path, err = need("--path")
		case "--dbg":
			o.debug = true
			i++
		default:
			return o, fmt.Errorf("logtap: unexpected argument %q", args[i])
		}
		if err != nil {
			return o, err
		}
	}
	return o, nil
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// fileTailBacklog bounds the initial read of an existing file so a huge log does
// not flood the stream on connect: we start that many bytes before EOF (dropping
// the partial first line), then follow appended data. "--since all" reads it whole.
const fileTailBacklog = 256 * 1024

// startFileSource tails a plain log file (any newline-delimited text), portable
// across every OS. By default it shows a bounded backlog (the tail of the file)
// then follows new writes like `tail -F`; `--since all|start|0` reads from byte 0.
// This is the fallback source for hosts with no OS logging pipeline.
func startFileSource(ctx context.Context, opts logtapOpts) (*logSource, error) {
	if strings.TrimSpace(opts.path) == "" {
		return nil, fmt.Errorf("logtap: source 'file' needs --path <logfile>")
	}
	f, err := os.Open(opts.path)
	if err != nil {
		return nil, fmt.Errorf("logtap: open log file: %w", err)
	}

	skipPartial := false
	switch strings.ToLower(strings.TrimSpace(opts.since)) {
	case "all", "start", "0", "full": // whole file from the beginning
	default:
		if fi, e := f.Stat(); e == nil && fi.Size() > fileTailBacklog {
			if _, e := f.Seek(fi.Size()-fileTailBacklog, io.SeekStart); e == nil {
				skipPartial = true // our offset lands mid-line; drop the fragment
			}
		}
	}

	pr, pw := io.Pipe()
	go followFileLoop(ctx, f, pw, skipPartial)
	return &logSource{reader: pr, label: "file", stop: func() { _ = f.Close() }}, nil
}

// followFileLoop pumps a file's newline-delimited bytes into pw and keeps
// following as the file grows (polling), handling truncation/rotation by seeking
// back to the start. It stops on ctx cancel or an unrecoverable read error.
func followFileLoop(ctx context.Context, f *os.File, pw *io.PipeWriter, skipPartial bool) {
	defer pw.Close()
	defer f.Close()
	br := bufio.NewReader(f)
	if skipPartial {
		_, _ = br.ReadBytes('\n') // discard the partial line at our seek offset
	}
	buf := make([]byte, 32*1024)
	for {
		if ctx.Err() != nil {
			return
		}
		nr, err := br.Read(buf)
		if nr > 0 {
			if _, werr := pw.Write(buf[:nr]); werr != nil {
				return
			}
		}
		if err == io.EOF {
			select {
			case <-ctx.Done():
				return
			case <-time.After(500 * time.Millisecond):
			}
			// Rotation/truncation: if the file shrank below our offset, restart.
			if fi, e := f.Stat(); e == nil {
				if cur, _ := f.Seek(0, io.SeekCurrent); cur > fi.Size() {
					if _, e := f.Seek(0, io.SeekStart); e == nil {
						br.Reset(f)
					}
				}
			}
			continue
		}
		if err != nil {
			return
		}
	}
}

// noticeSource returns a logSource that emits a single human-readable line then
// EOFs. Platform collectors use it to surface an honest "no source here" message
// up the stream (so the operator sees a row) instead of failing silently when the
// native logging pipeline is absent.
func noticeSource(label, msg string) *logSource {
	return &logSource{
		reader: io.NopCloser(strings.NewReader(msg + "\n")),
		label:  label,
	}
}

// bridgeLogSource copies the collector's newline-delimited native events up a mesh
// stream to the operator, wrapping each line in a neutral envelope. A bounded
// queue decouples the (possibly bursty) collector from the stream write; overflow
// is dropped and reported as a periodic notice envelope rather than blocking.
func bridgeLogSource(ctx context.Context, n *node.Node, sourcePeer string, src *logSource) {
	defer src.reader.Close()
	if src.stop != nil {
		defer src.stop()
	}

	target, err := n.PeerManager().ParsePeer(sourcePeer)
	if err != nil {
		logger.Debug("logtap: bad operator peer %q: %v", sourcePeer, err)
		return
	}
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	s, err := n.Host().NewStream(dctx, target, logtapProtocolID(n))
	cancel()
	if err != nil {
		logger.Debug("logtap: open stream to operator: %v", err)
		return
	}
	defer s.Close()

	go func() {
		<-ctx.Done()
		s.Reset()
		src.reader.Close()
	}()

	queue := make(chan []byte, logtapQueueDepth)
	var dropped int64

	// Producer: scan native event lines, wrap, enqueue (non-blocking).
	go func() {
		defer close(queue)
		sc := bufio.NewScanner(src.reader)
		sc.Buffer(make([]byte, 0, 64*1024), logtapMaxLine)
		seen := 0
		for sc.Scan() {
			line := sc.Bytes()
			if len(line) == 0 {
				continue
			}
			seen++
			env := logEnvelope{S: src.label, T: time.Now().UnixMilli()}
			if json.Valid(line) {
				env.D = append(json.RawMessage(nil), line...)
			} else {
				// Non-JSON collector output (rare) rides as a JSON string so the
				// envelope stays valid NDJSON for the controller.
				if b, e := json.Marshal(string(line)); e == nil {
					env.D = b
				}
			}
			b, e := json.Marshal(env)
			if e != nil {
				continue
			}
			b = append(b, '\n')
			select {
			case queue <- b:
			default:
				atomic.AddInt64(&dropped, 1)
			}
		}
		// If the collector exited without ever producing an event (e.g. an empty
		// journal, or a --since window with no matches), say so honestly rather
		// than leaving the operator staring at a blank Log Explorer. A live tail
		// (`-f`, file-follow) blocks instead of hitting EOF, so this never fires
		// spuriously on a quiet-but-working source.
		if seen == 0 && ctx.Err() == nil {
			notice := logEnvelope{S: src.label, T: time.Now().UnixMilli(),
				N: fmt.Sprintf("no events from source %q on this host (inactive, empty, or no matching window)", src.label)}
			if nb, e := json.Marshal(notice); e == nil {
				select {
				case queue <- append(nb, '\n'):
				default:
				}
			}
		}
	}()

	// Consumer: drain the queue to the stream, and once a second flush a
	// dropped-count notice if the guard shed anything.
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case b, ok := <-queue:
			if !ok {
				return
			}
			if _, err := s.Write(b); err != nil {
				return
			}
		case <-ticker.C:
			if d := atomic.SwapInt64(&dropped, 0); d > 0 {
				notice := logEnvelope{S: src.label, T: time.Now().UnixMilli(),
					N: fmt.Sprintf("rate guard dropped %d events", d)}
				if nb, e := json.Marshal(notice); e == nil {
					if _, err := s.Write(append(nb, '\n')); err != nil {
						return
					}
				}
			}
		case <-ctx.Done():
			return
		}
	}
}

// ─────────────────────────────── operator side ──────────────────────────────

// LogtapRelay runs on the OPERATOR's local rascal: it accepts a target's log
// stream and pushes the bytes up to the controller over IPC (keyed by the target
// peer id, so the controller subscribes with the matching cmdID). It parses
// nothing — normalization, marking and the UI live in the controller.
type LogtapRelay struct {
	node *node.Node
	push func(text, cmdID string)
}

// LogtapCmdIDPrefix keys the IPC stream the controller subscribes to.
const LogtapCmdIDPrefix = "logtap-"

// NewLogtapRelay registers the relay stream handler on the local node. push is the
// IPC broadcast (e.g. server.PushWithCmdID).
func NewLogtapRelay(n *node.Node, push func(text, cmdID string)) *LogtapRelay {
	r := &LogtapRelay{node: n, push: push}
	n.Host().SetStreamHandler(logtapProtocolID(n), r.handleStream)
	return r
}

func (r *LogtapRelay) handleStream(s network.Stream) {
	defer s.Close()
	peerID := s.Conn().RemotePeer().String()
	cmdID := LogtapCmdIDPrefix + peerID

	logger.Debug("logtap relay: log stream from %s", peerID)
	buf := make([]byte, logtapUpBuf)
	for {
		nr, err := s.Read(buf)
		if nr > 0 && r.push != nil {
			r.push(base64.StdEncoding.EncodeToString(buf[:nr]), cmdID)
		}
		if err != nil {
			return
		}
	}
}
