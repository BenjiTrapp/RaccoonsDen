package parse

import (
	"bytes"
	"strconv"
	"strings"
	"time"
)

// MaxBody caps how much of a body we retain for display. Larger bodies are
// still consumed in full so the stream stays framed correctly; only the copy
// kept for the UI is clipped.
const MaxBody = 4 << 20

type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// HTTPMessage is the structured view shown in the Parsed tab.
type HTTPMessage struct {
	Kind          string   `json:"kind"` // "request" or "response"
	Method        string   `json:"method,omitempty"`
	Path          string   `json:"path,omitempty"`
	Version       string   `json:"version"`
	Status        int      `json:"status,omitempty"`
	Reason        string   `json:"reason,omitempty"`
	Headers       []Header `json:"headers"`
	Body          []byte   `json:"body,omitempty"`
	BodyTruncated bool     `json:"bodyTruncated,omitempty"`
	Chunked       bool     `json:"chunked,omitempty"`
	BodyLength    int      `json:"bodyLength"`
	// BodyIncomplete means the connection ended before the declared body
	// arrived. The bytes present are still shown.
	BodyIncomplete bool `json:"bodyIncomplete,omitempty"`
	DeclaredLength int  `json:"declaredLength,omitempty"`
}

type httpState struct {
	// bodyUntilClose marks a response whose length is only delimited by the
	// connection closing, so Flush has to emit it.
	bodyUntilClose bool
	// flushing relaxes body-length checks. It is only set from Flush, where
	// waiting for more bytes is pointless because none are coming.
	flushing bool
}

func (c *Conn) feedHTTP(s *stream, dirOut bool, ts time.Time) []Message {
	var out []Message

	for len(s.buf) > 0 {
		msg, consumed, ok := c.parseHTTP(s, dirOut, ts)
		if !ok {
			break
		}
		s.buf = s.buf[consumed:]
		out = append(out, msg)

		// A 101 hands the rest of the connection to WebSocket. Anything still
		// buffered is already WS framing, so switch and let the WS path drain
		// it. The peer direction switches when its own next record arrives.
		if c.upgraded {
			s.proto = ProtoWS
			out = append(out, c.feedWS(s, dirOut, ts)...)
			break
		}
	}

	// Reclaim the consumed prefix rather than letting the slice header drift
	// forward over a long-lived connection.
	if len(s.buf) == 0 {
		s.buf = s.buf[:0]
	} else {
		s.buf = append(s.buf[:0:0], s.buf...)
	}
	return out
}

// flushHTTP emits whatever is left when the connection closes. A response body
// delimited by the close itself is complete; one cut short mid-body is not, but
// showing it as a truncated HTTP message is far more useful than dumping the
// bytes as an unlabelled blob.
func (c *Conn) flushHTTP(s *stream, dirOut bool, ts time.Time) []Message {
	if len(s.buf) == 0 {
		return nil
	}

	s.httpSt.flushing = true
	defer func() { s.httpSt.flushing = false }()

	var out []Message
	for len(s.buf) > 0 {
		msg, consumed, ok := c.parseHTTP(s, dirOut, ts)
		if !ok || consumed == 0 {
			break
		}
		s.buf = s.buf[consumed:]
		out = append(out, msg)
	}

	// Anything that is not even a complete header block stays opaque.
	if len(s.buf) > 0 {
		out = append(out, c.feedOpaque(s, dirOut, ts)...)
	}
	return out
}

// parseHTTP attempts one complete message off the front of s.buf.
func (c *Conn) parseHTTP(s *stream, dirOut bool, ts time.Time) (Message, int, bool) {
	hdrEnd := bytes.Index(s.buf, []byte("\r\n\r\n"))
	sep := 4
	if hdrEnd < 0 {
		// Tolerate bare LF, which shows up in hand-rolled clients.
		hdrEnd = bytes.Index(s.buf, []byte("\n\n"))
		sep = 2
		if hdrEnd < 0 {
			return Message{}, 0, false
		}
	}
	headEnd := hdrEnd + sep
	head := string(s.buf[:hdrEnd])

	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	if len(lines) == 0 || lines[0] == "" {
		return Message{}, 0, false
	}

	hm := &HTTPMessage{Headers: make([]Header, 0, len(lines))}
	isRequest := !strings.HasPrefix(lines[0], "HTTP/")

	if isRequest {
		hm.Kind = "request"
		parts := strings.SplitN(lines[0], " ", 3)
		if len(parts) >= 1 {
			hm.Method = parts[0]
		}
		if len(parts) >= 2 {
			hm.Path = parts[1]
		}
		if len(parts) >= 3 {
			hm.Version = parts[2]
		}
	} else {
		hm.Kind = "response"
		parts := strings.SplitN(lines[0], " ", 3)
		hm.Version = parts[0]
		if len(parts) >= 2 {
			hm.Status, _ = strconv.Atoi(parts[1])
		}
		if len(parts) >= 3 {
			hm.Reason = parts[2]
		}
	}

	// Header fields, preserving order and duplicates. Folded continuation
	// lines are appended to the previous value.
	for _, ln := range lines[1:] {
		if ln == "" {
			continue
		}
		if (ln[0] == ' ' || ln[0] == '\t') && len(hm.Headers) > 0 {
			hm.Headers[len(hm.Headers)-1].Value += " " + strings.TrimSpace(ln)
			continue
		}
		i := strings.IndexByte(ln, ':')
		if i < 0 {
			continue
		}
		hm.Headers = append(hm.Headers, Header{
			Name:  strings.TrimSpace(ln[:i]),
			Value: strings.TrimSpace(ln[i+1:]),
		})
	}

	get := func(name string) string {
		for _, h := range hm.Headers {
			if strings.EqualFold(h.Name, name) {
				return h.Value
			}
		}
		return ""
	}

	if host := get("Host"); host != "" {
		c.hostHint = host
	}

	// Body framing, in the precedence RFC 9112 gives: Transfer-Encoding wins
	// over Content-Length.
	var body []byte
	bodyConsumed := 0
	rest := s.buf[headEnd:]

	te := strings.ToLower(get("Transfer-Encoding"))
	cl := get("Content-Length")

	switch {
	case strings.Contains(te, "chunked"):
		hm.Chunked = true
		decoded, used, complete := decodeChunked(rest)
		if !complete {
			if !s.httpSt.flushing {
				return Message{}, 0, false
			}
			// Cut short: keep whatever whole chunks arrived.
			hm.BodyIncomplete = true
			decoded, used, _ = decodeChunkedPartial(rest)
		}
		body, bodyConsumed = decoded, used

	case cl != "":
		n, err := strconv.Atoi(cl)
		if err != nil || n < 0 {
			n = 0
		}
		if len(rest) < n {
			if !s.httpSt.flushing {
				return Message{}, 0, false // body still arriving
			}
			// The declared length never materialised, either because the peer
			// lied or because the connection was cut. Show what we have.
			hm.BodyIncomplete = true
			hm.DeclaredLength = n
			body, bodyConsumed = rest, len(rest)
		} else {
			body, bodyConsumed = rest[:n], n
		}

	case isRequest:
		// No length means no body on a request.
		body, bodyConsumed = nil, 0

	case hm.Status == 101 || hm.Status == 204 || hm.Status == 304 ||
		(hm.Status >= 100 && hm.Status < 200):
		// These carry no body by definition.
		body, bodyConsumed = nil, 0

	default:
		// Response with neither header: the body runs to end of connection.
		// Emit what we have and remember why, so Flush can finish the job.
		s.httpSt.bodyUntilClose = true
		body, bodyConsumed = rest, len(rest)
	}

	hm.BodyLength = len(body)
	if len(body) > MaxBody {
		hm.Body = append([]byte(nil), body[:MaxBody]...)
		hm.BodyTruncated = true
	} else if len(body) > 0 {
		hm.Body = append([]byte(nil), body...)
	}

	total := headEnd + bodyConsumed
	raw := append([]byte(nil), s.buf[:total]...)

	// A successful upgrade flips the whole connection over to WebSocket.
	if !isRequest && hm.Status == 101 {
		if strings.Contains(strings.ToLower(get("Upgrade")), "websocket") {
			c.upgraded = true
			ext := strings.ToLower(get("Sec-WebSocket-Extensions"))
			if strings.Contains(ext, "permessage-deflate") {
				c.deflate = true
				// Context takeover is on unless the negotiated response says
				// otherwise. Getting this wrong is what turns the second and
				// all later messages into mojibake, because the LZ77 window
				// has to persist across messages.
				c.clientNoTakeover = strings.Contains(ext, "client_no_context_takeover")
				c.serverNoTakeover = strings.Contains(ext, "server_no_context_takeover")
			}
		}
	}

	msg := Message{
		Proto:   ProtoHTTP,
		Raw:     raw,
		Detail:  hm,
		Request: isRequest,
		Host:    c.hostHint,
		TS:      ts,
	}

	if isRequest {
		msg.Summary = strings.TrimSpace(hm.Method + " " + hm.Path)
		id := c.nextPairID()
		msg.PairID = id
		c.pending = append(c.pending, pendingReq{id: id, summary: msg.Summary})
	} else {
		ct := get("Content-Type")
		msg.Summary = strconv.Itoa(hm.Status)
		if hm.Reason != "" {
			msg.Summary += " " + hm.Reason
		}
		if ct != "" {
			if i := strings.IndexByte(ct, ';'); i >= 0 {
				ct = ct[:i]
			}
			msg.Summary += " (" + strings.TrimSpace(ct) + ")"
		}
		if hm.BodyIncomplete {
			msg.Summary += " [body cut short]"
		}
		if len(c.pending) > 0 {
			msg.PairID = c.pending[0].id
			c.pending = c.pending[1:]
		}
	}

	return msg, total, true
}

// decodeChunkedPartial salvages the whole chunks from a body that was cut off
// before its terminator. Used only at connection close.
func decodeChunkedPartial(b []byte) (decoded []byte, consumed int, complete bool) {
	off := 0
	for {
		nl := bytes.Index(b[off:], []byte("\r\n"))
		if nl < 0 {
			return decoded, off, false
		}
		line := b[off : off+nl]
		if i := bytes.IndexByte(line, ';'); i >= 0 {
			line = line[:i]
		}
		size, err := strconv.ParseUint(string(bytes.TrimSpace(line)), 16, 63)
		if err != nil {
			return decoded, off, false
		}
		next := off + nl + 2
		if size == 0 {
			return decoded, next, true
		}
		if next+int(size) > len(b) {
			// Partial final chunk: take what arrived.
			decoded = append(decoded, b[next:]...)
			return decoded, len(b), false
		}
		decoded = append(decoded, b[next:next+int(size)]...)
		off = next + int(size) + 2
		if off > len(b) {
			return decoded, len(b), false
		}
	}
}

// decodeChunked walks a chunked body. Returns the decoded bytes, how many
// input bytes the body occupied including the terminator, and whether the
// whole body was present.
func decodeChunked(b []byte) (decoded []byte, consumed int, complete bool) {
	off := 0
	for {
		nl := bytes.Index(b[off:], []byte("\r\n"))
		if nl < 0 {
			return nil, 0, false
		}
		line := b[off : off+nl]
		// Strip any chunk extension after ';'.
		if i := bytes.IndexByte(line, ';'); i >= 0 {
			line = line[:i]
		}
		size, err := strconv.ParseUint(string(bytes.TrimSpace(line)), 16, 63)
		if err != nil {
			return nil, 0, false
		}
		off += nl + 2

		if size == 0 {
			// Trailer section, ending on a blank line.
			for {
				nl2 := bytes.Index(b[off:], []byte("\r\n"))
				if nl2 < 0 {
					return nil, 0, false
				}
				isBlank := nl2 == 0
				off += nl2 + 2
				if isBlank {
					return decoded, off, true
				}
			}
		}

		if off+int(size)+2 > len(b) {
			return nil, 0, false
		}
		decoded = append(decoded, b[off:off+int(size)]...)
		off += int(size)
		if b[off] != '\r' || b[off+1] != '\n' {
			return nil, 0, false
		}
		off += 2
	}
}
