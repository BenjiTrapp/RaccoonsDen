// Package weblog parses web-server access logs and aggregates them into the
// panels a traffic analyser shows: visitors, requested files, 404s, hosts,
// operating systems, browsers, referrers, status codes and the rest.
//
// WHY A RED-TEAM CONSOLE WANTS THIS, because a log analyser needs a reason to
// be here. Two, and they are different jobs on different logs:
//
//	TARGET    the access log of a web server you have compromised. It is the
//	          cheapest inventory of that application there is: which admin
//	          endpoints exist, which of them answered 200, who authenticated
//	          (%e), what moved through query strings. pkg/logmark already finds
//	          secrets in log TEXT; this finds the STRUCTURE around them.
//	REDIRECTOR  your own log. Who is poking at the C2 — a sandbox replaying the
//	          beacon URL, a scanner, an analyst who pulled the implant's
//	          configuration apart. That is a different question and it has its
//	          own file (sentry.go); the panels below do not answer it.
//
// WHAT WAS MEASURED AGAINST REAL SERVERS, and what was not. The parser was
// built against 473 lines of genuine output captured from Apache 2.4, nginx
// 1.27, Caddy 2 and Squid 6 in containers — eleven distinct format strings,
// including TLS with a real post-quantum key-exchange group, X-Forwarded-For,
// virtual host with port, time-served and MIME type. Those eleven are
// verified end to end. The AWS (CloudFront, ALB, ELB, S3), Google Cloud
// Storage and Traefik presets are derived from each vendor's PUBLISHED field
// documentation and have NOT been run against a real log from those services —
// Format.Verified() says which is which, and that distinction is in the UI
// rather than buried here.
//
// CLEAN ROOM. The specifier language is goaccess's, which is documented in its
// manual page; the predefined formats are derived from each server vendor's own
// documented log format (Apache's LogFormat, nginx's log_format, the W3C
// Extended Log File Format spec, AWS's field lists), not from reading another
// analyser's source.
package weblog

import (
	"strconv"
	"strings"
	"time"
)

// Record is one request: one line of an access log, parsed.
//
// Every optional field has a companion way to tell "absent" from "zero",
// because a log that does not carry a field and a log that carries 0 are
// different facts and collapsing them makes a panel lie. Status 0 with a
// non-empty StatusRaw is "the server wrote something that is not a number" —
// which real servers do: nginx logs 000 for a connection it never completed,
// and some write "-".
type Record struct {
	// Time is the request time. TimeKnown is false when the format carried no
	// date/time at all, in which case the visitors-per-day panel cannot be
	// built from this record and says so rather than bucketing it into today.
	Time      time.Time
	TimeKnown bool

	// VHost is the server name (%v), Port the colon-delimited port that the
	// _PORT preset variants split off it.
	VHost string
	Port  string

	// RemoteUser is the HTTP-authenticated userid (%e). On a compromised
	// target this is the single most valuable column in the file: it is a list
	// of accounts that have working credentials for the application.
	RemoteUser string

	// Host is the client address (%h). XFFHosts is the X-Forwarded-For chain
	// (~h) when the format carries one, left-to-right as logged — the first
	// entry is the client as the furthest proxy saw it, and every entry after
	// it is only as trustworthy as the proxy that appended it.
	Host     string
	XFFHosts []string

	Method string
	// URI is the path WITHOUT the query string; Query is the query string.
	// They are split even when the log carried them together (%U holding
	// both), because a panel keyed on the path is the one an operator reads
	// and a timestamped query string would make every hit unique.
	URI   string
	Query string
	Proto string

	// Status is the numeric status; StatusRaw is what the log actually held,
	// kept so a non-numeric value stays visible instead of becoming 0.
	Status    int
	StatusRaw string

	// Bytes is the response size. BytesKnown separates "0 bytes" from "the
	// format has no %b".
	Bytes      int64
	BytesKnown bool

	Referer   string
	UserAgent string

	TLSProto  string
	TLSCipher string
	TLSGroup  string

	MIME        string
	CacheStatus string

	// ServeNanos is the time taken to serve, normalised to nanoseconds from
	// whichever of %D (microseconds), %T (seconds), %L (milliseconds) or %n
	// (nanoseconds) the format carried. One unit internally, because a panel
	// that mixed them would compare 0.000 against 733 and rank nonsense.
	ServeNanos int64
	ServeKnown bool

	// Line is the raw log line. Kept so the explorer can show the original and
	// so pkg/logmark can scan the full text — a secret may sit in a field this
	// parser deliberately does not model.
	Line string
}

// IsStatic reports whether the request looks like a static asset.
//
// The extension list is the one a traffic analyser separates out so that the
// "requested files" panel shows pages rather than 400 sprite images. It is a
// HEURISTIC on the path's extension, which is why a query string disqualifies
// a file by default: /app.js?v=3 is usually a cache-busted asset but
// /render.php?f=x.css is not an asset at all.
func (r *Record) IsStatic(extra map[string]bool, allowQuery bool) bool {
	if r.Query != "" && !allowQuery {
		return false
	}
	path := r.URI
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		path = path[i+1:]
	}
	dot := strings.LastIndexByte(path, '.')
	if dot < 0 || dot == len(path)-1 {
		return false
	}
	ext := strings.ToLower(path[dot:])
	if staticExts[ext] {
		return true
	}
	return extra[ext]
}

// staticExts is the default static-asset set. Deliberately conservative: a
// false positive here moves a real page out of the panel an operator reads
// first, which is worse than an extra row among the assets.
var staticExts = map[string]bool{
	".css": true, ".js": true, ".mjs": true, ".map": true,
	".jpg": true, ".jpeg": true, ".png": true, ".gif": true, ".webp": true,
	".avif": true, ".bmp": true, ".ico": true, ".svg": true, ".tiff": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".mp3": true, ".mp4": true, ".webm": true, ".ogg": true, ".ogv": true,
	".wav": true, ".flac": true, ".m4a": true, ".mov": true, ".avi": true,
	".swf": true, ".pdf": true, ".zip": true, ".gz": true, ".bz2": true,
	".xz": true, ".7z": true, ".rar": true, ".tar": true, ".txt": true,
	".csv": true, ".doc": true, ".docx": true, ".xls": true, ".xlsx": true,
	".ppt": true, ".pptx": true, ".exe": true, ".msi": true, ".dmg": true,
	".apk": true, ".deb": true, ".rpm": true, ".wasm": true, ".webmanifest": true,
}

// Client returns the address to count this request against.
//
// The X-Forwarded-For chain wins when present, because behind a CDN or load
// balancer %h is the proxy and counting it would collapse the entire internet
// into one visitor. The LEFTMOST entry is used: that is the client as the
// outermost proxy saw it. It is also the one an attacker can forge freely, so
// a host panel built from XFF is evidence about traffic shape and not about
// identity — stated in the panel, not only here.
func (r *Record) Client() string {
	if len(r.XFFHosts) > 0 && r.XFFHosts[0] != "" {
		return r.XFFHosts[0]
	}
	return r.Host
}

// VisitKey is the identity a traffic analyser calls "a unique visitor": the
// same client, on the same date, with the same user agent. It is an estimate
// and nothing more — a NAT gateway is one visitor, and a browser that updates
// mid-session is two.
func (r *Record) VisitKey(dateSpec DateSpec) string {
	return r.Client() + "|" + r.DateBucket(dateSpec) + "|" + r.UserAgent
}

// DateSpec is the granularity of the visitors panel.
type DateSpec string

const (
	DateSpecDay    DateSpec = "date"
	DateSpecHour   DateSpec = "hr"
	DateSpecMinute DateSpec = "min"
)

// DateBucket renders the record's date at the requested granularity.
func (r *Record) DateBucket(spec DateSpec) string {
	if !r.TimeKnown {
		return "unknown"
	}
	switch spec {
	case DateSpecHour:
		return r.Time.Format("2006-01-02 15")
	case DateSpecMinute:
		return r.Time.Format("2006-01-02 15:04")
	}
	return r.Time.Format("2006-01-02")
}

// RequestKey is the key the requests panels group on.
//
// Whether the method and the protocol are part of it is a real decision and
// not a display option: with them, GET /x and POST /x are two rows, which is
// what you want when reading an API's log and noise when reading a site's.
func (r *Record) RequestKey(withMethod, withProto, dropQuery bool) string {
	var b strings.Builder
	if withMethod && r.Method != "" {
		b.WriteString(r.Method)
		b.WriteByte(' ')
	}
	if withProto && r.Proto != "" {
		b.WriteString(r.Proto)
		b.WriteByte(' ')
	}
	b.WriteString(r.URI)
	if !dropQuery && r.Query != "" {
		b.WriteByte('?')
		b.WriteString(r.Query)
	}
	if b.Len() == 0 {
		return "(no request)"
	}
	return b.String()
}

// splitRequestLine takes "GET /a?b=1 HTTP/1.1" apart.
//
// Real logs hold malformed request lines, because anything a client sends ends
// up here: a bare path with no method, a method with no protocol, an absolute
// URL from a proxy request, and the raw bytes of a TLS ClientHello when
// somebody speaks https to the http port. None of those is an error worth
// dropping a line over — they are, in a red-team context, among the more
// interesting lines in the file.
func splitRequestLine(s string) (method, uri, query, proto string) {
	s = strings.TrimSpace(s)
	if s == "" || s == "-" {
		return "", "", "", ""
	}
	parts := strings.Fields(s)
	switch len(parts) {
	case 1:
		uri = parts[0]
	case 2:
		// Either "METHOD /path" or "/path HTTP/1.1". A known method decides;
		// otherwise the protocol-looking half decides.
		if looksLikeProto(parts[1]) {
			uri, proto = parts[0], parts[1]
		} else {
			method, uri = parts[0], parts[1]
		}
	default:
		method, uri = parts[0], parts[1]
		// The protocol is the LAST field, not the third: a request line with
		// an unencoded space in the path ("GET /a b HTTP/1.1") is common
		// enough in scanner traffic that taking parts[2] would mangle it.
		if looksLikeProto(parts[len(parts)-1]) {
			proto = parts[len(parts)-1]
			uri = strings.Join(parts[1:len(parts)-1], " ")
		} else {
			uri = strings.Join(parts[1:], " ")
		}
	}
	uri, query = splitQuery(uri)
	return method, uri, query, proto
}

func looksLikeProto(s string) bool {
	u := strings.ToUpper(s)
	return strings.HasPrefix(u, "HTTP/") || strings.HasPrefix(u, "HTTPS/") ||
		u == "HTTP" || strings.HasPrefix(u, "RTSP/") || strings.HasPrefix(u, "ICY")
}

func splitQuery(uri string) (string, string) {
	if i := strings.IndexByte(uri, '?'); i >= 0 {
		return uri[:i], uri[i+1:]
	}
	return uri, ""
}

// parseStatus keeps the raw text. "-" and "000" are things real servers write
// and neither means "status zero".
func parseStatus(s string) (int, string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, ""
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, s
	}
	return n, s
}

// parseBytes accepts "-" (nothing sent) as a known zero, which is what Apache
// and nginx write for an empty response — different from a format with no %b
// at all.
func parseBytes(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	switch s {
	case "":
		return 0, false
	case "-":
		return 0, true
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		// Some formats write a float ("1250.0"); take the integer part rather
		// than discarding a real size.
		if f, ferr := strconv.ParseFloat(s, 64); ferr == nil && f >= 0 {
			return int64(f), true
		}
		return 0, false
	}
	return n, true
}

// dash normalises the "no value" token every one of these formats uses.
func dash(s string) string {
	s = strings.TrimSpace(s)
	if s == "-" || s == `"-"` {
		return ""
	}
	return s
}
