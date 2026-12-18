package evasion

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// hopByHopHeaders and identity headers that must NOT be baked into a malleable
// profile: they're either connection-scoped (RFC 7230 §6.1), length-derived, or
// captured elsewhere (Host → poll_url/SNI, User-Agent → its own field).
var burpDropHeaders = map[string]bool{
	"host":                true, // → poll_url host + tls_mimic_sni
	"user-agent":          true, // → network.user_agent
	"content-length":      true, // derived per-request
	"connection":          true, // hop-by-hop
	"proxy-connection":    true, // hop-by-hop (non-standard)
	"keep-alive":          true, // hop-by-hop
	"transfer-encoding":   true, // hop-by-hop
	"upgrade":             true, // hop-by-hop
	"te":                  true, // hop-by-hop
	"trailer":             true, // hop-by-hop
	"proxy-authorization": true, // proxy creds, never a target header
}

// NetworkFromBurp parses a raw HTTP request (as copied out of Burp Suite's
// "Copy to file" / proxy-history pane — origin-form "GET /path HTTP/1.1" or
// absolute-form) and maps it into the malleable-C2 NetworkConfig knobs:
//
//	request line + Host  → poll_url (+ tls_mimic_sni = host)
//	User-Agent header    → user_agent (+ inferred tls_hello for JA3/UA coherence)
//	remaining headers    → headers   (hop-by-hop / identity headers dropped)
//
// It returns the extracted NetworkConfig, a slice of honest notes (what was
// extracted, dropped, or could not be represented — e.g. a POST body, since the
// profile has no request-body field), and an error only when the paste isn't a
// recognizable HTTP request. The caller merges the result over the form; nothing
// here fabricates fields the capture didn't contain.
func NetworkFromBurp(raw string) (NetworkConfig, []string, error) {
	var nc NetworkConfig
	var notes []string

	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	// Skip leading blank lines.
	i := 0
	for i < len(lines) && strings.TrimSpace(lines[i]) == "" {
		i++
	}
	if i >= len(lines) {
		return nc, nil, fmt.Errorf("empty input — paste a raw HTTP request from Burp")
	}

	reqLine := strings.TrimSpace(lines[i])
	if strings.HasPrefix(reqLine, "HTTP/") {
		return nc, nil, fmt.Errorf("that looks like a response status line (%q) — paste the request half of the pair first", reqLine)
	}
	parts := strings.Fields(reqLine)
	if len(parts) < 2 {
		return nc, nil, fmt.Errorf("first line %q is not a request line (expected e.g. \"GET /path HTTP/1.1\")", reqLine)
	}
	method, target := parts[0], parts[1]
	i++

	// Collect request headers until the blank line that ends the head. A status
	// line encountered here means a response was pasted without its request.
	headers := map[string]string{}
	var order []string
	for ; i < len(lines); i++ {
		line := lines[i]
		if strings.TrimSpace(line) == "" {
			break // end of headers
		}
		if strings.HasPrefix(line, "HTTP/") {
			break // start of the response half — stop before it
		}
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue // fold/garbage line — skip
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])
		lk := strings.ToLower(key)
		if _, seen := headers[lk]; !seen {
			order = append(order, key)
		}
		headers[lk] = val
	}

	host := headers["host"]

	// Resolve scheme/host/path. Absolute-form target wins over the Host header.
	scheme, path := "https", target
	if u, err := url.Parse(target); err == nil && u.IsAbs() {
		scheme = u.Scheme
		if u.Host != "" {
			host = u.Host
		}
		path = u.EscapedPath()
		if u.RawQuery != "" {
			path += "?" + u.RawQuery
		}
	}
	if host == "" {
		return nc, nil, fmt.Errorf("no Host header and the request line is origin-form — cannot determine the target host")
	}

	// Drop the query string from poll_url (it's request-time state, not identity),
	// but tell the operator it existed.
	pollPath := path
	if q := strings.IndexByte(pollPath, '?'); q >= 0 {
		notes = append(notes, "dropped the request query string from poll_url (request-time state, not identity): "+pollPath[q:])
		pollPath = pollPath[:q]
	}
	nc.PollURL = scheme + "://" + host + pollPath
	nc.TLSMimicSNI = hostOnly(host)

	if ua := headers["user-agent"]; ua != "" {
		nc.UserAgent = ua
		if h := helloForUA(ua); h != "" {
			nc.TLSHello = h
			notes = append(notes, "inferred tls_hello="+h+" from the User-Agent (for JA3/UA coherence — change it if the capture's real TLS stack differs)")
		}
	} else {
		notes = append(notes, "no User-Agent header in the capture — leaving user_agent empty (built-in Chrome UA)")
	}

	// Remaining headers, in capture order, minus the drop-list.
	kept := map[string]string{}
	for _, key := range order {
		if burpDropHeaders[strings.ToLower(key)] {
			continue
		}
		kept[key] = headers[strings.ToLower(key)]
	}
	if len(kept) > 0 {
		nc.Headers = kept
	}

	if method != "GET" && method != "" {
		notes = append(notes, "request method was "+method+"; the profile has no method/body field — the rascal chooses its own verbs. A POST body, if any, is NOT represented.")
	}
	notes = append(notes, fmt.Sprintf("mapped: poll_url=%s, tls_mimic_sni=%s, %d header(s)", nc.PollURL, nc.TLSMimicSNI, len(kept)))

	// A real capture is the MOST likely way a fixed unique-looking header value
	// ends up in a profile: the operator pasted a genuine request, so its bearer
	// token, its Cookie and its per-request GUID are all real and all CONSTANT
	// from here on. Baking them means every beacon built from this profile sends
	// the same ones forever — a perfect correlator, and in the token's case a
	// guaranteed 401 once it expires. The linter already knows this rule; it
	// would just be silent on the one path where it matters most, so surface its
	// header findings as import notes.
	for _, f := range nc.Lint() {
		if f.Field == "headers" && (f.Severity == LintWarn || f.Severity == LintError) {
			notes = append(notes, "WARNING — "+f.Message)
		}
	}
	// NOTE: the Cookie warning is NOT special-cased here. It lives in Lint()
	// above, so it keeps showing in the standing lint panel for as long as the
	// header is in the profile — an import-time-only note vanishes on the next
	// import while the stale cookie stays in the form.
	return nc, notes, nil
}

// hostOnly strips a :port from a host:port authority (SNI is a hostname).
func hostOnly(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}

// helloForUA maps a User-Agent to the uTLS ClientHello that keeps the JA3/JA4
// fingerprint coherent with the advertised browser. Empty => leave as default.
func helloForUA(ua string) string {
	l := strings.ToLower(ua)
	switch {
	case strings.Contains(l, "edg/"):
		return "edge"
	case strings.Contains(l, "firefox/"):
		return "firefox"
	case strings.Contains(l, "chrome/") || strings.Contains(l, "chromium/"):
		return "chrome"
	case strings.Contains(l, "safari/"): // after Chrome (Chrome UAs also carry Safari/)
		return "safari"
	default:
		return ""
	}
}
