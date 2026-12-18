package weblog

// The JSON access-log reader, for Caddy's structured format.
//
// MEASURED AGAINST A REAL CADDY 2 LOG, which is why the field handling below
// looks the way it does rather than the way the documentation suggests:
//
//	ts            a FLOAT of epoch seconds — 1791717729.0599844. Not an
//	              RFC-3339 string, and not milliseconds.
//	duration      seconds, as a float. nginx's $request_time unit, not
//	              Apache's microseconds.
//	size          the response body size. bytes_read is the REQUEST body, and
//	              reading that as the response size would report every GET as
//	              zero bytes.
//	request.uri   path AND query together.
//	headers       every header is an ARRAY of strings, even when it appears
//	              once. Reading it as a string yields nothing, silently.
//	user_id       present but empty unless an authentication module ran.
//
// WHY A FIXED SHAPE RATHER THAN A PATH EXPRESSION LANGUAGE. A generic JSON
// mapper would let an operator describe any server's JSON log, and that is a
// real want — but it is also a second format language to learn and get wrong.
// This reads Caddy's shape, reports which keys it actually found, and says so
// when a file is JSON but not Caddy's JSON, which is more useful than a mapping
// DSL nobody fills in correctly.

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// caddyFields is the specifier set a Caddy log can fill, used so the panel list
// matches reality.
func caddyFields() map[byte]bool {
	return map[byte]bool{
		'h': true, 'd': true, 'm': true, 'U': true, 'q': true, 'H': true,
		's': true, 'b': true, 'R': true, 'u': true, 'v': true, 'e': true,
		'M': true, 'T': true,
	}
}

// caddyLine mirrors the subset of Caddy's access-log object this reads. A
// struct rather than map[string]any so a key renamed upstream shows up as a
// zero value in one place instead of being silently absent everywhere.
type caddyLine struct {
	Level   string  `json:"level"`
	TS      float64 `json:"ts"`
	Msg     string  `json:"msg"`
	Request struct {
		RemoteIP   string              `json:"remote_ip"`
		ClientIP   string              `json:"client_ip"`
		Proto      string              `json:"proto"`
		Method     string              `json:"method"`
		Host       string              `json:"host"`
		URI        string              `json:"uri"`
		Headers    map[string][]string `json:"headers"`
		TLSDetails *struct {
			Version     int    `json:"version"`
			CipherSuite int    `json:"cipher_suite"`
			Proto       string `json:"proto"`
			ServerName  string `json:"server_name"`
		} `json:"tls"`
	} `json:"request"`
	UserID     string              `json:"user_id"`
	Duration   float64             `json:"duration"`
	Size       int64               `json:"size"`
	Status     int                 `json:"status"`
	RespHeader map[string][]string `json:"resp_headers"`
}

func (f *Format) parseJSON(line string) (*Record, error) {
	raw := strings.TrimRight(line, "\r\n")
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var c caddyLine
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		return nil, fmt.Errorf("not a JSON object: %w", err)
	}
	// Caddy writes its own application logs to the same stream shape. Only
	// access entries are requests; counting a "shutting down" line as a hit
	// would be a quiet corruption of every total.
	if c.Request.Method == "" && c.Request.URI == "" {
		return nil, nil
	}

	r := &Record{
		Line:       raw,
		Status:     c.Status,
		StatusRaw:  itoa(c.Status),
		Bytes:      c.Size,
		BytesKnown: true,
		Method:     c.Request.Method,
		Proto:      c.Request.Proto,
		VHost:      c.Request.Host,
		RemoteUser: c.UserID,
	}
	// client_ip is Caddy's trusted-proxy-aware value and remote_ip is the
	// socket peer. Preferring client_ip means a Caddy behind a trusted proxy
	// reports the client, which is the whole point of the field.
	if r.Host = c.Request.ClientIP; r.Host == "" {
		r.Host = c.Request.RemoteIP
	}
	// A vhost carrying a port is still one virtual host.
	if i := strings.LastIndexByte(r.VHost, ':'); i > 0 && isAllDigits(r.VHost[i+1:]) {
		r.Port = r.VHost[i+1:]
		r.VHost = r.VHost[:i]
	}
	r.URI, r.Query = splitQuery(c.Request.URI)
	r.Referer = firstHeader(c.Request.Headers, "Referer")
	r.UserAgent = firstHeader(c.Request.Headers, "User-Agent")
	if xff := firstHeader(c.Request.Headers, "X-Forwarded-For"); xff != "" {
		for _, h := range strings.Split(xff, ",") {
			if h = dash(strings.TrimSpace(h)); h != "" {
				r.XFFHosts = append(r.XFFHosts, h)
			}
		}
	}
	if ct := firstHeader(c.RespHeader, "Content-Type"); ct != "" {
		if i := strings.IndexByte(ct, ';'); i >= 0 {
			ct = strings.TrimSpace(ct[:i])
		}
		r.MIME = ct
	}
	if c.Request.TLSDetails != nil {
		r.TLSProto = tlsVersionName(c.Request.TLSDetails.Version)
		r.TLSCipher = tlsCipherName(c.Request.TLSDetails.CipherSuite)
	}
	if c.Duration > 0 {
		r.ServeNanos = int64(c.Duration * float64(time.Second))
		r.ServeKnown = true
	}
	if c.TS > 0 {
		whole := int64(c.TS)
		r.Time = time.Unix(whole, int64((c.TS-float64(whole))*1e9)).In(locOrUTC(f.Loc))
		r.TimeKnown = true
	}
	return r, nil
}

// firstHeader reads a header that Caddy stores as an array even when it occurs
// once. Reading it as a string returns nothing and reports no error, which is
// the kind of failure that ends up in a report.
func firstHeader(h map[string][]string, name string) string {
	if len(h) == 0 {
		return ""
	}
	if v, ok := h[name]; ok && len(v) > 0 {
		return dash(v[0])
	}
	// Header names are case-insensitive and Caddy writes them canonicalised,
	// but a hand-edited or re-serialised log may not be.
	for k, v := range h {
		if strings.EqualFold(k, name) && len(v) > 0 {
			return dash(v[0])
		}
	}
	return ""
}

// tlsVersionName maps Go's TLS version constants, which is what Caddy logs,
// onto the names every other format writes. Without this the encryption panel
// would show "771" for one server and "TLSv1.2" for another and treat them as
// different protocols.
func tlsVersionName(v int) string {
	switch v {
	case 0x0301:
		return "TLSv1.0"
	case 0x0302:
		return "TLSv1.1"
	case 0x0303:
		return "TLSv1.2"
	case 0x0304:
		return "TLSv1.3"
	case 0:
		return ""
	}
	return fmt.Sprintf("0x%04x", v)
}

// tlsCipherName maps the IANA cipher-suite numbers Caddy logs onto their
// registered names. Only the suites a current TLS stack will actually negotiate
// are listed; anything else is reported as its number rather than guessed,
// because a wrong cipher name in a report is worse than a number.
func tlsCipherName(id int) string {
	switch id {
	case 0x1301:
		return "TLS_AES_128_GCM_SHA256"
	case 0x1302:
		return "TLS_AES_256_GCM_SHA384"
	case 0x1303:
		return "TLS_CHACHA20_POLY1305_SHA256"
	case 0xc02b:
		return "ECDHE-ECDSA-AES128-GCM-SHA256"
	case 0xc02c:
		return "ECDHE-ECDSA-AES256-GCM-SHA384"
	case 0xc02f:
		return "ECDHE-RSA-AES128-GCM-SHA256"
	case 0xc030:
		return "ECDHE-RSA-AES256-GCM-SHA384"
	case 0xcca8:
		return "ECDHE-RSA-CHACHA20-POLY1305"
	case 0xcca9:
		return "ECDHE-ECDSA-CHACHA20-POLY1305"
	case 0:
		return ""
	}
	return fmt.Sprintf("0x%04x", id)
}
