package weblog

// The W3C Extended Log File Format reader — IIS, and anything else that writes
// a "#Fields:" directive.
//
// WHY THIS IS NOT A FORMAT STRING. Every other format here is a fixed column
// order that a format string can describe. W3C is not: the file DECLARES its
// own columns in a directive, the administrator chooses which ones, and IIS
// writes a FRESH directive mid-file whenever the configuration changes. A fixed
// format string for "W3C" is therefore wrong in two ways at once — it guesses a
// column set that may not be the one in the file, and it cannot survive the
// change. Following the directive is both simpler and correct.
//
// The specification (W3C WD-logfile) defines five directives: #Version,
// #Fields, #Software, #Date and #Remark. Only #Fields changes how a line is
// read; the others are recorded as context and #Date matters because a file
// whose #Fields has no date column still has one for the whole file.
//
// TIMES ARE UTC. The specification says so, and IIS honours it. Interpreting
// them in the operator's local zone — which is what a reader that just calls
// the local parser does — shifts a whole engagement's timeline by the
// operator's offset, and it does it silently.

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// w3cState is the directive context a W3C reader carries between lines.
//
// It lives on the Format because a Format reading a W3C file IS stateful: line
// N's meaning depends on the last #Fields directive before it. That is unlike
// every other format here, and pretending otherwise would mean re-reading the
// file head for every line.
type w3cState struct {
	fields   []string
	software string
	version  string
	fileDate string
}

// w3cFieldMap maps the field names IIS and the W3C spec define onto this
// package's record. The names are the documented ones; a name not in this table
// is kept in the raw line and otherwise ignored, which is the right outcome for
// the dozen IIS fields that carry no traffic meaning (sc-win32-status,
// s-computername, s-sitename).
var w3cFieldMap = map[string]byte{
	"date":               'd',
	"time":               't',
	"c-ip":               'h',
	"cs-method":          'm',
	"cs-uri-stem":        'U',
	"cs-uri-query":       'q',
	"cs-uri":             'U', // the combined form some writers use
	"cs-version":         'H',
	"cs-protocol":        'H',
	"sc-status":          's',
	"sc-bytes":           'b',
	"cs(referer)":        'R',
	"cs(referrer)":       'R', // the spelling the spec uses
	"cs(user-agent)":     'u',
	"cs-username":        'e',
	"cs-host":            'v',
	"cs(host)":           'v',
	"s-sitename":         0, // deliberately ignored, see above
	"time-taken":         'L',
	"sc-content-type":    'M',
	"cs(cookie)":         0,
	"x-forwarded-for":    '~',
	"ssl-protocol":       'K',
	"ssl-cipher":         'k',
	"x-edge-result-type": 'C',
}

// parseW3CLine reads one line of a W3C file, including its directives.
//
// A directive line returns (nil, nil): it is not a record and it is not an
// error, and conflating either with the other would make the caller either
// count directives as requests or abort on the file's own header.
func (f *Format) parseW3CLine(line string) (*Record, error) {
	raw := strings.TrimRight(line, "\r\n")
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	if f.w3cState == nil {
		f.w3cState = &w3cState{}
	}
	st := f.w3cState

	if strings.HasPrefix(trimmed, "#") {
		body := strings.TrimSpace(trimmed[1:])
		lower := strings.ToLower(body)
		switch {
		case strings.HasPrefix(lower, "fields:"):
			names := strings.Fields(body[len("Fields:"):])
			st.fields = make([]string, len(names))
			for i, n := range names {
				st.fields[i] = strings.ToLower(n)
			}
			// Rebuild the field set so the panel list reflects THIS file's
			// columns. A remote-user panel must not appear for a file whose
			// directive has no cs-username.
			f.fieldSet = map[byte]bool{}
			for _, n := range st.fields {
				if s, ok := w3cFieldMap[n]; ok && s != 0 {
					f.fieldSet[s] = true
				}
			}
		case strings.HasPrefix(lower, "software:"):
			st.software = strings.TrimSpace(body[len("Software:"):])
		case strings.HasPrefix(lower, "version:"):
			st.version = strings.TrimSpace(body[len("Version:"):])
		case strings.HasPrefix(lower, "date:"):
			st.fileDate = strings.TrimSpace(body[len("Date:"):])
		}
		return nil, nil
	}

	if len(st.fields) == 0 {
		return nil, fmt.Errorf("a data line appeared before any '#Fields:' directive, so there " +
			"is nothing to say what its columns mean. A W3C file is self-describing and this " +
			"one is not — if it was split or tailed mid-file, prepend the directive from the " +
			"original head")
	}

	// Space-separated, with '-' for an absent value. The spec allows quoted
	// strings containing spaces, which IIS does not emit but other writers do.
	vals, err := splitW3C(raw)
	if err != nil {
		return nil, err
	}
	if len(vals) != len(st.fields) {
		return nil, fmt.Errorf("%d values but the '#Fields:' directive declares %d columns; "+
			"this line does not belong to that directive", len(vals), len(st.fields))
	}

	r := &Record{Line: raw}
	var dateText, timeText string
	for i, name := range st.fields {
		v := vals[i]
		if v == "-" {
			continue
		}
		switch w3cFieldMap[name] {
		case 'd':
			dateText = v
		case 't':
			timeText = v
		case 'h':
			r.Host = v
		case 'm':
			r.Method = strings.ToUpper(v)
		case 'U':
			u, q := splitQuery(v)
			r.URI = u
			if q != "" {
				r.Query = q
			}
		case 'q':
			r.Query = strings.TrimPrefix(v, "?")
		case 'H':
			r.Proto = v
		case 's':
			r.Status, r.StatusRaw = parseStatus(v)
		case 'b':
			r.Bytes, r.BytesKnown = parseBytes(v)
		case 'R':
			r.Referer = w3cUnescape(v)
		case 'u':
			// IIS REPLACES SPACES WITH '+' IN THE USER AGENT. Without undoing
			// that, every browser and OS classification fails on an IIS log —
			// the agent arrives as "Mozilla/5.0+(Windows+NT+10.0…" and
			// matches nothing.
			r.UserAgent = w3cUnescape(v)
		case 'e':
			r.RemoteUser = v
		case 'v':
			r.VHost = v
		case 'L':
			// IIS time-taken is milliseconds.
			if ns, ok := parseServeTime(v, time.Millisecond); ok {
				r.ServeNanos, r.ServeKnown = ns, true
			}
		case 'M':
			m := v
			if i := strings.IndexByte(m, ';'); i >= 0 {
				m = strings.TrimSpace(m[:i])
			}
			r.MIME = m
		case '~':
			for _, h := range strings.Split(v, ",") {
				if h = dash(strings.TrimSpace(h)); h != "" {
					r.XFFHosts = append(r.XFFHosts, h)
				}
			}
		case 'K':
			r.TLSProto = v
		case 'k':
			r.TLSCipher = v
		case 'C':
			r.CacheStatus = v
		}
	}

	// A file whose columns carry no date still has the #Date directive, which
	// covers the whole file. Using it is better than declaring the timestamp
	// unknown and losing the visitors panel entirely — but it is a FILE date,
	// not a request date, so the hour is whatever the time column said or
	// midnight.
	if dateText == "" && st.fileDate != "" {
		dateText = strings.Fields(st.fileDate)[0]
	}
	if dateText != "" {
		layout := "2006-01-02"
		value := dateText
		if timeText != "" {
			layout += " 15:04:05"
			value += " " + strings.TrimSuffix(timeText, "Z")
			// Some writers add fractional seconds.
			if i := strings.IndexByte(value, '.'); i >= 0 {
				layout += ".999999999"
			}
		}
		// UTC by specification, not by the operator's zone.
		if t, perr := time.ParseInLocation(layout, value, time.UTC); perr == nil {
			r.Time, r.TimeKnown = t, true
		} else {
			return nil, fmt.Errorf("date/time %q does not match the W3C form "+
				"YYYY-MM-DD hh:mm:ss: %v", value, perr)
		}
	}
	return r, nil
}

// splitW3C splits on spaces, honouring the double-quoted strings the
// specification permits.
func splitW3C(line string) ([]string, error) {
	var out []string
	i := 0
	for i < len(line) {
		for i < len(line) && line[i] == ' ' {
			i++
		}
		if i >= len(line) {
			break
		}
		if line[i] == '"' {
			j := i + 1
			var b strings.Builder
			for j < len(line) {
				if line[j] == '"' {
					// The spec escapes an inner quote by doubling it.
					if j+1 < len(line) && line[j+1] == '"' {
						b.WriteByte('"')
						j += 2
						continue
					}
					break
				}
				b.WriteByte(line[j])
				j++
			}
			if j >= len(line) {
				return nil, fmt.Errorf("an opening quote is never closed")
			}
			out = append(out, b.String())
			i = j + 1
			continue
		}
		j := i
		for j < len(line) && line[j] != ' ' {
			j++
		}
		out = append(out, line[i:j])
		i = j
	}
	return out, nil
}

// w3cUnescape undoes the two substitutions IIS applies to text fields: spaces
// become '+' and non-ASCII bytes become %XX. Both must be undone or no user
// agent in an IIS log matches any browser signature.
func w3cUnescape(s string) string {
	if s == "" {
		return ""
	}
	out := strings.ReplaceAll(s, "+", " ")
	if !strings.ContainsRune(out, '%') {
		return out
	}
	var b strings.Builder
	for i := 0; i < len(out); i++ {
		if out[i] == '%' && i+2 < len(out) {
			if n, err := strconv.ParseUint(out[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(n))
				i += 2
				continue
			}
		}
		b.WriteByte(out[i])
	}
	return b.String()
}

// W3CContext reports what the file's directives said, so the UI can show which
// columns are in play and which software wrote them.
func (f *Format) W3CContext() (fields []string, software, version string) {
	if f == nil || f.w3cState == nil {
		return nil, "", ""
	}
	return f.w3cState.fields, f.w3cState.software, f.w3cState.version
}
