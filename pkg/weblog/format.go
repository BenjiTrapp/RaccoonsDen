package weblog

// The log-format specifier language.
//
// A format string describes a log line as a sequence of literals and field
// specifiers: `%h %^[%d:%t %^] "%r" %s %b "%R" "%u"` reads an Apache combined
// line. Every specifier is DELIMITED BY THE LITERAL THAT FOLLOWS IT in the
// format — that single rule is what makes `%^[` skip "- - " up to the bracket,
// and what lets `"%r"` capture a request line containing spaces.
//
// THE THREE RULES THAT REAL LOGS FORCED, each found by running this against
// 473 lines of genuine Apache, nginx, Caddy and Squid output:
//
//  1. A LITERAL SPACE MATCHES A RUN OF SPACES. Squid writes
//     "1791717754.494     17" — column-aligned. A format matching exactly one
//     space would fail on every line of it.
//
//  2. A TRAILING SPECIFIER RUNS TO END OF LINE, not to the next space. The
//     last field of nginx's TLS format is a key-exchange group; stopping at
//     whitespace would silently truncate any value containing one.
//
//  3. THE LAST FIELD DECIDES THE PROTOCOL, not the third. "GET /a b HTTP/1.1"
//     — an unencoded space in the path — is ordinary scanner traffic, and
//     taking the third field as the protocol mangles both.
//
// WHAT IS NOT GUESSED. A line that does not match returns an error naming the
// specifier that failed and the text it was looking at. An analyser that
// skipped unmatched lines silently would report a clean 2,000-hit day from a
// log where 1,900 lines were a format it could not read.

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// tokenKind distinguishes the pieces of a compiled format.
type tokenKind int

const (
	tokLiteral tokenKind = iota
	tokField
	tokSkipSpace // %~
)

// token is one compiled piece.
type token struct {
	kind tokenKind
	// lit is the literal text, for tokLiteral.
	lit string
	// spec is the specifier character, for tokField.
	spec byte
	// xff marks the ~h form; xffDelim is its separator.
	xff      bool
	xffDelim string
	// term is the literal text that ends this field, derived at compile time
	// from whatever follows. Empty means "to the next whitespace", and
	// toEOL means "to the end of the line".
	term  string
	toEOL bool
}

// Format is a compiled log format.
type Format struct {
	// Name is the preset name, or "custom".
	Name string
	// Spec is the format string this was compiled from.
	Spec string
	// DateSpec, TimeSpec, DateTimeSpec are the strftime patterns.
	DateSpec     string
	TimeSpec     string
	DateTimeSpec string

	tokens   []token
	dateP    timeParser
	timeP    timeParser
	dtP      timeParser
	hasDate  bool
	hasTime  bool
	hasDT    bool
	fieldSet map[byte]bool

	// serveUnit is the unit of the time-served specifier this format uses.
	serveUnit time.Duration
	// Loc is the location assumed for timestamps with no zone.
	Loc *time.Location

	// verified records whether this format was run against real output from
	// the server that produces it, or only derived from vendor documentation.
	verified bool
	// jsonShape is set for the formats that are JSON rather than delimited
	// text; those bypass the token machinery entirely (caddy.go).
	jsonShape string
	// w3c marks the directive-driven W3C/IIS reader (w3c.go).
	w3c bool
	// w3cState is the directive context such a reader accumulates. A W3C file
	// IS stateful — line N's columns come from the last #Fields before it —
	// which is why this lives here and not on a per-call parameter.
	w3cState *w3cState
}

// itoa keeps the status's raw text in sync with its number without pulling
// strconv into every file.
func itoa(n int) string { return strconv.Itoa(n) }

// Verified reports whether this format was tested against genuine output from
// the server it describes, rather than derived from published field
// documentation alone.
//
// Exported because the difference matters to whoever reads a panel built from
// it, and a caveat that lives only in a comment is a caveat nobody sees.
func (f *Format) Verified() bool { return f.verified }

// Has reports whether the format carries a given specifier — which is what
// decides whether a panel exists at all. A remote-user panel built from a
// format with no %e would be an empty box implying the server has no
// authenticated users.
func (f *Format) Has(spec byte) bool {
	if f == nil {
		return false
	}
	if f.jsonShape != "" || f.w3c {
		return f.fieldSet[spec]
	}
	return f.fieldSet[spec]
}

// Compile turns a format string into a Format.
//
// date, tm and dt are the strftime patterns for %d, %t and %x. Only the ones
// the format actually uses are required, and a missing one is an error rather
// than a default: a format using %d with no date pattern cannot be parsed, and
// picking Apache's pattern on its behalf would misread every other server's.
func Compile(spec, date, tm, dt string, loc *time.Location) (*Format, error) {
	f := &Format{
		Name: "custom", Spec: spec,
		DateSpec: date, TimeSpec: tm, DateTimeSpec: dt,
		fieldSet: map[byte]bool{}, Loc: loc,
	}
	if strings.TrimSpace(spec) == "" {
		return nil, fmt.Errorf("empty log format")
	}

	toks, set, serveUnit, err := scanFormat(spec)
	if err != nil {
		return nil, err
	}
	f.tokens, f.fieldSet, f.serveUnit = toks, set, serveUnit

	if set['d'] {
		if strings.TrimSpace(date) == "" {
			return nil, fmt.Errorf("the format uses %%d but no date pattern was given; there is " +
				"no safe default (Apache writes %%d/%%b/%%Y, W3C writes %%Y-%%m-%%d) and " +
				"choosing one would misread the other")
		}
		if f.dateP, err = strftimeToLayout(date); err != nil {
			return nil, fmt.Errorf("date pattern: %w", err)
		}
		f.hasDate = true
	}
	if set['t'] {
		if strings.TrimSpace(tm) == "" {
			return nil, fmt.Errorf("the format uses %%t but no time pattern was given")
		}
		if f.timeP, err = strftimeToLayout(tm); err != nil {
			return nil, fmt.Errorf("time pattern: %w", err)
		}
		f.hasTime = true
	}
	if set['x'] {
		if strings.TrimSpace(dt) == "" {
			return nil, fmt.Errorf("the format uses %%x but no date-time pattern was given")
		}
		if f.dtP, err = strftimeToLayout(dt); err != nil {
			return nil, fmt.Errorf("date-time pattern: %w", err)
		}
		f.hasDT = true
	}

	// The three fields a traffic analyser genuinely cannot work without: a
	// client, a timestamp and a request. Refusing here beats producing panels
	// where every row is "(no request)".
	if !set['h'] && !set['~'] {
		return nil, fmt.Errorf("the format has no client address (%%h or ~h); every host, " +
			"visitor and geo panel is keyed on it, so there is nothing to build")
	}
	if !set['r'] && !set['U'] {
		return nil, fmt.Errorf("the format has no request (%%r, or %%U with %%m/%%q/%%H); the " +
			"requests, static-files and 404 panels are all keyed on it")
	}
	return f, nil
}

// scanFormat walks a format string once, producing tokens.
func scanFormat(spec string) ([]token, map[byte]bool, time.Duration, error) {
	var toks []token
	set := map[byte]bool{}
	var serveUnit time.Duration
	var lit strings.Builder

	flushLit := func() {
		if lit.Len() > 0 {
			toks = append(toks, token{kind: tokLiteral, lit: lit.String()})
			lit.Reset()
		}
	}

	for i := 0; i < len(spec); i++ {
		c := spec[i]

		// The XFF form is "~h{<delim>}" — a tilde rather than a percent,
		// because it is a LIST and not a single field.
		if c == '~' && i+1 < len(spec) && spec[i+1] == 'h' {
			delim := ", "
			j := i + 2
			if j < len(spec) && spec[j] == '{' {
				end := strings.IndexByte(spec[j:], '}')
				if end < 0 {
					return nil, nil, 0, fmt.Errorf("~h{ has no closing brace")
				}
				delim = spec[j+1 : j+end]
				j += end + 1
			}
			flushLit()
			toks = append(toks, token{kind: tokField, spec: 'h', xff: true, xffDelim: delim})
			set['~'] = true
			set['h'] = true
			i = j - 1
			continue
		}

		// A literal tab, written "\\t" in the format string, is how the
		// tab-delimited formats are described. It has to be an escape rather
		// than a real tab because a format string travels through a config
		// file, a URL query and a JSON field on its way here, and at least
		// one of those will eat a raw tab.
		if c == '\\' && i+1 < len(spec) && spec[i+1] == 't' {
			lit.WriteByte('\t')
			i++
			continue
		}
		if c != '%' {
			lit.WriteByte(c)
			continue
		}
		i++
		if i >= len(spec) {
			return nil, nil, 0, fmt.Errorf("the format ends in a bare %%")
		}
		s := spec[i]
		if s == '%' {
			lit.WriteByte('%')
			continue
		}
		if !knownSpecifier(s) {
			return nil, nil, 0, fmt.Errorf("unknown specifier %%%c; the supported set is "+
				"x t d v e C h r m U q H s b R u g K k M D T L n ^ ~ and ~h", s)
		}
		flushLit()
		if s == '~' {
			toks = append(toks, token{kind: tokSkipSpace})
			continue
		}
		toks = append(toks, token{kind: tokField, spec: s})
		if s != '^' {
			set[s] = true
		}
		// THE FIRST time-served specifier wins, which is the documented
		// behaviour and also the only sane one: a format carrying both %D and
		// %T describes one duration twice, and averaging microseconds with
		// seconds would be nonsense.
		if u, ok := serveUnits[s]; ok && serveUnit == 0 {
			serveUnit = u
		}
	}
	flushLit()

	// Second pass: each field's terminator is the literal that follows it.
	for i := range toks {
		if toks[i].kind != tokField {
			continue
		}
		if i+1 < len(toks) && toks[i+1].kind == tokLiteral {
			toks[i].term = toks[i+1].lit
			continue
		}
		if i+1 >= len(toks) {
			// RULE 2: a trailing specifier runs to end of line. nginx's TLS
			// format ends in a key-exchange group, and stopping at whitespace
			// would truncate any value containing one.
			toks[i].toEOL = true
			continue
		}
		// Two fields back to back with no literal between them cannot be
		// delimited at all — "%s%b" describes nothing a reader can split.
		return nil, nil, 0, fmt.Errorf("%%%c is followed directly by another specifier with no "+
			"separator between them; a field is delimited by the literal that follows it, so "+
			"two adjacent specifiers cannot be told apart", toks[i].spec)
	}
	return toks, set, serveUnit, nil
}

func knownSpecifier(s byte) bool {
	switch s {
	case 'x', 't', 'd', 'v', 'e', 'C', 'h', 'r', 'm', 'U', 'q', 'H',
		's', 'b', 'R', 'u', 'g', 'K', 'k', 'M', 'D', 'T', 'L', 'n', '^', '~':
		return true
	}
	return false
}

// serveUnits maps the four time-served specifiers to their units. Which one a
// format uses is the only thing that says what the number means.
var serveUnits = map[byte]time.Duration{
	'D': time.Microsecond,
	'T': time.Second,
	'L': time.Millisecond,
	'n': time.Nanosecond,
}

// ParseError says which specifier failed and on what text, because "line did
// not match" is not something an operator can act on.
type ParseError struct {
	Spec byte
	At   int
	Rest string
	Why  string
}

func (e *ParseError) Error() string {
	where := e.Rest
	if len(where) > 48 {
		where = where[:45] + "…"
	}
	if e.Spec == 0 {
		return fmt.Sprintf("at offset %d (%q): %s", e.At, where, e.Why)
	}
	return fmt.Sprintf("%%%c at offset %d (%q): %s", e.Spec, e.At, where, e.Why)
}

// Parse reads one log line.
func (f *Format) Parse(line string) (*Record, error) {
	if f.jsonShape != "" {
		return f.parseJSON(line)
	}
	if f.w3c {
		return f.parseW3CLine(line)
	}
	return f.parseDelimited(line)
}

func (f *Format) parseDelimited(line string) (*Record, error) {
	raw := strings.TrimRight(line, "\r\n")
	r := &Record{Line: raw}
	rest := raw
	pos := 0

	var dateText, timeText, dtText string

	for ti := range f.tokens {
		t := f.tokens[ti]
		switch t.kind {
		case tokLiteral:
			n, err := matchLiteral(rest, t.lit)
			if err != nil {
				return nil, &ParseError{At: pos, Rest: rest, Why: err.Error()}
			}
			rest = rest[n:]
			pos += n

		case tokSkipSpace:
			n := 0
			for n < len(rest) && (rest[n] == ' ' || rest[n] == '\t') {
				n++
			}
			rest = rest[n:]
			pos += n

		case tokField:
			val, n, err := takeField(rest, t)
			if err != nil {
				return nil, &ParseError{Spec: t.spec, At: pos, Rest: rest, Why: err.Error()}
			}
			rest = rest[n:]
			pos += n
			if t.xff {
				for _, h := range strings.Split(val, t.xffDelim) {
					if h = dash(strings.Trim(strings.TrimSpace(h), `"`)); h != "" {
						r.XFFHosts = append(r.XFFHosts, h)
					}
				}
				continue
			}
			switch t.spec {
			case '^':
				// Ignored on purpose.
			case 'd':
				dateText = val
			case 't':
				timeText = val
			case 'x':
				dtText = val
			case 'v':
				// A virtual host may carry its port; the _PORT presets split
				// it with a literal, but a plain %v on a log that has one
				// should not silently become "host:80" as a distinct vhost
				// from "host".
				if i := strings.LastIndexByte(val, ':'); i > 0 && isAllDigits(val[i+1:]) {
					r.VHost, r.Port = dash(val[:i]), val[i+1:]
				} else {
					r.VHost = dash(val)
				}
			case 'e':
				r.RemoteUser = dash(val)
			case 'C':
				r.CacheStatus = dash(val)
			case 'h':
				r.Host = dash(val)
			case 'r':
				r.Method, r.URI, r.Query, r.Proto = splitRequestLine(val)
			case 'm':
				r.Method = dash(val)
			case 'U':
				u, q := splitQuery(dash(val))
				r.URI = u
				if q != "" {
					r.Query = q
				}
			case 'q':
				q := dash(val)
				// A %q field is often logged WITH its leading '?' (nginx's
				// $query_string is not, Apache's %q is). Carrying the '?' into
				// the key would make "?a=1" and "a=1" two different queries.
				r.Query = strings.TrimPrefix(q, "?")
			case 'H':
				r.Proto = dash(val)
			case 's':
				r.Status, r.StatusRaw = parseStatus(val)
			case 'b':
				r.Bytes, r.BytesKnown = parseBytes(val)
			case 'R':
				r.Referer = dash(val)
			case 'u':
				r.UserAgent = dash(val)
			case 'g':
				r.TLSGroup = dash(val)
			case 'K':
				r.TLSProto = dash(val)
			case 'k':
				r.TLSCipher = dash(val)
			case 'M':
				// A Content-Type carries parameters ("text/html; charset=utf-8");
				// the media type alone is what a MIME panel groups on.
				m := dash(val)
				if i := strings.IndexByte(m, ';'); i >= 0 {
					m = strings.TrimSpace(m[:i])
				}
				r.MIME = m
			case 'D', 'T', 'L', 'n':
				if ns, ok := parseServeTime(val, f.serveUnit); ok {
					r.ServeNanos, r.ServeKnown = ns, true
				}
			}
		}
	}

	if err := f.applyTime(r, dateText, timeText, dtText); err != nil {
		return nil, err
	}
	return r, nil
}

func (f *Format) applyTime(r *Record, dateText, timeText, dtText string) error {
	switch {
	case f.hasDT:
		t, err := f.dtP.parse(dtText, f.Loc)
		if err != nil {
			return &ParseError{Spec: 'x', Rest: dtText,
				Why: "does not match the date-time pattern " + f.dtP.pattern}
		}
		r.Time, r.TimeKnown = t, true
	case f.hasDate && f.hasTime:
		// Parsed as one string against the concatenated layouts rather than
		// two times merged: merging loses the zone, and Apache's offset
		// belongs to neither half on its own.
		joined := dateText + "\x00" + timeText
		layout := f.dateP.layout + "\x00" + f.timeP.layout
		t, err := parseJoined(layout, joined, f.Loc, f.dateP.hasZone || f.timeP.hasZone)
		if err != nil {
			return &ParseError{Spec: 'd', Rest: dateText + " " + timeText,
				Why: "does not match " + f.dateP.pattern + " / " + f.timeP.pattern}
		}
		r.Time, r.TimeKnown = t, true
	case f.hasDate:
		t, err := f.dateP.parse(dateText, f.Loc)
		if err != nil {
			return &ParseError{Spec: 'd', Rest: dateText,
				Why: "does not match the date pattern " + f.dateP.pattern}
		}
		r.Time, r.TimeKnown = t, true
	}
	return nil
}

func parseJoined(layout, value string, loc *time.Location, hasZone bool) (time.Time, error) {
	if hasZone {
		return time.Parse(layout, value)
	}
	return time.ParseInLocation(layout, value, locOrUTC(loc))
}

// matchLiteral consumes a literal, with RULE 1: a space in the format matches a
// RUN of spaces in the line.
func matchLiteral(rest, lit string) (int, error) {
	n := 0
	for i := 0; i < len(lit); i++ {
		c := lit[i]
		if c == '\t' {
			// A TAB MATCHES EXACTLY ONE TAB, never a run. In a tab-delimited
			// log two consecutive tabs mean an EMPTY FIELD, and collapsing
			// them would silently shift every remaining column by one — which
			// is the single most destructive thing a TSV reader can do,
			// because the result still parses.
			if n >= len(rest) || rest[n] != '\t' {
				return 0, fmt.Errorf("expected a tab")
			}
			n++
			continue
		}
		if c == ' ' {
			// A space, by contrast, matches a RUN of spaces and tabs: Squid
			// column-aligns its first two fields ("1791717754.494     17"),
			// and a format matching exactly one space fails on every line.
			for i+1 < len(lit) && lit[i+1] == ' ' {
				i++
			}
			k := 0
			for n+k < len(rest) && (rest[n+k] == ' ' || rest[n+k] == '\t') {
				k++
			}
			if k == 0 {
				return 0, fmt.Errorf("expected whitespace")
			}
			n += k
			continue
		}
		if n >= len(rest) {
			return 0, fmt.Errorf("line ended while expecting %q", lit[i:])
		}
		if rest[n] != c {
			return 0, fmt.Errorf("expected %q", string(c))
		}
		n++
	}
	return n, nil
}

// takeField extracts one field's text and reports how many bytes it consumed.
func takeField(rest string, t token) (string, int, error) {
	// AN X-FORWARDED-FOR LIST WHOSE DELIMITER CONTAINS A SPACE CANNOT BE
	// DELIMITED BY THE NEXT LITERAL, because the field itself contains the
	// character that would end it. nginx logs the header unquoted, so
	// "203.0.113.7, 198.51.100.2 172.26.0.4 - - [..." has no mark where the
	// list stops.
	//
	// The list is therefore consumed as a GRAMMAR — value (delim value)* —
	// which ends exactly where the next ", " is not present. Measured: without
	// this the two lines in a real nginx log that carried a real chain failed
	// to parse, the whole format lost the detection race to COMMON, and COMMON
	// then read the "-" in that column as the client on all 61 lines. A format
	// that produces no client at all beat the right one.
	if t.xff && strings.ContainsAny(t.xffDelim, " \t") {
		n := 0
		for {
			// A value runs until the DELIMITER or whitespace, whichever comes
			// first. Scanning only to whitespace was my first attempt and it
			// failed on the one line that mattered: in "203.0.113.7,
			// 198.51.100.2 …" the value swallowed its own trailing comma, so
			// the delimiter was no longer there to be found and the list ended
			// after one entry.
			j := n
			for j < len(rest) && rest[j] != ' ' && rest[j] != '\t' &&
				!strings.HasPrefix(rest[j:], t.xffDelim) {
				j++
			}
			if j == n {
				break
			}
			n = j
			if !strings.HasPrefix(rest[n:], t.xffDelim) {
				break
			}
			n += len(t.xffDelim)
		}
		if n == 0 {
			return "", 0, fmt.Errorf("no value for the forwarded-for list")
		}
		return rest[:n], n, nil
	}
	if t.toEOL {
		return rest, len(rest), nil
	}
	if t.term == "" {
		// To the next whitespace.
		i := strings.IndexAny(rest, " \t")
		if i < 0 {
			return rest, len(rest), nil
		}
		return rest[:i], i, nil
	}
	// The terminator may itself start with whitespace (the common case: a
	// field followed by " " in the format). Then the field ends at the first
	// whitespace, and the literal token consumes the run.
	term := t.term
	if term[0] == '\t' {
		// Tab-delimited: the field ends at the next TAB and may legitimately
		// contain spaces. A CloudFront cs(User-Agent) does.
		i := strings.IndexByte(rest, '\t')
		if i < 0 {
			return rest, len(rest), nil
		}
		return rest[:i], i, nil
	}
	if term[0] == ' ' {
		i := strings.IndexAny(rest, " \t")
		if i < 0 {
			return rest, len(rest), nil
		}
		return rest[:i], i, nil
	}
	i := strings.Index(rest, string(term[0]))
	if i < 0 {
		return "", 0, fmt.Errorf("no %q found to end this field", string(term[0]))
	}
	return rest[:i], i, nil
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
