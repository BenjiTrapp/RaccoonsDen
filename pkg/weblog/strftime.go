package weblog

// Date and time parsing for log formats.
//
// A log's timestamp is described by a strftime pattern — "%d/%b/%Y" for Apache,
// "%Y-%m-%d" for W3C — and Go's time package wants its own reference layout
// ("02/Jan/2006") instead. So the pattern is translated, once, at compile time.
//
// THE PART THAT IS NOT STRFTIME. Three specifiers in these formats are not
// dates at all but epoch counters, and they have to be recognised before any
// layout translation happens:
//
//	%s   epoch seconds, with an optional fractional part. Squid writes
//	     "1791717754.494" and that is one field, not a date.
//	%*   epoch milliseconds.
//	%f   epoch microseconds.
//
// WHAT IS REFUSED RATHER THAN APPROXIMATED. Go's layout language cannot express
// a day-of-year (%j), an ISO week (%U/%W/%V) or a locale-dependent full
// date (%c/%x/%X). A translator that silently dropped those would produce a
// timestamp that is wrong by up to a year, so they are rejected at compile time
// with the token named. Better a format that refuses to load than a visitors
// panel bucketed into the wrong month.

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// timeParser turns a log's date/time text into a time.Time.
type timeParser struct {
	// layout is the Go layout, when this is a real date pattern.
	layout string
	// epochDiv is non-zero when the pattern is an epoch counter: the divisor
	// that turns the number into seconds (1, 1e3, 1e6).
	epochDiv float64
	// pattern is the original, kept for error messages — "cannot parse X with
	// %d/%b/%Y" is useful, "cannot parse X with 02/Jan/2006" is not.
	pattern string
	// hasZone says the layout carries a zone, so parsing must not assume UTC.
	hasZone bool
}

// strftimeToLayout translates a strftime pattern into a Go layout.
func strftimeToLayout(pattern string) (timeParser, error) {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return timeParser{}, fmt.Errorf("empty date/time pattern")
	}

	// An epoch pattern is the WHOLE pattern or nothing: "%s %H" is not a
	// meaningful thing to ask for, and accepting it would mean guessing.
	switch p {
	case "%s":
		return timeParser{epochDiv: 1, pattern: p}, nil
	case "%*":
		return timeParser{epochDiv: 1e3, pattern: p}, nil
	case "%f":
		return timeParser{epochDiv: 1e6, pattern: p}, nil
	}
	if strings.Contains(p, "%s") || strings.Contains(p, "%*") || strings.Contains(p, "%f") {
		return timeParser{}, fmt.Errorf("%q mixes an epoch specifier (%%s/%%*/%%f) with other "+
			"fields; an epoch timestamp is one whole field, so use it alone", p)
	}

	var b strings.Builder
	var hasZone bool
	for i := 0; i < len(p); i++ {
		if p[i] != '%' {
			// A LITERAL DIGIT IS UNPARSEABLE AND SAYING SO IS THE ONLY HONEST
			// OPTION. Go's layout language has no escape mechanism at all: a
			// literal "1" in a layout means January, "2" means the day, "15"
			// means the hour. There is no way to write "the character 1" — so
			// a pattern containing one is rejected with the reason, rather
			// than loaded and then quietly misparsed.
			if p[i] >= '0' && p[i] <= '9' {
				return timeParser{}, fmt.Errorf("%q contains the literal digit %c outside a "+
					"specifier. Go's layout language has no escape for literal digits (1 means "+
					"January, 2 the day, 15 the hour), so this pattern cannot be translated "+
					"without silently misreading it", p, p[i])
			}
			b.WriteByte(p[i])
			continue
		}
		i++
		if i >= len(p) {
			return timeParser{}, fmt.Errorf("%q ends in a bare %%", p)
		}
		switch p[i] {
		case 'd':
			b.WriteString("02")
		case 'e':
			b.WriteString("_2")
		case 'm':
			b.WriteString("01")
		case 'b', 'h':
			b.WriteString("Jan")
		case 'B':
			b.WriteString("January")
		case 'y':
			b.WriteString("06")
		case 'Y':
			b.WriteString("2006")
		case 'H':
			b.WriteString("15")
		case 'I':
			b.WriteString("03")
		case 'M':
			b.WriteString("04")
		case 'S':
			b.WriteString("05")
		case 'p':
			b.WriteString("PM")
		case 'P':
			b.WriteString("pm")
		case 'a':
			b.WriteString("Mon")
		case 'A':
			b.WriteString("Monday")
		case 'z':
			b.WriteString("-0700")
			hasZone = true
		case ':':
			// "%:z" — the RFC 3339 colon form.
			if i+1 < len(p) && p[i+1] == 'z' {
				i++
				b.WriteString("-07:00")
				hasZone = true
				continue
			}
			b.WriteByte(':')
		case 'Z':
			b.WriteString("MST")
			hasZone = true
		case 'T':
			b.WriteString("15:04:05")
		case 'R':
			b.WriteString("15:04")
		case 'F':
			b.WriteString("2006-01-02")
		case 'D':
			b.WriteString("01/02/06")
		case '.':
			// AN EXTENSION BEYOND strftime, and it is needed rather than
			// convenient. Every ISO-8601 log timestamp from a cloud service
			// carries fractional seconds — "2015-05-13T23:39:43.945958Z" —
			// and strftime has no portable token for them, so a pattern
			// written in pure strftime cannot describe an AWS load-balancer
			// log at all. "%." maps to Go's trailing-optional fraction, so a
			// line with no fraction still parses.
			b.WriteString(".999999999")
		case 'n':
			b.WriteString("\n")
		case 't':
			b.WriteString("\t")
		case '%':
			b.WriteString("%")
		case 'j', 'U', 'W', 'V', 'G', 'g', 'C', 'c', 'x', 'X', 'u', 'w', 'k', 'l', 'N':
			// Named, not swallowed. Each of these either has no Go layout
			// equivalent (day-of-year, ISO week, weekday number) or is
			// locale-dependent, and approximating any of them puts the
			// timestamp out by days or months.
			return timeParser{}, fmt.Errorf("%q uses %%%c, which Go's layout language cannot "+
				"express (day-of-year, ISO week and locale-dependent forms have no equivalent); "+
				"rewrite the pattern with explicit %%Y/%%m/%%d/%%H/%%M/%%S fields", p, p[i])
		default:
			return timeParser{}, fmt.Errorf("%q uses an unknown specifier %%%c", p, p[i])
		}
	}
	return timeParser{layout: b.String(), pattern: p, hasZone: hasZone}, nil
}

// parse turns the log's text into a time.
//
// loc is the location to assume when the pattern carries no zone. Access logs
// are overwhelmingly written in the server's local time with no zone (W3C/IIS
// is UTC by definition, Apache writes an offset), so this is a real decision
// the caller has to make rather than a default worth hiding.
func (tp timeParser) parse(s string, loc *time.Location) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "-" {
		return time.Time{}, fmt.Errorf("no timestamp")
	}
	if tp.epochDiv > 0 {
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return time.Time{}, fmt.Errorf("%q is not an epoch number", s)
		}
		secs := f / tp.epochDiv
		whole := int64(secs)
		nanos := int64((secs - float64(whole)) * 1e9)
		return time.Unix(whole, nanos).In(locOrUTC(loc)), nil
	}
	if tp.hasZone {
		return time.Parse(tp.layout, s)
	}
	return time.ParseInLocation(tp.layout, s, locOrUTC(loc))
}

func locOrUTC(loc *time.Location) *time.Location {
	if loc == nil {
		return time.UTC
	}
	return loc
}

// parseServeTime normalises a time-served field to nanoseconds.
//
// Which unit the number is in comes from WHICH specifier the format used, not
// from the number's magnitude — nginx's $request_time is "0.000" and Apache's
// %D is "733", and guessing from the value would read the first as 0 ns and the
// second as 733 seconds.
func parseServeTime(s string, unit time.Duration) (int64, bool) {
	s = strings.TrimSpace(s)
	if s == "" || s == "-" {
		return 0, false
	}
	// Some servers suffix the unit ("12ms" in Traefik's CLF flavour).
	s = strings.TrimSuffix(s, "ms")
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f < 0 {
		return 0, false
	}
	return int64(f * float64(unit)), true
}
