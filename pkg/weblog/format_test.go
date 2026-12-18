package weblog

// Tests for the access-log parser.
//
// AGAINST REAL SERVER OUTPUT, not against lines copied from documentation.
// testdata/ holds 473 lines captured from Apache 2.4, nginx 1.27, Caddy 2 and
// Squid 6 running in containers, driven by browsers, bots, scanners, an
// authenticated request, three HTTP methods, HTTP/1.0, an X-Forwarded-For chain
// (v4 and v6) and TLS 1.2 + 1.3. Every one of those files is a format this
// package claims to read.
//
// EVERY ASSERTION BELOW THAT NAMES A NUMBER CAME FROM A FAILURE. The five that
// matter, in the order they were found:
//
//  1. Apache's %D is MICROSECONDS and nginx's $request_time is SECONDS, and
//     they are the same column in the same position. Read one as the other and
//     733 µs becomes 12 minutes. Detection fell into this on the first run.
//  2. Detection sampled the first 40 lines. The two lines carrying a real
//     forwarded-for chain were lines 60 and 61, so the column that
//     distinguished two formats was never seen.
//  3. COMMON parses a COMBINED line perfectly and silently drops the referrer
//     and the user agent, so "the first format that parses" costs two panels.
//  4. A format whose client column reads "-" on every line beat the correct
//     one, producing a host panel with no hosts in it.
//  5. An X-Forwarded-For list whose delimiter is ", " cannot be ended by the
//     next literal, because the field contains the character that would end
//     it. Scanning to whitespace swallowed the comma and truncated the chain.

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func readLines(t *testing.T, name string) []string {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("the captured log is missing: %v", err)
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out
}

// Every captured format is detected as itself, and every line parses. This is
// the test that would catch a regression in any of the five findings above.
func TestEveryCapturedFormatIsDetectedAndFullyParsed(t *testing.T) {
	cases := []struct {
		file, want string
		lines      int
	}{
		// COMBINED_USER rather than COMBINED, and that is correct: this log
		// contains an authenticated request, so the format that READS the user
		// column fills one more field than the one that discards it.
		{"combined.log", "COMBINED_USER", 56},
		{"common.log", "COMMON", 56},
		{"vhost.log", "VCOMBINED", 56},
		// VCOMBINED, not VCOMBINED_PORT: %v splits a trailing numeric port
		// itself, so the two produce identical records for this log and
		// detection reports the ambiguity rather than pretending to resolve it.
		{"vhost_port.log", "VCOMBINED", 56},
		{"timed.log", "APACHE_TIMED", 56},
		{"nginx-combined.log", "COMBINED", 61},
		{"nginx-rich.log", "NGINX_RICH", 61},
		{"nginx-tls.log", "NGINX_TLS", 10},
		{"nginx-xff.log", "NGINX_XFF", 61},
		{"caddy.log", "CADDY", 12},
		{"squid.log", "SQUID", 9},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			lines := readLines(t, tc.file)
			d, err := Detect(lines, time.UTC)
			if err != nil {
				t.Fatalf("detection failed: %v", err)
			}
			if d.Name != tc.want {
				t.Errorf("detected %s, want %s (tried: %+v)", d.Name, tc.want, d.Tried)
			}
			var ok, bad int
			var firstErr error
			for _, l := range lines {
				if strings.TrimSpace(l) == "" {
					continue
				}
				rec, perr := d.Format.Parse(l)
				if perr != nil {
					bad++
					if firstErr == nil {
						firstErr = perr
					}
					continue
				}
				if rec != nil {
					ok++
				}
			}
			if bad != 0 {
				t.Errorf("%d of %d lines did not parse; first: %v", bad, ok+bad, firstErr)
			}
			if ok != tc.lines {
				t.Errorf("parsed %d records, want %d", ok, tc.lines)
			}
		})
	}
}

// FINDING 1. The unit of the time-served column cannot be read from the format
// — only from the shape of its values — and getting it wrong is a factor of a
// million.
func TestTheTimeServedUnitIsTakenFromTheValuesNotGuessed(t *testing.T) {
	// Apache's %D: whole microseconds.
	d, err := Detect(readLines(t, "timed.log"), time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	if d.Name != "APACHE_TIMED" {
		t.Fatalf("detected %s; the values are whole numbers, which is Apache's %%D in "+
			"microseconds", d.Name)
	}
	rec, err := d.Format.Parse(readLines(t, "timed.log")[0])
	if err != nil {
		t.Fatal(err)
	}
	if !rec.ServeKnown {
		t.Fatal("no serve time was read")
	}
	if got := time.Duration(rec.ServeNanos); got != 733*time.Microsecond {
		t.Errorf("serve time = %v, want 733µs. Read as nginx's $request_time this is 12 "+
			"minutes, which is the mistake this test exists for", got)
	}

	// nginx's $request_time: fractional seconds.
	d2, err := Detect(readLines(t, "nginx-rich.log"), time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	if d2.Name != "NGINX_RICH" {
		t.Errorf("detected %s; the values are fractional, which is seconds", d2.Name)
	}
	// And the inference must be declared, because it IS an inference.
	var said bool
	for _, n := range d2.Notes {
		if strings.Contains(n, "UNIT was inferred") {
			said = true
		}
	}
	if !said {
		t.Errorf("the unit was inferred from the data and the result does not say so: %v",
			d2.Notes)
	}
}

// FINDING 2. A column that appears on two lines out of 61 still decides which
// format is right, so the sample has to span the file.
func TestDetectionSamplesAcrossTheWholeInputNotItsHead(t *testing.T) {
	lines := readLines(t, "nginx-xff.log")
	// Confirm the premise rather than trusting it: the distinguishing lines
	// really are at the end.
	var firstChain int
	for i, l := range lines {
		if !strings.HasPrefix(l, "- ") && strings.TrimSpace(l) != "" {
			firstChain = i + 1
			break
		}
	}
	if firstChain <= 40 {
		t.Skipf("the fixture changed: the first forwarded-for chain is now on line %d, so "+
			"this test no longer covers head-only sampling", firstChain)
	}
	d, err := Detect(lines, time.UTC)
	if err != nil {
		t.Fatalf("detection failed: %v", err)
	}
	if d.Name != "NGINX_XFF" {
		t.Errorf("detected %s, want NGINX_XFF — the deciding column is on line %d and a "+
			"head-only sample of 40 lines never reaches it", d.Name, firstChain)
	}
}

// FINDING 3. Ranking by "did it parse" silently discards columns.
func TestARicherFormatBeatsOneThatParsesEquallyWellWithFewerFields(t *testing.T) {
	lines := readLines(t, "nginx-combined.log")
	d, err := Detect(lines, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	if d.Name == "COMMON" {
		t.Fatal("COMMON was chosen for a combined log: it parses every line and throws the " +
			"referrer and the user agent away, which costs the browser, OS, referrer and " +
			"referring-site panels")
	}
	// COMMON must still be in the table, having parsed everything — the point
	// is that it lost on completeness, not that it failed.
	var common *DetectionTry
	for i := range d.Tried {
		if d.Tried[i].Name == "COMMON" {
			common = &d.Tried[i]
		}
	}
	if common == nil || common.Failed != 0 {
		t.Fatalf("COMMON should have parsed the whole file and lost on field count: %+v", common)
	}
	var winner *DetectionTry
	for i := range d.Tried {
		if d.Tried[i].Name == d.Name {
			winner = &d.Tried[i]
		}
	}
	if winner.Fields <= common.Fields {
		t.Errorf("the winner filled %d fields and COMMON filled %d; the ranking is not by "+
			"completeness", winner.Fields, common.Fields)
	}
}

// FINDING 4. A format reading the wrong column as the client is worse than one
// that fails, because it produces empty panels instead of an error.
func TestAFormatWhoseClientColumnIsEmptyIsRejectedEvenIfItParses(t *testing.T) {
	d, err := Detect(readLines(t, "nginx-xff.log"), time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	var rejected bool
	for _, tr := range d.Tried {
		if tr.Name == "COMMON" && tr.Failed == 0 && tr.Penalty != "" {
			rejected = true
			if !strings.Contains(tr.Penalty, "client column is empty") {
				t.Errorf("COMMON was rejected for the wrong reason: %s", tr.Penalty)
			}
		}
	}
	if !rejected {
		t.Error("COMMON parses this log completely with an empty client column and was not " +
			"rejected for it")
	}
}

// FINDING 5. The forwarded-for list ends where its delimiter stops, not at the
// first space.
func TestAForwardedForChainWithASpacedDelimiterIsReadWhole(t *testing.T) {
	f, err := ByName("NGINX_XFF", time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	const line = `203.0.113.7, 198.51.100.2 172.26.0.4 - - ` +
		`[11/Oct/2026:11:21:12 +0000] "GET /index.html HTTP/1.1" 200 896`
	rec, err := f.Parse(line)
	if err != nil {
		t.Fatalf("a real nginx line with a two-entry chain did not parse: %v", err)
	}
	if len(rec.XFFHosts) != 2 {
		t.Fatalf("chain = %v, want both entries — scanning to whitespace swallows the comma "+
			"and stops after the first", rec.XFFHosts)
	}
	if rec.XFFHosts[0] != "203.0.113.7" || rec.XFFHosts[1] != "198.51.100.2" {
		t.Errorf("chain = %v", rec.XFFHosts)
	}
	// The socket peer must survive too: it is the only trustworthy address in
	// the line, and the chain is client-supplied.
	if rec.Host != "172.26.0.4" {
		t.Errorf("socket peer = %q, want 172.26.0.4", rec.Host)
	}
	// And the counted client is the leftmost chain entry, not the proxy.
	if rec.Client() != "203.0.113.7" {
		t.Errorf("counted client = %q; counting the proxy collapses the internet into one "+
			"visitor", rec.Client())
	}

	// A direct client logs "-" for the header, and then the socket peer is the
	// only thing there is.
	direct, err := f.Parse(`- 172.26.0.4 - - [11/Oct/2026:11:21:12 +0000] ` +
		`"GET /index.html HTTP/1.1" 200 896`)
	if err != nil {
		t.Fatal(err)
	}
	if direct.Client() != "172.26.0.4" {
		t.Errorf("a direct client resolved to %q, want the socket peer", direct.Client())
	}
}

// The authenticated user is the most valuable column on a compromised target
// and the stock combined format discards it.
func TestTheAuthenticatedUserIsRecoveredFromARealApacheLog(t *testing.T) {
	lines := readLines(t, "combined.log")
	f, err := ByName("COMBINED_USER", time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	users := map[string]int{}
	for _, l := range lines {
		rec, perr := f.Parse(l)
		if perr != nil {
			t.Fatalf("%v", perr)
		}
		if rec.RemoteUser != "" {
			users[rec.RemoteUser]++
		}
	}
	if users["rdadmin"] == 0 {
		t.Errorf("the authenticated user in the captured log was not found: %v", users)
	}
	// The stock preset must NOT find it — that is the whole reason the variant
	// exists, and if COMBINED started reporting users this test should notice.
	stock, _ := ByName("COMBINED", time.UTC)
	for _, l := range lines {
		if rec, _ := stock.Parse(l); rec != nil && rec.RemoteUser != "" {
			t.Errorf("COMBINED reported a remote user %q; its %%^ discards that column, so "+
				"either the preset or this expectation is wrong", rec.RemoteUser)
			break
		}
	}
}

// TLS fields from a real handshake, including a post-quantum group — a sharper
// client fingerprint than the user agent, because a scanner rarely matches it.
func TestTLSFieldsComeThroughFromARealHandshake(t *testing.T) {
	f, err := ByName("NGINX_TLS", time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, l := range readLines(t, "nginx-tls.log") {
		rec, perr := f.Parse(l)
		if perr != nil {
			t.Fatal(perr)
		}
		if rec.TLSProto != "" {
			seen[rec.TLSProto+" "+rec.TLSCipher+" "+rec.TLSGroup] = true
		}
	}
	if len(seen) < 2 {
		t.Fatalf("expected both the 1.3 and the 1.2 handshake: %v", seen)
	}
	var pq bool
	for k := range seen {
		if strings.Contains(k, "MLKEM") {
			pq = true
		}
	}
	if !pq {
		t.Errorf("the post-quantum key-exchange group was not read; it is the LAST field in "+
			"the line, which is the case a format that stops at whitespace truncates: %v", seen)
	}
}

// Caddy's JSON shape, with the four things measuring it corrected.
func TestCaddyJSONIsReadWithItsMeasuredShape(t *testing.T) {
	f, err := ByName("CADDY", time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	lines := readLines(t, "caddy.log")
	rec, err := f.Parse(lines[0])
	if err != nil {
		t.Fatal(err)
	}
	if rec.Host == "" {
		t.Error("no client: client_ip is a nested field and remote_ip is the fallback")
	}
	if rec.UserAgent == "" {
		t.Error("no user agent: every Caddy header is an ARRAY even when it occurs once, and " +
			"reading it as a string yields nothing with no error at all")
	}
	if !rec.TimeKnown || rec.Time.Year() < 2020 {
		t.Errorf("timestamp = %v; Caddy's ts is a FLOAT of epoch seconds, not an RFC-3339 "+
			"string and not milliseconds", rec.Time)
	}
	if !rec.ServeKnown {
		t.Error("no duration: Caddy's is in seconds like nginx, not microseconds like Apache")
	}
	if rec.MIME == "" {
		t.Error("no MIME type: it comes from resp_headers, and the parameters after ';' are " +
			"not part of the media type")
	}
	// bytes_read is the REQUEST body. Using it as the response size reports
	// every GET as zero.
	if !rec.BytesKnown {
		t.Error("no size")
	}
	// A Caddy stream also carries the server's own log lines. Counting one as
	// a request would corrupt every total.
	notARequest := `{"level":"info","ts":1791717729.0,"logger":"admin","msg":"shutting down"}`
	rec2, err := f.Parse(notARequest)
	if err != nil {
		t.Fatalf("a non-access line should be skipped, not fail: %v", err)
	}
	if rec2 != nil {
		t.Error("a Caddy application log line was counted as a request")
	}
}

// Squid's native format, and the thing about it that will surprise an operator.
func TestSquidNativeIsReadIncludingItsStrippedQueryStrings(t *testing.T) {
	f, err := ByName("SQUID", time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	var sawStripped bool
	for _, l := range readLines(t, "squid.log") {
		rec, perr := f.Parse(l)
		if perr != nil {
			t.Fatalf("%v", perr)
		}
		if rec.Host == "" || rec.Method == "" || rec.URI == "" {
			t.Fatalf("incomplete record from %q: %+v", l, rec)
		}
		// Column-aligned fields: "1791717754.494     17". A format matching
		// exactly one space fails on every line of this file.
		if !rec.TimeKnown {
			t.Errorf("no timestamp from %q — the epoch field is followed by a RUN of spaces", l)
		}
		if strings.HasSuffix(l, "?") || strings.Contains(l, "items? ") {
			sawStripped = true
		}
	}
	if !sawStripped {
		t.Log("note: the fixture no longer contains a query string stripped by Squid's " +
			"strip_query_terms; the behaviour is still worth knowing about")
	}
}

// ── W3C / IIS ───────────────────────────────────────────────────────────────

// A W3C file built to the specification and to Microsoft's documented IIS field
// names. Not captured from a live IIS — there is none here — which matters less
// for this format than for any other, precisely because the file declares its
// own columns and the reader follows the declaration.
const iisSample = `#Software: Microsoft Internet Information Services 10.0
#Version: 1.0
#Date: 2026-10-11 11:20:00
#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken
2026-10-11 11:20:01 10.0.0.5 GET /default.htm - 80 - 203.0.113.9 Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36 https://www.bing.com/ 200 0 0 15
2026-10-11 11:20:02 10.0.0.5 POST /api/login id=7 443 CONTOSO\\jdoe 203.0.113.9 Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64) - 302 0 0 1042
2026-10-11 11:20:03 10.0.0.5 GET /.env - 80 - 198.51.100.44 Mozilla/5.00+(Nikto/2.5.0) - 404 0 2 2`

func TestW3CFollowsTheFieldsDirectiveRatherThanAFixedColumnOrder(t *testing.T) {
	f, err := ByName("W3C", time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	var recs []*Record
	for _, l := range strings.Split(iisSample, "\n") {
		rec, perr := f.Parse(l)
		if perr != nil {
			t.Fatalf("%q: %v", l, perr)
		}
		if rec != nil {
			recs = append(recs, rec)
		}
	}
	if len(recs) != 3 {
		t.Fatalf("%d records, want 3 — directive lines are neither records nor errors",
			len(recs))
	}
	r := recs[0]
	if r.Host != "203.0.113.9" {
		t.Errorf("client = %q; c-ip is the ninth column here and s-ip the third, which is "+
			"exactly what a fixed column order gets wrong", r.Host)
	}
	if r.URI != "/default.htm" || r.Status != 200 {
		t.Errorf("request = %q %d", r.URI, r.Status)
	}
	// IIS replaces spaces with '+' in text fields. Without undoing that, no
	// user agent in an IIS log matches any browser signature.
	if strings.Contains(r.UserAgent, "+") || !strings.Contains(r.UserAgent, "Windows NT 10.0") {
		t.Errorf("user agent = %q; IIS writes '+' for every space and leaving them in means "+
			"the browser and OS panels match nothing at all", r.UserAgent)
	}
	if r.Referer != "https://www.bing.com/" {
		t.Errorf("referer = %q", r.Referer)
	}
	// time-taken is milliseconds in IIS.
	if !r.ServeKnown || time.Duration(r.ServeNanos) != 15*time.Millisecond {
		t.Errorf("serve = %v, want 15ms", time.Duration(r.ServeNanos))
	}
	// UTC by specification, not the operator's zone.
	if r.Time.Location() != time.UTC || r.Time.Hour() != 11 {
		t.Errorf("time = %v; W3C times are UTC by specification and using the local zone "+
			"shifts a whole engagement's timeline", r.Time)
	}
	// The authenticated user and the query string from the second row.
	if recs[1].RemoteUser == "" {
		t.Error("cs-username was not read")
	}
	if recs[1].Query != "id=7" {
		t.Errorf("query = %q", recs[1].Query)
	}
	if recs[1].Method != "POST" {
		t.Errorf("method = %q", recs[1].Method)
	}

	// The panel list must come from the directive: this file has no
	// sc-bytes, so there is no byte count to show.
	if f.Has('b') {
		t.Error("the format claims a byte count that this file's directive does not declare")
	}
	if !f.Has('e') {
		t.Error("the format does not claim the remote user that the directive declares")
	}
	fields, software, _ := f.W3CContext()
	if len(fields) != 15 || !strings.Contains(software, "Internet Information") {
		t.Errorf("directive context: %d fields, software %q", len(fields), software)
	}
}

// IIS writes a FRESH #Fields directive whenever its configuration changes, in
// the middle of a file. A reader with a fixed column set misreads everything
// after that point while continuing to parse.
func TestW3CPicksUpAFieldsDirectiveThatChangesMidFile(t *testing.T) {
	f, err := ByName("W3C", time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	lines := []string{
		"#Fields: date time c-ip cs-method cs-uri-stem sc-status",
		"2026-10-11 11:20:01 203.0.113.9 GET /a 200",
		// The administrator adds two columns.
		"#Fields: date time c-ip cs-method cs-uri-stem sc-status sc-bytes cs(User-Agent)",
		"2026-10-11 11:20:02 203.0.113.9 GET /b 200 4096 curl/8.7.1",
	}
	var recs []*Record
	for _, l := range lines {
		rec, perr := f.Parse(l)
		if perr != nil {
			t.Fatalf("%q: %v", l, perr)
		}
		if rec != nil {
			recs = append(recs, rec)
		}
	}
	if len(recs) != 2 {
		t.Fatalf("%d records, want 2", len(recs))
	}
	if recs[0].BytesKnown {
		t.Error("the first row has no sc-bytes column and reported a byte count anyway")
	}
	if !recs[1].BytesKnown || recs[1].Bytes != 4096 {
		t.Errorf("the second row's sc-bytes = %d (known=%v); the directive changed and was "+
			"not picked up", recs[1].Bytes, recs[1].BytesKnown)
	}
	if recs[1].UserAgent != "curl/8.7.1" {
		t.Errorf("user agent = %q", recs[1].UserAgent)
	}
}

// A data line before any directive cannot be read, and saying why beats
// guessing IIS's default column set.
func TestW3CRefusesADataLineBeforeAnyFieldsDirective(t *testing.T) {
	f, _ := ByName("W3C", time.UTC)
	_, err := f.Parse("2026-10-11 11:20:01 203.0.113.9 GET /a 200")
	if err == nil {
		t.Fatal("a data line with no directive was accepted")
	}
	for _, want := range []string{"#Fields:", "self-describing"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not explain itself (missing %q): %v", want, err)
		}
	}
}

// Detection must recognise a W3C file from its own directive and not score it
// against the delimited formats at all.
func TestAFieldsDirectiveIsEnoughToIdentifyAW3CFile(t *testing.T) {
	d, err := Detect(strings.Split(iisSample, "\n"), time.Local)
	if err != nil {
		t.Fatal(err)
	}
	if d.Name != "W3C" {
		t.Fatalf("detected %s", d.Name)
	}
	if d.Format.Loc != time.UTC {
		t.Error("a W3C format was built with a non-UTC location; the specification says UTC " +
			"and honouring the caller's zone here shifts every timestamp")
	}
}

// ── the format language itself ───────────────────────────────────────────────

// A tab in a tab-delimited format must match EXACTLY one tab: two in a row mean
// an empty field, and collapsing them shifts every later column while still
// parsing.
func TestATabDelimitedFormatDoesNotCollapseEmptyFields(t *testing.T) {
	f, err := Compile("%h\\t%U\\t%s\\t%u", "", "", "", time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := f.Parse("203.0.113.9\t/a\t\tcurl/8.7.1")
	if err != nil {
		t.Fatalf("a line with an empty field did not parse: %v", err)
	}
	if rec.StatusRaw != "" {
		t.Errorf("status = %q, want empty — the field between the two tabs is empty", rec.StatusRaw)
	}
	if rec.UserAgent != "curl/8.7.1" {
		t.Errorf("user agent = %q; collapsing the tab run shifts every column after it and "+
			"the line still parses, which is the worst outcome available", rec.UserAgent)
	}
}

// A space in the format matches a run, because Squid column-aligns.
func TestASpaceInTheFormatMatchesARunOfSpaces(t *testing.T) {
	f, err := Compile("%x %^ %h %^/%s %b %m %U", "", "", "%s", time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Parse("1791717754.494     17 172.26.0.6 TCP_MISS/200 1250 GET /x"); err != nil {
		t.Errorf("column-aligned Squid output did not parse: %v", err)
	}
}

// Refusals, each naming the thing that is missing.
func TestFormatsThatCannotWorkAreRefusedWithTheReason(t *testing.T) {
	for _, tc := range []struct{ spec, wantIn string }{
		{`%^ [%d:%t] "%r" %s`, "no client address"},
		{`%h [%d:%t] %s %b`, "no request"},
		{`%h %s%b "%r"`, "no separator"},
		{`%h %Z "%r" %s`, "unknown specifier"},
		{`%h "%r" %s %`, "bare %"},
	} {
		if _, err := Compile(tc.spec, clfDate, clfTime, "", time.UTC); err == nil {
			t.Errorf("%q was accepted", tc.spec)
		} else if !strings.Contains(err.Error(), tc.wantIn) {
			t.Errorf("%q: the error does not mention %q: %v", tc.spec, tc.wantIn, err)
		}
	}
	// A format using %d with no date pattern cannot be parsed, and there is no
	// safe default to pick on its behalf.
	if _, err := Compile(`%h [%d] "%r" %s`, "", "", "", time.UTC); err == nil {
		t.Error("a format using a date specifier with no date pattern was accepted")
	} else if !strings.Contains(err.Error(), "no safe default") {
		t.Errorf("the error does not say why it cannot default: %v", err)
	}
}

// The date patterns Go's layout language cannot express are named rather than
// approximated — an approximation is wrong by days or months.
func TestUnrepresentableDatePatternsAreRefusedByName(t *testing.T) {
	for _, bad := range []string{"%Y-%j", "%U/%Y", "%c", "%x", "%G-W%V"} {
		if _, err := strftimeToLayout(bad); err == nil {
			t.Errorf("%q was translated", bad)
		} else if !strings.Contains(err.Error(), "cannot express") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	// A literal digit has no escape in a Go layout, so the pattern is refused
	// rather than silently misread.
	if _, err := strftimeToLayout("%Y year 1"); err == nil {
		t.Error("a pattern with a literal digit was accepted; Go reads '1' as January")
	}
	// The epoch forms are whole-field only.
	for _, p := range []string{"%s", "%*", "%f"} {
		tp, err := strftimeToLayout(p)
		if err != nil {
			t.Fatalf("%q: %v", p, err)
		}
		if tp.epochDiv == 0 {
			t.Errorf("%q was not recognised as an epoch pattern", p)
		}
	}
	if _, err := strftimeToLayout("%s %H"); err == nil {
		t.Error("an epoch specifier mixed with other fields was accepted")
	}
	// The fractional-seconds extension, which pure strftime cannot express and
	// every cloud service's ISO-8601 timestamp needs.
	tp, err := strftimeToLayout("%Y-%m-%dT%H:%M:%S%.Z")
	if err != nil {
		t.Fatalf("the fractional extension did not compile: %v", err)
	}
	for _, s := range []string{"2015-05-13T23:39:43.945958Z", "2015-05-13T23:39:43Z"} {
		if _, perr := tp.parse(s, time.UTC); perr != nil {
			t.Errorf("%q did not parse: %v", s, perr)
		}
	}
}

// A malformed request line is among the more interesting lines in a red-team
// context, so none of these may be dropped.
func TestMalformedRequestLinesAreParsedRatherThanDiscarded(t *testing.T) {
	for _, tc := range []struct {
		in                        string
		method, uri, query, proto string
	}{
		{"GET /a?b=1 HTTP/1.1", "GET", "/a", "b=1", "HTTP/1.1"},
		{"/a", "", "/a", "", ""},
		{"GET /a", "GET", "/a", "", ""},
		{"/a HTTP/1.1", "", "/a", "", "HTTP/1.1"},
		// An unencoded space in the path is ordinary scanner traffic; taking
		// the THIRD field as the protocol mangles both halves.
		{"GET /a b HTTP/1.1", "GET", "/a b", "", "HTTP/1.1"},
		{"PROPFIND /dav/ HTTP/1.1", "PROPFIND", "/dav/", "", "HTTP/1.1"},
		{"GET http://host/x HTTP/1.1", "GET", "http://host/x", "", "HTTP/1.1"},
		{"-", "", "", "", ""},
	} {
		m, u, q, p := splitRequestLine(tc.in)
		if m != tc.method || u != tc.uri || q != tc.query || p != tc.proto {
			t.Errorf("%q → (%q,%q,%q,%q), want (%q,%q,%q,%q)",
				tc.in, m, u, q, p, tc.method, tc.uri, tc.query, tc.proto)
		}
	}
}

// "0 bytes" and "the format has no byte column" are different facts, and so are
// "status 000" and "no status".
func TestAbsentAndZeroAreNotCollapsed(t *testing.T) {
	withB, _ := Compile(`%h [%d:%t] "%r" %s %b`, clfDate, clfTime, "", time.UTC)
	noB, _ := Compile(`%h [%d:%t] "%r" %s`, clfDate, clfTime, "", time.UTC)

	a, err := withB.Parse(`1.2.3.4 [11/Oct/2026:11:21:12] "GET /x HTTP/1.1" 200 -`)
	if err != nil {
		t.Fatal(err)
	}
	if !a.BytesKnown || a.Bytes != 0 {
		t.Errorf("a '-' byte field should be a KNOWN zero: %d/%v", a.Bytes, a.BytesKnown)
	}
	b, err := noB.Parse(`1.2.3.4 [11/Oct/2026:11:21:12] "GET /x HTTP/1.1" 200`)
	if err != nil {
		t.Fatal(err)
	}
	if b.BytesKnown {
		t.Error("a format with no byte specifier reported a known byte count")
	}
	c, err := withB.Parse(`1.2.3.4 [11/Oct/2026:11:21:12] "GET /x HTTP/1.1" 000 0`)
	if err != nil {
		t.Fatal(err)
	}
	if c.StatusRaw != "000" {
		t.Errorf("the raw status was lost: %q", c.StatusRaw)
	}
}

// Every preset must compile — a broken one is a defect in this package, not
// operator error, and it has to be caught here rather than at a customer.
func TestEveryPresetCompiles(t *testing.T) {
	for _, p := range Presets() {
		f, err := ByName(p.Name, time.UTC)
		if err != nil {
			t.Errorf("%s: %v", p.Name, err)
			continue
		}
		if f.Name != p.Name {
			t.Errorf("%s compiled as %s", p.Name, f.Name)
		}
		if p.About == "" {
			t.Errorf("%s has no description; an operator choosing a format needs to know "+
				"what produces it", p.Name)
		}
		// The unverified ones must say so in their own description, because
		// that caveat has to travel with the format into the UI.
		if !p.Verified && !strings.Contains(p.About, "UNVERIFIED") {
			t.Errorf("%s is not verified against a real log and does not say so", p.Name)
		}
	}
	if _, err := ByName("NOPE", time.UTC); err == nil {
		t.Error("an unknown format name was accepted")
	}
}

// The verified/unverified split has to be visible, not implied.
func TestTheUnverifiedFormatsAreMarkedAndListedLast(t *testing.T) {
	ps := Presets()
	var sawUnverified bool
	for _, p := range ps {
		if !p.Verified {
			sawUnverified = true
			continue
		}
		if sawUnverified {
			t.Errorf("%s is verified but sorts after an unverified format", p.Name)
		}
	}
	if !sawUnverified {
		t.Error("no format is marked unverified, but the AWS, GCS and Traefik presets have " +
			"never been run against a real log from those services")
	}
	want := map[string]bool{"CLOUDFRONT": true, "AWSELB": true, "AWSALB": true,
		"AWSS3": true, "CLOUDSTORAGE": true, "TRAEFIKCLF": true}
	for _, p := range ps {
		if want[p.Name] && p.Verified {
			t.Errorf("%s is marked verified; there is no way to produce a real log from that "+
				"service here, so it cannot be", p.Name)
		}
	}
}

// Detection has to refuse rather than pick something, and say what came
// closest.
func TestDetectionRefusesWhenNothingFitsAndNamesTheClosest(t *testing.T) {
	_, err := Detect([]string{
		"this is not a log line at all",
		"neither is this one",
		"nor this",
	}, time.UTC)
	if err == nil {
		t.Fatal("a format was detected from text that is not a log")
	}
	for _, want := range []string{"80%", "closest was"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not help (missing %q): %v", want, err)
		}
	}
	if _, err := Detect(nil, time.UTC); err == nil {
		t.Error("an empty input produced a format")
	}
}

// A vhost-first and an XFF-first combined log have the SAME SHAPE, and nothing
// in the data distinguishes them. The consequence is not a shifted column but
// a wrong number: read as a vhost log, every visitor behind the proxy collapses
// into the proxy's single address, and no panel looks wrong.
//
// So detection must NAME that alternative rather than resolve it. The captured
// redirector log is exactly this case — its first field is a forwarded-for
// chain on every line.
func TestTheClientColumnAmbiguityIsNamedRatherThanResolved(t *testing.T) {
	lines := readLines(t, "redirector.log")
	d, err := Detect(lines, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	var saidClient, namedXFF bool
	for _, n := range d.Notes {
		if strings.Contains(n, "THE CLIENT COLUMN IS AMBIGUOUS") {
			saidClient = true
			if !strings.Contains(n, "collapses") {
				t.Errorf("the note does not say what the wrong reading COSTS: %s", n)
			}
		}
		if strings.Contains(n, "AMBIGUOUS: NGINX_XFF_COMBINED") {
			namedXFF = true
		}
	}
	if !saidClient {
		t.Errorf("detection picked %s and did not say the client column is ambiguous: %v",
			d.Name, d.Notes)
	}
	if !namedXFF {
		t.Errorf("the forwarded-for reading was not named among the close candidates — "+
			"reporting only the FIRST close second is how the consequential alternative "+
			"hides behind a harmless one: %v", d.Notes)
	}

	// And the alternative reading really does give a different client, or the
	// warning would be noise.
	vh, err := ByName("VCOMBINED", time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	xf, err := ByName("NGINX_XFF_COMBINED", time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	clientsV, clientsX := map[string]bool{}, map[string]bool{}
	for _, l := range lines {
		if r, e := vh.Parse(l); e == nil && r != nil {
			clientsV[r.Client()] = true
		}
		if r, e := xf.Parse(l); e == nil && r != nil {
			clientsX[r.Client()] = true
		}
	}
	if len(clientsV) >= len(clientsX) {
		t.Errorf("the vhost reading found %d clients and the forwarded-for reading %d; the "+
			"warning claims the first collapses visitors and the fixture no longer shows it",
			len(clientsV), len(clientsX))
	}
	if len(clientsV) != 1 {
		t.Errorf("the vhost reading found %d clients, want 1 (the single socket peer all six "+
			"simulated clients came through)", len(clientsV))
	}
}
