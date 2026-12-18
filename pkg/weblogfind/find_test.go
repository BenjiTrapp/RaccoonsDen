package weblogfind

// Tests for the access-log discovery.
//
// The configuration scanner takes its locations as a parameter, so these build
// a real Apache, nginx and Caddy configuration in a temporary directory and
// check what comes back. That makes the scanner testable on every platform —
// which matters, because the whole point of this package is that it works on
// three operating systems and only one of them is the one the tests run on.
//
// Verified live as well, which is where two of the assertions came from: the
// discovery binary was run INSIDE the Apache 2.4 and nginx 1.27 containers
// this package's sibling corpus was captured from. It found all five Apache
// logs and all five nginx logs with their format strings resolved from the
// LogFormat and log_format nicknames — and it found that an nginx log_format
// spans several lines, which the first version of the scanner truncated,
// handing the operator a format hint that was wrong rather than absent.

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func find(t *testing.T, res *Result, suffix string) *Candidate {
	t.Helper()
	for i := range res.Candidates {
		if strings.HasSuffix(filepath.ToSlash(res.Candidates[i].Path), suffix) {
			return &res.Candidates[i]
		}
	}
	return nil
}

// Apache: the nickname has to be resolved to the actual format string, because
// that is the hint the operator uses to pick a reader.
func TestApacheCustomLogIsFoundWithItsFormatResolved(t *testing.T) {
	dir := t.TempDir()
	logDir := filepath.Join(dir, "logs")
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, logDir, "access.log", "1.2.3.4 - - [11/Oct/2026:11:21:12 +0000] \"GET / HTTP/1.1\" 200 1\n")

	cfg := write(t, dir, "conf/httpd.conf", `
ServerRoot "`+dir+`"
LogFormat "%h %l %u %t \"%r\" %>s %O \"%{Referer}i\" \"%{User-Agent}i\"" combined
LogFormat "%h %l %u %t \"%r\" %>s %O" common
# This one is commented out and must NOT be reported.
#CustomLog "`+logDir+`/ghost.log" combined
CustomLog "`+logDir+`/access.log" combined
CustomLog logs/relative.log common
Include conf/extra/*.conf
`)
	write(t, dir, "conf/extra/vhost.conf",
		`CustomLog "`+logDir+`/vhost.log" combined`+"\n")
	write(t, logDir, "vhost.log", "")

	res := Discover(Options{Roots: []string{cfg}})

	c := find(t, res, "logs/access.log")
	if c == nil {
		t.Fatalf("the configured access log was not found: %+v", res.Candidates)
	}
	if c.Source != SourceConfig {
		t.Errorf("source = %s, want config", c.Source)
	}
	if c.FormatName != "combined" {
		t.Errorf("format nickname = %q", c.FormatName)
	}
	if !strings.Contains(c.FormatSpec, "%{User-Agent}i") {
		t.Errorf("the nickname was not resolved to its LogFormat: %q", c.FormatSpec)
	}
	if !c.Readable || len(c.Head) == 0 {
		t.Errorf("the file was not sampled: readable=%v head=%v", c.Readable, c.Head)
	}

	// A commented-out directive must not be reported: it would send an
	// operator to a file that does not exist and make the whole result less
	// trustworthy.
	if find(t, res, "ghost.log") != nil {
		t.Error("a commented-out CustomLog was reported as live")
	}
	// An Include must be followed, or nothing is found on any Debian box.
	if find(t, res, "logs/vhost.log") == nil {
		t.Errorf("the Include'd vhost log was not found: %+v", res.Candidates)
	}
	// A relative path resolves against the server root, which is how the
	// official httpd container is configured.
	if rel := find(t, res, "logs/relative.log"); rel == nil {
		t.Errorf("a relative CustomLog path was not resolved: %+v", res.Candidates)
	}
}

// nginx: the format body spans lines, and truncating it is worse than omitting
// it.
func TestNginxLogFormatIsJoinedAcrossLines(t *testing.T) {
	dir := t.TempDir()
	logDir := filepath.Join(dir, "logs")
	write(t, logDir, "access.log", "1.2.3.4 - - [11/Oct/2026:11:21:12 +0000] \"GET / HTTP/1.1\" 200 1 \"-\" \"curl/8\"\n")

	cfg := write(t, dir, "nginx.conf", `
http {
    log_format rich '$remote_addr - $remote_user [$time_local] "$request" '
                    '$status $body_bytes_sent "$http_referer" "$http_user_agent" '
                    '$request_time $ssl_protocol';
    access_log `+logDir+`/access.log rich;
    # per-vhost file: the path is a variable and cannot be resolved
    access_log /var/log/nginx/$host-access.log rich;
    access_log syslog:server=10.0.0.1 rich;
    server { access_log off; }
}
`)
	res := Discover(Options{Roots: []string{cfg}})

	c := find(t, res, "logs/access.log")
	if c == nil {
		t.Fatalf("the configured log was not found: %+v", res.Candidates)
	}
	if c.FormatName != "rich" {
		t.Errorf("nickname = %q", c.FormatName)
	}
	for _, want := range []string{"$remote_addr", "$http_user_agent", "$ssl_protocol"} {
		if !strings.Contains(c.FormatSpec, want) {
			t.Errorf("the joined format is missing %q — taking only the first line drops the "+
				"status, the size, the referrer and the agent, which is a format hint that is "+
				"WRONG rather than absent: %q", want, c.FormatSpec)
		}
	}
	// The fragment quotes are delimiters and must not survive; the ones around
	// $request are part of the format and must.
	if strings.Contains(c.FormatSpec, "'") {
		t.Errorf("fragment quotes leaked into the format: %q", c.FormatSpec)
	}
	if !strings.Contains(c.FormatSpec, `"$request"`) {
		t.Errorf("the quotes around $request are part of the format and were lost: %q",
			c.FormatSpec)
	}

	// The three directives that name no readable file must be reported WITH a
	// reason, not dropped: each tells the operator something.
	var sawVar, sawSyslog, sawOff bool
	for _, cd := range res.Candidates {
		switch {
		case strings.Contains(cd.Why, "contains a variable"):
			sawVar = true
			if !strings.Contains(cd.Why, "Directory:") {
				t.Errorf("a variable path gives no actionable directory: %q", cd.Why)
			}
		case strings.Contains(cd.Why, "syslog"):
			sawSyslog = true
		case strings.Contains(cd.Why, "turned OFF"):
			sawOff = true
		}
	}
	if !sawVar {
		t.Error("a per-vhost variable path was dropped instead of reported")
	}
	if !sawSyslog {
		t.Error("a syslog target was dropped instead of reported")
	}
	if !sawOff {
		t.Error("'access_log off' was not reported — on a redirector that is the single " +
			"most important line in the configuration, and on a target it means traffic " +
			"left no trace")
	}
}

// A piped log is a real configuration whose path is a program, and saying so
// is more useful than dropping it.
func TestAPipedApacheLogIsReportedWithItsReason(t *testing.T) {
	dir := t.TempDir()
	cfg := write(t, dir, "conf/httpd.conf",
		`CustomLog "|/usr/bin/rotatelogs /var/log/apache2/access.%Y%m%d 86400" combined`+"\n")
	res := Discover(Options{Roots: []string{cfg}})
	var found bool
	for _, c := range res.Candidates {
		if strings.Contains(c.Why, "PIPED") {
			found = true
			if !strings.Contains(c.Why, "/var/log/apache2") {
				t.Errorf("the reason does not surface the directory the program was given, "+
					"which is the one actionable thing available: %q", c.Why)
			}
			if c.Path != "" {
				t.Errorf("a piped log reported a path: %q", c.Path)
			}
		}
	}
	if !found {
		t.Errorf("a piped CustomLog was dropped: %+v", res.Candidates)
	}
}

// A strftime pattern in the path cannot be resolved from the configuration.
func TestAPathWithARuntimePatternIsReportedAsUnresolvable(t *testing.T) {
	dir := t.TempDir()
	cfg := write(t, dir, "conf/httpd.conf",
		`CustomLog "/var/log/apache2/access.%Y-%m-%d.log" combined`+"\n")
	res := Discover(Options{Roots: []string{cfg}})
	var found bool
	for _, c := range res.Candidates {
		if strings.Contains(c.Why, "decided at runtime") {
			found = true
		}
	}
	if !found {
		t.Errorf("a strftime path was not reported as unresolvable: %+v", res.Candidates)
	}
}

// Caddy's directive, which is a third syntax again.
func TestCaddysOutputFileDirectiveIsFound(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "logs/caddy.log", `{"level":"info","ts":1,"msg":"handled request"}`+"\n")
	cfg := write(t, dir, "Caddyfile", `
:80 {
	log {
		output file `+filepath.Join(dir, "logs", "caddy.log")+`
		format json
	}
}
`)
	res := Discover(Options{Roots: []string{cfg}})
	c := find(t, res, "logs/caddy.log")
	if c == nil {
		t.Fatalf("Caddy's output file was not found: %+v", res.Candidates)
	}
	if c.Server != "Caddy" {
		t.Errorf("server = %q", c.Server)
	}
}

// Rotated siblings are listed: the history is usually worth more than the
// current file.
func TestRotatedSiblingsAreListed(t *testing.T) {
	dir := t.TempDir()
	logDir := filepath.Join(dir, "logs")
	write(t, logDir, "access.log", "live\n")
	for _, n := range []string{"access.log.1", "access.log.2.gz", "access.log-20261010",
		"access.log.14.xz"} {
		write(t, logDir, n, "old\n")
	}
	// Not a sibling: a different log that merely shares a prefix.
	write(t, logDir, "access.log.conf", "not a log\n")

	cfg := write(t, dir, "conf/httpd.conf",
		`CustomLog "`+filepath.Join(logDir, "access.log")+`" combined`+"\n")
	res := Discover(Options{Roots: []string{cfg}})
	c := find(t, res, "logs/access.log")
	if c == nil {
		t.Fatal("not found")
	}
	if len(c.Rotated) < 4 {
		t.Errorf("rotated siblings = %v, want the numbered, gzipped, xz and dated forms",
			c.Rotated)
	}
	for _, r := range c.Rotated {
		if strings.HasSuffix(r, ".conf") {
			t.Errorf("%q is not a rotated log", r)
		}
	}
}

// Both ends of the file are sampled: a W3C file declares its columns at the
// top but may change them mid-file, and a freshly rotated log has its
// interesting lines at the end.
func TestBothEndsOfAFileAreSampled(t *testing.T) {
	dir := t.TempDir()
	logDir := filepath.Join(dir, "logs")
	var b strings.Builder
	b.WriteString("FIRST\n")
	for i := 0; i < 5000; i++ {
		b.WriteString("filler line that is long enough to push the head out of any tail window\n")
	}
	b.WriteString("LAST\n")
	write(t, logDir, "access.log", b.String())

	cfg := write(t, dir, "conf/httpd.conf",
		`CustomLog "`+filepath.Join(logDir, "access.log")+`" combined`+"\n")
	res := Discover(Options{Roots: []string{cfg}, SampleLines: 2})
	c := find(t, res, "logs/access.log")
	if c == nil {
		t.Fatal("not found")
	}
	if len(c.Head) == 0 || c.Head[0] != "FIRST" {
		t.Errorf("head = %v", c.Head)
	}
	if len(c.Tail) == 0 || c.Tail[len(c.Tail)-1] != "LAST" {
		t.Errorf("tail = %v — the last line is what says whether the format changed mid-file",
			c.Tail)
	}
	// And the whole file must NOT have been read: the point is a sample.
	if len(c.Head)+len(c.Tail) > 8 {
		t.Errorf("%d lines sampled from a 5000-line file", len(c.Head)+len(c.Tail))
	}
}

// Content reading can be turned off entirely, and the result says what that
// costs.
func TestSamplingCanBeTurnedOffAndTheCostIsStated(t *testing.T) {
	dir := t.TempDir()
	logDir := filepath.Join(dir, "logs")
	write(t, logDir, "access.log", "a line\n")
	cfg := write(t, dir, "conf/httpd.conf",
		`CustomLog "`+filepath.Join(logDir, "access.log")+`" combined`+"\n")
	res := Discover(Options{Roots: []string{cfg}, NoSample: true})
	c := find(t, res, "logs/access.log")
	if c == nil {
		t.Fatal("not found")
	}
	if len(c.Head) != 0 || len(c.Tail) != 0 {
		t.Error("content was read with sampling turned off")
	}
	if c.Size == 0 {
		t.Error("the size should still be known: that is a stat, not a read")
	}
	var said bool
	for _, n := range res.Notes {
		if strings.Contains(n, "cannot detect the format") {
			said = true
		}
	}
	if !said {
		t.Errorf("the report does not say what skipping the sample costs: %v", res.Notes)
	}
}

// A configured path that does not exist is ordinary, not an error.
func TestAConfiguredPathThatDoesNotExistIsExplainedNotDropped(t *testing.T) {
	dir := t.TempDir()
	cfg := write(t, dir, "conf/httpd.conf",
		`CustomLog "`+filepath.Join(dir, "logs", "never-written.log")+`" combined`+"\n")
	res := Discover(Options{Roots: []string{cfg}})
	c := find(t, res, "never-written.log")
	if c == nil {
		t.Fatalf("the candidate was dropped entirely: %+v", res.Candidates)
	}
	if c.Readable {
		t.Error("a non-existent file was reported readable")
	}
	if !strings.Contains(c.Why, "never been hit") {
		t.Errorf("the reason does not explain the ordinary case: %q", c.Why)
	}
}

// The notes must distinguish configuration evidence from a lucky path match,
// and say when no configuration could be read at all.
func TestTheNotesSeparateConfigurationEvidenceFromAGuess(t *testing.T) {
	dir := t.TempDir()
	logDir := filepath.Join(dir, "logs")
	write(t, logDir, "access.log", "x\n")
	cfg := write(t, dir, "conf/httpd.conf",
		`CustomLog "`+filepath.Join(logDir, "access.log")+`" combined`+"\n")
	res := Discover(Options{Roots: []string{cfg}})
	joined := strings.Join(res.Notes, " | ")
	if !strings.Contains(joined, "named by a server configuration") {
		t.Errorf("the notes do not separate the two kinds of evidence: %v", res.Notes)
	}
	if !strings.Contains(joined, "read files and nothing else") {
		t.Errorf("the notes do not state the sweep's own footprint: %v", res.Notes)
	}

	// With no configuration readable at all, that has to be said, because it
	// is the likely reason something is missing.
	empty := Discover(Options{Roots: []string{filepath.Join(dir, "nothing-here", "*.conf")}})
	var said bool
	for _, n := range empty.Notes {
		if strings.Contains(n, "NO SERVER CONFIGURATION COULD BE READ") {
			said = true
		}
	}
	if !said {
		t.Errorf("an empty configuration scan is not reported: %v", empty.Notes)
	}
}

// An unterminated directive must not swallow the file. A bound rather than a
// hang is the difference between a sweep and an incident on the target.
func TestAnUnterminatedDirectiveIsBounded(t *testing.T) {
	dir := t.TempDir()
	var b strings.Builder
	b.WriteString("log_format broken 'never terminated\n")
	for i := 0; i < 10000; i++ {
		b.WriteString("'more and more and more'\n")
	}
	cfg := write(t, dir, "nginx.conf", b.String())
	// The assertion is that this returns at all, and quickly.
	res := Discover(Options{Roots: []string{cfg}})
	if res == nil {
		t.Fatal("no result")
	}
}

// A circular include must not loop.
func TestCircularIncludesAreBounded(t *testing.T) {
	dir := t.TempDir()
	a := write(t, dir, "a.conf", "Include "+filepath.Join(dir, "b.conf")+"\n")
	write(t, dir, "b.conf", "Include "+a+"\n")
	res := Discover(Options{Roots: []string{a}})
	if res == nil {
		t.Fatal("no result")
	}
}

// The platform tables must be non-empty and must not contain an obviously
// wrong entry — a path list is the fallback, and a fallback that lists nothing
// is not one.
func TestThePlatformTablesArePopulated(t *testing.T) {
	if len(configLocations()) == 0 {
		t.Error("no configuration locations for " + runtime.GOOS)
	}
	if len(knownLogPaths()) == 0 {
		t.Error("no known log paths for " + runtime.GOOS)
	}
	if hostOS() != runtime.GOOS {
		t.Errorf("hostOS() = %q", hostOS())
	}
	for _, p := range append(configLocations(), knownLogPaths()...) {
		if strings.TrimSpace(p) == "" {
			t.Error("an empty pattern is in a platform table")
		}
	}
	// On macOS specifically: BOTH Homebrew prefixes must be present, because a
	// list with only /usr/local finds nothing on any Apple-silicon Mac and a
	// list with only /opt/homebrew finds nothing on an Intel one.
	if runtime.GOOS == "darwin" {
		joined := strings.Join(append(configLocations(), knownLogPaths()...), " ")
		for _, prefix := range []string{"/opt/homebrew", "/usr/local"} {
			if !strings.Contains(joined, prefix) {
				t.Errorf("the macOS tables do not cover the %s Homebrew prefix", prefix)
			}
		}
		if !strings.Contains(joined, "/var/log/apache2") {
			t.Error("the macOS tables do not cover the system Apache, which is present on " +
				"every install and writes access_log with an underscore")
		}
	}
	// On Windows: IIS is the point, and HTTP.sys and Exchange are the two
	// places an operator would otherwise miss.
	if runtime.GOOS == "windows" {
		joined := strings.Join(knownLogPaths(), " ")
		for _, want := range []string{"W3SVC", "HTTPERR", "Exchange"} {
			if !strings.Contains(joined, want) {
				t.Errorf("the Windows table does not cover %s", want)
			}
		}
	}
}

// Server identification from a path, which is what labels a known-path
// candidate.
func TestServerIsIdentifiedFromAPath(t *testing.T) {
	for _, tc := range []struct{ path, want string }{
		{"/var/log/nginx/access.log", "nginx"},
		{"/var/log/apache2/access.log", "Apache httpd"},
		{"/var/log/httpd/access_log", "Apache httpd"},
		{`C:\inetpub\logs\LogFiles\W3SVC1\u_ex260101.log`, "IIS"},
		{`C:\Windows\System32\LogFiles\HTTPERR\httperr1.log`, "HTTP.sys"},
		{"/var/log/squid/access.log", "Squid"},
		{"/var/log/caddy/access.log", "Caddy"},
		{"/some/random/file.log", ""},
	} {
		if got := serverFromPath(tc.path); got != tc.want {
			t.Errorf("%s → %q, want %q", tc.path, got, tc.want)
		}
	}
}
