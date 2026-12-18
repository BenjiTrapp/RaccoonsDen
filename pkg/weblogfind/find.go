// Package weblogfind locates a host's web-server access logs.
//
// IT RUNS ON THE TARGET. So it reads files and nothing else: no network, no
// process inspection, no writes. The analysis of what it finds happens in the
// operator's console (pkg/weblog), which keeps the format table and the
// detection logic off the implant — the same split as the Kubernetes engine and
// the Log Explorer.
//
// CONFIGURATION FIRST, PATH LIST SECOND, and that order is the whole point. A
// list of well-known paths is a guess: it misses the vhost whose log the
// administrator put on a separate volume, it misses the container whose httpd
// writes to /usr/local/apache2/logs, and it invents nothing useful on a host
// where the server is somewhere unexpected. So the server's own configuration
// is read first — Apache's CustomLog and TransferLog directives, nginx's
// access_log, Caddy's output file, IIS's applicationHost.config — and the path
// list is only the fallback for a host whose configuration could not be read.
//
// Each candidate records HOW it was found, because "the configuration says so"
// and "a file exists at a path I know about" are different levels of
// confidence, and an operator picking one log out of thirty needs to see which
// is which.
//
// NOTHING IS READ BEYOND A FEW LINES. A candidate's first and last lines are
// sampled so the console can tell the format; the file itself is not shipped.
// A 4 GB access log on a monitored host is not something to cat.
package weblogfind

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Source says how a candidate was found.
type Source string

const (
	// SourceConfig means a server configuration file names this path. The
	// strongest evidence there is: the server was told to write here.
	SourceConfig Source = "config"
	// SourceKnownPath means a file exists at a path this package knows about.
	SourceKnownPath Source = "known-path"
	// SourceIISConfig means IIS's applicationHost.config names the directory.
	SourceIISConfig Source = "iis-config"
)

// Candidate is one access log found on the host.
type Candidate struct {
	Path string `json:"path"`
	// Source and FoundIn say how this was found, and from which configuration
	// file when that is the answer.
	Source  Source `json:"source"`
	FoundIn string `json:"foundIn,omitempty"`
	// Server is the software, when the configuration said so.
	Server string `json:"server,omitempty"`
	// FormatName is the log-format NICKNAME the configuration used (Apache's
	// LogFormat label, nginx's log_format name). Not the format string: that
	// is defined elsewhere in the configuration and resolving it fully would
	// mean implementing two configuration languages. The console's detection
	// works on the data, so this is a hint for the operator rather than input.
	FormatName string `json:"formatName,omitempty"`
	// FormatSpec is the actual format string when the configuration defined it
	// inline and it could be resolved.
	FormatSpec string `json:"formatSpec,omitempty"`

	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
	// Readable is false when the path exists but this process cannot open it,
	// which is the normal case for a web log under an unprivileged shell and
	// is worth saying rather than omitting the file.
	Readable bool   `json:"readable"`
	Why      string `json:"why,omitempty"`
	// Head and Tail are a few sampled lines so the console can detect the
	// format without the file being shipped.
	Head []string `json:"head,omitempty"`
	Tail []string `json:"tail,omitempty"`
	// Rotated lists sibling rotated files (access.log.1, .2.gz, dated names).
	// A week of history usually matters more than the current file.
	Rotated []string `json:"rotated,omitempty"`
}

// Result is a whole sweep.
type Result struct {
	Candidates []Candidate `json:"candidates"`
	// ConfigsRead and ConfigsMissing account for the configuration scan, so
	// "no logs found" and "no configuration readable" are distinguishable.
	ConfigsRead    []string `json:"configsRead,omitempty"`
	ConfigsMissing []string `json:"configsMissing,omitempty"`
	ConfigsDenied  []string `json:"configsDenied,omitempty"`
	OS             string   `json:"os"`
	Notes          []string `json:"notes,omitempty"`
}

// Options bounds a sweep.
type Options struct {
	// Roots overrides the platform's configuration locations and path list.
	Roots []string
	// SampleLines is how many lines to take from each end. 0 means 3.
	SampleLines int
	// MaxCandidates bounds the result. A developer machine can have dozens of
	// vhosts and a sweep that returns all of them is unreadable.
	MaxCandidates int
	// NoSample skips reading any file content at all — for a host where even
	// opening the log is a risk worth avoiding.
	NoSample bool
}

func (o *Options) withDefaults() {
	if o.SampleLines <= 0 {
		o.SampleLines = 3
	}
	if o.MaxCandidates <= 0 {
		o.MaxCandidates = 200
	}
}

// Discover finds the host's access logs.
func Discover(opts Options) *Result {
	opts.withDefaults()
	res := &Result{OS: hostOS()}
	seen := map[string]bool{}

	// ── 1. the server's own configuration ──────────────────────────────────
	configs := configLocations()
	if len(opts.Roots) > 0 {
		configs = opts.Roots
	}
	for _, pattern := range configs {
		matches, _ := filepath.Glob(pattern)
		if len(matches) == 0 {
			res.ConfigsMissing = append(res.ConfigsMissing, pattern)
			continue
		}
		for _, cfg := range matches {
			st, err := os.Stat(cfg)
			if err != nil || st.IsDir() {
				continue
			}
			found, readErr := scanConfig(cfg, 0)
			if readErr != nil {
				res.ConfigsDenied = append(res.ConfigsDenied, cfg+": "+readErr.Error())
				continue
			}
			res.ConfigsRead = append(res.ConfigsRead, cfg)
			for _, c := range found {
				// DEDUPLICATE ONLY ON A REAL PATH. A piped log, a syslog
				// target, a variable path and "access_log off" all have an
				// EMPTY path, so keying the seen-set on it collapsed every one
				// of them into whichever came first — and each carries a
				// different and separately important reason. Found by the
				// tests: a configuration with three such directives reported
				// one.
				if c.Path != "" {
					if seen[c.Path] {
						continue
					}
					seen[c.Path] = true
				}
				res.Candidates = append(res.Candidates, c)
			}
		}
	}

	// ── 2. IIS, whose configuration is XML and names a DIRECTORY ───────────
	for _, c := range discoverIIS() {
		if seen[c.Path] {
			continue
		}
		seen[c.Path] = true
		res.Candidates = append(res.Candidates, c)
	}

	// ── 3. the known-path fallback ─────────────────────────────────────────
	if len(opts.Roots) == 0 {
		for _, pattern := range knownLogPaths() {
			matches, _ := filepath.Glob(pattern)
			for _, m := range matches {
				if seen[m] {
					continue
				}
				st, err := os.Stat(m)
				if err != nil || st.IsDir() {
					continue
				}
				seen[m] = true
				res.Candidates = append(res.Candidates, Candidate{
					Path: m, Source: SourceKnownPath, Server: serverFromPath(m),
				})
			}
		}
	}

	// ── 4. stat, sample, and find the rotated siblings ─────────────────────
	for i := range res.Candidates {
		fillCandidate(&res.Candidates[i], &opts)
	}

	// Newest and largest first: the file an operator wants is almost always
	// the one being written to.
	sort.SliceStable(res.Candidates, func(i, j int) bool {
		a, b := res.Candidates[i], res.Candidates[j]
		if a.Readable != b.Readable {
			return a.Readable
		}
		if !a.Modified.Equal(b.Modified) {
			return a.Modified.After(b.Modified)
		}
		return a.Path < b.Path
	})
	if len(res.Candidates) > opts.MaxCandidates {
		res.Candidates = res.Candidates[:opts.MaxCandidates]
	}
	res.Notes = notes(res, &opts)
	return res
}

// fillCandidate stats the file and samples it.
func fillCandidate(c *Candidate, opts *Options) {
	// A CANDIDATE WITH NO PATH ALREADY CARRIES ITS OWN REASON and must be left
	// alone. A piped log, a syslog target, a path containing a variable, and
	// "access_log off" are all real configurations with no filename — and
	// stat("") then overwrote each of their explanations with "this path does
	// not exist", which is both wrong and the least useful thing that could be
	// said. Found by the tests, which is why they assert on the reason text
	// rather than only on the count.
	if c.Path == "" {
		return
	}
	st, err := os.Stat(c.Path)
	if err != nil {
		c.Why = "the configuration names this path but it does not exist: " + err.Error() +
			" — a vhost that has never been hit writes no log, so this is ordinary"
		return
	}
	c.Size = st.Size()
	c.Modified = st.ModTime().UTC()

	c.Rotated = findRotated(c.Path)

	if opts.NoSample {
		c.Readable = true
		c.Why = "not sampled: content reading was turned off"
		return
	}
	f, err := os.Open(c.Path)
	if err != nil {
		c.Why = "exists but cannot be opened: " + err.Error() +
			" — a web log is usually root- or www-data-owned, which is the normal answer " +
			"under an unprivileged shell and not a reason to hide the file"
		return
	}
	defer f.Close()
	c.Readable = true
	if c.Size == 0 {
		c.Why = "the file is empty"
		return
	}

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() && len(c.Head) < opts.SampleLines {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		c.Head = append(c.Head, line)
	}
	// The tail matters as much as the head: a W3C file's directives are at the
	// top but the CURRENT format may have been changed mid-file, and a log
	// that was rotated an hour ago has its interesting lines at the end.
	c.Tail = tailLines(f, c.Size, opts.SampleLines)
}

// tailLines reads the last few lines without reading the file.
func tailLines(f *os.File, size int64, n int) []string {
	const window = 64 << 10
	start := size - window
	if start < 0 {
		start = 0
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(f, window))
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.TrimRight(string(data), "\r\n"), "\n")
	if start > 0 && len(lines) > 0 {
		// The first line is a fragment: the offset landed mid-line.
		lines = lines[1:]
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		if strings.TrimSpace(l) != "" {
			out = append(out, strings.TrimRight(l, "\r"))
		}
	}
	return out
}

// rotatedSuffix matches the shapes a rotated log takes: numbered, gzipped, and
// the dated forms logrotate and IIS produce.
var rotatedSuffix = regexp.MustCompile(
	`(?i)^(\.\d+)?(\.gz|\.bz2|\.xz|\.zst)?$|^[-_.]\d{4}[-_.]?\d{2}[-_.]?\d{2}(\.\w+)?$`)

// findRotated lists the rotated siblings of a log. A week of history is
// usually worth more than the current file — it is where the activity that
// already happened is.
func findRotated(path string) []string {
	dir, base := filepath.Split(path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if name == base || e.IsDir() {
			continue
		}
		if !strings.HasPrefix(name, base) {
			// IIS and some logrotate configurations drop the extension:
			// u_ex260101.log next to a configured directory.
			continue
		}
		if rotatedSuffix.MatchString(name[len(base):]) {
			out = append(out, filepath.Join(dir, name))
		}
	}
	sort.Strings(out)
	if len(out) > 20 {
		out = append(out[:20], fmt.Sprintf("… and %d more", len(out)-20))
	}
	return out
}

func serverFromPath(p string) string {
	low := strings.ToLower(filepath.ToSlash(p))
	switch {
	case strings.Contains(low, "nginx"):
		return "nginx"
	case strings.Contains(low, "apache") || strings.Contains(low, "httpd"):
		return "Apache httpd"
	case strings.Contains(low, "caddy"):
		return "Caddy"
	case strings.Contains(low, "lighttpd"):
		return "lighttpd"
	case strings.Contains(low, "squid"):
		return "Squid"
	case strings.Contains(low, "haproxy"):
		return "HAProxy"
	case strings.Contains(low, "traefik"):
		return "Traefik"
	case strings.Contains(low, "tomcat"):
		return "Tomcat"
	case strings.Contains(low, "w3svc") || strings.Contains(low, "inetpub"):
		return "IIS"
	case strings.Contains(low, "httperr"):
		return "HTTP.sys"
	case strings.Contains(low, "lsws") || strings.Contains(low, "litespeed"):
		return "LiteSpeed"
	case strings.Contains(low, "exchange"):
		return "Exchange"
	}
	return ""
}

func notes(res *Result, opts *Options) []string {
	var n []string
	var fromConfig, fromPath, unreadable int
	for _, c := range res.Candidates {
		switch c.Source {
		case SourceConfig, SourceIISConfig:
			fromConfig++
		default:
			fromPath++
		}
		if !c.Readable {
			unreadable++
		}
	}
	n = append(n, fmt.Sprintf("%d candidate(s): %d named by a server configuration, %d found "+
		"at a known path. A configuration entry is the stronger evidence — the server was "+
		"TOLD to write there — while a known path is a guess that happened to land.",
		len(res.Candidates), fromConfig, fromPath))
	if len(res.ConfigsRead) == 0 {
		n = append(n, "NO SERVER CONFIGURATION COULD BE READ, so everything here came from the "+
			"known-path list. That list cannot find a log the administrator put somewhere "+
			"unusual, and on this host that is the likely reason anything is missing.")
	}
	if unreadable > 0 {
		n = append(n, fmt.Sprintf("%d candidate(s) exist but cannot be opened by this process. "+
			"A web log is normally root- or www-data-owned, so that is the expected answer "+
			"under an unprivileged shell rather than a failure.", unreadable))
	}
	if opts.NoSample {
		n = append(n, "no file content was read, so the console cannot detect the format and "+
			"will have to be told which one to use.")
	} else {
		n = append(n, "only the first and last few lines of each file were read. The log "+
			"itself is not shipped: a multi-gigabyte access log is not something to cat on a "+
			"monitored host, and the console only needs a sample to identify the format.")
	}
	var rotated int
	for _, c := range res.Candidates {
		rotated += len(c.Rotated)
	}
	if rotated > 0 {
		n = append(n, fmt.Sprintf("%d rotated sibling file(s) were listed alongside. The "+
			"history is usually worth more than the current file: it is where the activity "+
			"that already happened is.", rotated))
	}
	n = append(n, "this sweep read files and nothing else — no network, no processes, no "+
		"writes. The format table and the analysis live in the operator's console, not here.")
	return n
}
