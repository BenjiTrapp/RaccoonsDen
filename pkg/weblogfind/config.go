package weblogfind

// Reading a web server's configuration to find out where it logs.
//
// THREE CONFIGURATION LANGUAGES, and none of them is parsed in full — which is
// deliberate and is the honest scope. Apache's is a directive-and-block
// language with modules that add their own syntax; nginx's is a nested
// brace-and-semicolon language with variables and includes; Caddy's has two
// dialects. Implementing any of them completely is a project on its own, and a
// half-implemented parser that silently mishandles a construct is worse than a
// line scanner that admits what it is.
//
// So this is a LINE SCANNER that understands exactly what it needs to:
//
//	Apache   CustomLog <path> <nickname|"format">     and TransferLog <path>
//	nginx    access_log <path> [nickname];            and log_format <name> …
//	Caddy    output file <path>
//
// plus one level of Include/include expansion, because every real Apache and
// nginx installation splits its vhosts into a separate directory and a scanner
// that stopped at the main file would find nothing on a Debian box.
//
// WHAT IT GETS WRONG, AND SAYS SO. A path containing an unresolved variable —
// nginx's `access_log /var/log/nginx/$host.log` or Apache's
// `CustomLog "|/usr/bin/rotatelogs ..."` — cannot be turned into a filename
// here. Those are reported with the raw directive text and a reason, rather
// than dropped: a piped log is a real configuration and an operator needs to
// know the server logs somewhere, even if the path is a program.

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// maxIncludeDepth bounds include expansion. Two is enough for every stock
// layout (main file → sites-enabled → nothing), and a bound is what stops a
// configuration with a circular include from hanging a sweep on the target.
const maxIncludeDepth = 2

var (
	// Apache: CustomLog "path" nickname [env=...]  /  TransferLog path
	reApacheCustomLog = regexp.MustCompile(`(?i)^\s*(CustomLog|TransferLog)\s+(.+)$`)
	// Apache: LogFormat "<spec>" <nickname>
	reApacheLogFormat = regexp.MustCompile(`(?i)^\s*LogFormat\s+"((?:[^"\\]|\\.)*)"\s+(\S+)`)
	// nginx: access_log path [nickname [buffer=...]];
	//
	// NOT anchored to the start of a line. A one-line server block —
	// `server { access_log off; }` — is ordinary nginx, and an anchored
	// pattern misses it. On a redirector that single directive is the most
	// important line in the file, because it means the traffic left no trace.
	reNginxAccessLog = regexp.MustCompile(`(?i)(?:^|[\s{])access_log\s+([^;]+);`)
	// nginx: log_format name 'a' 'b';  — the spec may span lines, so only the
	// name is taken here and the body is accumulated by the caller.
	reNginxLogFormat = regexp.MustCompile(`(?i)^\s*log_format\s+(\S+)\s+(.*)$`)
	// Include / include, in both servers.
	reInclude = regexp.MustCompile(`(?i)^\s*include(?:Optional)?\s+"?([^";]+)"?;?`)
	// Caddy: output file /path
	reCaddyOutput = regexp.MustCompile(`(?i)^\s*output\s+file\s+(\S+)`)
)

// scanConfig reads one configuration file and returns the access logs it names.
func scanConfig(path string, depth int) ([]Candidate, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	server := serverFromConfigPath(path)
	// Nicknames defined in THIS file, so a CustomLog referring to one can
	// carry the actual format string rather than just a label.
	formats := map[string]string{}
	var out []Candidate
	var includes []string

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		// A '#' starts a comment in all three languages. Stripping it before
		// matching keeps a commented-out CustomLog from being reported as a
		// live one — which would send an operator to a file that does not
		// exist and make the whole result less trustworthy.
		if i := indexUnquoted(line, '#'); i >= 0 {
			line = line[:i]
		}
		if strings.TrimSpace(line) == "" {
			continue
		}

		if m := reApacheLogFormat.FindStringSubmatch(line); m != nil {
			formats[m[2]] = m[1]
			continue
		}
		if m := reNginxLogFormat.FindStringSubmatch(line); m != nil {
			// A LOG_FORMAT SPANS LINES, and that is not an edge case: nginx's
			// own documentation example and every configuration anyone writes
			// by hand break the format across quoted fragments, because a
			// combined format is 120 characters wide. Taking only the first
			// line yielded `$remote_addr - $remote_user [$time_local]
			// "$request" ` from a real file and dropped the status, the size,
			// the referrer and the agent — leaving the operator a format hint
			// that is wrong rather than absent.
			//
			// So fragments are accumulated until the terminating semicolon,
			// bounded so an unterminated directive cannot swallow the file.
			spec := m[2]
			for !strings.Contains(spec, ";") && len(spec) < 4096 && sc.Scan() {
				spec += " " + strings.TrimSpace(sc.Text())
			}
			formats[m[1]] = joinQuotedFragments(spec)
			continue
		}
		if m := reApacheCustomLog.FindStringSubmatch(line); m != nil {
			c := parseApacheCustomLog(m[2], path, server, formats)
			if c.Path != "" || c.Why != "" {
				out = append(out, c)
			}
			continue
		}
		if ms := reNginxAccessLog.FindAllStringSubmatch(line, -1); ms != nil {
			// All matches in the line, not just the first: a compact
			// configuration puts several directives on one line.
			for _, m := range ms {
				c := parseNginxAccessLog(m[1], path, formats)
				if c.Path != "" || c.Why != "" {
					out = append(out, c)
				}
			}
			continue
		}
		if m := reCaddyOutput.FindStringSubmatch(line); m != nil {
			out = append(out, Candidate{
				Path: m[1], Source: SourceConfig, FoundIn: path, Server: "Caddy",
			})
			continue
		}
		if m := reInclude.FindStringSubmatch(line); m != nil && depth < maxIncludeDepth {
			includes = append(includes, resolveIncludePath(m[1], path))
		}
	}

	for _, inc := range includes {
		matches, _ := filepath.Glob(inc)
		for _, mf := range matches {
			st, serr := os.Stat(mf)
			if serr != nil || st.IsDir() {
				continue
			}
			sub, serr := scanConfig(mf, depth+1)
			if serr != nil {
				continue
			}
			out = append(out, sub...)
		}
	}
	return out, nil
}

// parseApacheCustomLog reads the argument list of a CustomLog directive.
func parseApacheCustomLog(args, cfg, server string, formats map[string]string) Candidate {
	c := Candidate{Source: SourceConfig, FoundIn: cfg, Server: server}
	if c.Server == "" {
		c.Server = "Apache httpd"
	}
	fields := splitQuoted(args)
	if len(fields) == 0 {
		return c
	}
	target := fields[0]

	// A PIPED LOG IS A REAL CONFIGURATION AND NOT A PATH. "|/usr/bin/
	// rotatelogs /var/log/apache2/access.%Y%m%d 86400" means the server writes
	// into a program, and the files that program produces are not named here.
	// Reporting the directive with its reason is more useful than dropping it:
	// the operator now knows logging is on and roughly where to look.
	if strings.HasPrefix(target, "|") {
		c.Why = "logs are PIPED to a program (" + target +
			"), so the configuration does not name a file. The program's own arguments " +
			"usually contain the pattern — rotatelogs and cronolog both take one."
		// A rotatelogs-style argument often carries the directory, which is
		// the one actionable thing available.
		for _, f := range fields[1:] {
			if strings.HasPrefix(f, "/") {
				c.Why += " The directive mentions " + f + "."
				break
			}
		}
		return c
	}

	if len(fields) > 1 {
		nick := strings.Trim(fields[1], `"`)
		if spec, ok := formats[nick]; ok {
			c.FormatName, c.FormatSpec = nick, spec
		} else if strings.ContainsAny(fields[1], `%`) {
			// The format may be given inline instead of by nickname.
			c.FormatSpec = nick
		} else {
			c.FormatName = nick
			c.Why = "the format nickname " + nick + " is not defined in this file — it is " +
				"defined elsewhere in the configuration, so only the name is known here"
		}
	}
	c.Path = apacheResolvePath(target, cfg)
	if strings.ContainsAny(c.Path, "%$") {
		c.Why = "the configured path contains a variable or a strftime pattern (" + c.Path +
			"), so the actual filename is decided at runtime and cannot be resolved from the " +
			"configuration alone"
		c.Path = ""
	}
	return c
}

// parseNginxAccessLog reads the argument list of an access_log directive.
func parseNginxAccessLog(args, cfg string, formats map[string]string) Candidate {
	c := Candidate{Source: SourceConfig, FoundIn: cfg, Server: "nginx"}
	fields := strings.Fields(args)
	if len(fields) == 0 {
		return c
	}
	// "access_log off;" turns logging off for that block, which is worth
	// reporting: it is the configuration an operator most wants to know about
	// on a redirector, and on a target it means that traffic left no trace.
	if strings.EqualFold(fields[0], "off") {
		c.Why = "logging is explicitly turned OFF for this block"
		return c
	}
	if len(fields) > 1 {
		nick := fields[1]
		if !strings.Contains(nick, "=") {
			if spec, ok := formats[nick]; ok {
				c.FormatName, c.FormatSpec = nick, spec
			} else {
				c.FormatName = nick
			}
		}
	}
	// A syslog target is not a file.
	if strings.HasPrefix(fields[0], "syslog:") || strings.HasPrefix(fields[0], "memory:") {
		c.Why = "logs go to " + fields[0] + " rather than to a file"
		return c
	}
	if strings.Contains(fields[0], "$") {
		c.Why = "the configured path contains a variable (" + fields[0] + "), so the actual " +
			"filename depends on the request — commonly one file per virtual host. Look in " +
			"the containing directory for what it produced."
		// The directory part is still actionable.
		if d := filepath.Dir(strings.Split(fields[0], "$")[0]); d != "." && d != "/" {
			c.Why += " Directory: " + d
		}
		return c
	}
	c.Path = fields[0]
	return c
}

// apacheResolvePath makes a relative CustomLog path absolute.
//
// Apache resolves a relative path against ServerRoot, which this scanner does
// not track. The configuration file's own grandparent is the right guess for
// every stock layout — /usr/local/apache2/conf/httpd.conf with
// "logs/access_log" means /usr/local/apache2/logs/access_log, which is exactly
// the container case — and when it is wrong the file simply will not exist and
// the candidate says so.
func apacheResolvePath(p, cfg string) string {
	p = strings.Trim(p, `"`)
	if filepath.IsAbs(p) || strings.HasPrefix(p, `\`) || len(p) > 1 && p[1] == ':' {
		return p
	}
	dir := filepath.Dir(cfg)
	// conf/httpd.conf → the server root is one level up; conf/extra/x.conf →
	// two.
	root := filepath.Dir(dir)
	if filepath.Base(dir) != "conf" && filepath.Base(root) == "conf" {
		root = filepath.Dir(root)
	}
	return filepath.Join(root, p)
}

func resolveIncludePath(p, cfg string) string {
	p = strings.Trim(p, `"`)
	if filepath.IsAbs(p) || len(p) > 1 && p[1] == ':' {
		return p
	}
	// nginx resolves relative includes against its prefix, Apache against
	// ServerRoot. The configuration file's directory and its parent cover both
	// stock layouts; the parent is tried by the caller finding nothing.
	dir := filepath.Dir(cfg)
	cand := filepath.Join(dir, p)
	if matches, _ := filepath.Glob(cand); len(matches) > 0 {
		return cand
	}
	return filepath.Join(filepath.Dir(dir), p)
}

func serverFromConfigPath(p string) string {
	if s := serverFromPath(p); s != "" {
		return s
	}
	low := strings.ToLower(filepath.Base(p))
	if strings.Contains(low, "caddyfile") {
		return "Caddy"
	}
	return ""
}

// splitQuoted splits on whitespace, keeping double-quoted groups together —
// which Apache's LogFormat and CustomLog both need.
func splitQuoted(s string) []string {
	var out []string
	var cur strings.Builder
	inQ := false
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '"':
			inQ = !inQ
			cur.WriteByte('"')
		case (s[i] == ' ' || s[i] == '\t') && !inQ:
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(s[i])
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	for i := range out {
		out[i] = strings.Trim(out[i], `"`)
	}
	return out
}

// indexUnquoted finds a byte outside double quotes, so a '#' inside a
// LogFormat string does not truncate the directive. Apache's own combined
// format contains none, but a custom one carrying a header value can.
func indexUnquoted(s string, b byte) int {
	inQ := false
	for i := 0; i < len(s); i++ {
		if s[i] == '"' {
			inQ = !inQ
			continue
		}
		if s[i] == b && !inQ {
			return i
		}
	}
	return -1
}

// joinQuotedFragments turns nginx's multi-line, multi-quoted format body into
// one string: '$a - $b ' '$c' ; → $a - $b $c
//
// The quotes are the fragment delimiters and are not part of the format, so
// they are removed rather than kept — a format string carrying stray quotes
// would be shown to the operator as something nginx never wrote.
func joinQuotedFragments(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, ';'); i >= 0 {
		s = s[:i]
	}
	// An escape-aware walk: a quote inside a fragment is backslash-escaped,
	// and treating it as a delimiter would split the fragment in two.
	var b strings.Builder
	var inSingle, inDouble bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s):
			b.WriteByte(s[i+1])
			i++
		case c == '\'' && !inDouble:
			inSingle = !inSingle
		case c == '"' && !inSingle:
			inDouble = !inDouble
			// A double quote is part of an nginx format (it brackets the
			// request line), so unlike the fragment quotes it is kept.
			b.WriteByte(c)
		case (c == ' ' || c == '\t') && !inSingle && !inDouble:
			// Whitespace BETWEEN fragments is formatting, not format. Inside a
			// fragment it is significant and is written above.
			if b.Len() > 0 && b.String()[b.Len()-1] != ' ' {
				b.WriteByte(' ')
			}
		default:
			b.WriteByte(c)
		}
	}
	return strings.TrimSpace(b.String())
}
