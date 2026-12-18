package privesc

import "strings"

// The parsers for the two external commands the scan trusts — `sudo -n -l` and
// `getcap -r /` — are pure string functions here, not inline in the Linux check, so
// they are unit-testable on ANY platform and a change to the sudo/getcap output
// format is caught by a test rather than by a scan that quietly finds nothing.

// sudoRule is one parsed line of a `sudo -l` listing.
type sudoRule struct {
	// Line is the raw listing line, kept as evidence.
	Line string
	// Commands are the command specs the rule permits (e.g. "/usr/bin/find", "ALL").
	Commands []string
	// NoPass is true when the line carries NOPASSWD (no password needed).
	NoPass bool
}

// parseSudoList extracts the rules from `sudo -n -l` output. It is deliberately
// tolerant of the surrounding prose ("User bob may run the following commands…")
// and of `(ALL : ALL)` / `(root)` host-qualifier prefixes, and of the tag prefixes
// (`NOPASSWD:`, `SETENV:`, …) that may precede the command list.
func parseSudoList(out string) []sudoRule {
	var rules []sudoRule
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		// A rule always carries a host/user qualifier in parentheses.
		open := strings.IndexByte(line, '(')
		close := strings.IndexByte(line, ')')
		if open < 0 || close < open {
			continue
		}
		rest := strings.TrimSpace(line[close+1:])
		// Strip any leading tag prefixes (NOPASSWD:, SETENV:, …): an ALL-CAPS word
		// followed by a colon. More than one tag can stack.
		for {
			i := strings.IndexByte(rest, ':')
			if i <= 0 || !isTagToken(rest[:i]) {
				break
			}
			rest = strings.TrimSpace(rest[i+1:])
		}
		r := sudoRule{Line: line, NoPass: strings.Contains(line, "NOPASSWD")}
		for _, c := range strings.Split(rest, ",") {
			c = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(c), "!"))
			if c != "" {
				r.Commands = append(r.Commands, c)
			}
		}
		if len(r.Commands) == 0 {
			continue
		}
		rules = append(rules, r)
	}
	return rules
}

// isTagToken reports whether s looks like a sudo tag (an uppercase word, possibly
// with underscores) rather than a command path.
func isTagToken(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !(r == '_' || (r >= 'A' && r <= 'Z')) {
			return false
		}
	}
	return true
}

// capEntry is one parsed line of `getcap -r /` output.
type capEntry struct {
	Path string
	Caps string
}

// parseGetcap parses `getcap -r /` output (one "<path> <caps>" per line). Blank
// lines and lines that are not a path-plus-caps pair are skipped, so a warning line
// on stderr-merged output does not become a phantom finding.
func parseGetcap(out string) []capEntry {
	var entries []capEntry
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "getcap:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		entries = append(entries, capEntry{Path: fields[0], Caps: fields[1]})
	}
	return entries
}

// capGrantsPrivilege reports whether a getcap caps string grants a capability worth
// an escalation finding.
func capGrantsPrivilege(caps string) bool {
	for _, c := range []string{
		"cap_setuid", "cap_setgid", "cap_dac_read_search", "cap_dac_override",
		"cap_sys_admin", "cap_sys_ptrace", "cap_sys_module",
	} {
		if strings.Contains(caps, c) {
			return true
		}
	}
	return false
}
