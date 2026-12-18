package harvest

import (
	"regexp"
	"strings"
)

// secretNameRe matches environment-variable / assignment names that typically
// hold secrets. Word-boundary-ish: matched case-insensitively against the name.
var secretNameRe = regexp.MustCompile(`(?i)(pass(w(or)?d)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth|session|bearer|client[_-]?secret|refresh[_-]?token)`)

// benignNames are variable names that match secretNameRe but are not secrets;
// they are excluded to cut false positives.
var benignNames = map[string]bool{
	"SSH_AUTH_SOCK":            true,
	"GPG_AGENT_INFO":           true,
	"XAUTHORITY":               true,
	"AUTH_SOCK":                true,
	"SESSION_MANAGER":          true,
	"DBUS_SESSION_BUS_ADDRESS": true,
	"XDG_SESSION_ID":           true,
	"XDG_SESSION_TYPE":         true,
	"XDG_SESSION_CLASS":        true,
	"XDG_SESSION_DESKTOP":      true,
	"DESKTOP_SESSION":          true,
	"KEYRING_AUTH":             true,
}

// looksSecretName reports whether a variable/assignment name looks like it holds
// a secret, excluding well-known benign names.
func looksSecretName(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" {
		return false
	}
	if benignNames[strings.ToUpper(name)] {
		return false
	}
	return secretNameRe.MatchString(name)
}

// secretValueRes match secret *values* directly (high-signal token schemes),
// used to catch secrets that appear in shell history without a telltale
// variable name (e.g. pasted into a curl command).
var secretValueRes = []*regexp.Regexp{
	regexp.MustCompile(`AKIA[0-9A-Z]{16}`),                                             // AWS access key id
	regexp.MustCompile(`ASIA[0-9A-Z]{16}`),                                             // AWS temp access key id
	regexp.MustCompile(`gh[pousr]_[0-9A-Za-z]{20,}`),                                   // GitHub tokens
	regexp.MustCompile(`glpat-[0-9A-Za-z_-]{20,}`),                                     // GitLab PAT
	regexp.MustCompile(`xox[baprs]-[0-9A-Za-z-]{10,}`),                                 // Slack tokens
	regexp.MustCompile(`sk-[0-9A-Za-z]{20,}`),                                          // OpenAI-style keys
	regexp.MustCompile(`eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{5,}`), // JWT
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),                           // inline PEM key
	regexp.MustCompile(`(?i)AIza[0-9A-Za-z_-]{35}`),                                    // Google API key
}

// historyCmdRe matches shell-history lines that pass a secret on the command
// line via a flag (password / token flags), regardless of value shape.
var historyCmdRe = regexp.MustCompile(`(?i)(-p[= ]?\S|--password[= ]\S|sshpass\s+-p|--token[= ]\S|-H\s+["']?authorization|curl\s+.*-u\s+\S+:\S+|mysql\s+.*-p\S)`)

// lineHasSecret reports whether a single history line likely contains a secret,
// and returns a short reason label for the finding detail.
func lineHasSecret(line string) (bool, string) {
	l := strings.TrimSpace(line)
	if l == "" || strings.HasPrefix(l, "#") {
		return false, ""
	}
	for _, re := range secretValueRes {
		if re.MatchString(l) {
			return true, "token/key pattern"
		}
	}
	// key=value with a sensitive name and a non-trivial value.
	for _, tok := range strings.Fields(l) {
		if k, v, ok := strings.Cut(tok, "="); ok && len(v) >= 4 && looksSecretName(k) {
			return true, "assignment"
		}
	}
	if historyCmdRe.MatchString(l) {
		return true, "credential flag"
	}
	return false, ""
}
