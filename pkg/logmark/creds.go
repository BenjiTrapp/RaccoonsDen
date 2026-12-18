package logmark

import (
	"regexp"
	"strings"
)

// Credential detectors. The value-shape set mirrors pkg/harvest/patterns.go's
// secretValueRes (the on-target detector) so the controller and the implant agree
// on what a secret looks like; the assignment and Authorization-header forms add
// the two shapes that show up in log text specifically.

var (
	// High-confidence provider tokens: the prefix alone identifies the scheme, so
	// no context gating is needed.
	reAWSAccessKey = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
	reAWSTempKey   = regexp.MustCompile(`\bASIA[0-9A-Z]{16}\b`)
	reGitHubToken  = regexp.MustCompile(`\bgh[pousr]_[0-9A-Za-z]{20,}\b`)
	reGitLabToken  = regexp.MustCompile(`\bglpat-[0-9A-Za-z_-]{20,}\b`)
	reSlackToken   = regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`)
	reOpenAIToken  = regexp.MustCompile(`\bsk-[0-9A-Za-z]{20,}\b`)
	reGoogleAPIKey = regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)
	// A three-part base64url JWT. The eyJ prefix is base64("{"), so it is almost
	// always a real JOSE header rather than coincidence.
	reJWT = regexp.MustCompile(`\beyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{5,}\b`)
	// A PEM private-key header. The key body may span later lines; marking the
	// header line is enough to flag it in a log stream.
	rePEM = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)

	// Authorization: Bearer <t> / Basic <b64> — the shape that carries a live
	// secret through HTTP access logs and proxy logs.
	reAuthHeader = regexp.MustCompile(`(?i)authorization\s*:\s*(?:bearer|basic|token)\s+([A-Za-z0-9._~+/=-]{8,})`)

	// A name = value / name: value assignment whose key looks credential-ish. The
	// key alternation matches secretNameRe in pkg/harvest/patterns.go. Group 1 is
	// the key, group 2 the (optionally quoted) value that gets marked.
	reAssignment = regexp.MustCompile(`(?i)\b(\w*(?:passw(?:or)?d|passwd|pwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|refresh[_-]?token|session|bearer|credential|token)\w*)\s*[:=]\s*("[^"\n]{4,}"|'[^'\n]{4,}'|[^\s"',;)]{4,})`)

	// A shell-history line invoking a tool with a credential flag (curl -u,
	// --password, sshpass -p, mysql -p…). Mirrors historyCmdRe's intent.
	reCredFlag = regexp.MustCompile(`(?i)(?:^|\s)(?:-u|-p|--password|--token|--api-key|--secret|--access-key|sshpass\s+-p)[= ]("?[^\s"']{3,}"?)`)
)

// benignNames are assignment keys that match the credential-ish key pattern but
// whose values are not secrets (paths, booleans, agent sockets). Mirrors the
// benignNames guard in pkg/harvest/patterns.go.
var benignNames = map[string]bool{
	"ssh_auth_sock":          true,
	"gpg_agent_info":         true,
	"password_required":      true,
	"passwordless":           true,
	"password_prompt":        true,
	"auth_type":              true,
	"authorization_endpoint": true,
	"token_endpoint":         true,
	"token_type":             true,
	"session_id":             true,
	"session_name":           true,
	"session_manager":        true,
}

// valueLooksBenign rejects assignment values that are plainly not secrets even
// when the key looked credential-ish: filesystem paths, URLs, booleans, and the
// common placeholder words used in examples and prompts.
func valueLooksBenign(v string) bool {
	v = strings.Trim(v, `"'`)
	lv := strings.ToLower(v)
	switch lv {
	case "true", "false", "null", "nil", "none", "yes", "no", "0", "1",
		"password", "changeme", "x", "xxx", "redacted", "<redacted>", "***",
		"required", "optional", "prompt", "disabled", "enabled":
		return true
	}
	if strings.HasPrefix(v, "/") || strings.HasPrefix(v, "./") ||
		strings.HasPrefix(v, "~/") || strings.HasPrefix(v, "$") {
		return true // a path or a variable reference, not a literal secret
	}
	if strings.Contains(v, "://") {
		return true // an endpoint URL
	}
	return false
}

func credentialDetectors() []detector {
	simple := func(re *regexp.Regexp, kind, reason string) detector {
		return detector{re: re, category: CategoryCredential, kind: kind, reason: reason}
	}
	return []detector{
		simple(reAWSAccessKey, "aws_access_key", "AWS access-key ID"),
		simple(reAWSTempKey, "aws_temp_key", "AWS temporary access-key ID"),
		simple(reGitHubToken, "github_token", "GitHub token"),
		simple(reGitLabToken, "gitlab_token", "GitLab personal access token"),
		simple(reSlackToken, "slack_token", "Slack token"),
		simple(reOpenAIToken, "openai_token", "OpenAI-style secret key"),
		simple(reGoogleAPIKey, "google_api_key", "Google API key"),
		simple(reJWT, "jwt", "JSON Web Token"),
		simple(rePEM, "private_key", "PEM private-key block"),
		{
			re: reAuthHeader, category: CategoryCredential,
			kind: "auth_header", reason: "Authorization header credential", group: 1,
		},
		{
			re: reCredFlag, category: CategoryCredential,
			kind: "cred_flag", reason: "credential passed on a command line", group: 1,
			reject: func(_ string, g []string) bool {
				return len(g) > 1 && valueLooksBenign(g[1])
			},
		},
		{
			re: reAssignment, category: CategoryCredential,
			kind: "assignment", reason: "credential-like assignment", group: 2,
			reject: func(_ string, g []string) bool {
				if len(g) < 3 {
					return true
				}
				if benignNames[strings.ToLower(g[1])] {
					return true
				}
				return valueLooksBenign(g[2])
			},
		},
	}
}
