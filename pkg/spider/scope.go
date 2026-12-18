package spider

// Scope and exclusions.
//
// The exclusions are not a convenience. A spider that follows /logout is
// anonymous from page three onward and the rest of its crawl measures the public
// site; one that follows /delete?id= or /admin/users/5/remove is not performing
// reconnaissance any more. ZAP ships a default exclusion list for exactly this,
// and so does this package — with the list visible and overridable, because a
// hidden filter that silently skips half an application is its own problem.

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// ScopeMode decides which hosts a crawl may touch.
type ScopeMode string

const (
	// ScopeHost: exactly the seeds' hosts. The default, and the only one that
	// cannot surprise an operator by wandering.
	ScopeHost ScopeMode = "host"
	// ScopeSuffix: any host ending in one of Options.Suffixes (".example.com").
	// An EXPLICIT suffix rather than a guessed registrable domain: without the
	// Public Suffix List, deriving "example.co.uk" from a hostname is guesswork,
	// and guessing wrong either leaves scope or stays inside one subdomain.
	ScopeSuffix ScopeMode = "suffix"
	// ScopeRegex: Options.HostPattern decides. For the cases the other two
	// cannot express.
	ScopeRegex ScopeMode = "regex"
)

// DefaultExcludes are path patterns a crawl must not follow. Each entry is here
// for a reason that cost somebody a session or a row in a database.
var DefaultExcludes = []string{
	// Ends the session the rest of the crawl depends on.
	`(?i)/(logout|log-out|signout|sign-out|logoff|log-off|disconnect)\b`,
	`(?i)[?&](action|do|cmd)=(logout|signout|logoff)\b`,
	// Mutates data.
	`(?i)/(delete|remove|destroy|drop|purge|truncate|reset)\b`,
	`(?i)[?&](action|do|cmd|op)=(delete|remove|destroy|drop|purge|reset)\b`,
	// Mails someone, or invites them.
	`(?i)/(invite|sendmail|send-mail|notify|subscribe|unsubscribe)\b`,
	// Shuts things down. Seen in admin panels and CI dashboards.
	`(?i)/(shutdown|reboot|restart|halt)\b`,
	// Enormous and never informative: version-control and build metadata trees
	// the crawler would walk file by file.
	`(?i)/\.git/(objects|refs|logs)/`,
	`(?i)/\.svn/`,
	// Binary downloads: fetched in full, tell you nothing about the app's
	// surface. The LINK is still recorded as an asset.
	`(?i)\.(zip|gz|tgz|bz2|xz|7z|rar|iso|dmg|pkg|msi|exe|mp4|mkv|avi|mov|mp3|wav|pdf|ttf|woff2?|eot)$`,
}

// Scope decides whether a URL may be fetched.
type Scope struct {
	Mode        ScopeMode
	Hosts       map[string]bool // for ScopeHost, filled from the seeds
	Suffixes    []string        // for ScopeSuffix
	HostPattern *regexp.Regexp  // for ScopeRegex
	Excludes    []*regexp.Regexp
	// IncludeOnly, when non-empty, means a URL must ALSO match one of these.
	IncludeOnly []*regexp.Regexp
}

// NewScope builds a scope. seeds fill ScopeHost's host set; excludes replaces
// DefaultExcludes when non-nil (pass an empty, non-nil slice to disable them
// deliberately — which is a choice an operator should have to make explicitly).
func NewScope(mode ScopeMode, seeds, suffixes, excludes, includeOnly []string, hostPattern string) (*Scope, error) {
	s := &Scope{Mode: mode, Hosts: map[string]bool{}}
	if s.Mode == "" {
		s.Mode = ScopeHost
	}
	for _, seed := range seeds {
		u, err := url.Parse(seed)
		if err != nil {
			return nil, fmt.Errorf("seed %q: %w", seed, err)
		}
		h, _ := splitPort(strings.ToLower(u.Host))
		if h != "" {
			s.Hosts[h] = true
		}
	}
	for _, suf := range suffixes {
		suf = strings.ToLower(strings.TrimSpace(suf))
		if suf != "" {
			s.Suffixes = append(s.Suffixes, suf)
		}
	}
	if s.Mode == ScopeSuffix && len(s.Suffixes) == 0 {
		return nil, fmt.Errorf("scope mode %q needs at least one suffix", ScopeSuffix)
	}
	if hostPattern != "" {
		re, err := regexp.Compile(hostPattern)
		if err != nil {
			return nil, fmt.Errorf("host pattern: %w", err)
		}
		s.HostPattern = re
	}
	if s.Mode == ScopeRegex && s.HostPattern == nil {
		return nil, fmt.Errorf("scope mode %q needs a host pattern", ScopeRegex)
	}
	src := excludes
	if src == nil {
		src = DefaultExcludes
	}
	for _, p := range src {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("exclude %q: %w", p, err)
		}
		s.Excludes = append(s.Excludes, re)
	}
	for _, p := range includeOnly {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("include %q: %w", p, err)
		}
		s.IncludeOnly = append(s.IncludeOnly, re)
	}
	return s, nil
}

// Verdict explains a scope decision. A crawl that silently drops URLs is
// impossible to debug and impossible to trust, so every rejection carries its
// reason and the caller reports counts per reason.
type Verdict struct {
	Allowed bool
	Reason  string // "" when allowed
}

// Check decides one URL.
func (s *Scope) Check(raw string) Verdict {
	u, err := url.Parse(raw)
	if err != nil {
		return Verdict{false, "unparseable"}
	}
	host, _ := splitPort(strings.ToLower(u.Host))

	inHost := false
	switch s.Mode {
	case ScopeSuffix:
		for _, suf := range s.Suffixes {
			if host == strings.TrimPrefix(suf, ".") || strings.HasSuffix(host, suf) {
				inHost = true
				break
			}
		}
	case ScopeRegex:
		inHost = s.HostPattern.MatchString(host)
	default:
		inHost = s.Hosts[host]
	}
	if !inHost {
		return Verdict{false, "out-of-scope host"}
	}

	target := u.Path
	if u.RawQuery != "" {
		target += "?" + u.RawQuery
	}
	for _, re := range s.Excludes {
		if re.MatchString(target) {
			return Verdict{false, "excluded: " + re.String()}
		}
	}
	if len(s.IncludeOnly) > 0 {
		ok := false
		for _, re := range s.IncludeOnly {
			if re.MatchString(target) {
				ok = true
				break
			}
		}
		if !ok {
			return Verdict{false, "not in include-only set"}
		}
	}
	return Verdict{true, ""}
}
