// Package ridersession models the browser session a rider carries from one
// browser to another.
package ridersession

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// Cookie is a cookie with every attribute a browser stores. It is deliberately
// not pkg/loot's Item: a captured credential only needs to be replayed as a
// header, but setting a cookie in a live browser fails or silently changes
// meaning without SameSite, HostOnly and Session, so those are carried here.
type Cookie struct {
	Name     string
	Value    string
	Domain   string
	Path     string
	SameSite string
	// Expires is Unix seconds. It is stored independently of Session: this
	// layer records what was captured, and a Session cookie that also carries
	// an Expires is not rejected. Deciding which of the two wins is left to
	// whatever turns the cookie into a browser instruction.
	Expires  int64
	HostOnly bool
	Session  bool
	Secure   bool
	HTTPOnly bool
}

// Validate refuses a cookie a browser cannot store. Path is not checked: see
// EffectivePath.
func (c Cookie) Validate() error {
	if c.Name == "" {
		return errors.New("cookie has no name; a browser keys every cookie by name and cannot store one without it")
	}
	if c.Domain == "" {
		return errors.New("a cookie with no domain cannot be injected: a browser scopes every cookie to a domain and has no host to assume")
	}
	return nil
}

// EffectivePath returns the path the cookie is set on. An empty Path is
// defaulted to "/" rather than refused, because a cookie captured without a
// path is still a usable session and refusing it would throw that away over a
// field that has an obvious safe-enough value. The cost is that a cookie whose
// real path was narrower and got lost in capture is widened to the whole site.
func (c Cookie) EffectivePath() string {
	if c.Path == "" {
		return "/"
	}
	return c.Path
}

// SetCookieParams returns the parameters for CDP's Network.setCookie, after
// refusing every cookie Chrome would accept the call for and then not store.
// That is the worst failure available: the ride looks set up and the session
// is not there. Each refusal below is a rule Chrome applies silently.
func (c Cookie) SetCookieParams(rideURL string) (map[string]any, error) {
	u, err := url.Parse(rideURL)
	if err != nil {
		return nil, fmt.Errorf("ride URL %q cannot be parsed, so there is no host to set the cookie for: %w", rideURL, err)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return nil, fmt.Errorf("ride URL %q has no host (it needs a scheme such as https://), so there is no host to set the cookie for", rideURL)
	}

	// A __Host- cookie has no Domain by definition, which Validate would
	// refuse. The decision was to allow the legitimate shape (empty Domain,
	// HostOnly) and take the domain from the ride URL, rather than fail every
	// real __Host- cookie that was captured without one. The cost is that the
	// cookie is bound to whatever host is being ridden, not to a host it was
	// recorded against, so the operator must pick the right URL. HostOnly is
	// required so that an empty Domain means "host-only" and not "lost".
	hostPrefixed := hasPrefixFold(c.Name, "__Host-")
	if hostPrefixed && c.Domain == "" {
		if !c.HostOnly {
			return nil, errors.New("a __Host- cookie must have no Domain attribute, but this one has no domain and is not marked host-only, so nothing says it is the host-only cookie __Host- requires")
		}
		c.Domain = host
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}

	if hostPrefixed {
		// A browser exports a host-only cookie's domain without a dot, so
		// Domain being set is only a violation when the cookie is not HostOnly.
		if !c.HostOnly {
			return nil, fmt.Errorf("cookie %q has the __Host- prefix but carries Domain %q and is not host-only; Chrome rejects a __Host- cookie with a Domain attribute", c.Name, c.Domain)
		}
		if !c.Secure {
			return nil, fmt.Errorf("cookie %q has the __Host- prefix but is not Secure; Chrome rejects it", c.Name)
		}
		if c.EffectivePath() != "/" {
			return nil, fmt.Errorf("cookie %q has the __Host- prefix but path %q; Chrome requires path \"/\"", c.Name, c.EffectivePath())
		}
	}
	if hasPrefixFold(c.Name, "__Secure-") && !c.Secure {
		return nil, fmt.Errorf("cookie %q has the __Secure- prefix but is not Secure; Chrome rejects it", c.Name)
	}

	// Chrome rejects SameSite=None without Secure, and does it the same way as
	// the prefix rules: the call succeeds and the cookie is not stored.
	if strings.EqualFold(c.SameSite, "None") && !c.Secure {
		return nil, fmt.Errorf("cookie %q has SameSite=%s but is not Secure; Chrome drops a SameSite=None cookie without the Secure flag, so set Secure or change SameSite", c.Name, c.SameSite)
	}
	// Chrome likewise drops a Secure cookie set for an insecure origin. The
	// check is on the ride URL's scheme because that is the origin the cookie
	// is set against.
	if c.Secure && !secureContext(u.Scheme, host) {
		return nil, fmt.Errorf("cookie %q is Secure but the ride URL scheme is %q; Chrome drops a Secure cookie set over an insecure origin, so ride an https:// URL or clear Secure", c.Name, u.Scheme)
	}

	if !c.covers(host) {
		return nil, fmt.Errorf("cookie domain %q does not cover host %q of the ride URL; Chrome would not send it there", c.Domain, host)
	}

	domain := c.Domain
	if c.HostOnly {
		// A host-only cookie is precisely one whose domain has no leading dot;
		// leaving the dot on would silently widen it to every subdomain.
		domain = strings.TrimPrefix(domain, ".")
	}
	params := map[string]any{
		"name":     c.Name,
		"value":    c.Value,
		"domain":   domain,
		"path":     c.EffectivePath(),
		"httpOnly": c.HTTPOnly,
		"secure":   c.Secure,
	}
	if c.SameSite != "" {
		params["sameSite"] = c.SameSite
	}
	// CDP reads the mere presence of expires as "persistent". A Session
	// cookie that still carries a captured Expires therefore has to lose it,
	// or it is stored to disk and outlives the browser session it was captured
	// as ending with. The cost of dropping it is that the captured expiry is lost.
	// Only a positive Expires is a date: 0 and -1 are "none recorded" (the line
	// loot.ExportCookies draws), and sending expires:-1 would make Chrome read a
	// deletion.
	if !c.Session && c.Expires > 0 {
		params["expires"] = c.Expires
	}
	return params, nil
}

// covers reports whether the cookie's domain applies to host. Chrome applies
// this silently: set a cookie for a domain the page is not on and the call
// succeeds and the cookie is never sent. The leading-dot case is matched on
// the dot, not on a bare suffix, because a bare suffix check makes
// ".contoso.test" cover "evilcontoso.test" and hands a cookie to a stranger.
func (c Cookie) covers(host string) bool {
	d := strings.ToLower(c.Domain)
	if c.HostOnly {
		return host == strings.TrimPrefix(d, ".")
	}
	if strings.HasPrefix(d, ".") {
		return host == d[1:] || strings.HasSuffix(host, d)
	}
	return host == d
}

// hasPrefixFold is case-insensitive because Chrome treats cookie prefixes that
// way; a case-sensitive check would pass "__host-x", which Chrome then enforces.
func hasPrefixFold(name, prefix string) bool {
	return len(name) >= len(prefix) && strings.EqualFold(name[:len(prefix)], prefix)
}

// secureContext is deliberately wider than "https": Chrome also treats
// loopback as secure, and refusing it would make a local test target
// impossible to ride. The cost is that this list can drift from Chrome's.
func secureContext(scheme, host string) bool {
	if scheme == "https" {
		return true
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
