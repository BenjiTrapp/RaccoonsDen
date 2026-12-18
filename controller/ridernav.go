package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/idna"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/tunnel"
)

// Session Rider, navigation: pointing the ride browser at a page. Without it a
// ride measures its egress and then streams about:blank for ever.
//
// THE JAR IS KEPT. Navigating calls Page.navigate and nothing else; no cookie
// is cleared. The normal order is to set the looted cookies first and then
// open the site they belong to, so that the very first request carries the
// session; a navigate that wiped the jar would undo the step before it. An
// operator who wants a clean jar ends the ride, which deletes the profile.
//
// http:// IS ALLOWED THROUGH A PROXY. It was checked, not assumed: headless
// Chrome with exactly riderProxyArgs' flags, pointed at http:// URLs by
// hostname and by address, sent each one to the SOCKS5 listener as a CONNECT
// with the hostname unresolved (so the name is resolved at the peer), made no
// https:// upgrade attempt first, and rendered the page. Plain http through
// the peer works; it is in clear text beyond the peer, which is a property of
// the site, not something this route can fix.
//
// LOOPBACK IS REFUSED THROUGH A PROXY, whatever the scheme. Chrome exempts
// loopback and link-local from a proxy by its own implicit rules, so a typed
// http://localhost once reached the operator's machine, not the peer's. A peer
// ride now launches with those rules subtracted (riderNoBypass), and every
// spelling was measured going to the proxy instead; the refusal is kept so a
// typed URL does not depend on a browser continuing to honour that flag. It is
// decided on the address the browser will use, not on its spelling: a review
// loaded the console's own server through 127.1, 2130706433 and localhost.,
// which a check on spellings let through. See riderBypassesProxy.

// riderNavTimeout bounds Page.navigate. It answers once the navigation is
// committed or has failed; a target slower than this is reported as a failure
// rather than leaving the request hanging.
const riderNavTimeout = 30 * time.Second

// riderNavigateURL decides whether raw may be opened in a ride whose egress
// mode is mode, and returns it parsed. Every refusal names what it was given.
func riderNavigateURL(raw, mode string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("url is empty: give the page to open, written out with its scheme (https://…)")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("url %q cannot be parsed: %v", raw, err)
	}
	// A bare host is not guessed at. Chrome would turn it into a search query,
	// which is a request to a search engine through the ride's egress and a
	// page that looks like the target failed to load.
	if u.Scheme == "" {
		return nil, fmt.Errorf("url %q has no scheme; write it out, e.g. https://%s — a bare host is not guessed at", raw, raw)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		// "host:8080" parses with "host" as its scheme, so the hint is given
		// for that case as well as for a genuine other scheme.
		return nil, fmt.Errorf("url %q has scheme %q; only http and https are opened (if %q is a host, write https://%s)",
			raw, u.Scheme, u.Scheme, raw)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return nil, fmt.Errorf("url %q has no host", raw)
	}
	if mode == "peer" {
		// Judged on the URL as it is handed to Chrome (u.String()) as well as on
		// what was typed, so a difference between Go's parser and Chrome's in
		// how the authority is split cannot put a different host past the check.
		hosts := []string{u.Hostname()}
		if again, err := url.Parse(u.String()); err == nil {
			hosts = append(hosts, again.Hostname())
		}
		for _, h := range hosts {
			if what, ok := riderBypassesProxy(h); ok {
				return nil, fmt.Errorf("url %q is %s as the browser reads it, which Chrome by default exempts "+
					"from a proxy, so in a ride through a peer it could open a page on the operator's own machine "+
					"or network, not the peer's; it is refused rather than left to the launch flags. Ride direct "+
					"to browse the operator's own services", raw, what)
			}
		}
	}
	return u, nil
}

// riderHostMap is the UTS #46 mapping a browser applies to a host before it
// does anything else with it: full-width digits and letters become ASCII, the
// ideographic full stop becomes '.', upper case becomes lower case, and
// "ignored" code points such as the soft hyphen are dropped. Without it
// "１２７．０．０．１" and "ｌｏｃａｌｈｏｓｔ" were measured reaching the console's
// own machine. StrictDomainName is off because Chrome does not apply the STD3
// rules either; whatever the profile still rejects is checked as typed too.
var riderHostMap = idna.New(idna.MapForLookup(), idna.StrictDomainName(false), idna.Transitional(false))

// riderBypassesProxy says whether host names something the ride browser
// connects to directly even when a proxy is set, and if so what it is, written
// out canonically ("127.0.0.1, a loopback address"). It decides on the address
// the browser will use, not on the spelling, because the browser accepts many
// spellings of one address and canonicalises before it consults its bypass
// rules: every form below was measured loading a server on the console's own
// machine through a ride whose proxy refused every connection, back when a peer
// ride kept Chrome's default bypass rules. The browser test still measures that
// with the defaults as its control
// (TestAgainstRealChromeEveryHostAPeerRideAdmitsGoesToTheProxy).
//
// What is refused is the set Chrome exempts from a proxy by its implicit rules
// (which riderNoBypass subtracts) — localhost and *.localhost, all of 127.0.0.0/8,
// ::1, and link-local 169.254.0.0/16 and fe80::/10. Link-local is in the set
// because it was measured going direct (169.254.169.254 never reached the
// proxy), and on a console running in a cloud VM that address is the
// instance-metadata service, which hands out the VM's credentials. IPv4-mapped
// IPv6 forms of any of these ([::ffff:127.0.0.1]) are refused too.
//
// DELIBERATELY NOT REFUSED:
//   - A NAME THAT ONLY RESOLVES TO LOOPBACK (localtest.me, 127.0.0.1.nip.io,
//     localhost.localdomain, an /etc/hosts entry). The browser's bypass rules
//     match the host as written, not what it resolves to, so such a name goes
//     to the SOCKS proxy unresolved and is resolved AT THE PEER: it reaches the
//     peer's loopback, which is what the card promises. Measured: each of those
//     went to the proxy. Resolving names here would add a DNS lookup from the
//     console that nobody asked for — itself an observable act, and an answer
//     that can differ from the peer's — to refuse something that does not leak.
//   - 0.0.0.0 and [::]. Measured going to the proxy, like any other address
//     that is not in the bypass rules, so they reach the peer's own host, not
//     the console's.
//
// The parse follows the URL standard's host parser, which Chrome implements:
// UTS #46 mapping, then an IPv6 literal, or, when the last label is a number,
// an IPv4 address in which each part may be decimal, octal (leading 0) or hex
// (0x), and the last part fills the remaining bytes (127.1, 2130706433,
// 0x7f000001). Trailing dots are dropped, all of them: Chrome drops one and
// sends "localhost.." to the proxy, but refusing that costs nothing and does
// not depend on a browser keeping that distinction.
func riderBypassesProxy(host string) (string, bool) {
	cands := []string{strings.ToLower(host)}
	if mapped, _ := riderHostMap.ToASCII(host); mapped != "" {
		cands = append(cands, strings.ToLower(mapped))
	}
	for _, h := range cands {
		h = strings.TrimRight(strings.Trim(h, "[]"), ".")
		if h == "localhost" || strings.HasSuffix(h, ".localhost") {
			return h + ", which the browser treats as loopback", true
		}
		addr, ok := riderParseHostAddr(h)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		switch {
		case addr.IsLoopback():
			return addr.String() + ", a loopback address", true
		case addr.IsLinkLocalUnicast():
			return addr.String() + ", a link-local address (169.254.169.254 is cloud instance metadata)", true
		}
	}
	return "", false
}

// riderParseHostAddr reads h as the browser would read an IP address in a URL's
// host: an IPv6 literal (any zone dropped), or the URL standard's IPv4 forms.
func riderParseHostAddr(h string) (netip.Addr, bool) {
	if strings.Contains(h, ":") {
		a, err := netip.ParseAddr(h)
		if err != nil {
			return netip.Addr{}, false
		}
		return a.WithZone(""), true
	}
	parts := strings.Split(h, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return netip.Addr{}, false
	}
	nums := make([]uint64, len(parts))
	for i, p := range parts {
		n, ok := riderIPv4Part(p)
		if !ok {
			return netip.Addr{}, false
		}
		nums[i] = n
	}
	last := len(nums) - 1
	for _, n := range nums[:last] {
		if n > 255 {
			return netip.Addr{}, false
		}
	}
	if nums[last] >= 1<<(8*(5-len(nums))) {
		return netip.Addr{}, false
	}
	v := nums[last]
	for i, n := range nums[:last] {
		v += n << (8 * (3 - i))
	}
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), true
}

// riderIPv4Part is the URL standard's IPv4 number parser: 0x or 0X means hex
// (and "0x" alone is 0), a leading 0 means octal, anything else decimal.
func riderIPv4Part(p string) (uint64, bool) {
	if p == "" {
		return 0, false
	}
	base := 10
	switch {
	case len(p) >= 2 && (p[:2] == "0x" || p[:2] == "0X"):
		base, p = 16, p[2:]
		if p == "" {
			return 0, true
		}
	case len(p) >= 2 && p[0] == '0':
		base, p = 8, p[1:]
	}
	n, err := strconv.ParseUint(p, base, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// riderRemeasure measures a peer ride's egress again, just before a navigation,
// and refuses if it is no longer what was verified at start. The start-up
// measurement says where traffic left from then; a SOCKS listener that dies and
// is replaced by another on the same port leaves the flag, the session and the
// card unchanged while the traffic exits somewhere else. A navigation is the
// point at which a ride is about to be used, so that is where it is asked again.
//
// One request per navigation: the browser fetches riderEgressEndpoint through
// the proxy, from about:blank (which the navigation replaces anyway), bounded by
// riderEgressTimeout. The operator's own address is NOT asked again; the answer
// is compared with the Direct and Measured recorded at start. What stays
// unmeasured: anything between navigations (cookies applied, input, a page's
// own requests), and a change of the operator's own address since start.
//
// Outcomes:
//   - the same address as at start: nil;
//   - the operator's own address: the session is marked leaking, so every later
//     step is refused by the gate too;
//   - a different address: the session is marked unverified, naming the change —
//     it is not the exit that was verified, whoever it belongs to;
//   - no answer: this navigation is refused, the session is left as it was,
//     because a third party being slow is not evidence of a different exit.
//
// Direct rides are not re-measured: there is no proxy to be replaced.
func riderRemeasure(ctx context.Context, s *riderSession, c *tunnel.CDPClient) error {
	s.mu.Lock()
	eg, verify := s.Egress, s.verify
	s.mu.Unlock()
	if eg.Configured.Mode != "peer" {
		return nil
	}
	if verify == nil {
		verify = riderVerifyEgress
	}
	now, err := verify(ctx, c)
	if auditLog != nil {
		result := now
		if err != nil {
			result = "unchecked: " + err.Error()
		}
		auditLog.Log(audit.EventExternalTool, eg.Configured.Peer, "rider-remeasure",
			fmt.Sprintf("session=%s start=%q direct=%q now=%q endpoint=%s",
				s.ID, eg.Measured, eg.Direct, result, riderEgressEndpoint))
	}
	if err != nil {
		return fmt.Errorf("refusing to navigate: session %s's egress was re-measured before this navigation "+
			"and could not be, so it cannot be shown the proxy still carries its traffic (at start it exited "+
			"at %s): %v", s.ID, eg.Measured, err)
	}
	ip := net.ParseIP(now)
	switch {
	case ip.Equal(net.ParseIP(eg.Direct)):
		s.mu.Lock()
		s.Egress.Measured, s.Egress.Comparison = now, riderCompareSame
		s.Egress.Verified, s.Egress.Leak = false, true
		s.Egress.LeakWarning = fmt.Sprintf("THE PROXY IS NO LONGER CARRYING THIS BROWSER'S TRAFFIC: it exited at %s "+
			"at start and now exits at %s, which is the operator's own address. Do not browse the target in "+
			"this session.", eg.Measured, now)
		s.mu.Unlock()
		return fmt.Errorf("refusing to navigate: session %s now exits at %s, which is the operator's own address; "+
			"at start it exited at %s. The proxy is no longer carrying its traffic; end this ride", s.ID, now, eg.Measured)
	case !ip.Equal(net.ParseIP(eg.Measured)):
		why := fmt.Sprintf("the egress changed from %s at start to %s, so this is not the exit that was verified", eg.Measured, now)
		s.mu.Lock()
		s.Egress.Measured, s.Egress.Verified, s.Egress.Unchecked = now, false, why
		s.mu.Unlock()
		return fmt.Errorf("refusing to navigate: session %s: %s (the listener at %s may have been replaced); "+
			"end this ride and start a new one", s.ID, why, eg.Configured.ProxyAddr)
	}
	return nil
}

// riderAuditURL is the URL as the audit trail records it: scheme, host and
// path. The query is replaced by its length and the fragment dropped, because
// a query routinely carries a token (an SSO code, a reset link) and the trail
// holds no values.
func riderAuditURL(u *url.URL) string {
	s := u.Scheme + "://" + u.Host + u.EscapedPath()
	if u.RawQuery != "" {
		s += fmt.Sprintf("?<query omitted, %d bytes>", len(u.RawQuery))
	}
	return s
}

// handleRiderNavigate serves POST /api/rider/navigate with
// {"session":ID,"url":"https://…"}: the ride browser opens url. The client
// comes from Browser(), so a ride that leaks or was never measured is refused
// before anything is sent; a navigation Chrome reports as failed (errorText:
// DNS, a refused connection, TLS) is returned as an error, not as success.
func handleRiderNavigate(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	if r.Method != http.MethodPost {
		enc.Encode(map[string]any{"error": "POST only"})
		return
	}
	if !riderBodyIsJSON(r, enc) {
		return
	}
	var req struct {
		Session string `json:"session"`
		URL     string `json:"url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		enc.Encode(map[string]any{"error": "invalid request body: " + err.Error()})
		return
	}
	s, c, err := riderSessionBrowser(req.Session, "navigate")
	if err != nil {
		enc.Encode(map[string]any{"error": err.Error()})
		return
	}
	s.mu.Lock()
	eg := s.Egress
	s.mu.Unlock()
	u, err := riderNavigateURL(req.URL, eg.Configured.Mode)
	if err != nil {
		enc.Encode(map[string]any{"error": err.Error()})
		return
	}
	if err := riderRemeasure(r.Context(), s, c); err != nil {
		enc.Encode(map[string]any{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), riderNavTimeout)
	defer cancel()
	navErr := c.NavigateTo(ctx, u.String())
	if auditLog != nil {
		// Audited whether or not it loaded: the request left through the
		// ride's egress either way.
		result := "loaded"
		if navErr != nil {
			// NavigateTo's error repeats the URL in full; the query is cut
			// from it here as from the url field.
			result = "failed: " + strings.ReplaceAll(navErr.Error(), u.String(), riderAuditURL(u))
		}
		auditLog.Log(audit.EventExternalTool, eg.Configured.Peer, "rider-navigate",
			fmt.Sprintf("session=%s mode=%s url=%s result=%s", s.ID, eg.Configured.Mode, riderAuditURL(u), result))
	}
	if navErr != nil {
		enc.Encode(map[string]any{"error": "the page did not load: " + navErr.Error()})
		return
	}
	enc.Encode(map[string]any{"session": s.ID, "url": u.String(), "navigated": true})
}
