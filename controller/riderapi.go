package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/engagement"
	"internal/sync-mesh/pkg/loot"
	"internal/sync-mesh/pkg/ridersession"
	"internal/sync-mesh/pkg/tunnel"
)

// Session Rider, controller side: a local Chrome driven over the DevTools
// protocol, launched with a throwaway profile and a proxy decision made — and
// then checked — before the operator is shown a card that says where it exits.

// Egress is where the ride browser's traffic is meant to leave from.
//
//	Mode "direct": the operator's own address. No proxy argument at all.
//	Mode "peer":   through the SOCKS listener `socks start <peer>` opened;
//	               ProxyAddr is that listener's host:port.
type Egress struct {
	Mode      string `json:"mode"`
	Peer      string `json:"peer,omitempty"`
	ProxyAddr string `json:"proxy_addr,omitempty"`
}

// riderEgressEndpoint is the address the ride browser is asked to fetch to learn
// where its traffic leaves from.
//
// It returns the caller's address as bare text, which keeps the answer
// trivially checkable (net.ParseIP), and it is served over HTTPS so a network
// on the path cannot forge the answer. It is a third party, and the check is itself a request from the ride
// browser — through the proxy in peer mode — so ipify sees the egress address
// and the time, and nothing else. That is why the endpoint is returned to the
// operator with the result (riderEgressReport) instead of being buried here: a
// check the operator cannot see is one they cannot weigh.
const riderEgressEndpoint = "https://api.ipify.org"

// riderEgressTimeout bounds the check. A dead SOCKS listener makes a fetch hang
// rather than fail, and a ride that will not start until a third party answers
// is worse than one that starts and says it could not check.
const riderEgressTimeout = 12 * time.Second

// errEgressUnchecked marks the second outcome of the egress check: the address
// was NOT measured. It follows pkg/buildreq's Unchecked pattern — "could not
// tell" is a third state, distinct from both an address and a failure to start,
// and it is never rounded to the configured value.
var errEgressUnchecked = errors.New("egress unchecked")

// riderNoBypass is the proxy bypass list of a peer ride: Chrome's implicit
// loopback and link-local exemptions removed, nothing added.
const riderNoBypass = "--proxy-bypass-list=<-loopback>"

// riderProxyArgs turns an Egress into browser arguments, or refuses.
//
// It is pure on purpose: every way this can go wrong sends traffic from an
// address other than the one the card shows, so the decision is kept where a
// test can reach it without a browser.
func riderProxyArgs(e Egress) ([]string, error) {
	switch e.Mode {
	case "direct":
		return nil, nil
	case "peer":
		if strings.TrimSpace(e.ProxyAddr) == "" {
			// Falling through to direct here would send the traffic out of the
			// operator's own address while the UI said it exits at the peer.
			return nil, fmt.Errorf("egress through peer %q has no SOCKS proxy to use: "+
				"run `socks start %s` first and pass its listen address as proxy_addr",
				e.Peer, e.Peer)
		}
		host, port, err := net.SplitHostPort(e.ProxyAddr)
		if err != nil {
			return nil, fmt.Errorf("proxy_addr %q is not host:port: %w", e.ProxyAddr, err)
		}
		if n, perr := strconv.Atoi(port); perr != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("proxy_addr %q has no valid port", e.ProxyAddr)
		}
		// The address is spliced into a flag, so anything that could end the
		// value or start another list entry is refused rather than escaped.
		if host == "" || strings.ContainsAny(host, " \t,;/\\\"'") {
			return nil, fmt.Errorf("proxy_addr %q has an unusable host", e.ProxyAddr)
		}
		return []string{
			// socks5, never socks4. SOCKS4 cannot carry a hostname, so Chrome
			// resolves the name locally and hands the proxy an IP: the operator's
			// own resolver then sees every domain the target is asked about,
			// which is exactly what routing through the proxy was meant to
			// prevent. socks5:// sends the name to the proxy to resolve.
			"--proxy-server=socks5://" + e.ProxyAddr,
			// Nothing bypasses the proxy, loopback included. A page can reach
			// whatever the browser exempts, not only what the operator types,
			// so the bypass list that was here let any page POST, fetch, load
			// an image or open a WebSocket to the console's own loopback, and
			// follow a target's 302 there. Dropping the list alone was measured
			// to change nothing: Chrome then applies its implicit rules
			// (localhost, *.localhost, 127/8, ::1, link-local), which send the
			// same addresses direct. <-loopback> subtracts those rules, and was
			// measured sending every spelling in riderNavHosts to the proxy.
			// Nothing in a ride needs loopback: DevTools is our socket to the
			// browser's debug port, not a request the browser makes, and the
			// egress check asks an external endpoint.
			riderNoBypass,
			// WebRTC opens UDP outside the SOCKS proxy and would announce the
			// operator's real address to any page that asks. Headless Chrome
			// ignores this flag; riderLaunch mirrors it into the profile's
			// preferences, which it does honour.
			riderWebRTCFlag + "disable_non_proxied_udp",
		}, nil
	default:
		// Not defaulted to direct: a typo in the mode would otherwise be a
		// silent decision to use the operator's own address.
		return nil, fmt.Errorf("unknown egress mode %q (want \"direct\" or \"peer\")", e.Mode)
	}
}

// riderBrowser is the two calls the egress check makes of the browser.
// *tunnel.CDPClient satisfies it; the interface exists so a failing Execute or
// NavigateTo can be injected, because the promise of this file — an address is
// shown only if it was measured — is made entirely on those failure paths. The
// cost is one unexported interface and a wrapper (riderVerifyEgress) that must
// keep a nil *CDPClient from becoming a non-nil interface.
type riderBrowser interface {
	NavigateTo(ctx context.Context, url string) error
	Execute(ctx context.Context, expression string) (string, error)
}

// riderVerifyEgress asks the running browser what address its requests come
// from. The egress is MEASURED, not asserted: the --proxy-server flag only says
// what was requested, and a listener that died, a bypass rule, or a mistyped
// address all leave the flag intact while the traffic leaves elsewhere.
//
// Three outcomes, never blended:
//   - a measured address and a nil error;
//   - "" and an error wrapping errEgressUnchecked when the check could not be
//     made or its answer could not be believed — the configured address is NOT
//     substituted;
//   - a nil client is the explicit "do not call out" case, so this function is
//     testable without a browser or a network, and it reports as unchecked.
//
// A measured address is still only what the BROWSER saw. Whether that differs
// from the operator's own is riderMeasureEgress's question.
func riderVerifyEgress(ctx context.Context, c *tunnel.CDPClient) (string, error) {
	if c == nil {
		return "", fmt.Errorf("%w: no browser client, no request was made", errEgressUnchecked)
	}
	return riderAskBrowser(ctx, c)
}

func riderAskBrowser(ctx context.Context, c riderBrowser) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, riderEgressTimeout)
	defer cancel()
	// A fresh headless Chrome sits on chrome://new-tab-page, whose CSP refuses
	// every fetch ("Failed to fetch", indistinguishable from a dead proxy). The
	// check runs from about:blank, and waits until the navigation has actually
	// landed because Page.navigate returns before the old document is gone.
	if err := c.NavigateTo(ctx, "about:blank"); err != nil {
		return "", fmt.Errorf("%w: could not open a blank page to ask from: %v", errEgressUnchecked, err)
	}
	for {
		if href, err := c.Execute(ctx, "location.href"); err == nil && href == "about:blank" {
			break
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("%w: the browser never reached a blank page to ask from", errEgressUnchecked)
		case <-time.After(100 * time.Millisecond):
		}
	}
	expr := fmt.Sprintf(`fetch(%q,{cache:"no-store",signal:AbortSignal.timeout(%d)})`+
		`.then(r=>{if(!r.ok)throw new Error("HTTP "+r.status);return r.text()})`,
		riderEgressEndpoint, (riderEgressTimeout - 2*time.Second).Milliseconds())
	out, err := c.Execute(ctx, expr)
	if err != nil {
		return "", fmt.Errorf("%w: asking %s failed: %v", errEgressUnchecked, riderEgressEndpoint, err)
	}
	// CDP reports a protocol-level failure as a result body, not an error, so an
	// empty or non-address answer must be rejected here or it would be shown as
	// a measurement.
	addr := strings.TrimSpace(out)
	if net.ParseIP(addr) == nil {
		return "", fmt.Errorf("%w: %s answered %q, which is not an address",
			errEgressUnchecked, riderEgressEndpoint, truncate(addr, 60))
	}
	return addr, nil
}

// riderDirectClient is the client used to ask the endpoint from the controller
// itself. Proxy is nil rather than http.ProxyFromEnvironment: an HTTPS_PROXY in
// the operator's shell would otherwise route this "own address" question through
// a proxy and make the comparison meaningless.
func riderDirectClient() *http.Client {
	return &http.Client{
		Timeout:   riderEgressTimeout,
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
	}
}

// riderDirectEgress asks the endpoint from this process, with no proxy: the
// operator's own address as the outside world sees it. It exists only to be
// compared with what the ride browser reported.
func riderDirectEgress(ctx context.Context) (string, error) {
	return riderFetchAddress(ctx, riderDirectClient(), riderDirectURL)
}

// riderDirectURL is the address riderDirectEgress asks. It is a variable only so
// a test can aim it at a local server instead of a third party; a test pins that
// it starts out equal to riderEgressEndpoint, because the comparison is
// meaningless if the two sides are not asking the same service.
var riderDirectURL = riderEgressEndpoint

func riderFetchAddress(ctx context.Context, hc *http.Client, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s answered HTTP %d", url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	if err != nil {
		return "", err
	}
	addr := strings.TrimSpace(string(body))
	if net.ParseIP(addr) == nil {
		return "", fmt.Errorf("%s answered %q, which is not an address", url, truncate(addr, 60))
	}
	return addr, nil
}

// Comparison outcomes, for a peer egress. For direct there is nothing to
// compare against and Comparison is empty.
const (
	riderCompareDiffers = "differs" // the proxy is carrying the traffic
	riderCompareSame    = "same"    // it is NOT: the browser exits at the operator's own address
	riderCompareUnknown = "unchecked"
)

// riderEgressReport is what the card receives about egress. Configured is what
// was asked for; Measured is only ever what the check returned, empty when it
// did not return one. Keeping them in separate fields is what stops "verified"
// being a rendering decision in the UI.
//
// Verified means one thing: the traffic was observed to leave from an address
// that is not the operator's own (peer mode), or an address was observed at all
// (direct mode, where "the operator's own" is the intent). A measured address
// that equals the operator's is a LEAK, not a verification, and an address
// whose comparison could not be made is neither: Unchecked says why, in the
// shape of pkg/buildreq's field of the same name.
type riderEgressReport struct {
	Configured Egress `json:"configured"`
	Measured   string `json:"measured"`
	Verified   bool   `json:"verified"`
	Endpoint   string `json:"endpoint"`
	// Unchecked is set when the check CANNOT TELL: the browser could not be
	// asked, or it answered but the operator's own address could not be.
	Unchecked string `json:"unchecked,omitempty"`
	// Direct is the operator's own address, as asked of the endpoint with no proxy.
	Direct     string `json:"direct,omitempty"`
	Comparison string `json:"comparison,omitempty"`
	// Leak is set when Comparison is "same": the proxy is not carrying the
	// browser's traffic. LeakWarning is the sentence the panel must show.
	Leak        bool   `json:"leak"`
	LeakWarning string `json:"leak_warning,omitempty"`
}

func newRiderEgressReport(e Egress, measured string, merr error, direct string, derr error) riderEgressReport {
	r := riderEgressReport{Configured: e, Endpoint: riderEgressEndpoint}
	if merr != nil {
		r.Unchecked = merr.Error()
		if e.Mode == "peer" {
			r.Comparison = riderCompareUnknown
		}
		return r
	}
	r.Measured = measured
	if e.Mode != "peer" {
		r.Verified = true
		return r
	}
	if derr != nil {
		r.Comparison = riderCompareUnknown
		r.Unchecked = fmt.Sprintf("the browser's address %s was measured, but the operator's own address "+
			"could not be, so it cannot be shown that the proxy is carrying the traffic: %v", measured, derr)
		return r
	}
	r.Direct = direct
	if net.ParseIP(measured).Equal(net.ParseIP(direct)) {
		r.Comparison = riderCompareSame
		r.Leak = true
		r.LeakWarning = fmt.Sprintf("THE PROXY IS NOT CARRYING THIS BROWSER'S TRAFFIC: it exits at %s, "+
			"which is the operator's own address. Do not browse the target in this session.", measured)
		return r
	}
	r.Comparison = riderCompareDiffers
	r.Verified = true
	return r
}

// riderMeasureEgress produces the report for a started browser. In peer mode
// it asks twice — through the browser, then from the controller with no proxy
// — because the first answer alone cannot distinguish "exits at the peer" from
// "exits at the operator, and the proxy flag did nothing". Direct mode makes
// only the first request: there is nothing to compare, and every extra request
// is another one to a third party.
func riderMeasureEgress(ctx context.Context, e Egress,
	browser func(context.Context) (string, error),
	direct func(context.Context) (string, error)) riderEgressReport {
	measured, merr := browser(ctx)
	if merr != nil || e.Mode != "peer" {
		return newRiderEgressReport(e, measured, merr, "", nil)
	}
	d, derr := direct(ctx)
	return newRiderEgressReport(e, measured, nil, d, derr)
}

// riderSession is one running ride browser. The later endpoints (apply, stream,
// input, storage) find the session by id via riderLookup and reach its browser
// only through Browser(); a source test fails on any other read of Client.
type riderSession struct {
	ID string
	// mu guards Client and Egress, the two fields the gate reads. Teardown
	// (riderEnd) writes Client; Egress is written once, by riderStartWith,
	// before the session is registered, so nothing can read it concurrently
	// today. It sits under the same lock so that every read of either field
	// takes the same lock, and a later writer of Egress cannot race the gate.
	mu         sync.Mutex
	Client     *tunnel.CDPClient
	Proc       *os.Process
	ProfileDir string
	Port       int
	Egress     riderEgressReport
	Started    time.Time
	// BrowserKind is "chrome" or "edge", whichever tunnel.FindBrowser found. It
	// is not called Browser because that name belongs to the gated accessor.
	BrowserKind string
	// done is closed once Proc has exited; nil when there is no process.
	done chan struct{}
	// verify re-measures the egress before each navigation (riderRemeasure).
	// riderStartWith sets it to the measure it started with; nil means
	// riderVerifyEgress, never "skip".
	verify func(ctx context.Context, c *tunnel.CDPClient) (string, error)
}

var (
	riderMu       sync.Mutex
	riderSessions = map[string]*riderSession{}
	// riderStarting is set, under riderMu, while a start is in progress, so two
	// starts cannot both find no live ride.
	riderStarting bool
)

// riderReserveStart claims the one ride a console runs, or refuses naming the
// ride that holds it. One at a time because the card follows a single session:
// a second start used to replace the card's session id and leave the first
// browser — holding whatever had been applied to it — with nothing able to end
// it. Refusing, rather than ending the first, keeps a start from silently
// discarding a ride the operator may still be using; the refusal names it so
// it can be ended.
func riderReserveStart() (release func(), err error) {
	riderMu.Lock()
	defer riderMu.Unlock()
	if riderStarting {
		return nil, errors.New("another ride is being started; wait for it, then end it if it is not wanted")
	}
	for id, s := range riderSessions {
		return nil, fmt.Errorf("a ride is already running: session %s, started %s; end it first "+
			"(POST /api/rider/end with {\"session\":%q}). A second start would leave it with nothing able to end it",
			id, s.Started.Format(time.RFC3339), id)
	}
	riderStarting = true
	return func() {
		riderMu.Lock()
		riderStarting = false
		riderMu.Unlock()
	}, nil
}

func riderLookup(id string) (*riderSession, bool) {
	riderMu.Lock()
	defer riderMu.Unlock()
	s, ok := riderSessions[id]
	return s, ok
}

// riderEnd stops a session and deletes its profile. The profile holds the
// target's cookies and storage, so it must not outlive the ride: left behind it
// would mix one engagement's sessions into another's, and it is also data the
// report cannot account for. It is idempotent — the process watcher and an
// explicit end can race, and exactly one of them removes the session.
func riderEnd(id string) bool {
	riderMu.Lock()
	s, ok := riderSessions[id]
	delete(riderSessions, id)
	riderMu.Unlock()
	if !ok {
		return false
	}
	// The client is detached under the session lock, so a caller of Browser()
	// that arrives after this point is told the session has no browser instead
	// of being handed one that is mid-Close.
	s.mu.Lock()
	c := s.Client
	s.Client = nil
	s.mu.Unlock()
	if c != nil {
		// With the cause, so a request still waiting on the browser is told at
		// once that the ride ended, instead of waiting out its deadline.
		c.CloseWithCause(fmt.Errorf("ride session %s ended", id))
	}
	if s.Proc != nil {
		_ = s.Proc.Kill()
	}
	if s.done != nil {
		// Chrome keeps writing into the profile until it is gone; deleting first
		// races it and leaves files behind.
		select {
		case <-s.done:
		case <-time.After(10 * time.Second):
		}
	}
	if s.ProfileDir != "" {
		os.RemoveAll(s.ProfileDir)
	}
	return true
}

// riderRefuseOnLeak is what every later step that puts something into the ride
// browser (cookies, storage, input) calls first. It refuses when the session's
// traffic was found leaving from the operator's own address, and equally when
// the egress was never verified at all: an unverified egress is not a safe one,
// and injecting a looted session into a browser whose exit is unknown is the
// mistake the egress measurement exists to prevent. There is deliberately no
// override; a caller that wants to proceed must first obtain a verified egress.
func riderRefuseOnLeak(s *riderSession) error {
	if s == nil {
		return errors.New("refusing: no ride session, so there is no verified egress to rely on")
	}
	g := s.Egress
	if g.Leak {
		return fmt.Errorf("refusing: session %s leaves from %s, which is the operator's own address "+
			"(the proxy is not carrying its traffic); fix the proxy and start a new ride", s.ID, g.Measured)
	}
	if !g.Verified {
		reason := g.Unchecked
		if reason == "" {
			reason = "no egress check was recorded"
		}
		return fmt.Errorf("refusing: session %s has an unverified egress (%s), and an unverified "+
			"egress is not a safe one; start a new ride once the check can be made", s.ID, reason)
	}
	return nil
}

// Browser is the only way to reach a session's browser. The leak gate is in the
// accessor rather than in each caller because a caller that forgets it injects a
// looted session into a browser whose exit is the operator's own address, and
// that cannot be taken back. A nil client with a nil error means the session was
// ended; the caller must treat that as "nothing to drive".
func (s *riderSession) Browser() (*tunnel.CDPClient, error) {
	if s == nil {
		return nil, riderRefuseOnLeak(nil)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := riderRefuseOnLeak(s); err != nil {
		return nil, err
	}
	return s.Client, nil
}

// ApplyResult is the outcome for one cookie. There is one per input cookie
// because a single "ok" leaves the operator with a page that did not load their
// session and nothing saying which cookie was rejected, or why.
type ApplyResult struct {
	Name    string
	Applied bool
	Why     string
	// sent is set once the cookie's value was handed to Chrome, whether or not
	// Chrome confirmed storing it. The audit trail is keyed on this, not on
	// Applied: the value left the store either way.
	sent bool
}

// riderApply sets cookies in the ride browser, one Network.setCookie per cookie,
// and returns one result per input cookie in input order. A nil c means validate
// only: every cookie is still checked and the results say nothing was set, so
// the decision logic runs without a browser.
func riderApply(ctx context.Context, c *tunnel.CDPClient, rideURL string,
	cookies []ridersession.Cookie, now time.Time) []ApplyResult {
	return riderApplyWith(ctx, c, rideURL, cookies, nil, now)
}

// riderApplyWith is riderApply with a refusal decided before it for some
// cookies: refusals[i], when non-empty, is the reason cookie i is not sent.
func riderApplyWith(ctx context.Context, c *tunnel.CDPClient, rideURL string,
	cookies []ridersession.Cookie, refusals []string, now time.Time) []ApplyResult {
	out := make([]ApplyResult, 0, len(cookies))
	for i, ck := range cookies {
		r := ApplyResult{Name: ck.Name}
		if i < len(refusals) && refusals[i] != "" {
			r.Why = refusals[i]
			out = append(out, r)
			continue
		}

		// Expiry is judged before CDP is called at all. Chrome reads a past
		// expiry on Network.setCookie as an instruction to delete, and answers
		// success: the call would report the cookie applied while removing it.
		// A session cookie has no expiry to judge (SetCookieParams drops any
		// captured one), and a persistent cookie with no recorded expiry is
		// passed on as it is. "Recorded" means > 0, the same line loot.ExportCookies,
		// riderCookieFromLoot and SetCookieParams draw: 0 or -1 is a sentinel, not
		// a date in 1969. The cost is that "expires this very second" counts as
		// expired, which loses a cookie with under a second left.
		if !ck.Session && ck.Expires > 0 && ck.Expires <= now.Unix() {
			r.Why = fmt.Sprintf("expired at %s; Chrome would treat setting it as a deletion, so it was not sent",
				time.Unix(ck.Expires, 0).UTC().Format(time.RFC3339))
			out = append(out, r)
			continue
		}

		params, err := ck.SetCookieParams(rideURL)
		if err != nil {
			r.Why = err.Error()
			out = append(out, r)
			continue
		}

		if c == nil {
			r.Why = "validated only: no browser was attached, so nothing was set"
			out = append(out, r)
			continue
		}

		r.sent = true
		raw, err := c.Call(ctx, "Network.setCookie", params)
		if err != nil {
			// A call the client never sent (the ride ended first) did not hand
			// the value over, so it is not audited as sent.
			r.sent = !errors.Is(err, tunnel.ErrNotSent)
			// A CDP error frame comes back already prefixed with the method; a
			// timeout or a dead transport does not, and without the prefix that
			// reason would not say which call failed.
			r.Why = err.Error()
			if !strings.Contains(r.Why, "Network.setCookie") {
				r.Why = "Network.setCookie failed: " + r.Why
			}
			out = append(out, r)
			continue
		}
		// The success flag is read, and absent counts as false. SetCookieParams
		// refuses the rules known today, but Chrome has others (size limits,
		// partitioning, rules added in later versions) and answers those with
		// success=false rather than an error. Trusting a call that did not
		// error would report "applied" for a cookie that is not in the jar,
		// the outcome SetCookieParams exists to prevent. The cost is that a
		// Chrome that omitted the field would have every cookie reported as
		// not stored.
		var reply struct {
			Success *bool `json:"success"`
		}
		if err := json.Unmarshal(raw, &reply); err != nil {
			r.Why = "Network.setCookie returned a reply that could not be read, so storage is unconfirmed: " + err.Error()
			out = append(out, r)
			continue
		}
		// Absent and false are reported differently: false is one cookie hitting
		// a Chrome rule, absent on every cookie is a protocol change.
		if reply.Success == nil {
			r.Why = "Network.setCookie returned no success field, so storage is unconfirmed; " +
				"if every cookie says this, Chrome's protocol has changed"
			out = append(out, r)
			continue
		}
		if !*reply.Success {
			r.Why = "Chrome accepted the call but did not store the cookie (success=false); " +
				"it applies a rule the console does not check, such as a size limit or a newer cookie rule"
			out = append(out, r)
			continue
		}
		r.Applied = true
		out = append(out, r)
	}
	return out
}

// riderApplyToRide is riderApply plus the audit trail. The trail is here and not
// in riderApply so that the decision logic stays testable without a log, and
// here and not in the handler so no caller can apply without it. pkg/loot
// exists so that reading a stored value always leaves a trace; applying every
// selected cookie in bulk without one would remove the property it provides.
// peers[i] is the peer cookie i was looted from; a short slice means unknown.
// Values are never logged, only names, domains and the host.
func riderApplyToRide(ctx context.Context, c *tunnel.CDPClient, sessionID, rideURL string,
	cookies []ridersession.Cookie, peers []string, now time.Time) []ApplyResult {
	return riderApplyToRideRefusing(ctx, c, sessionID, rideURL, cookies, peers, nil, now)
}

func riderApplyToRideRefusing(ctx context.Context, c *tunnel.CDPClient, sessionID, rideURL string,
	cookies []ridersession.Cookie, peers, refusals []string, now time.Time) []ApplyResult {
	res := riderApplyWith(ctx, c, rideURL, cookies, refusals, now)
	if auditLog == nil {
		return res
	}
	host := rideURL
	if u, err := url.Parse(rideURL); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	set, unconfirmed := 0, 0
	for i, r := range res {
		if !r.sent {
			continue
		}
		peer := ""
		if i < len(peers) {
			peer = peers[i]
		}
		// A value that reached Chrome without being confirmed is audited too,
		// as its own state: the secret left the store either way, and "0 set"
		// in the summary alone would not say it was sent.
		state := "sent, unconfirmed"
		if r.Applied {
			state = "set"
			set++
		} else {
			unconfirmed++
		}
		auditLog.Log(audit.EventCommandSent, peer,
			fmt.Sprintf("rider apply: cookie %s for %s %s in session %s", r.Name, cookies[i].Domain, state, sessionID),
			"loot")
	}
	auditLog.Log(audit.EventCommandSent, "",
		fmt.Sprintf("rider apply: %d of %d cookies set, %d sent unconfirmed, in session %s at %s",
			set, len(res), unconfirmed, sessionID, host),
		"loot")
	return res
}

// riderCookieFromLoot turns a cookie loot item into a Cookie. Loot does not
// record SameSite, HostOnly or Session, so they are inferred from what it did
// record: no positive expiry means a session cookie (loot.ExportCookies draws
// the line at > 0 too; a zero or negative value is a "none recorded" sentinel,
// not a date, and reading -1 as long expired would refuse a usable session), and a domain without a leading dot
// is host-only, the way a browser exports one. SameSite is left unset, which
// Chrome treats as its default; a cookie that needed SameSite=None is therefore
// set without it.
func riderCookieFromLoot(it loot.Item) ridersession.Cookie {
	return ridersession.Cookie{
		Name: it.User, Value: it.Secret, Domain: it.Domain, Path: it.Path,
		Expires: it.Expires, Secure: it.Secure, HTTPOnly: it.HTTPOnly,
		Session:  it.Expires <= 0,
		HostOnly: it.Domain != "" && !strings.HasPrefix(it.Domain, "."),
	}
}

// riderUnrecordedRefusal is why a stored cookie with attributes that were never
// recorded is not applied, or "" when all four were recorded.
//
// REFUSED, NOT APPLIED WITH A NOTE. A cookie filed before attributes were kept
// comes back with Path "", Secure and HttpOnly false and no expiry, and Chrome
// would set exactly that: a script-readable session cookie at "/" — scoped and
// exposed by values nobody chose, which is the silent wrongness a note on a
// result row does not undo once the cookie is in the jar. The refusal costs
// little: the value is still in the store, and the operator can reveal it and
// apply it written out (the cookies form of this route), choosing the
// attributes themselves.
func riderUnrecordedRefusal(it loot.Item) string {
	if len(it.Unrecorded) == 0 {
		return ""
	}
	return fmt.Sprintf("not sent: the store has no record of this cookie's %s (it was filed before "+
		"cookie attributes were kept, or by a collector that does not record them), and applying it "+
		"would set values nobody chose; reveal it and apply it written out with the attributes you intend",
		strings.Join(it.Unrecorded, ", "))
}

// riderLootCookies resolves positional indices over the loot list into cookies,
// with the peer each was looted from. It refuses the whole selection on the
// first index that is out of range or names something other than a cookie:
// the index is positional over a list that can change between refreshes, and
// acting on the wrong secret is worse than refusing. what finishes the
// sentence "so it cannot be ...", naming what the caller was about to do.
func riderLootCookies(items []loot.Item, indices []int, what string) ([]ridersession.Cookie, []string, error) {
	var cookies []ridersession.Cookie
	var peers []string
	for _, i := range indices {
		if i < 0 || i >= len(items) {
			return nil, nil, fmt.Errorf("no item %d: the list holds %d. It may have "+
				"changed since you loaded it; refresh and try again.", i, len(items))
		}
		if items[i].Kind != loot.KindCookie {
			return nil, nil, fmt.Errorf("item %d is a %s, not a cookie, so it cannot be %s", i, items[i].Kind, what)
		}
		cookies = append(cookies, riderCookieFromLoot(items[i]))
		peers = append(peers, items[i].Source.Peer)
	}
	return cookies, peers, nil
}

// riderApplyCookie is one cookie written out by the operator rather than chosen
// from loot. HostOnly and Session are inferred the way riderCookieFromLoot
// infers them, so a hand-written cookie and a looted one with the same fields
// are set identically.
type riderApplyCookie struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Domain   string `json:"domain"`
	Path     string `json:"path"`
	SameSite string `json:"same_site"`
	Secure   bool   `json:"secure"`
	HTTPOnly bool   `json:"http_only"`
	// Expires is Unix seconds; 0 or absent means a session cookie.
	Expires int64 `json:"expires"`
}

func (a riderApplyCookie) cookie() ridersession.Cookie {
	return ridersession.Cookie{
		Name: a.Name, Value: a.Value, Domain: a.Domain, Path: a.Path, SameSite: a.SameSite,
		Expires: a.Expires, Secure: a.Secure, HTTPOnly: a.HTTPOnly,
		Session:  a.Expires <= 0,
		HostOnly: a.Domain != "" && !strings.HasPrefix(a.Domain, "."),
	}
}

// handleRiderApply sets cookies into a running ride browser: either the
// selected cookie loot (indices) or cookies the operator wrote out (cookies),
// never both. The browser is obtained from Browser() before the store is read,
// so a session that leaks or was never measured is refused before any secret
// is touched.
func handleRiderApply(w http.ResponseWriter, r *http.Request) {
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
		Session string             `json:"session"`
		URL     string             `json:"url"`
		Indices []int              `json:"indices"`
		Cookies []riderApplyCookie `json:"cookies"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		enc.Encode(map[string]any{"error": "invalid request body: " + err.Error()})
		return
	}
	s, ok := riderLookup(req.Session)
	if !ok {
		enc.Encode(map[string]any{"error": fmt.Sprintf("no ride session %q (already ended?)", req.Session)})
		return
	}
	c, err := s.Browser()
	if err != nil {
		enc.Encode(map[string]any{"error": err.Error()})
		return
	}
	if c == nil {
		enc.Encode(map[string]any{"error": fmt.Sprintf("ride session %q has ended, so there is no browser to apply to", req.Session)})
		return
	}
	// Both present is refused, not resolved: either reading would set cookies
	// the caller may not have meant, and nothing in the request says which.
	if req.Indices != nil && req.Cookies != nil {
		enc.Encode(map[string]any{"error": "the request carries both indices and cookies; send indices " +
			"to apply stored loot or cookies to apply cookies written out, not both"})
		return
	}
	if len(req.Indices) == 0 && len(req.Cookies) == 0 {
		enc.Encode(map[string]any{"error": "no cookies selected: indices is empty and cookies is empty; " +
			"send indices (positions in the loot list) or cookies (written out), one of the two"})
		return
	}
	var cookies []ridersession.Cookie
	var peers, refusals []string
	if len(req.Cookies) > 0 {
		for _, a := range req.Cookies {
			cookies = append(cookies, a.cookie())
		}
	} else {
		st, ok := storeOr409(w)
		if !ok {
			return
		}
		items, _, err := lootItemsFromStore(st)
		if err != nil {
			enc.Encode(map[string]any{"error": err.Error()})
			return
		}
		cookies, peers, err = riderLootCookies(items, req.Indices, "set in a browser")
		if err != nil {
			enc.Encode(map[string]any{"error": err.Error()})
			return
		}
		for _, i := range req.Indices {
			refusals = append(refusals, riderUnrecordedRefusal(items[i]))
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	res := riderApplyToRideRefusing(ctx, c, s.ID, req.URL, cookies, peers, refusals, time.Now())
	rows := make([]map[string]any, len(res))
	applied := 0
	for i, x := range res {
		rows[i] = map[string]any{"name": x.Name, "applied": x.Applied, "why": x.Why}
		if x.Applied {
			applied++
		}
	}
	enc.Encode(map[string]any{"session": s.ID, "url": req.URL, "applied": applied, "results": rows})
}

func newRiderID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// riderWindowSize sets the ride browser's window. Headless Chrome's default
// window is 756x556, which leaves a 756x413 page: too small for a real
// application's interface, and an odd size to present to a site. The flag
// gives a 1280x800 window whose page area measured 1280x657, with innerWidth,
// outerWidth and the frame size all in agreement.
//
// Emulation.setDeviceMetricsOverride was measured too and rejected. It gives a
// full 1280x800 page, 143 pixels taller, but leaves the window at 756x556, so
// innerWidth comes out larger than outerWidth. Any page can read both, and the
// mismatch is a known sign of an emulated browser. The point of a ride is that
// the browser looks ordinary to the site it is pointed at, and a fingerprint we
// add ourselves is not worth 143 pixels.
const riderWindowSize = "--window-size=1280,800"

// riderLaunch starts the browser with its profile inside the engagement and
// returns its debug port, its process, and a channel closed when it exits.
//
// tunnel.LaunchHeadlessWithBrowser is not used: it always creates its profile
// with os.MkdirTemp in the system temp dir and reads DevToolsActivePort from
// there, so overriding --user-data-dir after the fact would leave it waiting on
// a file Chrome never writes. The flag list is still tunnel.HeadlessArgs — one
// list, with the reasons attached to it, rather than a copy that can drift.
//
// The exit channel is returned because exactly one goroutine may Wait on a
// process: a second Wait returns at once with an error, which would make every
// browser look as though it had died the moment it started.
func riderLaunch(browser, profileDir string, extra []string) (int, *os.Process, <-chan struct{}, error) {
	if err := os.MkdirAll(profileDir, 0o700); err != nil {
		return 0, nil, nil, fmt.Errorf("create ride profile %s: %w", profileDir, err)
	}
	// Before the browser starts, so a profile that exists always says whose it
	// is (riderSweepStale).
	if err := riderWriteOwner(profileDir); err != nil {
		os.RemoveAll(profileDir)
		return 0, nil, nil, fmt.Errorf("record the ride profile's owner: %w", err)
	}
	// Between creating the profile and starting the browser: Chrome reads its
	// preferences once, at start-up.
	if policy, ok := riderWebRTCPolicy(extra); ok {
		if err := riderWriteWebRTCPref(profileDir, policy); err != nil {
			os.RemoveAll(profileDir)
			return 0, nil, nil, err
		}
	}
	args := append(tunnel.HeadlessArgs(profileDir), riderWindowSize)
	cmd := exec.Command(browser, append(args, extra...)...)
	if err := cmd.Start(); err != nil {
		os.RemoveAll(profileDir)
		return 0, nil, nil, fmt.Errorf("start %s: %w", browser, err)
	}
	exited := make(chan struct{})
	go func() { cmd.Wait(); close(exited) }()
	portFile := filepath.Join(profileDir, "DevToolsActivePort")
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(portFile); err == nil {
			first := strings.SplitN(strings.TrimSpace(string(data)), "\n", 2)[0]
			if port, perr := strconv.Atoi(first); perr == nil && port > 0 {
				return port, cmd.Process, exited, nil
			}
		}
		select {
		case <-exited:
			os.RemoveAll(profileDir)
			return 0, nil, nil, errors.New("the browser exited before opening its debug port")
		case <-time.After(150 * time.Millisecond):
		}
	}
	_ = cmd.Process.Kill()
	<-exited
	os.RemoveAll(profileDir)
	return 0, nil, nil, errors.New("timed out waiting for the browser's debug port")
}

// riderWebRTCFlag is the command-line form of the WebRTC IP handling policy.
const riderWebRTCFlag = "--force-webrtc-ip-handling-policy="

// riderWebRTCPolicy finds the WebRTC policy riderProxyArgs asked for, if any.
func riderWebRTCPolicy(args []string) (string, bool) {
	for _, a := range args {
		if p, ok := strings.CutPrefix(a, riderWebRTCFlag); ok && p != "" {
			return p, true
		}
	}
	return "", false
}

// riderWriteWebRTCPref puts the WebRTC policy into the profile's preferences,
// which is where Chrome actually reads it. The flag alone was measured doing
// nothing in Chrome 156 --headless=new: a page in a peer ride got a host and an
// srflx candidate (this machine's public address) and sent STUN straight out,
// past the proxy. With webrtc.ip_handling_policy in Default/Preferences the same
// page got no candidate and sent no packet
// (TestAgainstRealChromeAPeerRideGathersNoICECandidates). The flag is kept too:
// it is honoured by non-headless Chrome.
//
// Chrome rewrites the file on exit, so an existing one is merged into, not
// replaced; one that cannot be read as JSON stops the launch rather than being
// overwritten, because a ride without the policy is the leak this prevents.
func riderWriteWebRTCPref(profileDir, policy string) error {
	dir := filepath.Join(profileDir, "Default")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create ride profile %s: %w", dir, err)
	}
	path := filepath.Join(dir, "Preferences")
	prefs := map[string]any{}
	if data, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(data, &prefs); err != nil {
			return fmt.Errorf("ride profile preferences %s are not JSON, so the WebRTC policy cannot be "+
				"added to them and the browser was not started: %w", path, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read ride profile preferences %s: %w", path, err)
	}
	webrtc, _ := prefs["webrtc"].(map[string]any)
	if webrtc == nil {
		webrtc = map[string]any{}
	}
	webrtc["ip_handling_policy"] = policy
	prefs["webrtc"] = webrtc
	out, err := json.Marshal(prefs)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, out, 0o600); err != nil {
		return fmt.Errorf("write the WebRTC policy into %s: %w", path, err)
	}
	return nil
}

// riderDeps are the things riderStartWith reaches outside the process for, held
// in one struct so a test can supply each and exercise the ordering and the
// cleanup, which are where the promises of this file are kept or broken. A suite
// of fakes proves the logic around the seams and nothing about what is plugged
// into them, so riderProd is pinned field by field and driven end to end against
// a fake CDP server (riderapi_wiring_test.go).
type riderDeps struct {
	engagement  func() string
	findBrowser func() (path, kind string, err error)
	launch      func(browser, profileDir string, extra []string) (int, *os.Process, <-chan struct{}, error)
	connect     func(ctx context.Context, port int) (*tunnel.CDPClient, error)
	verify      func(ctx context.Context, c *tunnel.CDPClient) (string, error)
	direct      func(ctx context.Context) (string, error)
}

func riderConnect(ctx context.Context, port int) (*tunnel.CDPClient, error) {
	c := tunnel.NewCDPClient(port)
	if err := c.Connect(ctx); err != nil {
		return nil, err
	}
	return c, nil
}

var riderProd = riderDeps{
	engagement: getActiveEngagement,
	// FindBrowser, not FindChrome: it is what tunnel's own launcher uses and it
	// falls back to Edge, so a console with Edge and no Chrome can still ride.
	findBrowser: tunnel.FindBrowser,
	launch:      riderLaunch,
	connect:     riderConnect,
	verify:      riderVerifyEgress,
	direct:      riderDirectEgress,
}

func riderStart(e Egress) (*riderSession, error) { return riderStartWith(e, riderProd) }

func riderStartWith(e Egress, d riderDeps) (*riderSession, error) {
	extra, err := riderProxyArgs(e)
	if err != nil {
		return nil, err
	}
	eng := d.engagement()
	if eng == "" {
		return nil, errors.New("no active engagement: the ride profile lives under the " +
			"engagement directory so it is kept with, and removed with, that engagement's work; " +
			"switch to an engagement first")
	}
	release, err := riderReserveStart()
	if err != nil {
		return nil, err
	}
	defer release()
	riderSweepStale(eng)
	browser, kind, err := d.findBrowser()
	if err != nil {
		return nil, fmt.Errorf("no Chrome or Edge to drive (looked for both): %w", err)
	}
	id, err := newRiderID()
	if err != nil {
		return nil, fmt.Errorf("session id: %w", err)
	}
	profile, err := engagement.Path(eng, filepath.Join("rider", id))
	if err != nil {
		return nil, err
	}
	port, proc, exited, err := d.launch(browser, profile, extra)
	if err != nil {
		return nil, err
	}
	s := &riderSession{ID: id, Proc: proc, ProfileDir: profile, Port: port,
		BrowserKind: kind, Started: time.Now(), done: make(chan struct{}), verify: d.verify}
	go func() {
		<-exited
		close(s.done)
		// A browser that dies on its own still owns a profile; end the session
		// so it is deleted. A no-op when an explicit end got there first.
		riderEnd(id)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := d.connect(ctx, port)
	if err != nil {
		_ = proc.Kill()
		// Bounded like riderEnd's wait: a browser that will not die must not
		// hang the request forever, and the profile is removed either way.
		select {
		case <-s.done:
		case <-time.After(10 * time.Second):
		}
		os.RemoveAll(profile)
		return nil, fmt.Errorf("connect to the ride browser: %w", err)
	}
	s.mu.Lock()
	s.Client = c
	s.mu.Unlock()
	eg := riderMeasureEgress(ctx, e,
		func(ctx context.Context) (string, error) { return d.verify(ctx, c) }, d.direct)
	s.mu.Lock()
	s.Egress = eg
	s.mu.Unlock()

	riderMu.Lock()
	riderSessions[id] = s
	riderMu.Unlock()
	select {
	case <-s.done:
		// The browser died while the egress was being checked, before the
		// session was registered, so the watcher found nothing to clean up.
		riderEnd(id)
		return nil, errors.New("the ride browser exited during start-up")
	default:
	}
	return s, nil
}

// registerRiderHandlers wires the Session Rider API.
func registerRiderHandlers(mux *http.ServeMux) {
	mux.HandleFunc("/api/rider/start", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		if r.Method != http.MethodPost {
			enc.Encode(map[string]any{"error": "POST only"})
			return
		}
		if !riderBodyIsJSON(r, enc) {
			return
		}
		var e Egress
		if err := json.NewDecoder(r.Body).Decode(&e); err != nil {
			enc.Encode(map[string]any{"error": "invalid request body: " + err.Error()})
			return
		}
		s, err := riderStart(e)
		if err != nil {
			enc.Encode(map[string]any{"error": err.Error()})
			return
		}
		s.mu.Lock()
		eg := s.Egress
		s.mu.Unlock()
		if auditLog != nil {
			// The egress endpoint is in the record: the check is a request to a
			// third party and the log should say so.
			auditLog.Log(audit.EventExternalTool, e.Peer, "rider-start",
				fmt.Sprintf("session=%s mode=%s measured=%q direct=%q comparison=%s leak=%t verified=%t endpoint=%s",
					s.ID, e.Mode, eg.Measured, eg.Direct, eg.Comparison,
					eg.Leak, eg.Verified, riderEgressEndpoint))
		}
		enc.Encode(map[string]any{"session": s.ID, "port": s.Port, "browser": s.BrowserKind,
			"egress": eg, "warning": eg.LeakWarning})
	})

	mux.HandleFunc("/api/rider/apply", handleRiderApply)
	mux.HandleFunc("/api/rider/stream", handleRiderStream)
	mux.HandleFunc("/api/rider/input", handleRiderInput)
	mux.HandleFunc("/api/rider/navigate", handleRiderNavigate)
	mux.HandleFunc("/api/rider/cookies", handleRiderCookies)
	mux.HandleFunc("/api/rider/storage", handleRiderStorage)
	mux.HandleFunc("/api/rider/finder", handleRiderFinder)
	mux.HandleFunc("/api/rider/authtokens", handleRiderAuthTokens)
	mux.HandleFunc("/rider", handleRiderPage)

	mux.HandleFunc("/api/rider/end", func(w http.ResponseWriter, r *http.Request) {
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
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			enc.Encode(map[string]any{"error": "invalid request body: " + err.Error()})
			return
		}
		if !riderEnd(req.Session) {
			enc.Encode(map[string]any{"error": fmt.Sprintf("no ride session %q (already ended?)", req.Session)})
			return
		}
		if auditLog != nil {
			auditLog.Log(audit.EventExternalTool, "", "rider-end", "session="+req.Session)
		}
		enc.Encode(map[string]any{"ended": req.Session})
	})
}
