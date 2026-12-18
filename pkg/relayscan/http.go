package relayscan

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// HTTPResult describes an HTTP(S) endpoint's NTLM posture.
type HTTPResult struct {
	URL          string
	StatusCode   int
	NTLM         bool // WWW-Authenticate offers NTLM
	Negotiate    bool // WWW-Authenticate offers Negotiate (SPNEGO)
	SchemesFound []string
}

// Relayable reports whether the endpoint is a candidate relay target: it demands
// NTLM/Negotiate. Whether the relay actually succeeds depends on EPA/channel
// binding, which cannot be confirmed remotely (documented rest-gap).
func (r *HTTPResult) Relayable() bool { return r != nil && (r.NTLM || r.Negotiate) }

// ProbeHTTPNTLM issues an unauthenticated GET and inspects the 401
// WWW-Authenticate header for NTLM/Negotiate. It does NOT send credentials.
func ProbeHTTPNTLM(rawURL string, timeout time.Duration) (*HTTPResult, error) {
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			// Relay-candidate endpoints frequently use internal/self-signed certs;
			// we only read auth-scheme headers, never content. Rest-gap: no pinning.
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives: true,
		},
		// Do not follow redirects — a 302 to a login page would mask the 401.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("relayscan: bad URL %q: %w", rawURL, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	res := &HTTPResult{URL: rawURL, StatusCode: resp.StatusCode}
	for _, v := range resp.Header.Values("WWW-Authenticate") {
		scheme := strings.Fields(v)
		if len(scheme) == 0 {
			continue
		}
		res.SchemesFound = append(res.SchemesFound, scheme[0])
		switch {
		case strings.EqualFold(scheme[0], "NTLM"):
			res.NTLM = true
		case strings.EqualFold(scheme[0], "Negotiate"):
			res.Negotiate = true
		}
	}
	return res, nil
}
