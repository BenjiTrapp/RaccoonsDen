package recon

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/masterzen/winrm"
	"github.com/masterzen/winrm/soap"

	"internal/sync-mesh/pkg/ntlmv2"
)

// WinRM pass-the-hash transport.
//
// masterzen/winrm's own NTLM path wraps the HTTP transport with
// github.com/Azure/go-ntlmssp, which derives the response key from a PLAINTEXT
// password and offers no way to inject an NT hash — which is why PtH was a
// documented rest-gap here while the SMB client supported it all along.
//
// The library's `Parameters.TransportDecorator` hook lets us supply our own
// `winrm.Transporter` instead, so this file implements the two methods that
// interface requires and routes the HTTP leg through pkg/ntlmv2 (MS-NLMP NTLMv2,
// KAT-verified, hash-or-password). Nothing in the library is forked or patched.
//
// `Post` mirrors the vendored `clientRequest.Post` semantics deliberately — same
// content type, same "must be application/soap+xml" response check, same
// non-200-becomes-an-error behaviour — because the WS-Management layer above it
// depends on exactly those. The one difference: it does NOT set HTTP Basic
// credentials on the request (the library does that so go-ntlmssp can read the
// password back out of the header; we already hold the credential).

// pthTransporter is a winrm.Transporter that authenticates with NTLMv2 from an NT
// hash or a password.
type pthTransporter struct {
	creds ntlmv2.Credentials
	dial  func(network, addr string) (net.Conn, error)
	rt    http.RoundTripper
	// url is derived in Transport(): winrm.Client keeps its URL unexported and
	// Endpoint.url() is unexported too, so the endpoint URL is rebuilt here with
	// the same shape the library uses (scheme://host:port/wsman).
	url string
}

// Transport builds the HTTP stack for one endpoint: the TCP dialer (honouring a
// `--via` mesh tunnel), the TLS config, and the NTLM negotiator on top.
func (p *pthTransporter) Transport(endpoint *winrm.Endpoint) error {
	dial := (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).Dial
	if p.dial != nil {
		dial = p.dial
	}
	base := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		//nolint:gosec // G402: --insecure is an explicit lab opt-in, surfaced at the command layer
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: endpoint.Insecure,
			ServerName:         endpoint.TLSServerName,
		},
		Dial:                  dial,
		ResponseHeaderTimeout: endpoint.Timeout,
		// NTLM authenticates the CONNECTION: keep-alives must stay on and one idle
		// connection per host is enough for the three-leg handshake.
		MaxIdleConnsPerHost: 2,
	}
	if len(endpoint.CACert) > 0 {
		pool, err := caPool(endpoint.CACert)
		if err != nil {
			return err
		}
		base.TLSClientConfig.RootCAs = pool
	}
	p.rt = &ntlmv2.Negotiator{Transport: base, Creds: p.creds}
	p.url = endpointURL(endpoint)
	return nil
}

// endpointURL mirrors the vendored (unexported) Endpoint.url().
func endpointURL(ep *winrm.Endpoint) string {
	scheme := "http"
	if ep.HTTPS {
		scheme = "https"
	}
	u := &url.URL{
		Scheme: scheme,
		Host:   net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port)),
		Path:   "/wsman",
	}
	return u.String()
}

// caPool builds a cert pool from PEM bytes (the library's readCACerts is
// unexported).
func caPool(pem []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("winrm: no usable certificate found in the supplied CA PEM")
	}
	return pool, nil
}

// Post sends one SOAP envelope and returns the response body.
func (p *pthTransporter) Post(_ *winrm.Client, request *soap.SoapMessage) (string, error) {
	if p.rt == nil || p.url == "" {
		return "", fmt.Errorf("winrm: transport not initialised")
	}
	req, err := http.NewRequest(http.MethodPost, p.url, strings.NewReader(request.String()))
	if err != nil {
		return "", fmt.Errorf("winrm: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/soap+xml;charset=UTF-8")

	resp, err := p.rt.RoundTrip(req)
	if err != nil {
		return "", fmt.Errorf("winrm: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, readErr := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		// 401 here means the credential was refused — the single most common real
		// failure, so name it instead of dumping a SOAP fault.
		if resp.StatusCode == http.StatusUnauthorized {
			return "", fmt.Errorf("winrm: authentication failed (401) — wrong hash/password, " +
				"wrong domain (try --domain), or NTLM disabled on the target")
		}
		return "", fmt.Errorf("winrm: http error %d: %s", resp.StatusCode, truncate(string(raw), 512))
	}
	if readErr != nil {
		return "", fmt.Errorf("winrm: read response: %w", readErr)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "application/soap+xml") {
		return "", fmt.Errorf("winrm: unexpected content type %q (not a WS-Management endpoint?)", ct)
	}
	return string(raw), nil
}

// newPTHTransportDecorator returns the TransportDecorator for a hash- or
// password-authenticated NTLMv2 session.
func newPTHTransportDecorator(cfg WinRMDialConfig) func() winrm.Transporter {
	creds := ntlmv2.Credentials{
		User:     cfg.User,
		Domain:   cfg.Domain,
		Password: cfg.Password,
		NTHash:   cfg.NTHash,
	}
	dial := cfg.Dial
	return func() winrm.Transporter {
		return &pthTransporter{creds: creds, dial: dial}
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
