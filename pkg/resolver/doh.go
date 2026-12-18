package resolver

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"internal/sync-mesh/pkg/logger"
	"internal/sync-mesh/pkg/transport"
)

const (
	defaultDoHEndpoint = "https://cloudflare-dns.com/dns-query"
	dnsTimeout         = 5 * time.Second
)

type DoHResolver struct {
	endpoint string
	client   *http.Client
}

func NewDoHResolver(endpoint string) *DoHResolver {
	if endpoint == "" {
		endpoint = defaultDoHEndpoint
	}
	return &DoHResolver{
		endpoint: endpoint,
		client:   dohHTTPClient(endpoint),
	}
}

// dohHTTPClient builds the client used for DoH queries. An https endpoint (the
// normal case) is dialed through the Chrome-mimicking uTLS RoundTripper
// (blueprint Module F) so DNS-over-HTTPS carries the SAME JA3/JA4 + User-Agent
// as the rest of the mesh traffic — closing the "DoH uses a stock http.Client"
// fingerprint-mismatch rest-gap. The SNI is the endpoint host (e.g.
// cloudflare-dns.com), which is exactly what a browser doing DoH presents, so
// there is no SNI/host mismatch to reconcile here. A plain http:// endpoint
// (local testing only — the uTLS RoundTripper is https-only) falls back to the
// stdlib client.
func dohHTTPClient(endpoint string) *http.Client {
	if u, err := url.Parse(endpoint); err == nil && u.Scheme == "https" {
		return transport.NewUTLSRoundTripper(u.Hostname()).StdClient(dnsTimeout)
	}
	return &http.Client{Timeout: dnsTimeout}
}

func (r *DoHResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	for _, qtype := range []uint16{1, 28} { // A and AAAA
		addrs, err := r.query(ctx, host, qtype)
		if err == nil && len(addrs) > 0 {
			return addrs, nil
		}
	}
	return nil, fmt.Errorf("doh: no records for %s", host)
}

// LookupTXT resolves the TXT records for a domain via DoH. Each returned
// string is the concatenation of the character-strings in a single TXT record.
// Used as a covert dead-drop channel (encrypted bootstrap payloads in TXT).
func (r *DoHResolver) LookupTXT(ctx context.Context, domain string) ([]string, error) {
	txts, err := r.query(ctx, domain, 16) // TXT
	if err != nil {
		return nil, err
	}
	if len(txts) == 0 {
		return nil, fmt.Errorf("doh: no TXT records for %s", domain)
	}
	return txts, nil
}

func (r *DoHResolver) query(ctx context.Context, name string, qtype uint16) ([]string, error) {
	wire := buildDNSQuery(name, qtype)
	encoded := base64.RawURLEncoding.EncodeToString(wire)

	url := r.endpoint + "?dns=" + encoded
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-message")

	resp, err := r.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("doh: status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	return parseDNSResponse(body, qtype)
}

func (r *DoHResolver) NetResolver() *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return nil, fmt.Errorf("doh resolver does not use UDP")
		},
	}
}

func (r *DoHResolver) InstallGlobal() {
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return &dohConn{resolver: r, ctx: ctx}, nil
		},
	}
	logger.Debug("DoH resolver installed (endpoint=%s)", r.endpoint)
}

type dohConn struct {
	resolver *DoHResolver
	ctx      context.Context
	buf      []byte
}

func (c *dohConn) Read(b []byte) (int, error) {
	if len(c.buf) > 0 {
		n := copy(b, c.buf)
		c.buf = c.buf[n:]
		return n, nil
	}
	return 0, io.EOF
}

func (c *dohConn) Write(b []byte) (int, error) {
	if len(b) < 12 {
		return 0, fmt.Errorf("dns query too short")
	}

	encoded := base64.RawURLEncoding.EncodeToString(b)
	url := c.resolver.endpoint + "?dns=" + encoded
	req, err := http.NewRequestWithContext(c.ctx, "GET", url, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/dns-message")

	resp, err := c.resolver.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, err
	}
	c.buf = body
	return len(b), nil
}

func (c *dohConn) Close() error                       { return nil }
func (c *dohConn) LocalAddr() net.Addr                { return nil }
func (c *dohConn) RemoteAddr() net.Addr               { return nil }
func (c *dohConn) SetDeadline(t time.Time) error      { return nil }
func (c *dohConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *dohConn) SetWriteDeadline(t time.Time) error { return nil }

func buildDNSQuery(name string, qtype uint16) []byte {
	var buf []byte
	// Transaction ID
	buf = append(buf, 0x00, 0x00)
	// Flags: standard query, recursion desired
	buf = append(buf, 0x01, 0x00)
	// Questions: 1
	buf = append(buf, 0x00, 0x01)
	// Answer/Authority/Additional: 0
	buf = append(buf, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)

	// Encode domain name
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 {
			continue
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, []byte(label)...)
	}
	buf = append(buf, 0x00) // root label

	// QTYPE
	buf = append(buf, byte(qtype>>8), byte(qtype&0xff))
	// QCLASS: IN
	buf = append(buf, 0x00, 0x01)

	return buf
}

func parseDNSResponse(data []byte, qtype uint16) ([]string, error) {
	if len(data) < 12 {
		return nil, fmt.Errorf("dns response too short")
	}

	ancount := int(data[6])<<8 | int(data[7])
	if ancount == 0 {
		return nil, nil
	}

	offset := 12
	// Skip question section
	for offset < len(data) {
		if data[offset] == 0 {
			offset += 5 // null byte + qtype(2) + qclass(2)
			break
		}
		if data[offset]&0xC0 == 0xC0 {
			offset += 6 // pointer(2) + qtype(2) + qclass(2)
			break
		}
		offset += int(data[offset]) + 1
	}

	var addrs []string
	for i := 0; i < ancount && offset < len(data); i++ {
		// Skip name (pointer or labels)
		if offset >= len(data) {
			break
		}
		if data[offset]&0xC0 == 0xC0 {
			offset += 2
		} else {
			for offset < len(data) && data[offset] != 0 {
				offset += int(data[offset]) + 1
			}
			offset++
		}

		if offset+10 > len(data) {
			break
		}

		rtype := uint16(data[offset])<<8 | uint16(data[offset+1])
		rdlen := int(data[offset+8])<<8 | int(data[offset+9])
		offset += 10

		if offset+rdlen > len(data) {
			break
		}

		if rtype == 1 && rdlen == 4 { // A record
			addrs = append(addrs, fmt.Sprintf("%d.%d.%d.%d", data[offset], data[offset+1], data[offset+2], data[offset+3]))
		} else if rtype == 28 && rdlen == 16 { // AAAA record
			ip := net.IP(data[offset : offset+16])
			addrs = append(addrs, ip.String())
		} else if rtype == 16 { // TXT record: one or more <len-byte><string> segments
			var txt []byte
			p := offset
			for p < offset+rdlen {
				slen := int(data[p])
				p++
				if p+slen > offset+rdlen {
					break
				}
				txt = append(txt, data[p:p+slen]...)
				p += slen
			}
			addrs = append(addrs, string(txt))
		}

		offset += rdlen
	}

	return addrs, nil
}
