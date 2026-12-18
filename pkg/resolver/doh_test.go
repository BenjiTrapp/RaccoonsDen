package resolver

import (
	"net/http"
	"testing"

	"internal/sync-mesh/pkg/transport"
)

func TestBuildDNSQuery_Format(t *testing.T) {
	q := buildDNSQuery("example.com", 1)
	if len(q) < 12 {
		t.Fatalf("query too short: %d bytes", len(q))
	}
	// Check header: flags should be 0x0100 (recursion desired)
	if q[2] != 0x01 || q[3] != 0x00 {
		t.Errorf("flags = 0x%02x%02x, want 0x0100", q[2], q[3])
	}
	// Check QDCOUNT = 1
	if q[4] != 0x00 || q[5] != 0x01 {
		t.Errorf("qdcount = %d, want 1", int(q[4])<<8|int(q[5]))
	}
}

func TestBuildDNSQuery_AAAA(t *testing.T) {
	q := buildDNSQuery("example.com", 28)
	if len(q) < 12 {
		t.Fatalf("query too short: %d bytes", len(q))
	}
	// Last 4 bytes: QTYPE(2) + QCLASS(2)
	qtype := uint16(q[len(q)-4])<<8 | uint16(q[len(q)-3])
	if qtype != 28 {
		t.Errorf("qtype = %d, want 28 (AAAA)", qtype)
	}
}

func TestParseDNSResponse_TooShort(t *testing.T) {
	_, err := parseDNSResponse([]byte{0, 1, 2}, 1)
	if err == nil {
		t.Error("expected error for short response")
	}
}

func TestParseDNSResponse_NoAnswers(t *testing.T) {
	// Valid header with ANCOUNT=0
	resp := make([]byte, 12)
	addrs, err := parseDNSResponse(resp, 1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(addrs) != 0 {
		t.Errorf("expected no addresses, got %v", addrs)
	}
}

func TestNewDoHResolver_DefaultEndpoint(t *testing.T) {
	r := NewDoHResolver("")
	if r.endpoint != defaultDoHEndpoint {
		t.Errorf("endpoint = %q, want %q", r.endpoint, defaultDoHEndpoint)
	}
}

func TestNewDoHResolver_CustomEndpoint(t *testing.T) {
	r := NewDoHResolver("https://dns.google/dns-query")
	if r.endpoint != "https://dns.google/dns-query" {
		t.Errorf("endpoint = %q", r.endpoint)
	}
}

// An https endpoint must be dialed through the uTLS RoundTripper (Chrome JA3),
// not the stock transport — this is the DoH fingerprint-mismatch fix.
func TestNewDoHResolver_HTTPSUsesUTLSTransport(t *testing.T) {
	r := NewDoHResolver("https://cloudflare-dns.com/dns-query")
	if _, ok := r.client.Transport.(*transport.UTLSRoundTripper); !ok {
		t.Errorf("https endpoint: client.Transport = %T, want *transport.UTLSRoundTripper", r.client.Transport)
	}
}

// A plain http endpoint (local testing only — uTLS is https-only) falls back to
// the stdlib transport so it still works.
func TestNewDoHResolver_HTTPUsesStockTransport(t *testing.T) {
	r := NewDoHResolver("http://127.0.0.1:8053/dns-query")
	if rt, ok := r.client.Transport.(*transport.UTLSRoundTripper); ok {
		t.Errorf("http endpoint should NOT use uTLS transport, got %T", rt)
	}
	// The stdlib client leaves Transport nil (uses http.DefaultTransport).
	if r.client.Transport != nil {
		if _, isStd := r.client.Transport.(*http.Transport); !isStd {
			t.Errorf("http endpoint: unexpected transport %T", r.client.Transport)
		}
	}
}
