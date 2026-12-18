package evasion

import (
	"strings"
	"testing"
)

func TestNetworkFromBurp_OriginForm(t *testing.T) {
	raw := "POST /gtm/collect?v=2&tid=G-XYZ HTTP/1.1\r\n" +
		"Host: www.google-analytics.com:443\r\n" +
		"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36\r\n" +
		"Accept: */*\r\n" +
		"Accept-Encoding: gzip, deflate\r\n" +
		"Content-Length: 42\r\n" +
		"Connection: close\r\n" +
		"\r\n" +
		"payload=body&should=beignored"

	nc, notes, err := NetworkFromBurp(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if nc.PollURL != "https://www.google-analytics.com:443/gtm/collect" {
		t.Errorf("poll_url = %q, want the host+path without query", nc.PollURL)
	}
	if nc.TLSMimicSNI != "www.google-analytics.com" {
		t.Errorf("tls_mimic_sni = %q, want host without port", nc.TLSMimicSNI)
	}
	if !strings.HasPrefix(nc.UserAgent, "Mozilla/5.0") {
		t.Errorf("user_agent not captured: %q", nc.UserAgent)
	}
	if nc.TLSHello != "chrome" {
		t.Errorf("tls_hello = %q, want chrome inferred from UA", nc.TLSHello)
	}
	// Kept headers: Accept, Accept-Encoding. Dropped: Host, User-Agent,
	// Content-Length, Connection.
	if _, ok := nc.Headers["Accept"]; !ok {
		t.Errorf("Accept header should be kept, got %v", nc.Headers)
	}
	for _, bad := range []string{"Host", "User-Agent", "Content-Length", "Connection"} {
		if _, ok := nc.Headers[bad]; ok {
			t.Errorf("%s must be dropped from headers, got %v", bad, nc.Headers)
		}
	}
	// The query string drop must be surfaced as a note.
	if !hasNote(notes, "query string") {
		t.Errorf("expected a note about the dropped query string, got %v", notes)
	}
}

func TestNetworkFromBurp_AbsoluteForm(t *testing.T) {
	raw := "GET https://cdn.example.com/beacon HTTP/1.1\n" +
		"User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:126.0) Gecko/20100101 Firefox/126.0\n" +
		"Accept-Language: en-US\n\n"
	nc, _, err := NetworkFromBurp(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if nc.PollURL != "https://cdn.example.com/beacon" {
		t.Errorf("poll_url = %q", nc.PollURL)
	}
	if nc.TLSMimicSNI != "cdn.example.com" {
		t.Errorf("tls_mimic_sni = %q", nc.TLSMimicSNI)
	}
	if nc.TLSHello != "firefox" {
		t.Errorf("tls_hello = %q, want firefox", nc.TLSHello)
	}
}

func TestNetworkFromBurp_Errors(t *testing.T) {
	if _, _, err := NetworkFromBurp("   \n\n"); err == nil {
		t.Error("empty input should error")
	}
	if _, _, err := NetworkFromBurp("HTTP/1.1 200 OK\nServer: nginx\n\n"); err == nil {
		t.Error("a pasted response should error")
	}
	// Origin-form with no Host header cannot resolve a target.
	if _, _, err := NetworkFromBurp("GET /x HTTP/1.1\nAccept: */*\n\n"); err == nil {
		t.Error("origin-form without a Host header should error")
	}
}

func hasNote(notes []string, substr string) bool {
	for _, n := range notes {
		if strings.Contains(n, substr) {
			return true
		}
	}
	return false
}
