package relayscan

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestProbeHTTPNTLM(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("WWW-Authenticate", "Negotiate")
		w.Header().Add("WWW-Authenticate", "NTLM")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	res, err := ProbeHTTPNTLM(srv.URL, 3*time.Second)
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if !res.NTLM || !res.Negotiate {
		t.Fatalf("expected NTLM+Negotiate, got %+v", res)
	}
	if !res.Relayable() {
		t.Fatal("NTLM endpoint must be relayable (pending EPA)")
	}
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", res.StatusCode)
	}
}

func TestProbeHTTPNoNTLM(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	res, err := ProbeHTTPNTLM(srv.URL, 3*time.Second)
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if res.Relayable() {
		t.Fatal("plain 200 endpoint must not be relayable")
	}
}

func TestProbeHTTPSSelfSigned(t *testing.T) {
	// InsecureSkipVerify path: a TLS server with a self-signed cert must still
	// be probed (relay targets commonly use internal certs).
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", "NTLM")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	res, err := ProbeHTTPNTLM(srv.URL, 3*time.Second)
	if err != nil {
		t.Fatalf("probe https: %v", err)
	}
	if !res.NTLM {
		t.Fatal("NTLM not detected over self-signed TLS")
	}
}
