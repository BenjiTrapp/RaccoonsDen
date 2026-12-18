package osint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHIBPAccount(t *testing.T) {
	var gotKey string
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v3/breachedaccount/", func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("hibp-api-key")
		w.Write([]byte(`[{"Name":"Adobe","Title":"Adobe","Domain":"adobe.com","BreachDate":"2013-10-04","PwnCount":152445165,"DataClasses":["Email addresses","Password hints","Passwords"],"IsVerified":true,"IsSensitive":false}]`))
	})
	mux.HandleFunc("/api/v3/pasteaccount/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[{"Source":"Pastebin","Id":"abc123","Title":"leak","Date":"2015-01-01T00:00:00Z","EmailCount":420}]`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := &http.Client{Transport: rewriteHost(srv.URL), Timeout: 5 * time.Second}

	res := HIBP(context.Background(), c, "test@example.com", "testkey")
	if res.Kind != "account" {
		t.Fatalf("kind = %q, want account", res.Kind)
	}
	if gotKey != "testkey" {
		t.Errorf("hibp-api-key header not sent, got %q", gotKey)
	}
	if len(res.Breaches) != 1 || res.Breaches[0].Name != "Adobe" || !res.Breaches[0].Verified {
		t.Errorf("breach not parsed: %+v", res.Breaches)
	}
	if len(res.Breaches[0].DataClasses) != 3 {
		t.Errorf("dataclasses wrong: %+v", res.Breaches[0].DataClasses)
	}
	if len(res.Pastes) != 1 || res.Pastes[0].Source != "Pastebin" || res.Pastes[0].EmailCount != 420 {
		t.Errorf("paste not parsed: %+v", res.Pastes)
	}
}

func TestHIBPAccountClean(t *testing.T) {
	mux := http.NewServeMux()
	// 404 is HIBP's "no breaches / no pastes" — must be a clean result, not error.
	mux.HandleFunc("/api/v3/breachedaccount/", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) })
	mux.HandleFunc("/api/v3/pasteaccount/", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := &http.Client{Transport: rewriteHost(srv.URL), Timeout: 5 * time.Second}

	res := HIBP(context.Background(), c, "clean@example.com", "testkey")
	if len(res.Breaches) != 0 || len(res.Pastes) != 0 {
		t.Errorf("expected clean, got %+v", res)
	}
	if len(res.Errors) != 0 {
		t.Errorf("404 must not be an error: %v", res.Errors)
	}
	if res.Note == "" {
		t.Errorf("clean result should carry a note")
	}
}

func TestHIBPAccountNoKey(t *testing.T) {
	// No key + an email target → honest error, no HTTP call attempted.
	c := &http.Client{Transport: rewriteHost("http://127.0.0.1:0"), Timeout: time.Second}
	res := HIBP(context.Background(), c, "test@example.com", "")
	if len(res.Errors) != 1 {
		t.Fatalf("expected one honest error, got %v", res.Errors)
	}
	if len(res.Breaches) != 0 {
		t.Errorf("should not have fetched anything: %+v", res.Breaches)
	}
}

func TestHIBPDomain(t *testing.T) {
	var sawQuery string
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v3/breaches", func(w http.ResponseWriter, r *http.Request) {
		sawQuery = r.URL.Query().Get("Domain")
		w.Write([]byte(`[{"Name":"Adobe","Title":"Adobe","Domain":"adobe.com","BreachDate":"2013-10-04","PwnCount":152445165,"IsVerified":true}]`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := &http.Client{Transport: rewriteHost(srv.URL), Timeout: 5 * time.Second}

	// Domain path is keyless — pass an empty key on purpose.
	res := HIBP(context.Background(), c, "adobe.com", "")
	if res.Kind != "domain" || !res.Keyless {
		t.Fatalf("kind/keyless wrong: %s keyless=%v", res.Kind, res.Keyless)
	}
	if sawQuery != "adobe.com" {
		t.Errorf("Domain query param wrong: %q", sawQuery)
	}
	if len(res.Breaches) != 1 || res.Breaches[0].Name != "Adobe" {
		t.Errorf("domain breach not parsed: %+v", res.Breaches)
	}
}
