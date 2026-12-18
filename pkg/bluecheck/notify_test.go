package bluecheck

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPostWebhook_Payloads(t *testing.T) {
	for _, tc := range []struct {
		kind    string
		wantKey string
	}{
		{"slack", "text"},
		{"discord", "content"},
		{"teams", "text"},
	} {
		var got map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				t.Errorf("%s: expected POST, got %s", tc.kind, r.Method)
			}
			body, _ := io.ReadAll(r.Body)
			json.Unmarshal(body, &got)
			w.WriteHeader(200)
		}))
		defer srv.Close()

		err := postWebhook(context.Background(), Webhook{Type: tc.kind, URL: srv.URL}, "hello")
		if err != nil {
			t.Fatalf("%s: postWebhook error: %v", tc.kind, err)
		}
		if got[tc.wantKey] != "hello" {
			t.Errorf("%s: expected %s=hello, got %#v", tc.kind, tc.wantKey, got)
		}
		if tc.kind == "teams" && got["@type"] != "MessageCard" {
			t.Errorf("teams payload missing MessageCard @type: %#v", got)
		}
	}
}

func TestPostWebhook_UnsupportedType(t *testing.T) {
	if err := postWebhook(context.Background(), Webhook{Type: "irc", URL: "http://x"}, "m"); err == nil {
		t.Errorf("expected error for unsupported webhook type")
	}
}

func TestPostWebhook_Non2xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	defer srv.Close()
	// Include a secret token in the path; the error must not leak it.
	err := postWebhook(context.Background(), Webhook{Type: "slack", URL: srv.URL + "/services/T000/B000/SECRETTOKEN"}, "m")
	if err == nil {
		t.Fatalf("expected error on 500")
	}
	if strings.Contains(err.Error(), "SECRETTOKEN") {
		t.Errorf("error leaked webhook token: %q", err.Error())
	}
}

func TestMaskURL(t *testing.T) {
	masked := maskURL("https://hooks.slack.com/services/T000/B000/XXXXsecretXXXX")
	if masked != "https://hooks.slack.com/…" {
		t.Errorf("unexpected mask: %q", masked)
	}
	if strings.Contains(masked, "XXXXsecretXXXX") {
		t.Errorf("mask leaked the token: %q", masked)
	}
}
