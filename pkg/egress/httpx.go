package egress

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// httpClient is the shared control-plane client for cloud REST calls. It is a
// package var so tests can point it at an httptest server transport if needed;
// providers usually just use it directly.
var httpClient = &http.Client{Timeout: 30 * time.Second}

// doHTTP performs req and returns (body, status, err). Body is capped at 4 MiB —
// control-plane JSON is small; deployed proxies never ride this path.
func doHTTP(ctx context.Context, client *http.Client, req *http.Request) ([]byte, int, error) {
	if client == nil {
		client = httpClient
	}
	resp, err := client.Do(req.WithContext(ctx))
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return body, resp.StatusCode, err
}

// jsonRequest builds a JSON request (nil body → no body) with the bearer token set.
func jsonRequest(ctx context.Context, method, url, token string, body any) (*http.Request, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rdr = strings.NewReader(string(b))
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rdr)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req, nil
}

// snippet trims a body for error messages.
func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 240 {
		return s[:240] + "…"
	}
	return s
}

// apiError formats a non-2xx control-plane response.
func apiError(what string, code int, body []byte) error {
	return fmt.Errorf("%s: status %d: %s", what, code, snippet(body))
}
