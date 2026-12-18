package bluecheck

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"internal/sync-mesh/pkg/transport"
)

// postWebhook POSTs a JSON alert to a user-supplied incoming-webhook URL. It builds
// the payload shape expected by the given platform and never logs the URL (which
// embeds a secret token). The uTLS/Chrome transport is used for https targets.
func postWebhook(ctx context.Context, wh Webhook, msg string) error {
	payload, err := webhookPayload(wh.Type, msg)
	if err != nil {
		return err
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, wh.URL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("webhook %s: %w", maskURL(wh.URL), err)
	}
	req.Header.Set("Content-Type", "application/json")

	host := ""
	if u, e := url.Parse(wh.URL); e == nil {
		host = u.Hostname()
	}
	client := &http.Client{Timeout: 15 * time.Second, Transport: transport.NewHybridRoundTripper(host)}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("webhook %s: %w", maskURL(wh.URL), err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))

	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("webhook %s: status %d", maskURL(wh.URL), resp.StatusCode)
	}
	return nil
}

// webhookPayload returns the JSON body for the given platform's incoming webhook.
func webhookPayload(kind, msg string) (any, error) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "slack":
		return map[string]any{"text": msg}, nil
	case "discord":
		return map[string]any{"content": msg}, nil
	case "teams":
		// Legacy Office 365 connector "MessageCard" shape.
		return map[string]any{
			"@type":    "MessageCard",
			"@context": "https://schema.org/extensions",
			"text":     msg,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported webhook type %q", kind)
	}
}
