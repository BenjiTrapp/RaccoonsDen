package egress

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// azureCreds obtains and caches AAD access tokens via the client-credentials flow
// (app registration with a secret). Scope is the ARM resource. No Azure SDK.
type azureCreds struct {
	tenant       string
	clientID     string
	clientSecret string
	loginBase    string // "https://login.microsoftonline.com" (overridable in tests)
	scope        string // "https://management.azure.com/.default"
	now          func() time.Time

	mu     sync.Mutex
	token  string
	expiry time.Time
}

func newAzureCreds(tenant, clientID, clientSecret string) (*azureCreds, error) {
	if tenant == "" || clientID == "" || clientSecret == "" {
		return nil, fmt.Errorf("azure: tenant, client id and client secret are required")
	}
	return &azureCreds{
		tenant:       tenant,
		clientID:     clientID,
		clientSecret: clientSecret,
		loginBase:    "https://login.microsoftonline.com",
		scope:        "https://management.azure.com/.default",
		now:          time.Now,
	}, nil
}

// Token returns a valid ARM bearer token, refreshing within 60s of expiry.
func (c *azureCreds) Token(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && c.now().Before(c.expiry.Add(-60*time.Second)) {
		return c.token, nil
	}
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {c.clientID},
		"client_secret": {c.clientSecret},
		"scope":         {c.scope},
	}
	tokenURL := fmt.Sprintf("%s/%s/oauth2/v2.0/token", strings.TrimRight(c.loginBase, "/"), c.tenant)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	body, code, err := doHTTP(ctx, nil, req)
	if err != nil {
		return "", fmt.Errorf("azure token: %w", err)
	}
	if code != 200 {
		return "", apiError("azure token", code, body)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		return "", fmt.Errorf("azure token: parse: %w", err)
	}
	if tok.AccessToken == "" {
		return "", fmt.Errorf("azure token: empty access_token")
	}
	ttl := tok.ExpiresIn
	if ttl <= 0 {
		ttl = 3600
	}
	c.token = tok.AccessToken
	c.expiry = c.now().Add(time.Duration(ttl) * time.Second)
	return c.token, nil
}
