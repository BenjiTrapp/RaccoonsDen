package egress

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// gcpScope is the OAuth2 scope needed to manage Cloud Run services.
const gcpScope = "https://www.googleapis.com/auth/cloud-platform"

// gcpServiceAccount is the relevant subset of a GCP service-account JSON key file
// (the kind produced by `gcloud iam service-accounts keys create`). The operator
// supplies the key path via -env; it is never logged or persisted by this tool.
type gcpServiceAccount struct {
	Type         string `json:"type"`
	ProjectID    string `json:"project_id"`
	PrivateKeyID string `json:"private_key_id"`
	PrivateKey   string `json:"private_key"` // PEM PKCS#8
	ClientEmail  string `json:"client_email"`
	TokenURI     string `json:"token_uri"`
}

// gcpCreds signs and caches OAuth2 access tokens from a service-account key.
type gcpCreds struct {
	sa  gcpServiceAccount
	key *rsa.PrivateKey
	now func() time.Time // injectable for tests

	mu     sync.Mutex
	token  string
	expiry time.Time
}

// newGCPCreds parses a service-account key JSON blob.
func newGCPCreds(keyJSON []byte) (*gcpCreds, error) {
	var sa gcpServiceAccount
	if err := json.Unmarshal(keyJSON, &sa); err != nil {
		return nil, fmt.Errorf("gcp: parse service-account key: %w", err)
	}
	if sa.ClientEmail == "" || sa.PrivateKey == "" || sa.TokenURI == "" {
		return nil, fmt.Errorf("gcp: service-account key missing client_email/private_key/token_uri")
	}
	key, err := parseRSAPrivateKey(sa.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("gcp: %w", err)
	}
	return &gcpCreds{sa: sa, key: key, now: time.Now}, nil
}

func parseRSAPrivateKey(pemStr string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, fmt.Errorf("private_key: no PEM block")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rk, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("private_key: not RSA")
		}
		return rk, nil
	}
	// Fall back to PKCS#1 for older keys.
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

// Token returns a valid bearer token, refreshing when within 60s of expiry.
func (c *gcpCreds) Token(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && c.now().Before(c.expiry.Add(-60*time.Second)) {
		return c.token, nil
	}
	assertion, err := c.signedJWT()
	if err != nil {
		return "", err
	}
	form := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {assertion},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.sa.TokenURI, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	body, code, err := doHTTP(ctx, nil, req)
	if err != nil {
		return "", fmt.Errorf("gcp token: %w", err)
	}
	if code != 200 {
		return "", apiError("gcp token", code, body)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		return "", fmt.Errorf("gcp token: parse: %w", err)
	}
	if tok.AccessToken == "" {
		return "", fmt.Errorf("gcp token: empty access_token")
	}
	ttl := tok.ExpiresIn
	if ttl <= 0 {
		ttl = 3600
	}
	c.token = tok.AccessToken
	c.expiry = c.now().Add(time.Duration(ttl) * time.Second)
	return c.token, nil
}

// signedJWT builds the RS256-signed bearer assertion.
func (c *gcpCreds) signedJWT() (string, error) {
	now := c.now()
	header := map[string]string{"alg": "RS256", "typ": "JWT", "kid": c.sa.PrivateKeyID}
	claims := map[string]any{
		"iss":   c.sa.ClientEmail,
		"scope": gcpScope,
		"aud":   c.sa.TokenURI,
		"iat":   now.Unix(),
		"exp":   now.Add(time.Hour).Unix(),
	}
	hb, _ := json.Marshal(header)
	cb, _ := json.Marshal(claims)
	signingInput := b64url(hb) + "." + b64url(cb)

	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, c.key, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("gcp jwt sign: %w", err)
	}
	return signingInput + "." + b64url(sig), nil
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
