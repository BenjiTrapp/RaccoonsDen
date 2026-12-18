package egress

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// AWS Signature Version 4 request signing — pure stdlib (crypto/hmac + crypto/sha256),
// no aws-sdk-go. This is the AWS analogue of gcp_auth.go / azure_auth.go: it turns
// static AWS credentials into a signed request for the apigateway / lambda / iam REST
// control planes. Session tokens (STS) are supported. The clock is injectable so tests
// can reproduce a known-answer signature.

const awsAlgorithm = "AWS4-HMAC-SHA256"

// awsCreds holds static AWS credentials plus an injectable clock.
type awsCreds struct {
	accessKey    string
	secretKey    string
	sessionToken string // optional (STS temporary credentials)
	now          func() time.Time
}

// newAWSCreds validates and wraps AWS credentials. Secrets arrive via -env, never argv.
func newAWSCreds(accessKey, secretKey, sessionToken string) (*awsCreds, error) {
	if accessKey == "" || secretKey == "" {
		return nil, fmt.Errorf("aws: access key id and secret access key are required")
	}
	return &awsCreds{
		accessKey:    accessKey,
		secretKey:    secretKey,
		sessionToken: sessionToken,
		now:          time.Now,
	}, nil
}

// signV4 signs req in place for the given service+region. payload is the exact request
// body bytes (nil for an empty body). It sets X-Amz-Date, the optional
// X-Amz-Security-Token, and the Authorization header. x-amz-content-sha256 is NOT sent
// as a header (it is only required by S3); the payload hash still goes into the
// canonical request, so signatures stay valid for apigateway/lambda/iam.
func (c *awsCreds) signV4(req *http.Request, service, region string, payload []byte) {
	t := c.now().UTC()
	amzDate := t.Format("20060102T150405Z")
	dateStamp := t.Format("20060102")

	host := req.URL.Host
	payloadHash := hexSHA256(payload)
	req.Header.Set("X-Amz-Date", amzDate)
	if c.sessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", c.sessionToken)
	}

	// Canonical headers: always host + x-amz-date; content-type when a body type is
	// set; the session token when present. All lower-cased, sorted, trimmed.
	headerVal := map[string]string{
		"host":       host,
		"x-amz-date": amzDate,
	}
	if ct := req.Header.Get("Content-Type"); ct != "" {
		headerVal["content-type"] = ct
	}
	if c.sessionToken != "" {
		headerVal["x-amz-security-token"] = c.sessionToken
	}
	signed := make([]string, 0, len(headerVal))
	for k := range headerVal {
		signed = append(signed, k)
	}
	sort.Strings(signed)
	var canonHeaders strings.Builder
	for _, h := range signed {
		canonHeaders.WriteString(h)
		canonHeaders.WriteByte(':')
		canonHeaders.WriteString(strings.TrimSpace(headerVal[h]))
		canonHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(signed, ";")

	canonReq := strings.Join([]string{
		req.Method,
		canonicalURI(req.URL.Path),
		canonicalQuery(req.URL.RawQuery),
		canonHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	scope := strings.Join([]string{dateStamp, region, service, "aws4_request"}, "/")
	stringToSign := strings.Join([]string{
		awsAlgorithm,
		amzDate,
		scope,
		hexSHA256([]byte(canonReq)),
	}, "\n")

	signingKey := sigV4Key(c.secretKey, dateStamp, region, service)
	signature := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))

	req.Header.Set("Authorization", fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		awsAlgorithm, c.accessKey, scope, signedHeaders, signature))
}

// awsDo builds, SigV4-signs and executes a request to fullURL against service+region,
// returning (body, status, err). contentType/body may be empty/nil.
func (c *awsCreds) awsDo(ctx context.Context, client *http.Client, method, fullURL, service, region, contentType string, body []byte) ([]byte, int, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, rdr)
	if err != nil {
		return nil, 0, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	c.signV4(req, service, region, body)
	return doHTTP(ctx, client, req)
}

// --- SigV4 primitives ---

func hexSHA256(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

// sigV4Key derives the SigV4 signing key (the HMAC chain kDate→kRegion→kService→kSigning).
func sigV4Key(secret, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte("aws4_request"))
}

// awsURIEncode percent-encodes per RFC 3986 the way SigV4 requires. Unreserved chars
// (A-Z a-z 0-9 - _ . ~) pass through; when encodeSlash is false, '/' is preserved (for
// path segments joined by '/').
func awsURIEncode(s string, encodeSlash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
			ch == '-' || ch == '_' || ch == '.' || ch == '~':
			b.WriteByte(ch)
		case ch == '/' && !encodeSlash:
			b.WriteByte(ch)
		default:
			fmt.Fprintf(&b, "%%%02X", ch)
		}
	}
	return b.String()
}

// canonicalURI URI-encodes each path segment (preserving the '/' separators). An empty
// path canonicalizes to "/".
func canonicalURI(path string) string {
	if path == "" || path == "/" {
		return "/"
	}
	segs := strings.Split(path, "/")
	for i, s := range segs {
		segs[i] = awsURIEncode(s, true)
	}
	return strings.Join(segs, "/")
}

// canonicalQuery encodes and sorts the query string as SigV4 requires. Our control-plane
// requests carry parameters (if any) as already-safe ASCII, so re-encoding is a no-op on
// them; the sort+encode keeps arbitrary parameters correct.
func canonicalQuery(raw string) string {
	if raw == "" {
		return ""
	}
	type kv struct{ k, v string }
	var items []kv
	for _, p := range strings.Split(raw, "&") {
		if p == "" {
			continue
		}
		k, v, _ := strings.Cut(p, "=")
		items = append(items, kv{awsURIEncode(k, true), awsURIEncode(v, true)})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].k != items[j].k {
			return items[i].k < items[j].k
		}
		return items[i].v < items[j].v
	})
	var b strings.Builder
	for i, it := range items {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(it.k)
		b.WriteByte('=')
		b.WriteString(it.v)
	}
	return b.String()
}
