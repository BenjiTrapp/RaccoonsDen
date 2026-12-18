package cloud

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

// awsCreds is a set of (possibly temporary) AWS credentials. SessionToken is
// present for STS/IMDS-issued temporary credentials and must be carried in the
// X-Amz-Security-Token header when signing.
type awsCreds struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

// signV4 signs an *http.Request with AWS Signature Version 4 (header form). It is
// a self-contained, go-native implementation — no aws-sdk-go dependency — so the
// rascal can reach any SigV4 API (STS, Secrets Manager, S3, …) with nothing but
// the standard library.
//
// payload is the exact request body bytes (nil/empty for GET). now is passed in
// (not read from the clock) so the signature is deterministic and testable
// against AWS's published test vectors.
func signV4(req *http.Request, payload []byte, service, region string, creds awsCreds, now time.Time) {
	now = now.UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")

	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("Host", req.URL.Host)
	if creds.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", creds.SessionToken)
	}
	// The payload hash is part of the canonical request. We deliberately do NOT
	// emit an X-Amz-Content-Sha256 header: STS/Secrets Manager don't require it,
	// and omitting it keeps the signed-header set minimal (and matches the
	// published SigV4 test-suite vectors).
	payloadHash := hexSHA256(payload)

	// --- Canonical request ---
	canonicalHeaders, signedHeaders := canonicalHeaders(req)
	canonicalURI := canonicalPath(req.URL.EscapedPath())
	canonicalQuery := canonicalQueryString(req.URL.RawQuery)

	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	// --- String to sign ---
	scope := strings.Join([]string{dateStamp, region, service, "aws4_request"}, "/")
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hexSHA256([]byte(canonicalRequest)),
	}, "\n")

	// --- Signing key + signature ---
	kDate := hmacSHA256([]byte("AWS4"+creds.SecretAccessKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	kSigning := hmacSHA256(kService, []byte("aws4_request"))
	signature := hex.EncodeToString(hmacSHA256(kSigning, []byte(stringToSign)))

	auth := fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		creds.AccessKeyID, scope, signedHeaders, signature,
	)
	req.Header.Set("Authorization", auth)
}

// canonicalHeaders builds the lowercase, sorted, trimmed canonical-headers block
// and the matching signed-headers list. Host + all x-amz-* headers are always
// included (that is what AWS services require).
func canonicalHeaders(req *http.Request) (string, string) {
	names := make([]string, 0, len(req.Header)+1)
	values := map[string]string{}
	add := func(name, val string) {
		lname := strings.ToLower(name)
		names = append(names, lname)
		values[lname] = trimAll(val)
	}
	add("host", req.URL.Host)
	for name, vals := range req.Header {
		l := strings.ToLower(name)
		if l == "host" || l == "authorization" || l == "user-agent" || l == "content-length" {
			continue // excluded from the signature (UA/CL vary; host added above)
		}
		add(name, strings.Join(vals, ","))
	}
	sort.Strings(names)
	names = dedupeSorted(names)

	var cb strings.Builder
	for _, n := range names {
		cb.WriteString(n)
		cb.WriteString(":")
		cb.WriteString(values[n])
		cb.WriteString("\n")
	}
	return cb.String(), strings.Join(names, ";")
}

func canonicalPath(p string) string {
	if p == "" {
		return "/"
	}
	return p
}

// canonicalQueryString re-encodes the query in canonical (sorted, RFC3986) form.
// We keep it simple: our callers use pre-encoded, already-sorted query strings,
// so we sort the k=v pairs and pass them through.
func canonicalQueryString(raw string) string {
	if raw == "" {
		return ""
	}
	pairs := strings.Split(raw, "&")
	sort.Strings(pairs)
	return strings.Join(pairs, "&")
}

func hexSHA256(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

// trimAll collapses internal whitespace runs and trims ends, per the SigV4 spec
// for header value canonicalisation.
func trimAll(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func dedupeSorted(in []string) []string {
	if len(in) == 0 {
		return in
	}
	out := in[:1]
	for _, s := range in[1:] {
		if s != out[len(out)-1] {
			out = append(out, s)
		}
	}
	return out
}
