package lots

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// S3Backend relays messages through objects in an S3 (or S3-compatible: DO
// Spaces, Backblaze B2, MinIO, …) bucket. Post PUTs one object per message under
// a key prefix; Read lists the prefix (ListObjectsV2) and GETs each object.
// Requests are signed with AWS Signature Version 4 so this works against genuine
// AWS and any SigV4-compatible endpoint. S3 traffic is cloud-native and
// ubiquitous; S3-compatible endpoints diversify away from pure AWS.
//
// Like the other LoTS backends this is a Priority-4 degradation fallback
// (P1-compliant), not primary transport.
//
// Rest-gaps: path-style addressing only (endpoint/bucket/key), which every
// S3-compatible store supports but which AWS is slowly deprecating for some
// regions; Read lists the first page only (no continuation-token following);
// read objects are not deleted (dedup handled by the Channel/Beacon layer).
type S3Backend struct {
	AccessKey  string       // AWS access key ID
	SecretKey  string       // AWS secret access key
	Region     string       // e.g. "us-east-1"
	Bucket     string       // bucket name
	Prefix     string       // key prefix (default "rd/")
	Endpoint   string       // service endpoint (default https://s3.<region>.amazonaws.com)
	HTTPClient *http.Client // optional; defaults to the uTLS client
}

// NewS3Backend builds an S3 backend for the given AWS credentials/region/bucket.
func NewS3Backend(accessKey, secretKey, region, bucket string) *S3Backend {
	return &S3Backend{
		AccessKey: accessKey,
		SecretKey: secretKey,
		Region:    region,
		Bucket:    bucket,
		Prefix:    "rd/",
	}
}

func (s *S3Backend) Name() string { return "s3:" + s.Bucket + "/" + s.prefix() }

func (s *S3Backend) prefix() string {
	if s.Prefix == "" {
		return "rd/"
	}
	return s.Prefix
}

func (s *S3Backend) region() string {
	if s.Region == "" {
		return "us-east-1"
	}
	return s.Region
}

func (s *S3Backend) endpoint() string {
	if s.Endpoint != "" {
		return strings.TrimRight(s.Endpoint, "/")
	}
	return "https://s3." + s.region() + ".amazonaws.com"
}

func (s *S3Backend) client() *http.Client { return clientFor(s.HTTPClient, s.endpoint()) }

// objectURL builds the path-style object URL: endpoint/bucket/key.
func (s *S3Backend) objectURL(key string) string {
	return s.endpoint() + "/" + s.Bucket + "/" + key
}

func (s *S3Backend) Post(ctx context.Context, content string) error {
	key := s.prefix() + randName()
	body := []byte(content)
	headers := s.sign(http.MethodPut, s.objectURL(key), body)
	_, err := doRaw(ctx, s.client(), http.MethodPut, s.objectURL(key), "text/plain",
		bytes.NewReader(body), headers)
	return err
}

// PutObject uploads body under <prefix><name> as contentType, SigV4-signed, and
// returns the object URL. Unlike Post (the LoTS message-relay wrapper, which mints
// a random key + text/plain), PutObject writes to a caller-chosen key with an
// explicit content type — used by the egress drop-sink exfil receiver.
func (s *S3Backend) PutObject(ctx context.Context, name, contentType string, body []byte) (string, error) {
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	key := s.prefix() + name
	u := s.objectURL(key)
	headers := s.sign(http.MethodPut, u, body)
	_, err := doRaw(ctx, s.client(), http.MethodPut, u, contentType, bytes.NewReader(body), headers)
	return u, err
}

func (s *S3Backend) Read(ctx context.Context) ([]string, error) {
	// ListObjectsV2 over the prefix.
	listURL := fmt.Sprintf("%s/%s?list-type=2&prefix=%s",
		s.endpoint(), s.Bucket, awsURIEncode(s.prefix(), true))
	headers := s.sign(http.MethodGet, listURL, nil)
	data, err := doRaw(ctx, s.client(), http.MethodGet, listURL, "", nil, headers)
	if err != nil {
		return nil, err
	}
	var lr struct {
		Contents []struct {
			Key string `xml:"Key"`
		} `xml:"Contents"`
	}
	if err := xml.Unmarshal(data, &lr); err != nil {
		return nil, fmt.Errorf("s3 list: decode: %w", err)
	}

	var out []string
	for _, c := range lr.Contents {
		u := s.objectURL(c.Key)
		gh := s.sign(http.MethodGet, u, nil)
		obj, err := doRaw(ctx, s.client(), http.MethodGet, u, "", nil, gh)
		if err != nil {
			continue // skip an object that fails to download; try the rest
		}
		out = append(out, string(obj))
	}
	return out, nil
}

// --------------------------------------------------------------------------
// AWS Signature Version 4 (service "s3")
// --------------------------------------------------------------------------

const s3Service = "s3"

// sign computes SigV4 headers for a request and returns them as a header map to
// be passed to doRaw. It returns Authorization, X-Amz-Date, and
// X-Amz-Content-Sha256 (S3 requires the payload hash header). The Host header
// is added by net/http from the URL and is included in the signature via the
// URL host, so the two always agree.
func (s *S3Backend) sign(method, rawURL string, body []byte) map[string]string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return map[string]string{"Authorization": ""}
	}

	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")

	payloadHash := hex.EncodeToString(sha256sum(body))

	// Canonical headers: host, x-amz-content-sha256, x-amz-date (sorted).
	canonicalHeaders := "host:" + u.Host + "\n" +
		"x-amz-content-sha256:" + payloadHash + "\n" +
		"x-amz-date:" + amzDate + "\n"
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"

	canonicalURI := u.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}

	canonicalRequest := strings.Join([]string{
		method,
		canonicalURI,
		canonicalQuery(u.Query()),
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	scope := strings.Join([]string{dateStamp, s.region(), s3Service, "aws4_request"}, "/")
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hex.EncodeToString(sha256sum([]byte(canonicalRequest))),
	}, "\n")

	signingKey := s.signingKey(dateStamp)
	signature := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))

	authorization := fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		s.AccessKey, scope, signedHeaders, signature)

	return map[string]string{
		"Authorization":        authorization,
		"X-Amz-Date":           amzDate,
		"X-Amz-Content-Sha256": payloadHash,
	}
}

// signingKey derives the SigV4 signing key for the date/region/service.
func (s *S3Backend) signingKey(dateStamp string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+s.SecretKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(s.region()))
	kService := hmacSHA256(kRegion, []byte(s3Service))
	return hmacSHA256(kService, []byte("aws4_request"))
}

// canonicalQuery builds the SigV4 canonical query string: params sorted by key,
// each key and value URI-encoded (RFC 3986, slash encoded).
func canonicalQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			parts = append(parts, awsURIEncode(k, true)+"="+awsURIEncode(v, true))
		}
	}
	return strings.Join(parts, "&")
}

// awsURIEncode implements the AWS-specified RFC 3986 encoding: unreserved
// characters (A-Z a-z 0-9 - _ . ~) pass through; "/" is optionally preserved;
// everything else is percent-encoded with uppercase hex.
func awsURIEncode(s string, encodeSlash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~':
			b.WriteByte(c)
		case c == '/' && !encodeSlash:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func sha256sum(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}
