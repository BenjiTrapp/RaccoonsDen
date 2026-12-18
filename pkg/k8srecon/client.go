package k8srecon

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// DefaultSADir is where the kubelet projects the ServiceAccount credentials.
const DefaultSADir = "/var/run/secrets/kubernetes.io/serviceaccount"

// Options configures a run. Every field has a working zero value: the zero
// Options is an offensive-mode, in-cluster run with sane limits.
type Options struct {
	Mode Mode

	// SADir overrides the ServiceAccount directory (tests, or a token copied
	// out of a pod and replayed through a tunnel).
	SADir string
	// APIBase overrides the API server URL. Empty derives it from the
	// KUBERNETES_SERVICE_* env vars, falling back to the in-cluster DNS name.
	APIBase string
	// Token / CAPEM override the credentials read from SADir, for driving the
	// enumeration from outside the pod with a stolen token.
	Token  string
	CAPEM  []byte
	Bearer string // alias used when a raw bearer is supplied without a CA

	// Namespaces limits enumeration. Empty means "every namespace that can be
	// discovered", which is how the offensive mode is normally run.
	Namespaces []string
	// AllNamespaces attempts cluster-scoped listing; when it is denied the run
	// falls back to per-namespace reads and records the degradation.
	AllNamespaces bool

	// Timeout is the per-request deadline. The whole run is bounded by the
	// caller's context instead, so one slow endpoint cannot stall everything.
	Timeout time.Duration
	// Concurrency caps in-flight requests. The SSAR matrix is the only step
	// that fans out widely, and a compromised pod hammering the API server is
	// both slow and loud.
	Concurrency int

	// Stealth skips SSRR and SSAR entirely. Those two are the loudest thing
	// this tool does in an audit log (one entry per check), and they are also
	// the most informative — the trade-off is the operator's to make, so it is
	// a flag and the report records that it was used.
	Stealth bool
	// SkipSSAR skips only the access-review matrix, keeping SSRR.
	SkipSSAR bool

	// DumpSecrets reads secret VALUES. Off by default: metadata is enough to
	// find the interesting ones, and pulling every secret is loud and a
	// data-handling problem on a real engagement.
	DumpSecrets bool

	// BruteforceNamespaces confirms namespaces that cannot be listed, by
	// reading an object every namespace is guaranteed to have.
	BruteforceNamespaces bool
	// NamespaceWordlist overrides the built-in list.
	NamespaceWordlist []string

	// InsecureSkipVerify disables certificate verification. Present because a
	// stolen token replayed at an API server through a tunnel often cannot
	// present the cluster CA — not because verification is optional in-cluster,
	// where the CA is right there in SADir.
	InsecureSkipVerify bool
}

func (o *Options) withDefaults() {
	if o.Mode == "" {
		o.Mode = ModeOffensive
	}
	if o.SADir == "" {
		o.SADir = DefaultSADir
	}
	if o.Timeout <= 0 {
		o.Timeout = 15 * time.Second
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 8
	}
}

// Client is a minimal Kubernetes REST client: bearer token, cluster CA, JSON.
type Client struct {
	base   string
	bearer string
	http   *http.Client
	opts   Options

	// rep is where degradations are recorded, so every helper can note a
	// denial without threading an error return through the call graph.
	// Guarded by mu: the SSAR matrix and the namespace bruteforce both append
	// from several goroutines at once.
	mu  sync.Mutex
	rep *Report
}

// InCluster reports the in-cluster marker: the projected token file exists.
// This is a local filesystem check — no packets — so it is safe to call before
// deciding whether to touch the network at all.
func InCluster(saDir string) bool {
	if saDir == "" {
		saDir = DefaultSADir
	}
	_, err := os.Stat(filepath.Join(saDir, "token"))
	return err == nil
}

// NewClient builds a client from the pod's own credentials, or from the
// overrides in Options.
func NewClient(opts Options, rep *Report) (*Client, error) {
	opts.withDefaults()

	token := opts.Token
	if token == "" {
		token = opts.Bearer
	}
	if token == "" {
		b, err := os.ReadFile(filepath.Join(opts.SADir, "token"))
		if err != nil {
			return nil, fmt.Errorf("no ServiceAccount token (%s): %w", opts.SADir, err)
		}
		token = strings.TrimSpace(string(b))
	}

	caPEM := opts.CAPEM
	if len(caPEM) == 0 && !opts.InsecureSkipVerify {
		if b, err := os.ReadFile(filepath.Join(opts.SADir, "ca.crt")); err == nil {
			caPEM = b
		}
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	switch {
	case opts.InsecureSkipVerify:
		tlsCfg.InsecureSkipVerify = true
	case len(caPEM) > 0:
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("the cluster CA bundle did not parse")
		}
		tlsCfg.RootCAs = pool
	default:
		// No CA and no explicit opt-out. Refusing is the honest answer: silently
		// skipping verification would make a MITM invisible, and in-cluster the
		// CA is always present, so reaching here means something is off.
		return nil, errors.New("no cluster CA available and InsecureSkipVerify not set")
	}

	c := &Client{
		base:   strings.TrimRight(apiBase(opts), "/"),
		bearer: token,
		opts:   opts,
		rep:    rep,
		http: &http.Client{
			Timeout: opts.Timeout,
			Transport: &http.Transport{
				TLSClientConfig:       tlsCfg,
				MaxIdleConnsPerHost:   opts.Concurrency + 2,
				IdleConnTimeout:       30 * time.Second,
				ResponseHeaderTimeout: opts.Timeout,
			},
		},
	}
	return c, nil
}

func apiBase(o Options) string {
	if o.APIBase != "" {
		return o.APIBase
	}
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	port := os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" {
		host = "kubernetes.default.svc"
	}
	if port == "" {
		port = "443"
	}
	// An IPv6 literal needs brackets; KUBERNETES_SERVICE_HOST carries a bare
	// address, so joining with a colon unconditionally produces a broken URL on
	// IPv6-only clusters.
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return fmt.Sprintf("https://%s:%s", host, port)
}

// BaseURL is the API server this client talks to.
func (c *Client) BaseURL() string { return c.base }

// maxBody caps a single response. A cluster with 50k pods would otherwise be
// read entirely into memory inside a compromised pod with a memory limit — and
// being OOM-killed mid-enumeration is both a lost run and a very visible event.
const maxBody = 24 << 20 // 24 MiB

// get performs a GET and returns the body. A non-2xx is returned as an error
// AND recorded as a degradation, because every caller wants both: to skip this
// step, and to have the reason end up in the report.
func (c *Client) get(ctx context.Context, step, path string) ([]byte, error) {
	return c.do(ctx, step, http.MethodGet, path, nil, false)
}

// getQuiet is a GET whose failure is NOT recorded as a degradation. Used by the
// namespace bruteforce, where a denial per guess is the expected answer rather
// than a finding — ~300 recorded denials would bury the handful that matter.
//
// It is a PARAMETER and not a temporarily-nilled field: the first version of
// this swapped c.rep out around the call, which races as soon as two probes run
// concurrently, and the bruteforce runs Concurrency of them at once.
func (c *Client) getQuiet(ctx context.Context, path string) ([]byte, error) {
	return c.do(ctx, "", http.MethodGet, path, nil, true)
}

// post sends JSON and returns the body. Used for the review APIs, which are
// POST-only (they create a resource that is never persisted).
func (c *Client) post(ctx context.Context, step, path string, body any) ([]byte, error) {
	enc, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return c.do(ctx, step, http.MethodPost, path, enc, false)
}

// postQuiet is a POST whose failure is not recorded, for the namespace
// discovery sweep where a miss per candidate is the expected answer.
func (c *Client) postQuiet(ctx context.Context, path string, body any) ([]byte, error) {
	enc, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return c.do(ctx, "", http.MethodPost, path, enc, true)
}

func (c *Client) do(ctx context.Context, step, method, path string, body []byte, quiet bool) ([]byte, error) {
	url := c.base + path
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.bearer)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		c.degrade(quiet, step, path, 0, err.Error())
		return nil, err
	}
	defer resp.Body.Close()
	b, rerr := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if rerr != nil {
		c.degrade(quiet, step, path, resp.StatusCode, rerr.Error())
		return nil, rerr
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		reason := apiReason(b)
		c.degrade(quiet, step, path, resp.StatusCode, reason)
		return nil, &APIError{Status: resp.StatusCode, Reason: reason, Path: path}
	}
	return b, nil
}

// APIError is a non-2xx answer. Callers distinguish 403 (denied — expected,
// and a finding) from 404 (absent) and 5xx (broken), because the three mean
// very different things about the cluster.
type APIError struct {
	Status int
	Reason string
	Path   string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("%s: HTTP %d: %s", e.Path, e.Status, e.Reason)
}

// Forbidden reports whether err is a 401/403 — "the identity may not do this",
// which is the single most common and most interesting failure here.
func Forbidden(err error) bool {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Status == http.StatusForbidden || ae.Status == http.StatusUnauthorized
	}
	return false
}

// NotFound reports whether err is a 404.
func NotFound(err error) bool {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Status == http.StatusNotFound
	}
	return false
}

// apiReason pulls the message out of a Kubernetes Status object, falling back
// to a short raw snippet. The API's own message names the missing permission,
// which is more useful than the status code alone.
func apiReason(b []byte) string {
	var st struct {
		Message string `json:"message"`
		Reason  string `json:"reason"`
	}
	if err := json.Unmarshal(b, &st); err == nil && st.Message != "" {
		return st.Message
	}
	s := strings.TrimSpace(string(b))
	if len(s) > 240 {
		s = s[:237] + "…"
	}
	return s
}

// degrade records a failed step. Guarded by a mutex because the SSAR matrix and
// the namespace bruteforce both fan out, and appending to a slice from several
// goroutines at once corrupts it.
func (c *Client) degrade(quiet bool, step, path string, status int, reason string) {
	if quiet || c.rep == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rep.Degraded = append(c.rep.Degraded, Degradation{
		Step: step, Path: path, Status: status, Reason: reason,
	})
}

// Note appends a report note under the same lock, for the same reason.
func (c *Client) Note(s string) {
	if c.rep == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rep.Notes = append(c.rep.Notes, s)
}

// ─────────────────────────────────────────────────────────────────────────────
//  Foothold identity, from the token's own claims
// ─────────────────────────────────────────────────────────────────────────────

// tokenClaims is the subset of a projected ServiceAccount token this needs.
type tokenClaims struct {
	Aud  []string `json:"aud"`
	Iss  string   `json:"iss"`
	Sub  string   `json:"sub"`
	Exp  int64    `json:"exp"`
	Kube struct {
		Namespace string `json:"namespace"`
		Pod       struct {
			Name string `json:"name"`
			UID  string `json:"uid"`
		} `json:"pod"`
		Node struct {
			Name string `json:"name"`
			UID  string `json:"uid"`
		} `json:"node"`
		ServiceAccount struct {
			Name string `json:"name"`
			UID  string `json:"uid"`
		} `json:"serviceaccount"`
	} `json:"kubernetes.io"`
}

// audUnmarshal handles the `aud` claim being either a string or an array —
// RFC 7519 permits both, and a cluster that emits the scalar form would
// otherwise fail the whole parse and lose the identity with it.
func (t *tokenClaims) UnmarshalJSON(b []byte) error {
	type alias tokenClaims
	var raw struct {
		alias
		Aud json.RawMessage `json:"aud"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	*t = tokenClaims(raw.alias)
	t.Aud = nil
	if len(raw.Aud) == 0 {
		return nil
	}
	var list []string
	if err := json.Unmarshal(raw.Aud, &list); err == nil {
		t.Aud = list
		return nil
	}
	var one string
	if err := json.Unmarshal(raw.Aud, &one); err == nil && one != "" {
		t.Aud = []string{one}
	}
	return nil
}

// parseTokenClaims decodes a JWT's payload WITHOUT verifying the signature,
// and that is correct here: this is our own credential, read from our own
// filesystem. Verifying it would need the cluster's signing key, which the pod
// does not have — and the claims are only used to describe ourselves, never to
// authorise anything.
func parseTokenClaims(tok string) (*tokenClaims, error) {
	parts := strings.Split(strings.TrimSpace(tok), ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("not a JWT (%d segments)", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		// Some emitters pad; RawURLEncoding refuses padding, so retry.
		raw, err = base64.URLEncoding.DecodeString(parts[1] + strings.Repeat("=", (4-len(parts[1])%4)%4))
		if err != nil {
			return nil, fmt.Errorf("claims are not base64url: %w", err)
		}
	}
	var c tokenClaims
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("claims are not JSON: %w", err)
	}
	return &c, nil
}

// DetectFoothold identifies the compromised workload. It performs NO API call
// and needs NO permission: everything comes from the projected token's claims
// plus two files.
//
// This is deliberately not TokenReview + downward API, the route k8scout
// documents. TokenReview needs `create tokenreviews`, which a minimal SA often
// lacks, and the downward API only exposes the node name if the pod spec asked
// for it. The token claims always carry pod, node, SA and namespace — measured
// on k3s v1.31 with a pod that requests neither.
func DetectFoothold(opts Options) Foothold {
	opts.withDefaults()
	f := Foothold{}

	tok := opts.Token
	if tok == "" {
		tok = opts.Bearer
	}
	if tok == "" {
		b, err := os.ReadFile(filepath.Join(opts.SADir, "token"))
		if err != nil {
			// Not in a pod and no token supplied: say so rather than reporting
			// an empty identity as if it had been discovered.
			return f
		}
		tok = strings.TrimSpace(string(b))
		f.InCluster = true
		f.TokenSource = "projected volume " + opts.SADir
	} else {
		f.TokenSource = "supplied by the operator"
	}

	// The namespace file is authoritative even when the claims are unreadable
	// (a legacy, non-JWT token), so read it either way.
	if b, err := os.ReadFile(filepath.Join(opts.SADir, "namespace")); err == nil {
		f.Namespace = strings.TrimSpace(string(b))
	}

	claims, err := parseTokenClaims(tok)
	if err != nil {
		// A legacy SA token secret is an opaque JWT too, but some clusters mount
		// non-JWT credentials. Fall back to the environment and say what
		// happened instead of pretending the identity is unknown.
		f.PodName = os.Getenv("HOSTNAME")
		if f.Namespace != "" && f.PodName != "" {
			f.TokenSource += " (claims unreadable: " + err.Error() + ")"
		}
		return f
	}

	f.Audiences = claims.Aud
	f.Issuer = claims.Iss
	f.Subject = claims.Sub
	if claims.Exp > 0 {
		f.ExpiresAt = time.Unix(claims.Exp, 0).UTC()
	} else {
		// No expiry means a legacy, long-lived token — worth stating, because
		// it does not rotate and stays valid after the pod is gone.
		f.TokenSource += " (no expiry: long-lived legacy token)"
	}
	if claims.Kube.Namespace != "" {
		f.Namespace = claims.Kube.Namespace
	}
	f.PodName = claims.Kube.Pod.Name
	f.PodUID = claims.Kube.Pod.UID
	f.NodeName = claims.Kube.Node.Name
	f.NodeUID = claims.Kube.Node.UID
	f.ServiceAccount = claims.Kube.ServiceAccount.Name
	f.SAUID = claims.Kube.ServiceAccount.UID

	if f.PodName == "" {
		f.PodName = os.Getenv("HOSTNAME")
	}
	if f.Subject == "" && f.Namespace != "" && f.ServiceAccount != "" {
		f.Subject = "system:serviceaccount:" + f.Namespace + ":" + f.ServiceAccount
	}
	return f
}

// ServerVersion reads /version. It needs no permission on any cluster the
// author has seen, which makes it a cheap reachability probe as well as a
// version source.
func (c *Client) ServerVersion(ctx context.Context) (string, error) {
	b, err := c.get(ctx, "server version", "/version")
	if err != nil {
		return "", err
	}
	var v struct {
		GitVersion string `json:"gitVersion"`
		Major      string `json:"major"`
		Minor      string `json:"minor"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return "", err
	}
	if v.GitVersion != "" {
		return v.GitVersion, nil
	}
	return strings.TrimSpace(v.Major + "." + v.Minor), nil
}
