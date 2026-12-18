package egress

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// GCPProvider deploys egress proxies as Cloud Run (v2) services, one per region.
//
// It is go-native: pure REST + a service-account JWT→OAuth2 bearer (no gcloud SDK).
// The proxy runs the egress-proxyfn container; the operator supplies a prebuilt
// image reference (a documented one-time step — see RestGaps/help), which keeps this
// tool free of any container build/registry-push machinery.
type GCPProvider struct {
	creds   *gcpCreds
	project string
	image   string // container image ref, e.g. REGION-docker.pkg.dev/PROJ/repo/egress-proxyfn:latest

	baseURL string        // "https://run.googleapis.com/v2" (overridable in tests)
	poll    time.Duration // operation poll interval
	client  *http.Client
}

// GCPOptions configure a GCPProvider.
type GCPOptions struct {
	// KeyJSON is the service-account key file contents (from -env; never argv).
	KeyJSON []byte
	// Project overrides the key's project_id if set.
	Project string
	// Image is the egress-proxyfn container image reference to deploy (required).
	Image string
}

// NewGCPProvider builds a GCP provider from a service-account key.
func NewGCPProvider(opts GCPOptions) (*GCPProvider, error) {
	creds, err := newGCPCreds(opts.KeyJSON)
	if err != nil {
		return nil, err
	}
	if opts.Image == "" {
		return nil, fmt.Errorf("gcp: Image (egress-proxyfn container ref) is required")
	}
	project := opts.Project
	if project == "" {
		project = creds.sa.ProjectID
	}
	if project == "" {
		return nil, fmt.Errorf("gcp: no project_id in key and none provided")
	}
	return &GCPProvider{
		creds:   creds,
		project: project,
		image:   opts.Image,
		baseURL: "https://run.googleapis.com/v2",
		poll:    2 * time.Second,
		client:  httpClient,
	}, nil
}

// Name implements Provider.
func (g *GCPProvider) Name() string { return "gcp" }

// Regions lists Cloud Run deployable locations.
func (g *GCPProvider) Regions(ctx context.Context) ([]string, error) {
	tok, err := g.creds.Token(ctx)
	if err != nil {
		return nil, err
	}
	url := fmt.Sprintf("%s/projects/%s/locations", g.baseURL, g.project)
	req, _ := jsonRequest(ctx, http.MethodGet, url, tok, nil)
	body, code, err := doHTTP(ctx, g.client, req)
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, apiError("gcp list locations", code, body)
	}
	var resp struct {
		Locations []struct {
			LocationID string `json:"locationId"`
		} `json:"locations"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(resp.Locations))
	for _, l := range resp.Locations {
		out = append(out, l.LocationID)
	}
	return out, nil
}

// Deploy provisions one Cloud Run service per region. Partial success is possible:
// the returned endpoints are the ones that came up; err aggregates the failures.
func (g *GCPProvider) Deploy(ctx context.Context, opts DeployOpts) ([]Endpoint, error) {
	if !opts.Backend.Valid() {
		return nil, fmt.Errorf("gcp deploy: invalid backend %q", opts.Backend)
	}
	if opts.Backend == BackendProxyPerRegion && opts.Target == "" {
		return nil, fmt.Errorf("gcp deploy: proxy-per-region requires a target")
	}
	if opts.Backend == BackendDropSink && opts.DropStore.Kind == "s3" && opts.DropStore.Bucket == "" {
		return nil, fmt.Errorf("gcp deploy: drop-sink s3 store requires --drop-bucket")
	}
	prefix := opts.Prefix
	if prefix == "" {
		prefix = "rd-egress"
	}
	secret := opts.Secret
	if secret == "" {
		s, err := randToken(16)
		if err != nil {
			return nil, err
		}
		secret = s
	}
	tok, err := g.creds.Token(ctx)
	if err != nil {
		return nil, err
	}

	var (
		eps  []Endpoint
		errs []string
	)
	for _, region := range opts.Regions {
		suffix, err := randToken(4)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", region, err))
			continue
		}
		svcID := strings.ToLower(fmt.Sprintf("%s-%s", prefix, suffix))
		ep, err := g.deployOne(ctx, tok, region, svcID, opts, secret)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", region, err))
			continue
		}
		eps = append(eps, *ep)
	}
	if len(errs) > 0 {
		return eps, fmt.Errorf("gcp deploy (%d/%d ok): %s", len(eps), len(opts.Regions), strings.Join(errs, "; "))
	}
	return eps, nil
}

func (g *GCPProvider) deployOne(ctx context.Context, tok, region, svcID string, opts DeployOpts, secret string) (*Endpoint, error) {
	env := []map[string]string{
		{"name": "EGRESS_MODE", "value": string(opts.Backend)},
		{"name": "EGRESS_SECRET", "value": secret},
	}
	if opts.Backend == BackendProxyPerRegion {
		env = append(env, map[string]string{"name": "EGRESS_TARGET", "value": opts.Target})
	}
	if opts.Backend == BackendDropSink {
		for k, v := range opts.DropStore.env() {
			env = append(env, map[string]string{"name": k, "value": v})
		}
	}
	svc := map[string]any{
		"labels":  map[string]string{"rd-egress": "1"},
		"ingress": "INGRESS_TRAFFIC_ALL",
		"template": map[string]any{
			"containers": []map[string]any{{
				"image": g.image,
				"env":   env,
			}},
		},
	}
	createURL := fmt.Sprintf("%s/projects/%s/locations/%s/services?serviceId=%s", g.baseURL, g.project, region, svcID)
	req, err := jsonRequest(ctx, http.MethodPost, createURL, tok, svc)
	if err != nil {
		return nil, err
	}
	body, code, err := doHTTP(ctx, g.client, req)
	if err != nil {
		return nil, err
	}
	if code < 200 || code >= 300 {
		return nil, apiError("create service", code, body)
	}
	if err := g.awaitOperation(ctx, tok, body); err != nil {
		return nil, err
	}

	fqName := fmt.Sprintf("projects/%s/locations/%s/services/%s", g.project, region, svcID)
	uri, err := g.serviceURI(ctx, tok, region, svcID)
	if err != nil {
		return nil, err
	}
	if err := g.allowPublicInvoke(ctx, tok, region, svcID); err != nil {
		return nil, fmt.Errorf("set public invoke: %w", err)
	}

	ep := &Endpoint{
		ID:       fqName,
		Provider: "gcp",
		Region:   region,
		URL:      uri,
		Backend:  opts.Backend,
		Secret:   secret,
		Created:  g.creds.now(),
	}
	if opts.Backend == BackendProxyPerRegion {
		ep.Target = opts.Target
	}
	return ep, nil
}

// awaitOperation polls a Cloud Run long-running operation to completion.
func (g *GCPProvider) awaitOperation(ctx context.Context, tok string, opBody []byte) error {
	var op struct {
		Name  string `json:"name"`
		Done  bool   `json:"done"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(opBody, &op); err != nil {
		return fmt.Errorf("parse operation: %w", err)
	}
	if op.Name == "" || op.Done {
		if op.Error != nil {
			return fmt.Errorf("operation failed: %s", op.Error.Message)
		}
		return nil
	}
	url := g.baseURL + "/" + op.Name
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(g.poll):
		}
		req, _ := jsonRequest(ctx, http.MethodGet, url, tok, nil)
		body, code, err := doHTTP(ctx, g.client, req)
		if err != nil {
			return err
		}
		if code != 200 {
			return apiError("poll operation", code, body)
		}
		if err := json.Unmarshal(body, &op); err != nil {
			return err
		}
		if op.Done {
			if op.Error != nil {
				return fmt.Errorf("operation failed: %s", op.Error.Message)
			}
			return nil
		}
	}
}

func (g *GCPProvider) serviceURI(ctx context.Context, tok, region, svcID string) (string, error) {
	url := fmt.Sprintf("%s/projects/%s/locations/%s/services/%s", g.baseURL, g.project, region, svcID)
	req, _ := jsonRequest(ctx, http.MethodGet, url, tok, nil)
	body, code, err := doHTTP(ctx, g.client, req)
	if err != nil {
		return "", err
	}
	if code != 200 {
		return "", apiError("get service", code, body)
	}
	var svc struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal(body, &svc); err != nil {
		return "", err
	}
	if svc.URI == "" {
		return "", fmt.Errorf("service has no uri yet")
	}
	return svc.URI, nil
}

// allowPublicInvoke grants roles/run.invoker to allUsers so the local proxy can
// reach the endpoint. The per-deploy shared secret (checked in the container) is
// what actually gates use — this only makes the HTTPS front door reachable.
func (g *GCPProvider) allowPublicInvoke(ctx context.Context, tok, region, svcID string) error {
	url := fmt.Sprintf("%s/projects/%s/locations/%s/services/%s:setIamPolicy", g.baseURL, g.project, region, svcID)
	pol := map[string]any{
		"policy": map[string]any{
			"bindings": []map[string]any{{
				"role":    "roles/run.invoker",
				"members": []string{"allUsers"},
			}},
		},
	}
	req, err := jsonRequest(ctx, http.MethodPost, url, tok, pol)
	if err != nil {
		return err
	}
	body, code, err := doHTTP(ctx, g.client, req)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return apiError("setIamPolicy", code, body)
	}
	return nil
}

// Destroy deletes the services behind the given IDs (full resource names).
// Idempotent: a 404 is treated as already-gone.
func (g *GCPProvider) Destroy(ctx context.Context, ids []string) error {
	tok, err := g.creds.Token(ctx)
	if err != nil {
		return err
	}
	var errs []string
	for _, id := range ids {
		url := g.baseURL + "/" + strings.TrimPrefix(id, "/")
		req, _ := jsonRequest(ctx, http.MethodDelete, url, tok, nil)
		body, code, err := doHTTP(ctx, g.client, req)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", id, err))
			continue
		}
		if code == 404 {
			continue // already gone
		}
		if code < 200 || code >= 300 {
			errs = append(errs, fmt.Sprintf("%s: %s", id, apiError("delete", code, body)))
			continue
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("gcp destroy: %s", strings.Join(errs, "; "))
	}
	return nil
}

// List queries each deployable region for services carrying our label. Best-effort:
// the local ledger remains authoritative for teardown.
func (g *GCPProvider) List(ctx context.Context) ([]Endpoint, error) {
	tok, err := g.creds.Token(ctx)
	if err != nil {
		return nil, err
	}
	regions, err := g.Regions(ctx)
	if err != nil {
		return nil, err
	}
	var out []Endpoint
	for _, region := range regions {
		url := fmt.Sprintf("%s/projects/%s/locations/%s/services", g.baseURL, g.project, region)
		req, _ := jsonRequest(ctx, http.MethodGet, url, tok, nil)
		body, code, err := doHTTP(ctx, g.client, req)
		if err != nil || code != 200 {
			continue // best-effort per region
		}
		var resp struct {
			Services []struct {
				Name   string            `json:"name"`
				URI    string            `json:"uri"`
				Labels map[string]string `json:"labels"`
			} `json:"services"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			continue
		}
		for _, s := range resp.Services {
			if s.Labels["rd-egress"] != "1" {
				continue
			}
			out = append(out, Endpoint{
				ID:       s.Name,
				Provider: "gcp",
				Region:   region,
				URL:      s.URI,
			})
		}
	}
	return out, nil
}

// compile-time check
var _ Provider = (*GCPProvider)(nil)
