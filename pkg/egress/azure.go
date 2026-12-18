package egress

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// AzureProvider deploys egress proxies as Azure Container Apps (Consumption), one
// managed-environment + container-app pair per region, running the same
// egress-proxyfn image as the GCP path. Pure ARM REST + an AAD client-credentials
// bearer (no az CLI / SDK).
type AzureProvider struct {
	creds        *azureCreds
	subscription string
	resourceGrp  string
	image        string

	armBase   string        // "https://management.azure.com" (overridable in tests)
	apiEnv    string        // Microsoft.App api-version
	apiRG     string        // resource-group api-version
	poll      time.Duration // provisioning poll interval
	maxPolls  int
	rgEnsured bool
	client    *http.Client
}

// AzureOptions configure an AzureProvider. Secrets arrive via -env, never argv.
type AzureOptions struct {
	TenantID       string
	ClientID       string
	ClientSecret   string
	SubscriptionID string
	ResourceGroup  string // created if absent
	Image          string // egress-proxyfn container ref (required)
}

// NewAzureProvider builds an Azure provider from an app-registration credential.
func NewAzureProvider(opts AzureOptions) (*AzureProvider, error) {
	creds, err := newAzureCreds(opts.TenantID, opts.ClientID, opts.ClientSecret)
	if err != nil {
		return nil, err
	}
	if opts.SubscriptionID == "" {
		return nil, fmt.Errorf("azure: SubscriptionID is required")
	}
	if opts.Image == "" {
		return nil, fmt.Errorf("azure: Image (egress-proxyfn container ref) is required")
	}
	rg := opts.ResourceGroup
	if rg == "" {
		rg = "rd-egress"
	}
	return &AzureProvider{
		creds:        creds,
		subscription: opts.SubscriptionID,
		resourceGrp:  rg,
		image:        opts.Image,
		armBase:      "https://management.azure.com",
		apiEnv:       "2024-03-01",
		apiRG:        "2021-04-01",
		poll:         3 * time.Second,
		maxPolls:     100,
		client:       httpClient,
	}, nil
}

// Name implements Provider.
func (a *AzureProvider) Name() string { return "azure" }

// Regions lists subscription locations. Not all support Container Apps (rest-gap).
func (a *AzureProvider) Regions(ctx context.Context) ([]string, error) {
	tok, err := a.creds.Token(ctx)
	if err != nil {
		return nil, err
	}
	url := fmt.Sprintf("%s/subscriptions/%s/locations?api-version=2020-01-01", a.armBase, a.subscription)
	req, _ := jsonRequest(ctx, http.MethodGet, url, tok, nil)
	body, code, err := doHTTP(ctx, a.client, req)
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, apiError("azure list locations", code, body)
	}
	var resp struct {
		Value []struct {
			Name string `json:"name"`
		} `json:"value"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(resp.Value))
	for _, l := range resp.Value {
		out = append(out, l.Name)
	}
	return out, nil
}

// Deploy provisions one env+app per region. Partial success is possible.
func (a *AzureProvider) Deploy(ctx context.Context, opts DeployOpts) ([]Endpoint, error) {
	if !opts.Backend.Valid() {
		return nil, fmt.Errorf("azure deploy: invalid backend %q", opts.Backend)
	}
	if opts.Backend == BackendProxyPerRegion && opts.Target == "" {
		return nil, fmt.Errorf("azure deploy: proxy-per-region requires a target")
	}
	if opts.Backend == BackendDropSink && opts.DropStore.Kind == "s3" && opts.DropStore.Bucket == "" {
		return nil, fmt.Errorf("azure deploy: drop-sink s3 store requires --drop-bucket")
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
	tok, err := a.creds.Token(ctx)
	if err != nil {
		return nil, err
	}
	// One region determines where the resource group lives; RG then holds all regions.
	if len(opts.Regions) > 0 {
		if err := a.ensureResourceGroup(ctx, tok, opts.Regions[0]); err != nil {
			return nil, fmt.Errorf("azure ensure resource group: %w", err)
		}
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
		base := strings.ToLower(fmt.Sprintf("%s-%s", prefix, suffix))
		ep, err := a.deployOne(ctx, tok, region, base, opts, secret)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", region, err))
			continue
		}
		eps = append(eps, *ep)
	}
	if len(errs) > 0 {
		return eps, fmt.Errorf("azure deploy (%d/%d ok): %s", len(eps), len(opts.Regions), strings.Join(errs, "; "))
	}
	return eps, nil
}

func (a *AzureProvider) deployOne(ctx context.Context, tok, region, base string, opts DeployOpts, secret string) (*Endpoint, error) {
	envName := base + "-env"
	appName := base

	// 1) Managed environment (Consumption).
	envID := a.resourceID("Microsoft.App/managedEnvironments", envName)
	envBody := map[string]any{"location": region, "properties": map[string]any{}}
	if err := a.putAndWait(ctx, tok, envID, a.apiEnv, envBody); err != nil {
		return nil, fmt.Errorf("managed environment: %w", err)
	}

	// 2) Container app referencing that environment.
	env := []map[string]any{
		{"name": "EGRESS_MODE", "value": string(opts.Backend)},
		{"name": "EGRESS_SECRET", "secretRef": "egress-secret"},
	}
	if opts.Backend == BackendProxyPerRegion {
		env = append(env, map[string]any{"name": "EGRESS_TARGET", "value": opts.Target})
	}
	if opts.Backend == BackendDropSink {
		for k, v := range opts.DropStore.env() {
			env = append(env, map[string]any{"name": k, "value": v})
		}
	}
	appID := a.resourceID("Microsoft.App/containerApps", appName)
	appBody := map[string]any{
		"location": region,
		"tags":     map[string]string{"rd-egress": "1"},
		"properties": map[string]any{
			"managedEnvironmentId": envID,
			"configuration": map[string]any{
				"ingress": map[string]any{"external": true, "targetPort": 8080, "transport": "auto"},
				"secrets": []map[string]any{{"name": "egress-secret", "value": secret}},
			},
			"template": map[string]any{
				"containers": []map[string]any{{
					"name":  "egress-proxyfn",
					"image": a.image,
					"env":   env,
				}},
				"scale": map[string]any{"minReplicas": 0, "maxReplicas": 1},
			},
		},
	}
	if err := a.putAndWait(ctx, tok, appID, a.apiEnv, appBody); err != nil {
		return nil, fmt.Errorf("container app: %w", err)
	}
	fqdn, err := a.appFQDN(ctx, tok, appID)
	if err != nil {
		return nil, err
	}

	ep := &Endpoint{
		ID:       appID, // ARM resource path; env derived as <app>-env for teardown
		Provider: "azure",
		Region:   region,
		URL:      "https://" + fqdn,
		Backend:  opts.Backend,
		Secret:   secret,
		Created:  a.creds.now(),
	}
	if opts.Backend == BackendProxyPerRegion {
		ep.Target = opts.Target
	}
	return ep, nil
}

// resourceID builds the ARM resource path (without the armBase host) for a resource
// of the given type/name in this subscription+RG.
func (a *AzureProvider) resourceID(resType, name string) string {
	return fmt.Sprintf("/subscriptions/%s/resourceGroups/%s/providers/%s/%s",
		a.subscription, a.resourceGrp, resType, name)
}

func (a *AzureProvider) ensureResourceGroup(ctx context.Context, tok, region string) error {
	if a.rgEnsured {
		return nil
	}
	url := fmt.Sprintf("%s/subscriptions/%s/resourceGroups/%s?api-version=%s", a.armBase, a.subscription, a.resourceGrp, a.apiRG)
	req, err := jsonRequest(ctx, http.MethodPut, url, tok, map[string]any{"location": region})
	if err != nil {
		return err
	}
	body, code, err := doHTTP(ctx, a.client, req)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return apiError("put resource group", code, body)
	}
	a.rgEnsured = true
	return nil
}

// putAndWait PUTs an ARM resource then polls its provisioningState to Succeeded.
func (a *AzureProvider) putAndWait(ctx context.Context, tok, resID, apiVer string, body any) error {
	url := a.armBase + resID + "?api-version=" + apiVer
	req, err := jsonRequest(ctx, http.MethodPut, url, tok, body)
	if err != nil {
		return err
	}
	rb, code, err := doHTTP(ctx, a.client, req)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return apiError("put resource", code, rb)
	}
	if state := provisioningState(rb); state == "Succeeded" {
		return nil
	} else if state == "Failed" || state == "Canceled" {
		return fmt.Errorf("provisioning %s", state)
	}
	// Poll the resource until terminal.
	for i := 0; i < a.maxPolls; i++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(a.poll):
		}
		greq, _ := jsonRequest(ctx, http.MethodGet, url, tok, nil)
		gb, gcode, gerr := doHTTP(ctx, a.client, greq)
		if gerr != nil {
			return gerr
		}
		if gcode != 200 {
			return apiError("poll resource", gcode, gb)
		}
		switch provisioningState(gb) {
		case "Succeeded":
			return nil
		case "Failed", "Canceled":
			return fmt.Errorf("provisioning failed: %s", snippet(gb))
		}
	}
	return fmt.Errorf("provisioning did not complete after %d polls", a.maxPolls)
}

func provisioningState(body []byte) string {
	var r struct {
		Properties struct {
			ProvisioningState string `json:"provisioningState"`
		} `json:"properties"`
	}
	_ = json.Unmarshal(body, &r)
	return r.Properties.ProvisioningState
}

func (a *AzureProvider) appFQDN(ctx context.Context, tok, appID string) (string, error) {
	url := a.armBase + appID + "?api-version=" + a.apiEnv
	req, _ := jsonRequest(ctx, http.MethodGet, url, tok, nil)
	body, code, err := doHTTP(ctx, a.client, req)
	if err != nil {
		return "", err
	}
	if code != 200 {
		return "", apiError("get container app", code, body)
	}
	var r struct {
		Properties struct {
			Configuration struct {
				Ingress struct {
					FQDN string `json:"fqdn"`
				} `json:"ingress"`
			} `json:"configuration"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return "", err
	}
	if r.Properties.Configuration.Ingress.FQDN == "" {
		return "", fmt.Errorf("container app has no ingress fqdn")
	}
	return r.Properties.Configuration.Ingress.FQDN, nil
}

// Destroy deletes each container app (by ARM id) and its co-named environment.
// Idempotent: 404 is treated as already-gone.
func (a *AzureProvider) Destroy(ctx context.Context, ids []string) error {
	tok, err := a.creds.Token(ctx)
	if err != nil {
		return err
	}
	var errs []string
	for _, appID := range ids {
		if err := a.deleteResource(ctx, tok, appID); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", appID, err))
		}
		// Derive the environment id (<app>-env) and remove it too.
		if envID := deriveEnvID(appID); envID != "" {
			if err := a.deleteResource(ctx, tok, envID); err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", envID, err))
			}
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("azure destroy: %s", strings.Join(errs, "; "))
	}
	return nil
}

// deriveEnvID turns a containerApps resource id into its managedEnvironments id
// by convention (env name = app name + "-env").
func deriveEnvID(appID string) string {
	const seg = "/providers/Microsoft.App/containerApps/"
	i := strings.Index(appID, seg)
	if i < 0 {
		return ""
	}
	rgPart := appID[:i]
	app := appID[i+len(seg):]
	return rgPart + "/providers/Microsoft.App/managedEnvironments/" + app + "-env"
}

func (a *AzureProvider) deleteResource(ctx context.Context, tok, resID string) error {
	url := a.armBase + resID + "?api-version=" + a.apiEnv
	req, _ := jsonRequest(ctx, http.MethodDelete, url, tok, nil)
	body, code, err := doHTTP(ctx, a.client, req)
	if err != nil {
		return err
	}
	if code == 404 {
		return nil
	}
	if code < 200 || code >= 300 {
		return apiError("delete", code, body)
	}
	return nil
}

// List queries the resource group for tagged container apps. Best-effort.
func (a *AzureProvider) List(ctx context.Context) ([]Endpoint, error) {
	tok, err := a.creds.Token(ctx)
	if err != nil {
		return nil, err
	}
	url := fmt.Sprintf("%s/subscriptions/%s/resourceGroups/%s/providers/Microsoft.App/containerApps?api-version=%s",
		a.armBase, a.subscription, a.resourceGrp, a.apiEnv)
	req, _ := jsonRequest(ctx, http.MethodGet, url, tok, nil)
	body, code, err := doHTTP(ctx, a.client, req)
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, apiError("azure list container apps", code, body)
	}
	var resp struct {
		Value []struct {
			ID         string            `json:"id"`
			Location   string            `json:"location"`
			Tags       map[string]string `json:"tags"`
			Properties struct {
				Configuration struct {
					Ingress struct {
						FQDN string `json:"fqdn"`
					} `json:"ingress"`
				} `json:"configuration"`
			} `json:"properties"`
		} `json:"value"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, err
	}
	var out []Endpoint
	for _, v := range resp.Value {
		if v.Tags["rd-egress"] != "1" {
			continue
		}
		u := ""
		if v.Properties.Configuration.Ingress.FQDN != "" {
			u = "https://" + v.Properties.Configuration.Ingress.FQDN
		}
		out = append(out, Endpoint{ID: v.ID, Provider: "azure", Region: v.Location, URL: u})
	}
	return out, nil
}

// compile-time check
var _ Provider = (*AzureProvider)(nil)
