package cloud

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
)

// AzureReport captures what a managed identity on this host could reach.
type AzureReport struct {
	IdentitySource string     `json:"identity_source"`     // "imds" | "app-service" | "none"
	TokenAcquired  bool       `json:"token_acquired"`      // did we obtain a management bearer token
	Compute        *azCompute `json:"compute,omitempty"`   // instance metadata
	KeyVault       []azSecret `json:"key_vault,omitempty"` // enumerated vault secrets (if KeyVaultURL given)
	KeyVaultError  string     `json:"key_vault_error,omitempty"`
}

type azCompute struct {
	Name           string `json:"name,omitempty"`
	Location       string `json:"location,omitempty"`
	ResourceGroup  string `json:"resourceGroupName,omitempty"`
	SubscriptionID string `json:"subscriptionId,omitempty"`
	VMID           string `json:"vmId,omitempty"`
}

type azSecret struct {
	ID    string `json:"id"`
	Value string `json:"value,omitempty"` // populated only with DumpSecrets
}

// azurePresent reports Azure markers using LOCAL env signals only. A bare Azure
// VM exposing only IMDS is not auto-detected (Detect's no-packet contract) —
// force it with the explicit Azure selector.
func azurePresent(opts Options) bool {
	for _, k := range []string{
		"IDENTITY_ENDPOINT", "MSI_ENDPOINT", "IDENTITY_HEADER", "MSI_SECRET",
		"AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_FEDERATED_TOKEN_FILE",
		"WEBSITE_SITE_NAME", "AZURE_SUBSCRIPTION_ID",
	} {
		if os.Getenv(k) != "" {
			return true
		}
	}
	return false
}

func (o Options) azIMDSBase() string {
	if o.imdsAzBase != "" {
		return o.imdsAzBase
	}
	return "http://169.254.169.254"
}

func enumerateAzure(ctx context.Context, opts Options) (*AzureReport, error) {
	rep := &AzureReport{IdentitySource: "none"}

	// Instance metadata (compute) — best-effort, no token needed.
	if c, err := azInstanceMetadata(ctx, opts); err == nil {
		rep.Compute = c
	}

	// Management-scoped token proves the managed identity is usable.
	mgmtTok, src, err := azToken(ctx, opts, "https://management.azure.com/")
	rep.IdentitySource = src
	if err != nil {
		return rep, fmt.Errorf("no managed-identity token: %w", err)
	}
	rep.TokenAcquired = mgmtTok != ""

	// Key Vault enumeration requires a vault-scoped token + an operator-supplied
	// vault URL (we don't guess vault names).
	if opts.KeyVaultURL != "" {
		vaultTok, _, err := azToken(ctx, opts, "https://vault.azure.net")
		if err != nil {
			rep.KeyVaultError = "vault token: " + err.Error()
		} else if secrets, err := azKeyVaultList(ctx, opts, opts.KeyVaultURL, vaultTok, opts.DumpSecrets); err != nil {
			rep.KeyVaultError = err.Error()
		} else {
			rep.KeyVault = secrets
		}
	}
	return rep, nil
}

// azToken obtains a managed-identity OAuth2 bearer token for the given resource.
// It supports both the App Service identity endpoint (IDENTITY_ENDPOINT +
// X-IDENTITY-HEADER) and the classic VM IMDS endpoint (Metadata: true).
func azToken(ctx context.Context, opts Options, resource string) (string, string, error) {
	// App Service / Functions style, when the platform env is present and we are
	// not being pointed at a test IMDS base.
	if ep := os.Getenv("IDENTITY_ENDPOINT"); ep != "" && opts.imdsAzBase == "" {
		u := fmt.Sprintf("%s?api-version=2019-08-01&resource=%s", ep, url.QueryEscape(resource))
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		req.Header.Set("X-IDENTITY-HEADER", os.Getenv("IDENTITY_HEADER"))
		tok, err := azParseToken(opts, req)
		return tok, "app-service", err
	}

	u := fmt.Sprintf("%s/metadata/identity/oauth2/token?api-version=2018-02-01&resource=%s",
		opts.azIMDSBase(), url.QueryEscape(resource))
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	req.Header.Set("Metadata", "true")
	tok, err := azParseToken(opts, req)
	return tok, "imds", err
}

func azParseToken(opts Options, req *http.Request) (string, error) {
	body, code, err := doHTTP(opts.metaClient, req)
	if err != nil {
		return "", err
	}
	if code != 200 {
		return "", fmt.Errorf("token endpoint status %d: %s", code, snippet(body))
	}
	var t struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &t); err != nil {
		return "", fmt.Errorf("parse token: %w", err)
	}
	if t.AccessToken == "" {
		return "", fmt.Errorf("empty access_token")
	}
	return t.AccessToken, nil
}

func azInstanceMetadata(ctx context.Context, opts Options) (*azCompute, error) {
	u := opts.azIMDSBase() + "/metadata/instance?api-version=2021-02-01"
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	req.Header.Set("Metadata", "true")
	body, code, err := doHTTP(opts.metaClient, req)
	if err != nil || code != 200 {
		return nil, fmt.Errorf("instance metadata status %d: %w", code, err)
	}
	var m struct {
		Compute azCompute `json:"compute"`
	}
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, err
	}
	return &m.Compute, nil
}

// azKeyVaultList enumerates a Key Vault's secret IDs (and values with dumpValues).
func azKeyVaultList(ctx context.Context, opts Options, vaultURL, token string, dumpValues bool) ([]azSecret, error) {
	vaultURL = strings.TrimRight(vaultURL, "/")
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, vaultURL+"/secrets?api-version=7.4", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	body, code, err := doHTTP(opts.egressClientOrDefault(), req)
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, fmt.Errorf("list secrets status %d: %s", code, snippet(body))
	}
	var listed struct {
		Value []struct {
			ID string `json:"id"`
		} `json:"value"`
	}
	if err := json.Unmarshal(body, &listed); err != nil {
		return nil, fmt.Errorf("parse vault list: %w", err)
	}
	out := make([]azSecret, 0, len(listed.Value))
	for _, s := range listed.Value {
		sec := azSecret{ID: s.ID}
		if dumpValues {
			if v, err := azKeyVaultGet(ctx, opts, s.ID, token); err == nil {
				sec.Value = v
			} else {
				sec.Value = "<error: " + err.Error() + ">"
			}
		}
		out = append(out, sec)
	}
	return out, nil
}

func azKeyVaultGet(ctx context.Context, opts Options, secretID, token string) (string, error) {
	// secretID is a full URL; append the current api-version.
	sep := "?"
	if strings.Contains(secretID, "?") {
		sep = "&"
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, secretID+sep+"api-version=7.4", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	body, code, err := doHTTP(opts.egressClientOrDefault(), req)
	if err != nil {
		return "", err
	}
	if code != 200 {
		return "", fmt.Errorf("status %d", code)
	}
	var v struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return "", err
	}
	return v.Value, nil
}

// String renders the Azure section.
func (r *AzureReport) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "identity: %s (token=%v)\n", r.IdentitySource, r.TokenAcquired)
	if r.Compute != nil {
		fmt.Fprintf(&b, "compute: %s in %s / rg=%s / sub=%s\n",
			r.Compute.Name, r.Compute.Location, r.Compute.ResourceGroup, r.Compute.SubscriptionID)
	}
	if len(r.KeyVault) > 0 {
		fmt.Fprintf(&b, "key vault (%d secrets):\n", len(r.KeyVault))
		for _, s := range r.KeyVault {
			if s.Value != "" {
				fmt.Fprintf(&b, "  - %s = %s\n", s.ID, s.Value)
			} else {
				fmt.Fprintf(&b, "  - %s\n", s.ID)
			}
		}
	}
	if r.KeyVaultError != "" {
		fmt.Fprintf(&b, "key vault: not enumerable (%s)\n", r.KeyVaultError)
	}
	return b.String()
}
