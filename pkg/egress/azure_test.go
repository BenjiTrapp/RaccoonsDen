package egress

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

type fakeAzure struct {
	srv        *httptest.Server
	envPuts    int32
	appPuts    int32
	rgPuts     int32
	deletes    int32
	lastBearer string
}

func newFakeAzure(t *testing.T) *fakeAzure {
	t.Helper()
	f := &fakeAzure{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if strings.HasSuffix(path, "/oauth2/v2.0/token") {
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "az-tok", "expires_in": 3600})
			return
		}
		f.lastBearer = r.Header.Get("Authorization")
		succeeded := map[string]any{"properties": map[string]any{"provisioningState": "Succeeded"}}
		inProgress := map[string]any{"properties": map[string]any{"provisioningState": "InProgress"}}

		switch {
		case strings.HasSuffix(path, "/locations"):
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []map[string]string{{"name": "eastus"}, {"name": "westeurope"}}})

		case strings.Contains(path, "/resourceGroups/") && !strings.Contains(path, "/providers/"):
			// resource group PUT
			w.WriteHeader(http.StatusCreated)
			atomic.AddInt32(&f.rgPuts, 1)
			_ = json.NewEncoder(w).Encode(succeeded)

		case strings.Contains(path, "/managedEnvironments/"):
			switch r.Method {
			case http.MethodPut:
				atomic.AddInt32(&f.envPuts, 1)
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(inProgress) // force a poll
			case http.MethodDelete:
				atomic.AddInt32(&f.deletes, 1)
				w.WriteHeader(http.StatusOK)
			default: // GET poll
				_ = json.NewEncoder(w).Encode(succeeded)
			}

		case strings.HasSuffix(path, "/containerApps"):
			// list
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []map[string]any{
				{"id": "/subscriptions/s/resourceGroups/rd-egress/providers/Microsoft.App/containerApps/rd-egress-aa",
					"location": "eastus", "tags": map[string]string{"rd-egress": "1"},
					"properties": map[string]any{"configuration": map[string]any{"ingress": map[string]any{"fqdn": "rd-egress-aa.eastus.azurecontainerapps.io"}}}},
				{"id": "/subscriptions/s/.../containerApps/other", "location": "eastus", "tags": map[string]string{}},
			}})

		case strings.Contains(path, "/containerApps/"):
			switch r.Method {
			case http.MethodPut:
				atomic.AddInt32(&f.appPuts, 1)
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(inProgress)
			case http.MethodDelete:
				atomic.AddInt32(&f.deletes, 1)
				w.WriteHeader(http.StatusOK)
			default: // GET: succeeded + fqdn
				_ = json.NewEncoder(w).Encode(map[string]any{"properties": map[string]any{
					"provisioningState": "Succeeded",
					"configuration":     map[string]any{"ingress": map[string]any{"fqdn": "app.eastus.azurecontainerapps.io"}},
				}})
			}

		default:
			http.Error(w, "unexpected "+r.Method+" "+path, http.StatusTeapot)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func newTestAzure(t *testing.T, f *fakeAzure) *AzureProvider {
	t.Helper()
	p, err := NewAzureProvider(AzureOptions{
		TenantID: "tid", ClientID: "cid", ClientSecret: "sec",
		SubscriptionID: "s", ResourceGroup: "rd-egress", Image: "img:latest",
	})
	if err != nil {
		t.Fatalf("NewAzureProvider: %v", err)
	}
	p.armBase = f.srv.URL
	p.creds.loginBase = f.srv.URL
	p.poll = 1
	return p
}

func TestAzureToken(t *testing.T) {
	f := newFakeAzure(t)
	p := newTestAzure(t, f)
	tok, err := p.creds.Token(context.Background())
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	if tok != "az-tok" {
		t.Fatalf("token = %q", tok)
	}
}

func TestAzureRegions(t *testing.T) {
	f := newFakeAzure(t)
	p := newTestAzure(t, f)
	regions, err := p.Regions(context.Background())
	if err != nil {
		t.Fatalf("Regions: %v", err)
	}
	if len(regions) != 2 || regions[1] != "westeurope" {
		t.Fatalf("regions = %v", regions)
	}
}

func TestAzureDeployJumpHost(t *testing.T) {
	f := newFakeAzure(t)
	p := newTestAzure(t, f)
	eps, err := p.Deploy(context.Background(), DeployOpts{Backend: BackendJumpHost, Regions: []string{"eastus", "westeurope"}})
	if err != nil {
		t.Fatalf("Deploy: %v", err)
	}
	if len(eps) != 2 {
		t.Fatalf("got %d endpoints, want 2", len(eps))
	}
	if atomic.LoadInt32(&f.rgPuts) != 1 {
		t.Fatalf("rgPuts = %d, want 1 (RG created once)", f.rgPuts)
	}
	if atomic.LoadInt32(&f.envPuts) != 2 || atomic.LoadInt32(&f.appPuts) != 2 {
		t.Fatalf("envPuts=%d appPuts=%d, want 2/2", f.envPuts, f.appPuts)
	}
	for _, ep := range eps {
		if ep.Provider != "azure" || ep.Secret == "" || !strings.HasPrefix(ep.URL, "https://") {
			t.Fatalf("bad endpoint: %+v", ep)
		}
		if !strings.Contains(ep.ID, "/containerApps/") {
			t.Fatalf("bad id: %s", ep.ID)
		}
	}
	if f.lastBearer != "Bearer az-tok" {
		t.Fatalf("bearer = %q", f.lastBearer)
	}
}

func TestAzureDestroyRemovesAppAndEnv(t *testing.T) {
	f := newFakeAzure(t)
	p := newTestAzure(t, f)
	appID := "/subscriptions/s/resourceGroups/rd-egress/providers/Microsoft.App/containerApps/rd-egress-aa"
	if err := p.Destroy(context.Background(), []string{appID}); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	// One app delete + one derived env delete.
	if atomic.LoadInt32(&f.deletes) != 2 {
		t.Fatalf("deletes = %d, want 2 (app + env)", f.deletes)
	}
}

func TestDeriveEnvID(t *testing.T) {
	appID := "/subscriptions/s/resourceGroups/rd-egress/providers/Microsoft.App/containerApps/rd-egress-aa"
	want := "/subscriptions/s/resourceGroups/rd-egress/providers/Microsoft.App/managedEnvironments/rd-egress-aa-env"
	if got := deriveEnvID(appID); got != want {
		t.Fatalf("deriveEnvID = %q, want %q", got, want)
	}
	if deriveEnvID("garbage") != "" {
		t.Fatalf("deriveEnvID(garbage) should be empty")
	}
}

func TestAzureList(t *testing.T) {
	f := newFakeAzure(t)
	p := newTestAzure(t, f)
	eps, err := p.List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(eps) != 1 {
		t.Fatalf("List = %d endpoints, want 1 (tagged only)", len(eps))
	}
	if !strings.HasPrefix(eps[0].URL, "https://rd-egress-aa.") {
		t.Fatalf("bad url: %s", eps[0].URL)
	}
}
