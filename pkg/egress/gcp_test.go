package egress

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// testSAKey builds a service-account key JSON with a real RSA key, token_uri
// pointing at the fake server.
func testSAKey(t *testing.T, tokenURI string) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("genkey: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	sa := map[string]string{
		"type":           "service_account",
		"project_id":     "proj-123",
		"private_key_id": "kid-1",
		"private_key":    string(pemKey),
		"client_email":   "egress@proj-123.iam.gserviceaccount.com",
		"token_uri":      tokenURI,
	}
	b, _ := json.Marshal(sa)
	return b
}

// fakeGCP is an httptest server emulating the token endpoint + Cloud Run v2 API.
type fakeGCP struct {
	srv        *httptest.Server
	creates    int32
	setIAM     int32
	deletes    int32
	lastBearer string
}

func newFakeGCP(t *testing.T) *fakeGCP {
	t.Helper()
	f := &fakeGCP{}
	mux := http.NewServeMux()
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if path == "/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "gcp-tok", "expires_in": 3600})
			return
		}
		f.lastBearer = r.Header.Get("Authorization")
		switch {
		case strings.HasPrefix(path, "/operations/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"name": strings.TrimPrefix(path, "/"), "done": true})
		case strings.HasSuffix(path, "/locations"):
			_ = json.NewEncoder(w).Encode(map[string]any{"locations": []map[string]string{{"locationId": "us-central1"}, {"locationId": "europe-west1"}}})
		case strings.HasSuffix(path, ":setIamPolicy"):
			atomic.AddInt32(&f.setIAM, 1)
			_, _ = io.WriteString(w, "{}")
		case r.Method == http.MethodPost && r.URL.Query().Get("serviceId") != "":
			atomic.AddInt32(&f.creates, 1)
			// return a not-yet-done operation to exercise polling
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "operations/op-1", "done": false})
		case r.Method == http.MethodDelete:
			atomic.AddInt32(&f.deletes, 1)
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "operations/del-1", "done": true})
		case r.Method == http.MethodGet && strings.HasSuffix(path, "/services"):
			_ = json.NewEncoder(w).Encode(map[string]any{"services": []map[string]any{
				{"name": "projects/proj-123/locations/us-central1/services/rd-egress-aa", "uri": "https://svc.run.app", "labels": map[string]string{"rd-egress": "1"}},
				{"name": "projects/proj-123/locations/us-central1/services/other", "uri": "https://other.run.app", "labels": map[string]string{}},
			}})
		case r.Method == http.MethodGet: // get single service
			_ = json.NewEncoder(w).Encode(map[string]any{"uri": "https://svc-" + path[strings.LastIndex(path, "/")+1:] + ".run.app"})
		default:
			http.Error(w, "unexpected "+r.Method+" "+path, http.StatusTeapot)
		}
	}))
	_ = mux
	t.Cleanup(f.srv.Close)
	return f
}

func newTestGCP(t *testing.T, f *fakeGCP) *GCPProvider {
	t.Helper()
	p, err := NewGCPProvider(GCPOptions{KeyJSON: testSAKey(t, f.srv.URL+"/token"), Image: "img:latest"})
	if err != nil {
		t.Fatalf("NewGCPProvider: %v", err)
	}
	p.baseURL = f.srv.URL
	p.poll = 1 // ~instant polling
	return p
}

func TestGCPTokenSigning(t *testing.T) {
	f := newFakeGCP(t)
	p := newTestGCP(t, f)
	tok, err := p.creds.Token(context.Background())
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	if tok != "gcp-tok" {
		t.Fatalf("token = %q, want gcp-tok", tok)
	}
	// Signed assertion must be a well-formed three-part JWT.
	jwt, err := p.creds.signedJWT()
	if err != nil {
		t.Fatalf("signedJWT: %v", err)
	}
	if parts := strings.Split(jwt, "."); len(parts) != 3 {
		t.Fatalf("jwt has %d parts, want 3", len(parts))
	}
}

func TestGCPRegions(t *testing.T) {
	f := newFakeGCP(t)
	p := newTestGCP(t, f)
	regions, err := p.Regions(context.Background())
	if err != nil {
		t.Fatalf("Regions: %v", err)
	}
	if len(regions) != 2 || regions[0] != "us-central1" {
		t.Fatalf("regions = %v", regions)
	}
}

func TestGCPDeployJumpHost(t *testing.T) {
	f := newFakeGCP(t)
	p := newTestGCP(t, f)
	eps, err := p.Deploy(context.Background(), DeployOpts{
		Backend: BackendJumpHost,
		Regions: []string{"us-central1", "europe-west1"},
	})
	if err != nil {
		t.Fatalf("Deploy: %v", err)
	}
	if len(eps) != 2 {
		t.Fatalf("got %d endpoints, want 2", len(eps))
	}
	if atomic.LoadInt32(&f.creates) != 2 || atomic.LoadInt32(&f.setIAM) != 2 {
		t.Fatalf("creates=%d setIAM=%d, want 2/2", f.creates, f.setIAM)
	}
	for _, ep := range eps {
		if ep.Provider != "gcp" || ep.Secret == "" || !strings.HasPrefix(ep.ID, "projects/proj-123/") {
			t.Fatalf("bad endpoint: %+v", ep)
		}
		if !strings.HasPrefix(ep.URL, "https://") {
			t.Fatalf("bad url: %q", ep.URL)
		}
	}
	if f.lastBearer != "Bearer gcp-tok" {
		t.Fatalf("bearer = %q", f.lastBearer)
	}
}

func TestGCPDeployProxyPerRegionRequiresTarget(t *testing.T) {
	f := newFakeGCP(t)
	p := newTestGCP(t, f)
	_, err := p.Deploy(context.Background(), DeployOpts{Backend: BackendProxyPerRegion, Regions: []string{"us-central1"}})
	if err == nil || !strings.Contains(err.Error(), "target") {
		t.Fatalf("expected target error, got %v", err)
	}
}

func TestGCPDestroyAndList(t *testing.T) {
	f := newFakeGCP(t)
	p := newTestGCP(t, f)
	ctx := context.Background()
	if err := p.Destroy(ctx, []string{"projects/proj-123/locations/us-central1/services/rd-egress-aa"}); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if atomic.LoadInt32(&f.deletes) != 1 {
		t.Fatalf("deletes = %d, want 1", f.deletes)
	}
	eps, err := p.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	// Only the labelled service, across 2 regions = 2 hits (fake returns it per region).
	for _, ep := range eps {
		if !strings.HasSuffix(ep.ID, "rd-egress-aa") {
			t.Fatalf("List returned unlabelled service: %s", ep.ID)
		}
	}
	if len(eps) == 0 {
		t.Fatal("List returned nothing")
	}
	_ = fmt.Sprint(eps)
}
