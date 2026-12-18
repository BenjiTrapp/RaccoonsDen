package egress

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

type fakeGitHub struct {
	srv        *httptest.Server
	creates    int32
	deletes    int32
	lastBearer string
	nextName   int32
}

func newFakeGitHub(t *testing.T) *fakeGitHub {
	t.Helper()
	f := &fakeGitHub{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.lastBearer = r.Header.Get("Authorization")
		path := r.URL.Path
		switch {
		case strings.HasPrefix(path, "/repos/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 12345})

		case path == "/user/codespaces" && r.Method == http.MethodPost:
			n := atomic.AddInt32(&f.creates, 1)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"name": fmt.Sprintf("cs-%d", n), "state": "Provisioning"})

		case path == "/user/codespaces" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"codespaces": []map[string]any{
				{"name": "cs-1", "location": "EuropeWest", "state": "Available"},
			}})

		case strings.HasPrefix(path, "/user/codespaces/"):
			switch r.Method {
			case http.MethodDelete:
				atomic.AddInt32(&f.deletes, 1)
				w.WriteHeader(http.StatusAccepted)
			default: // GET poll
				_ = json.NewEncoder(w).Encode(map[string]any{"state": "Available"})
			}

		default:
			http.Error(w, "unexpected "+r.Method+" "+path, http.StatusTeapot)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// fakeTunnel spins up a real loopback listener so the endpoint URL is a valid
// socks5://127.0.0.1:PORT without needing gh/ssh, and counts starts.
func fakeTunnel(t *testing.T, starts *int32) func(context.Context, string) (string, func() error, error) {
	t.Helper()
	return func(_ context.Context, _ string) (string, func() error, error) {
		atomic.AddInt32(starts, 1)
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return "", nil, err
		}
		return l.Addr().String(), func() error { return l.Close() }, nil
	}
}

func newTestCodespaces(t *testing.T, f *fakeGitHub, starts *int32) *CodespacesProvider {
	t.Helper()
	p, err := NewCodespacesProvider(CodespacesOptions{Token: "gh-tok", Repo: "octo/repo"})
	if err != nil {
		t.Fatalf("NewCodespacesProvider: %v", err)
	}
	p.apiBase = f.srv.URL
	p.poll = 1
	p.startTunnel = fakeTunnel(t, starts)
	return p
}

func TestCodespacesDeploy(t *testing.T) {
	f := newFakeGitHub(t)
	var starts int32
	p := newTestCodespaces(t, f, &starts)

	eps, err := p.Deploy(context.Background(), DeployOpts{Regions: []string{"EuropeWest", "UsEast"}})
	if err != nil {
		t.Fatalf("Deploy: %v", err)
	}
	if len(eps) != 2 {
		t.Fatalf("got %d endpoints, want 2", len(eps))
	}
	if atomic.LoadInt32(&f.creates) != 2 || atomic.LoadInt32(&starts) != 2 {
		t.Fatalf("creates=%d tunnels=%d, want 2/2", f.creates, starts)
	}
	for _, ep := range eps {
		if ep.Provider != "codespaces" || ep.Backend != BackendSOCKS5 {
			t.Fatalf("bad endpoint provider/backend: %+v", ep)
		}
		if !strings.HasPrefix(ep.URL, "socks5://127.0.0.1:") {
			t.Fatalf("bad socks url: %s", ep.URL)
		}
		if ep.ID == "" {
			t.Fatalf("missing codespace id: %+v", ep)
		}
	}
	if f.lastBearer != "Bearer gh-tok" {
		t.Fatalf("bearer = %q", f.lastBearer)
	}
}

func TestCodespacesDestroy(t *testing.T) {
	f := newFakeGitHub(t)
	var starts int32
	p := newTestCodespaces(t, f, &starts)
	if err := p.Destroy(context.Background(), []string{"cs-1", "cs-2"}); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if atomic.LoadInt32(&f.deletes) != 2 {
		t.Fatalf("deletes = %d, want 2", f.deletes)
	}
}

func TestCodespacesList(t *testing.T) {
	f := newFakeGitHub(t)
	var starts int32
	p := newTestCodespaces(t, f, &starts)
	eps, err := p.List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(eps) != 1 || eps[0].ID != "cs-1" || eps[0].Region != "EuropeWest" {
		t.Fatalf("List = %+v", eps)
	}
	if eps[0].URL != "" {
		t.Fatalf("List endpoint should have empty URL (no live tunnel), got %q", eps[0].URL)
	}
}

func TestSplitRepo(t *testing.T) {
	cases := []struct {
		in          string
		owner, repo string
		ok          bool
	}{
		{"octo/repo", "octo", "repo", true},
		{" octo/repo ", "octo", "repo", true},
		{"octo/", "", "", false},
		{"/repo", "", "", false},
		{"norepo", "", "", false},
	}
	for _, c := range cases {
		o, r, ok := splitRepo(c.in)
		if ok != c.ok || o != c.owner || r != c.repo {
			t.Fatalf("splitRepo(%q) = %q,%q,%v want %q,%q,%v", c.in, o, r, ok, c.owner, c.repo, c.ok)
		}
	}
}

func TestNewCodespacesValidation(t *testing.T) {
	if _, err := NewCodespacesProvider(CodespacesOptions{Repo: "o/r"}); err == nil {
		t.Fatal("want error on missing token")
	}
	if _, err := NewCodespacesProvider(CodespacesOptions{Token: "t", Repo: "bad"}); err == nil {
		t.Fatal("want error on bad repo")
	}
}

func TestProxySocksTransportCaches(t *testing.T) {
	ca, err := NewCA()
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	p, err := NewProxy(ProxyOptions{CA: ca})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	ep := Endpoint{Provider: "codespaces", Backend: BackendSOCKS5, URL: "socks5://127.0.0.1:19999"}
	rt1, err := p.socksTransport(ep)
	if err != nil {
		t.Fatalf("socksTransport: %v", err)
	}
	rt2, _ := p.socksTransport(ep)
	if rt1 != rt2 {
		t.Fatal("socksTransport should cache per endpoint URL")
	}
	// A pool swap must drop cached transports.
	p.SetEndpoints(nil)
	rt3, _ := p.socksTransport(ep)
	if rt3 == rt1 {
		t.Fatal("SetEndpoints should have reset the socks transport cache")
	}
}
