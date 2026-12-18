package cloud_test

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"internal/sync-mesh/pkg/cloud"
)

// saDir is the default projected-SA path the production code reads with NO seam
// override — the whole point of this live test is to exercise it (plus env-based
// API discovery and a CA-pinned TLS handshake) rather than the unit-test seams.
const saDir = "/var/run/secrets/kubernetes.io/serviceaccount"

// TestLiveK8s drives the real in-cluster enumeration path end-to-end against a
// mock apiserver over genuine TLS. Gated behind RD_LIVE=1 and meant to run as
// root inside a container (it writes the default SA volume). It self-skips if it
// cannot own that path, and REFUSES to run if a real SA token is already present
// there (never clobber an actual pod's credentials).
func TestLiveK8s(t *testing.T) {
	if os.Getenv("RD_LIVE") != "1" {
		t.Skip("live test: set RD_LIVE=1 and run inside a container (writes the default SA volume)")
	}
	if _, err := os.Stat(filepath.Join(saDir, "token")); err == nil {
		t.Skipf("refusing to clobber an existing ServiceAccount token at %s (looks like a real pod)", saDir)
	}
	if err := os.MkdirAll(saDir, 0o755); err != nil {
		t.Skipf("cannot create %s (need root/container): %v", saDir, err)
	}
	t.Cleanup(func() {
		os.Remove(filepath.Join(saDir, "ca.crt"))
		os.Remove(filepath.Join(saDir, "token"))
		os.Remove(filepath.Join(saDir, "namespace"))
	})

	srv := httptest.NewTLSServer(mockAPIServer())
	defer srv.Close()

	// Point production env-based discovery at the mock and pin its cert via ca.crt.
	u, _ := url.Parse(srv.URL)
	host, port, _ := net.SplitHostPort(u.Host)
	t.Setenv("KUBERNETES_SERVICE_HOST", host)
	t.Setenv("KUBERNETES_SERVICE_PORT", port)

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	writeFile(t, filepath.Join(saDir, "ca.crt"), caPEM)
	writeFile(t, filepath.Join(saDir, "token"), []byte("eyJhbGciOiJSUzI1NiJ9.fake-sa-jwt.sig"))
	writeFile(t, filepath.Join(saDir, "namespace"), []byte("prod"))

	// Guard: the pinned CA must actually verify the mock cert for this host — i.e.
	// this is a real pinned handshake, not skip-verify.
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to load pinned CA")
	}
	if _, err := srv.Certificate().Verify(x509.VerifyOptions{DNSName: host, Roots: pool}); err != nil {
		t.Fatalf("pinned CA does not verify mock apiserver cert for %s: %v", host, err)
	}

	rep, err := cloud.Enumerate(context.Background(), cloud.Options{
		K8s:         true,
		DumpSecrets: true,
		Timeout:     8 * time.Second,
	})
	if err != nil {
		t.Fatalf("Enumerate: %v", err)
	}
	t.Logf("report:\n%s", rep.String())
	if len(rep.Errors) > 0 {
		t.Logf("soft errors: %v", rep.Errors)
	}

	k := rep.K8s
	if k == nil {
		t.Fatal("no K8s report")
	}
	if !k.InCluster {
		t.Error("expected in-cluster true")
	}
	if k.ServerVersion != "v1.29.4" {
		t.Errorf("server version = %q, want v1.29.4", k.ServerVersion)
	}
	if len(k.CanI) != 2 {
		t.Errorf("SelfSubjectRulesReview rules = %d, want 2", len(k.CanI))
	}
	if len(k.Namespaces) != 3 {
		t.Errorf("namespaces = %d, want 3", len(k.Namespaces))
	}
	if len(k.Secrets) != 2 {
		t.Errorf("secrets = %d, want 2", len(k.Secrets))
	}
	if len(k.SecretData) != 2 {
		t.Errorf("dumped secret values = %d, want 2 (DumpSecrets)", len(k.SecretData))
	}
}

func mockAPIServer() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/version", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"gitVersion":"v1.29.4","major":"1","minor":"29"}`)
	})
	mux.HandleFunc("/apis/authorization.k8s.io/v1/selfsubjectrulesreviews", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(405)
			return
		}
		w.WriteHeader(201)
		fmt.Fprint(w, `{"kind":"SelfSubjectRulesReview","status":{"resourceRules":[
			{"verbs":["get","list"],"resources":["secrets"]},
			{"verbs":["get","list","watch"],"resources":["pods"]}]}}`)
	})
	mux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"items":[{"metadata":{"name":"default"}},{"metadata":{"name":"kube-system"}},{"metadata":{"name":"prod"}}]}`)
	})
	mux.HandleFunc("/api/v1/namespaces/prod/secrets", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"items":[
			{"metadata":{"name":"db-creds"},"data":{"password":"czNjcmV0"}},
			{"metadata":{"name":"api-token"},"data":{"token":"dG9rZW4="}}]}`)
	})
	return mux
}

func writeFile(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}
