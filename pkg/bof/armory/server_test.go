package armory

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func newTestServer(t *testing.T) (*httptest.Server, *PrivateRepo) {
	t.Helper()
	dir := t.TempDir()
	repo, _ := OpenPrivateRepo(dir)
	if err := repo.Init(); err != nil {
		t.Fatalf("init: %v", err)
	}
	srv := NewServer(repo, "")
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, repo
}

func TestServerHealth(t *testing.T) {
	ts, repo := newTestServer(t)
	repo.Add(AddOptions{Name: "a", OS: OSAny, Arch: ArchAny, Data: []byte("x")})

	resp, err := http.Get(ts.URL + "/api/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	var body struct {
		Status string `json:"status"`
		BOFs   int    `json:"bofs"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.Status != "ok" || body.BOFs != 1 {
		t.Errorf("health = %+v, want ok/1", body)
	}
}

func TestServerIndex(t *testing.T) {
	ts, repo := newTestServer(t)
	repo.Add(AddOptions{Name: "one", OS: OSAny, Arch: ArchAny, Data: []byte("1")})
	repo.Add(AddOptions{Name: "two", OS: OSAny, Arch: ArchAny, Data: []byte("2")})

	resp, err := http.Get(ts.URL + "/api/v1/index")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var entries []Entry
	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("index len = %d, want 2", len(entries))
	}
	for _, e := range entries {
		if e.Source != SourcePrivate {
			t.Errorf("entry %q source = %q", e.Name, e.Source)
		}
	}
}

func TestServerFetchBOF(t *testing.T) {
	ts, repo := newTestServer(t)
	data := []byte("portable bof bytes")
	repo.Add(AddOptions{Name: "port", OS: OSAny, Arch: ArchAny, Data: data})

	resp, err := http.Get(ts.URL + "/api/v1/bof/port")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	got, _ := io.ReadAll(resp.Body)
	if string(got) != string(data) {
		t.Errorf("body = %q, want %q", got, data)
	}
	if h := resp.Header.Get("X-Content-SHA256"); h != ComputeSHA256(data) {
		t.Errorf("sha256 header = %q, want %q", h, ComputeSHA256(data))
	}
}

func TestServerFetchSignature(t *testing.T) {
	ts, repo := newTestServer(t)
	pub, priv := mustKeypair(t)
	data := []byte("signed portable")
	repo.Add(AddOptions{Name: "s", OS: OSAny, Arch: ArchAny, Data: data, PrivKey: priv})

	resp, err := http.Get(ts.URL + "/api/v1/sig/s")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	sig, _ := io.ReadAll(resp.Body)
	if !VerifyData(pub, data, sig) {
		t.Fatal("served signature does not verify")
	}
}

func TestServerNotFound(t *testing.T) {
	ts, _ := newTestServer(t)

	for _, path := range []string{"/api/v1/bof/nope", "/api/v1/sig/nope"} {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s status = %d, want 404", path, resp.StatusCode)
		}
	}
}

func TestServerMissingName(t *testing.T) {
	ts, _ := newTestServer(t)
	for _, path := range []string{"/api/v1/bof/", "/api/v1/sig/"} {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s status = %d, want 400", path, resp.StatusCode)
		}
	}
}

func TestServerIndexMethodNotAllowed(t *testing.T) {
	ts, _ := newTestServer(t)
	resp, err := http.Post(ts.URL+"/api/v1/index", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", resp.StatusCode)
	}
}

func TestServerFetchWithPlatformQuery(t *testing.T) {
	ts, repo := newTestServer(t)
	data := []byte("explicit linux amd64 bof")
	repo.Add(AddOptions{Name: "q", OS: OSLinux, Arch: ArchX64, Data: data})

	// Exercises reqPlatform's os/arch query parsing (arch via mapSliverArch).
	resp, err := http.Get(ts.URL + "/api/v1/bof/q?os=linux&arch=amd64")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	got, _ := io.ReadAll(resp.Body)
	if string(got) != string(data) {
		t.Errorf("body = %q, want %q", got, data)
	}
}

func TestServerStartStop(t *testing.T) {
	dir := t.TempDir()
	repo, _ := OpenPrivateRepo(dir)
	if err := repo.Init(); err != nil {
		t.Fatalf("init: %v", err)
	}
	repo.Add(AddOptions{Name: "live", OS: OSAny, Arch: ArchAny, Data: []byte("x")})

	srv := NewServer(repo, "127.0.0.1:0") // ephemeral port
	addr, err := srv.Start()
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer srv.Stop()

	resp, err := http.Get("http://" + addr + "/api/v1/health")
	if err != nil {
		t.Fatalf("get health: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("health status = %d", resp.StatusCode)
	}

	srv.Stop() // second Stop must be safe

	if _, err := http.Get("http://" + addr + "/api/v1/health"); err == nil {
		t.Error("expected connection error after Stop")
	}
}

func TestServerStartBindError(t *testing.T) {
	repo, _ := OpenPrivateRepo(t.TempDir())
	srv := NewServer(repo, "127.0.0.1:0")
	addr, err := srv.Start()
	if err != nil {
		t.Fatalf("first start: %v", err)
	}
	defer srv.Stop()

	// Binding the already-in-use address must fail.
	clash := NewServer(repo, addr)
	if _, err := clash.Start(); err == nil {
		clash.Stop()
		t.Fatal("expected bind error on address in use")
	}
}
