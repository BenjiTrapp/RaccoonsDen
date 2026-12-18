package polling

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"internal/sync-mesh/pkg/transport"
)

const testPSK = "test-shared-secret-key"

func TestEnvelope_SealOpen(t *testing.T) {
	env := newEnvelope(testPSK)
	plain := []byte("hello world")

	sealed, err := env.seal(plain)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}

	opened, err := env.open(sealed)
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	if string(opened) != string(plain) {
		t.Errorf("got %q, want %q", opened, plain)
	}
}

func TestEnvelope_WrongKey(t *testing.T) {
	env1 := newEnvelope("key-one")
	env2 := newEnvelope("key-two")

	sealed, _ := env1.seal([]byte("secret"))
	_, err := env2.open(sealed)
	if err == nil {
		t.Error("expected decryption failure with wrong key")
	}
}

func TestEnvelope_TooShort(t *testing.T) {
	env := newEnvelope(testPSK)
	_, err := env.open([]byte("short"))
	if err == nil {
		t.Error("expected error for short payload")
	}
}

func TestServerHealth(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"ok"}`))
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/api/v1/health")
	if err != nil {
		t.Fatalf("health check: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
}

func TestServerSync_EmptyPoll(t *testing.T) {
	srv := NewServer(ServerConfig{Addr: ":0", PSK: testPSK}, nil)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/sync", srv.handleSync)

	ts := httptest.NewServer(mux)
	defer ts.Close()

	body := `{"id":"agent-1"}`
	resp, err := http.Post(ts.URL+"/api/v1/sync", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()

	var pr pollResponse
	json.NewDecoder(resp.Body).Decode(&pr)
	if len(pr.Tasks) != 0 {
		t.Errorf("expected 0 tasks, got %d", len(pr.Tasks))
	}
}

func TestServerSync_QueueAndDeliver(t *testing.T) {
	srv := NewServer(ServerConfig{Addr: ":0", PSK: testPSK}, nil)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/sync", srv.handleSync)

	ts := httptest.NewServer(mux)
	defer ts.Close()

	srv.QueueCommand("agent-1", "cmd-001", "ls -la")

	body := `{"id":"agent-1"}`
	resp, err := http.Post(ts.URL+"/api/v1/sync", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()

	var pr pollResponse
	json.NewDecoder(resp.Body).Decode(&pr)
	if len(pr.Tasks) != 1 {
		t.Fatalf("expected 1 task, got %d", len(pr.Tasks))
	}

	env := newEnvelope(testPSK)
	raw, _ := base64.StdEncoding.DecodeString(pr.Tasks[0].Data)
	plain, err := env.open(raw)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}

	var cmd struct {
		CmdID   string `json:"cmd_id"`
		Payload string `json:"payload"`
	}
	json.Unmarshal(plain, &cmd)
	if cmd.CmdID != "cmd-001" {
		t.Errorf("cmd_id = %q, want cmd-001", cmd.CmdID)
	}
	if cmd.Payload != "ls -la" {
		t.Errorf("payload = %q, want 'ls -la'", cmd.Payload)
	}
}

func TestServerSync_QueueDrains(t *testing.T) {
	srv := NewServer(ServerConfig{Addr: ":0", PSK: testPSK}, nil)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/sync", srv.handleSync)

	ts := httptest.NewServer(mux)
	defer ts.Close()

	srv.QueueCommand("agent-1", "cmd-001", "whoami")

	body := `{"id":"agent-1"}`
	resp, _ := http.Post(ts.URL+"/api/v1/sync", "application/json", strings.NewReader(body))
	resp.Body.Close()

	resp2, err := http.Post(ts.URL+"/api/v1/sync", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer resp2.Body.Close()

	var pr pollResponse
	json.NewDecoder(resp2.Body).Decode(&pr)
	if len(pr.Tasks) != 0 {
		t.Errorf("expected 0 tasks after drain, got %d", len(pr.Tasks))
	}
}

func TestServerSync_ResultDelivery(t *testing.T) {
	srv := NewServer(ServerConfig{Addr: ":0", PSK: testPSK}, nil)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/sync", srv.handleSync)

	ts := httptest.NewServer(mux)
	defer ts.Close()

	resultCh := srv.QueueCommand("agent-1", "cmd-002", "hostname")

	// First poll picks up the command
	body := `{"id":"agent-1"}`
	resp, _ := http.Post(ts.URL+"/api/v1/sync", "application/json", strings.NewReader(body))
	resp.Body.Close()

	// Agent sends result back
	env := newEnvelope(testPSK)
	resultPlain, _ := json.Marshal(map[string]string{"cmd_id": "cmd-002", "payload": "target-host"})
	sealed, _ := env.seal(resultPlain)

	var mu sync.Mutex
	var got string

	go func() {
		select {
		case r := <-resultCh:
			mu.Lock()
			got = r
			mu.Unlock()
		case <-time.After(2 * time.Second):
		}
	}()

	b64Data := base64.StdEncoding.EncodeToString(sealed)
	reqBody := fmt.Sprintf(`{"id":"agent-1","data":"%s"}`, b64Data)
	resp2, _ := http.Post(ts.URL+"/api/v1/sync", "application/json", strings.NewReader(reqBody))
	resp2.Body.Close()

	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if got != "target-host" {
		t.Errorf("result = %q, want 'target-host'", got)
	}
}

func TestServerSync_MethodNotAllowed(t *testing.T) {
	srv := NewServer(ServerConfig{Addr: ":0", PSK: testPSK}, nil)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/sync", srv.handleSync)

	ts := httptest.NewServer(mux)
	defer ts.Close()

	// GET, POST and PUT are all accepted (verb-mix, Sprint 2.1); an unsupported
	// verb such as DELETE is not.
	req, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/v1/sync", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("delete: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", resp.StatusCode)
	}
	_ = srv
}

func TestServerSync_GetFetchesTasks(t *testing.T) {
	srv := NewServer(ServerConfig{Addr: ":0", PSK: testPSK}, nil)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/sync", srv.handleSync)

	ts := httptest.NewServer(mux)
	defer ts.Close()

	srv.QueueCommand("agent-get", "cmd-get", "whoami")

	resp, err := http.Get(ts.URL + "/api/v1/sync?id=agent-get")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer resp.Body.Close()

	var pr pollResponse
	json.NewDecoder(resp.Body).Decode(&pr)
	if len(pr.Tasks) != 1 || pr.Tasks[0].ID != "cmd-get" {
		t.Fatalf("expected 1 task cmd-get via GET, got %+v", pr.Tasks)
	}
}

func TestClient_PollOverUTLS(t *testing.T) {
	srv := NewServer(ServerConfig{Addr: ":0", PSK: testPSK}, nil)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/sync", srv.handleSync)

	// TLS server so the client exercises the uTLS RoundTripper path.
	ts := httptest.NewTLSServer(mux)
	defer ts.Close()

	srv.QueueCommand("agent-utls", "cmd-42", "id")

	c := NewClient(ClientConfig{
		URL:     ts.URL + "/api/v1/sync",
		PSK:     testPSK,
		AgentID: "agent-utls",
	})
	defer c.Stop()

	c.doPoll()

	select {
	case cmd := <-c.Commands():
		if cmd.CmdID != "cmd-42" || cmd.Payload != "id" {
			t.Errorf("got cmd %+v, want {cmd-42 id}", cmd)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no command received over uTLS poll")
	}
}

func TestSecureZero(t *testing.T) {
	b := []byte("decrypted-secret-payload")
	secureZero(b)
	for i, v := range b {
		if v != 0 {
			t.Fatalf("byte %d not zeroed: %d", i, v)
		}
	}
	// Zero-length slice must not panic.
	secureZero(nil)
	secureZero([]byte{})
}

// ScrubTransientBuffers (ADV-1 honesty fix): with ScrubBuffers set, the decrypted
// command must STILL be delivered intact — cmd.Payload is a Go string copy, so
// wiping the underlying []byte after the channel send must not corrupt it.
func TestClient_ScrubBuffers_StillDelivers(t *testing.T) {
	srv := NewServer(ServerConfig{Addr: ":0", PSK: testPSK}, nil)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/sync", srv.handleSync)
	ts := httptest.NewTLSServer(mux)
	defer ts.Close()

	srv.QueueCommand("agent-scrub", "cmd-77", "whoami /priv")

	c := NewClient(ClientConfig{
		URL:          ts.URL + "/api/v1/sync",
		PSK:          testPSK,
		AgentID:      "agent-scrub",
		ScrubBuffers: true,
	})
	defer c.Stop()

	c.doPoll()

	select {
	case cmd := <-c.Commands():
		if cmd.CmdID != "cmd-77" || cmd.Payload != "whoami /priv" {
			t.Errorf("got cmd %+v, want {cmd-77 whoami /priv}", cmd)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no command received with ScrubBuffers enabled")
	}
}

func TestBuildHTTPClient_UTLSByDefault(t *testing.T) {
	c := buildHTTPClient(ClientConfig{URL: "https://cdn.example.com/api/v1/sync"})
	if _, ok := c.Transport.(*transport.UTLSRoundTripper); !ok {
		t.Errorf("expected *transport.UTLSRoundTripper, got %T", c.Transport)
	}
}

func TestApplyBrowserHeaders_Malleable(t *testing.T) {
	// Default (no profile): built-in Chrome UA + Chromium client hints present.
	req, _ := http.NewRequest(http.MethodGet, "https://x/", nil)
	applyBrowserHeaders(req, "", nil)
	if got := req.Header.Get("User-Agent"); got != transport.ChromeUserAgent {
		t.Errorf("default UA = %q, want built-in Chrome", got)
	}
	if req.Header.Get("sec-ch-ua") == "" {
		t.Error("Chromium UA should emit sec-ch-ua client hints")
	}

	// Firefox UA: no sec-ch-ua hints (Firefox does not send them).
	ffUA := "Mozilla/5.0 (Windows NT 10.0; rv:130.0) Gecko/20100101 Firefox/130.0"
	req2, _ := http.NewRequest(http.MethodGet, "https://x/", nil)
	applyBrowserHeaders(req2, ffUA, nil)
	if got := req2.Header.Get("User-Agent"); got != ffUA {
		t.Errorf("UA override = %q, want %q", got, ffUA)
	}
	if req2.Header.Get("sec-ch-ua") != "" {
		t.Error("non-Chromium UA must NOT emit sec-ch-ua client hints (fingerprint incoherence)")
	}

	// Profile headers win over the mimicry defaults, including User-Agent.
	req3, _ := http.NewRequest(http.MethodGet, "https://x/", nil)
	applyBrowserHeaders(req3, "ignored/1.0", map[string]string{
		"User-Agent":      "Override/9",
		"Accept-Language": "de-DE,de;q=0.9",
		"X-Custom":        "yes",
	})
	if got := req3.Header.Get("User-Agent"); got != "Override/9" {
		t.Errorf("extra header UA should win, got %q", got)
	}
	if got := req3.Header.Get("Accept-Language"); got != "de-DE,de;q=0.9" {
		t.Errorf("extra header should override default, got %q", got)
	}
	if got := req3.Header.Get("X-Custom"); got != "yes" {
		t.Errorf("custom header missing, got %q", got)
	}
}

func TestBuildHTTPClient_MalleableIdentity(t *testing.T) {
	// A profile-driven identity (custom UA + recognized + bogus hello) must still
	// build a uTLS client without panicking; bogus hello keeps the Chrome default.
	for _, hello := range []string{"firefox", "not-a-browser", ""} {
		c := buildHTTPClient(ClientConfig{
			URL:       "https://cdn.example.com/api",
			UserAgent: "Custom/1.0",
			TLSHello:  hello,
			Headers:   map[string]string{"X-A": "b"},
		})
		if _, ok := c.Transport.(*transport.UTLSRoundTripper); !ok {
			t.Errorf("hello %q: expected *transport.UTLSRoundTripper, got %T", hello, c.Transport)
		}
	}
}

func TestBuildHTTPClient_ProxyUsesUTLS(t *testing.T) {
	// The proxy path must also present the uTLS Chrome fingerprint (tunnelled
	// via CONNECT), not fall back to Go-default TLS (blueprint IOC-R9).
	c := buildHTTPClient(ClientConfig{URL: "https://cdn.example.com/", ProxyURL: "http://127.0.0.1:8080"})
	if _, ok := c.Transport.(*transport.UTLSRoundTripper); !ok {
		t.Errorf("expected *transport.UTLSRoundTripper for proxy path, got %T", c.Transport)
	}
}

func TestClientConfig_Defaults(t *testing.T) {
	c := NewClient(ClientConfig{URL: "https://example.com", PSK: testPSK, AgentID: "a1"})
	defer c.Stop()

	if c.cfg.MinInterval != 5*time.Second {
		t.Errorf("MinInterval = %v, want 5s", c.cfg.MinInterval)
	}
	if c.cfg.MaxInterval != 30*time.Second {
		t.Errorf("MaxInterval = %v, want 30s", c.cfg.MaxInterval)
	}
}

func TestCryptoRandDuration(t *testing.T) {
	min := 100 * time.Millisecond
	max := 500 * time.Millisecond
	for i := 0; i < 100; i++ {
		d := cryptoRandDuration(min, max)
		if d < min || d > max {
			t.Errorf("duration %v out of range [%v, %v]", d, min, max)
		}
	}
}

func TestCryptoRandDuration_EqualMinMax(t *testing.T) {
	d := cryptoRandDuration(time.Second, time.Second)
	if d != time.Second {
		t.Errorf("expected exactly 1s, got %v", d)
	}
}

func TestApplyJitter_DisabledIsIdentity(t *testing.T) {
	d := 10 * time.Second
	if got := applyJitter(d, 0); got != d {
		t.Errorf("pct=0 must be identity, got %v", got)
	}
	if got := applyJitter(d, -5); got != d {
		t.Errorf("negative pct must be identity, got %v", got)
	}
	if got := applyJitter(0, 50); got != 0 {
		t.Errorf("zero duration must be identity, got %v", got)
	}
}

func TestApplyJitter_WithinBand(t *testing.T) {
	base := 10 * time.Second
	pct := 20
	lo := base - time.Duration(int64(base)*int64(pct)/100)
	hi := base + time.Duration(int64(base)*int64(pct)/100)
	sawBelow, sawAbove := false, false
	for i := 0; i < 1000; i++ {
		d := applyJitter(base, pct)
		if d < lo || d > hi {
			t.Fatalf("jittered %v outside +/-%d%% band [%v,%v]", d, pct, lo, hi)
		}
		if d < base {
			sawBelow = true // can dip below the fence draw — the whole point
		}
		if d > base {
			sawAbove = true
		}
	}
	if !sawBelow || !sawAbove {
		t.Errorf("expected jitter on both sides of base: below=%v above=%v", sawBelow, sawAbove)
	}
}

func TestApplyJitter_Floor(t *testing.T) {
	// Small base + 100% jitter could go to zero; must be floored at 100ms.
	for i := 0; i < 1000; i++ {
		if d := applyJitter(120*time.Millisecond, 100); d < 100*time.Millisecond {
			t.Fatalf("jittered delay %v below 100ms floor", d)
		}
	}
}

func TestNextPollDelay_JitterCanDipBelowFence(t *testing.T) {
	// A single-point fence (min==max) with jitter must still vary below it.
	c := NewClient(ClientConfig{URL: "https://x/y", PSK: testPSK, AgentID: "a",
		MinInterval: 10 * time.Second, MaxInterval: 10 * time.Second, JitterPct: 30})
	c.nowHour = func() int { return 14 } // pin office hours (×1) so schedule scaling can't mask the dip
	defer c.Stop()
	sawBelow := false
	for i := 0; i < 500; i++ {
		if c.nextPollDelay() < 10*time.Second {
			sawBelow = true
			break
		}
	}
	if !sawBelow {
		t.Error("expected jitter to push at least one delay below the fence")
	}
}

func TestUpdateTiming_LiveSwapsFence(t *testing.T) {
	// Launch with a tight low fence, then hot-swap to a high fence and confirm
	// nextPollDelay() draws from the NEW window — the SIGHUP timing hot-reload path.
	c := NewClient(ClientConfig{URL: "https://x/y", PSK: testPSK, AgentID: "a",
		MinInterval: time.Second, MaxInterval: 2 * time.Second})
	c.nowHour = func() int { return 14 } // office hours (×1) so the schedule can't stretch the draw
	defer c.Stop()

	// Pre-swap: every draw sits at/above the 1s floor and well under a minute.
	for i := 0; i < 100; i++ {
		if d := c.nextPollDelay(); d < time.Second || d > 30*time.Second {
			t.Fatalf("pre-swap delay %v outside expected [1s,30s]", d)
		}
	}

	c.UpdateTiming(TimingConfig{MinInterval: 5 * time.Minute, MaxInterval: 6 * time.Minute})

	// Post-swap: with no ±jitter the draw can't dip below the new 5m floor.
	sawNewFence := false
	for i := 0; i < 100; i++ {
		d := c.nextPollDelay()
		if d < 5*time.Minute {
			t.Fatalf("post-swap delay %v dipped below the new 5m floor", d)
		}
		if d >= 5*time.Minute {
			sawNewFence = true
		}
	}
	if !sawNewFence {
		t.Error("UpdateTiming did not take effect: no draw landed in the new fence")
	}
}

func TestUpdateTiming_ZeroFallsBackToDefaults(t *testing.T) {
	// A partial reload (zero fence) must NOT collapse to a degenerate 0..0 draw —
	// normalizeTiming restores the 5s/30s defaults, same as NewClient.
	c := NewClient(ClientConfig{URL: "https://x/y", PSK: testPSK, AgentID: "a",
		MinInterval: time.Minute, MaxInterval: time.Minute})
	c.nowHour = func() int { return 14 }
	defer c.Stop()

	c.UpdateTiming(TimingConfig{}) // everything zero

	// The log-normal shaper only ever lengthens the base draw, so the floor is
	// the 5s default fence min — a degenerate 0..0 draw would fall well below it.
	for i := 0; i < 100; i++ {
		if d := c.nextPollDelay(); d < 5*time.Second {
			t.Fatalf("defaulted delay %v dipped below the 5s default floor (fence collapsed?)", d)
		}
	}
}

func TestCryptoRandN_Range(t *testing.T) {
	for i := 0; i < 200; i++ {
		if v := cryptoRandN(5); v < 0 || v >= 5 {
			t.Fatalf("cryptoRandN(5) = %d, out of range", v)
		}
	}
	if cryptoRandN(0) != 0 || cryptoRandN(-3) != 0 {
		t.Error("cryptoRandN(<=0) should be 0")
	}
}

func TestPickURL_SingleEndpoint(t *testing.T) {
	c := NewClient(ClientConfig{URL: "https://cdn.example.com/api/v1/sync", PSK: testPSK, AgentID: "a"})
	defer c.Stop()
	if got := c.pickURL(); got != "https://cdn.example.com/api/v1/sync" {
		t.Errorf("single-endpoint pickURL = %q, want the verbatim URL", got)
	}
}

func TestPickURL_RotatesEndpoints(t *testing.T) {
	eps := []string{"/api/v1/sync", "/api/v1/events", "/g/collect"}
	c := NewClient(ClientConfig{URL: "https://cdn.example.com/api/v1/sync", PSK: testPSK, AgentID: "a", Endpoints: eps})
	defer c.Stop()

	seen := make(map[string]bool)
	for i := 0; i < 200; i++ {
		u := c.pickURL()
		if !strings.HasPrefix(u, "https://cdn.example.com/") {
			t.Fatalf("pickURL = %q, wrong origin", u)
		}
		seen[u] = true
	}
	if len(seen) < 2 {
		t.Errorf("expected rotation across endpoints, only saw %d distinct URLs", len(seen))
	}
}

func TestNextPollDelay_LongPollShort(t *testing.T) {
	c := NewClient(ClientConfig{URL: "https://x/y", PSK: testPSK, AgentID: "a", LongPollWait: 20 * time.Second})
	defer c.Stop()
	for i := 0; i < 50; i++ {
		d := c.nextPollDelay()
		if d < 500*time.Millisecond || d > 2500*time.Millisecond {
			t.Fatalf("long-poll delay %v out of expected short range", d)
		}
	}
}

func TestNextPollDelay_HumanRange(t *testing.T) {
	c := NewClient(ClientConfig{URL: "https://x/y", PSK: testPSK, AgentID: "a",
		MinInterval: 5 * time.Second, MaxInterval: 10 * time.Second})
	c.nowHour = func() int { return 14 } // office hours (×1): any >Max sample is the log-normal tail, not the schedule
	defer c.Stop()
	sawLong := false
	for i := 0; i < 500; i++ {
		d := c.nextPollDelay()
		if d < 5*time.Second {
			t.Fatalf("delay %v below MinInterval", d)
		}
		if d > 10*time.Second {
			sawLong = true // log-normal heavy tail kicked in
		}
	}
	if !sawLong {
		t.Error("expected at least one heavy-tail (>MaxInterval) delay in 500 samples")
	}
}

func TestClient_MethodMix_GetThenPost(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	srv := NewServer(ServerConfig{Addr: ":0", PSK: testPSK}, nil)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/sync", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		mu.Unlock()
		srv.handleSync(w, r)
	})
	ts := httptest.NewTLSServer(mux)
	defer ts.Close()

	c := NewClient(ClientConfig{URL: ts.URL + "/api/v1/sync", PSK: testPSK, AgentID: "agent-mix"})
	defer c.Stop()
	// Pin the verb chooser so the wiring is exercised deterministically: a bare
	// fetch uses GET, a fetch carrying a result uses a body verb (POST). The
	// weighted mix itself is covered by TestPollMethod_Distribution.
	c.methodFn = func(hasResult bool) string {
		if hasResult {
			return http.MethodPost
		}
		return http.MethodGet
	}

	// No result queued -> GET.
	c.doPoll()
	// Queue a result -> next poll must POST.
	c.SendResult("cmd-x", "output")
	c.doPoll()

	mu.Lock()
	defer mu.Unlock()
	if len(methods) != 2 || methods[0] != http.MethodGet || methods[1] != http.MethodPost {
		t.Errorf("methods = %v, want [GET POST]", methods)
	}
}

func TestPollMethod_Distribution(t *testing.T) {
	// Submitting a result must always use a body-bearing verb.
	for i := 0; i < 200; i++ {
		if m := pollMethod(true); m != http.MethodPost && m != http.MethodPut {
			t.Fatalf("pollMethod(true) = %s, want POST or PUT", m)
		}
	}
	// A bare fetch spreads across GET/POST/PUT; over many samples all three
	// appear and GET dominates.
	var get, post, put int
	for i := 0; i < 2000; i++ {
		switch pollMethod(false) {
		case http.MethodGet:
			get++
		case http.MethodPost:
			post++
		case http.MethodPut:
			put++
		default:
			t.Fatalf("unexpected verb")
		}
	}
	if get == 0 || post == 0 || put == 0 {
		t.Fatalf("expected all verbs present: get=%d post=%d put=%d", get, post, put)
	}
	if get <= post || get <= put {
		t.Fatalf("expected GET to dominate: get=%d post=%d put=%d", get, post, put)
	}
}

func TestServerSync_DecoyForNoID(t *testing.T) {
	srv := NewServer(ServerConfig{Addr: ":0", PSK: testPSK}, nil)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/sync", srv.handleSync)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	// A probe with no agent id gets a realistic empty list API, not a task set.
	resp, err := http.Get(ts.URL + "/api/v1/sync")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var decoy struct {
		Data    []any `json:"data"`
		HasMore bool  `json:"has_more"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&decoy); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(decoy.Data) != 0 || decoy.HasMore {
		t.Fatalf("expected empty decoy list, got %+v", decoy)
	}
}

func TestClient_LongPoll_ReceivesDelayedCommand(t *testing.T) {
	srv := NewServer(ServerConfig{Addr: ":0", PSK: testPSK, LongPollWait: 3 * time.Second}, nil)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/sync", srv.handleSync)
	ts := httptest.NewTLSServer(mux)
	defer ts.Close()

	c := NewClient(ClientConfig{URL: ts.URL + "/api/v1/sync", PSK: testPSK, AgentID: "agent-lp", LongPollWait: 3 * time.Second})
	defer c.Stop()

	// Queue the command shortly after the client starts its (held) poll.
	go func() {
		time.Sleep(300 * time.Millisecond)
		srv.QueueCommand("agent-lp", "cmd-lp", "id")
	}()

	done := make(chan struct{})
	go func() { c.doPoll(); close(done) }()

	select {
	case cmd := <-c.Commands():
		if cmd.CmdID != "cmd-lp" {
			t.Errorf("got %+v, want cmd-lp", cmd)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("long-poll did not deliver the delayed command")
	}
	<-done
}

func TestServer_CustomEndpoints(t *testing.T) {
	srv := NewServer(ServerConfig{Addr: "127.0.0.1:0", PSK: testPSK, Endpoints: []string{"/custom/path"}}, nil)
	if err := srv.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer srv.Stop()

	srv.QueueCommand("agent-c", "cmd-c", "ls")
	resp, err := http.Get("http://" + srv.ListenAddr() + "/custom/path?id=agent-c")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer resp.Body.Close()
	var pr pollResponse
	json.NewDecoder(resp.Body).Decode(&pr)
	if len(pr.Tasks) != 1 {
		t.Errorf("expected 1 task from custom endpoint, got %d", len(pr.Tasks))
	}
}
