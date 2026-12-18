package polling

// Per-request header placeholder expansion.
//
// The reason this exists is a detection argument, not a convenience one: a
// header that a real product regenerates on every call (Microsoft Graph's
// client-request-id, an SDK trace id) cannot be expressed by a static map, and
// filling it with a FIXED value is strictly worse than leaving it out. Every
// beacon in the estate would then send the same unique-looking value forever,
// which correlates them across hosts and across time. A missing optional header
// is unremarkable; a constant unique one is a signature.

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var uuidV4 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestUUIDPlaceholderIsFreshOnEveryRequest(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		got := expandHeaderValue("{{uuid}}")
		if !uuidV4.MatchString(got) {
			t.Fatalf("not a v4 UUID: %q", got)
		}
		if seen[got] {
			t.Fatalf("a UUID repeated after %d draws — the whole point is that it does not", i)
		}
		seen[got] = true
	}
}

func TestHexPlaceholderHonoursItsLengthAndIsRandom(t *testing.T) {
	for _, n := range []int{1, 2, 7, 32, 64} {
		got := expandHeaderValue("{{hex:" + strconv.Itoa(n) + "}}")
		if len(got) != n {
			t.Errorf("{{hex:%d}} produced %d characters (%q)", n, len(got), got)
		}
		for _, r := range got {
			if !strings.ContainsRune("0123456789abcdef", r) {
				t.Errorf("{{hex:%d}} produced a non-hex character %q in %q", n, r, got)
			}
		}
	}
	// Clamped, not rejected: an operator asking for 9000 characters gets a
	// usable value rather than a broken header.
	if got := expandHeaderValue("{{hex:9000}}"); len(got) != 128 {
		t.Errorf("an out-of-range length was not clamped to 128: %d", len(got))
	}
	a, b := expandHeaderValue("{{hex:16}}"), expandHeaderValue("{{hex:16}}")
	if a == b {
		t.Error("two {{hex:16}} expansions were identical")
	}
}

func TestTimestampPlaceholderIsCurrent(t *testing.T) {
	before := time.Now().UnixMilli()
	got := expandHeaderValue("{{ts}}")
	after := time.Now().UnixMilli()
	v, err := strconv.ParseInt(got, 10, 64)
	if err != nil {
		t.Fatalf("{{ts}} is not a number: %q", got)
	}
	if v < before-1000 || v > after+1000 {
		t.Errorf("{{ts}} = %d, outside [%d, %d]", v, before, after)
	}
}

// An unknown placeholder must survive VERBATIM. Blanking it would turn a typo
// into a silently empty header, which is the hardest kind of mistake to notice
// on the wire.
func TestUnknownPlaceholdersAreLeftVisible(t *testing.T) {
	for _, in := range []string{
		"{{nope}}",
		"{{hex:}}",
		"{{hex:abc}}",
		"{{hex:-4}}",
		"{{ uuid",     // never closed
		"plain value", // no placeholder at all
		"",
	} {
		if got := expandHeaderValue(in); got != in {
			t.Errorf("expandHeaderValue(%q) = %q; unrecognised input must pass through unchanged", in, got)
		}
	}
}

func TestPlaceholdersExpandInsideSurroundingText(t *testing.T) {
	got := expandHeaderValue("SDK-Version=Graph-go-2.0; req={{uuid}}; n={{hex:8}}")
	if !strings.HasPrefix(got, "SDK-Version=Graph-go-2.0; req=") {
		t.Errorf("the literal prefix was lost: %q", got)
	}
	if strings.Contains(got, "{{") {
		t.Errorf("a placeholder survived unexpanded: %q", got)
	}
	parts := strings.Split(got, "req=")
	if len(parts) != 2 {
		t.Fatalf("unexpected shape: %q", got)
	}
	id := strings.SplitN(parts[1], ";", 2)[0]
	if !uuidV4.MatchString(id) {
		t.Errorf("the embedded UUID is malformed: %q", id)
	}
}

// And the whole path: a profile header reaches the request, expanded, and wins
// over the mimicry default.
func TestProfileHeadersReachTheRequestExpanded(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "https://graph.microsoft.invalid/v1.0/me", nil)
	applyBrowserHeaders(req, "Microsoft SkyDriveSync 23.226.1103.0002 ship; Windows NT 10.0 (19045)",
		map[string]string{
			"Accept":                   "application/json",
			"client-request-id":        "{{uuid}}",
			"return-client-request-id": "true",
		})

	if got := req.Header.Get("Accept"); got != "application/json" {
		t.Errorf("a profile header did not win over the mimicry default: Accept=%q", got)
	}
	if got := req.Header.Get("return-client-request-id"); got != "true" {
		t.Errorf("return-client-request-id = %q", got)
	}
	id := req.Header.Get("client-request-id")
	if !uuidV4.MatchString(id) {
		t.Fatalf("client-request-id was not expanded: %q", id)
	}

	// A second request must carry a DIFFERENT id — that is the property the
	// placeholder exists for.
	req2 := httptest.NewRequest(http.MethodGet, "https://graph.microsoft.invalid/v1.0/me", nil)
	applyBrowserHeaders(req2, "x", map[string]string{"client-request-id": "{{uuid}}"})
	if req2.Header.Get("client-request-id") == id {
		t.Error("two requests carried the same client-request-id — a constant unique value " +
			"correlates every beacon in the estate, which is worse than no header at all")
	}

	// A non-Chromium UA must not manufacture sec-ch-ua hints (pre-existing
	// behaviour; asserted here because the OneDrive UA is not a browser).
	if req.Header.Get("sec-ch-ua") != "" {
		t.Error("sec-ch-ua was emitted under a non-Chromium User-Agent")
	}
}

// The end-to-end claim, through a REAL polling client against a real server:
// consecutive polls must carry DIFFERENT client-request-id values. The unit test
// above proves applyBrowserHeaders expands; this proves the expansion happens
// per poll rather than once at client construction — which is the only version
// of the property that matters on the wire.
func TestConsecutivePollsCarryDifferentPerRequestHeaders(t *testing.T) {
	var (
		mu   sync.Mutex
		ids  []string
		accs []string
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/sync", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		ids = append(ids, r.Header.Get("client-request-id"))
		accs = append(accs, r.Header.Get("Accept"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{}`))
	})
	// A TLS server, NOT httptest.NewServer: the polling client always goes
	// through the uTLS RoundTripper, so a plain-HTTP target silently receives
	// nothing at all (measured — the handler is never reached).
	ts := httptest.NewTLSServer(mux)
	defer ts.Close()

	c := NewClient(ClientConfig{
		URL:         ts.URL + "/api/v1/sync",
		PSK:         testPSK,
		AgentID:     "hdr-test",
		MinInterval: 40 * time.Millisecond,
		MaxInterval: 60 * time.Millisecond,
		UserAgent:   "Microsoft SkyDriveSync 23.226.1103.0002 ship; Windows NT 10.0 (19045)",
		Headers: map[string]string{
			"Accept":            "application/json",
			"client-request-id": "{{uuid}}",
		},
	})
	c.Start()
	defer c.Stop()

	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := len(ids)
		mu.Unlock()
		if n >= 3 || time.Now().After(deadline) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	mu.Lock()
	got := append([]string(nil), ids...)
	gotAcc := append([]string(nil), accs...)
	mu.Unlock()

	if len(got) < 3 {
		t.Fatalf("only %d polls reached the server in 5s; cannot judge per-request freshness", len(got))
	}
	seen := map[string]bool{}
	for i, id := range got {
		if !uuidV4.MatchString(id) {
			t.Fatalf("poll %d sent client-request-id %q — not expanded on the wire", i, id)
		}
		if seen[id] {
			t.Fatalf("poll %d repeated client-request-id %q. A constant value would correlate "+
				"every beacon in the estate across time, which is exactly what this header "+
				"placeholder exists to avoid", i, id)
		}
		seen[id] = true
	}
	// And the constant header stays constant — the expansion must not disturb it.
	for i, a := range gotAcc {
		if a != "application/json" {
			t.Errorf("poll %d sent Accept=%q, want the profile's constant value", i, a)
		}
	}
	t.Logf("%d polls, %d distinct client-request-id values", len(got), len(seen))
}
