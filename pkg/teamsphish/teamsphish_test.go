package teamsphish

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// graphMock stands in for login.microsoftonline.com + graph.microsoft.com. It
// records the calls it saw so the tests can assert the flow drove the expected
// sequence (upload → link → chat → message → remove).
type graphMock struct {
	t          *testing.T
	pollHits   int // devicecode token polls before success
	calls      []string
	removedMem bool
}

func (g *graphMock) login(w http.ResponseWriter, r *http.Request) {
	switch {
	case strings.HasSuffix(r.URL.Path, "/devicecode"):
		writeJSON(w, map[string]interface{}{
			"device_code":      "DEV-SECRET",
			"user_code":        "ABCD-EFGH",
			"verification_uri": "https://microsoft.com/devicelogin",
			"expires_in":       900,
			"interval":         1,
			"message":          "enter the code",
		})
	case strings.HasSuffix(r.URL.Path, "/token"):
		g.pollHits++
		if g.pollHits < 2 {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": "authorization_pending"})
			return
		}
		writeJSON(w, map[string]string{"access_token": "TOK-123"})
	default:
		http.NotFound(w, r)
	}
}

func (g *graphMock) graph(w http.ResponseWriter, r *http.Request) {
	if got := r.Header.Get("Authorization"); got != "Bearer TOK-123" {
		g.t.Errorf("missing/wrong bearer: %q", got)
	}
	p := r.URL.Path
	g.calls = append(g.calls, r.Method+" "+p)
	switch {
	case p == "/me":
		writeJSON(w, map[string]string{"id": "sender-id", "userPrincipalName": "op@corp.example"})
	case strings.HasPrefix(p, "/users/"):
		if strings.Contains(p, "ghost@") {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, map[string]string{"id": "target-id", "displayName": "Tori Target", "userPrincipalName": "tori@ext.example"})
	case strings.HasPrefix(p, "/me/drive/root:/") && strings.HasSuffix(p, ":/content"):
		writeJSON(w, map[string]string{"id": "item-9"})
	case strings.HasSuffix(p, "/createLink"):
		writeJSON(w, map[string]interface{}{"link": map[string]string{"webUrl": "https://corp.example/share/xyz"}})
	case p == "/chats":
		writeJSON(w, map[string]string{"id": "chat-7"})
	case strings.HasSuffix(p, "/messages"):
		w.WriteHeader(http.StatusCreated)
		writeJSON(w, map[string]string{"id": "msg-1"})
	case strings.HasSuffix(p, "/members") && r.Method == http.MethodGet:
		writeJSON(w, map[string]interface{}{"value": []map[string]string{
			{"id": "mem-sender", "userId": "sender-id"},
			{"id": "mem-target", "userId": "target-id"},
		}})
	case strings.Contains(p, "/members/") && r.Method == http.MethodDelete:
		g.removedMem = true
		w.WriteHeader(http.StatusNoContent)
	default:
		g.t.Errorf("unexpected graph call: %s %s", r.Method, p)
		http.NotFound(w, r)
	}
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func newServers(t *testing.T) (*graphMock, Options, func()) {
	g := &graphMock{t: t}
	login := httptest.NewServer(http.HandlerFunc(g.login))
	graph := httptest.NewServer(http.HandlerFunc(g.graph))
	o := Options{LoginBase: login.URL, GraphBase: graph.URL, client: graph.Client()}
	return g, o, func() { login.Close(); graph.Close() }
}

func TestDeviceCodeFlow(t *testing.T) {
	g, o, done := newServers(t)
	defer done()
	ctx := context.Background()

	da, err := StartDeviceCode(ctx, o)
	if err != nil {
		t.Fatalf("StartDeviceCode: %v", err)
	}
	if da.UserCode != "ABCD-EFGH" || da.DeviceCode() != "DEV-SECRET" {
		t.Fatalf("device auth = %+v (code %q)", da, da.DeviceCode())
	}
	// The secret device_code must not leak through JSON serialisation.
	if raw, _ := json.Marshal(da); strings.Contains(string(raw), "DEV-SECRET") {
		t.Fatalf("device_code leaked into JSON: %s", raw)
	}

	cl, err := PollToken(ctx, o, da)
	if err != nil {
		t.Fatalf("PollToken: %v", err)
	}
	if cl.token != "TOK-123" {
		t.Fatalf("token = %q", cl.token)
	}
	if g.pollHits < 2 {
		t.Fatalf("expected authorization_pending retry, polls=%d", g.pollHits)
	}
}

func TestSendFullFlow(t *testing.T) {
	g, o, done := newServers(t)
	defer done()
	cl := NewClientWithToken(o, "TOK-123")

	res, err := cl.Send(context.Background(), SendOptions{
		Targets:           []string{"tori@ext.example"},
		Message:           "please review the attached invoice",
		Attachment:        []byte("MZ...loader..."),
		AttachmentB64Name: "Invoice.iso",
		Personalize:       true,
		RemoveTarget:      true,
	})
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if len(res) != 1 || !res[0].Delivered {
		t.Fatalf("result = %+v", res)
	}
	if res[0].DisplayName != "Tori Target" || res[0].ChatID != "chat-7" {
		t.Fatalf("unexpected result: %+v", res[0])
	}
	if !g.removedMem {
		t.Fatal("target member was not removed (splash suppression missing)")
	}
	// Assert the flow order: upload before link before chat before message.
	seq := strings.Join(g.calls, "|")
	for _, want := range []string{":/content", "/createLink", "POST /chats", "/messages", "DELETE"} {
		if !strings.Contains(seq, want) {
			t.Errorf("call sequence missing %q: %s", want, seq)
		}
	}
}

func TestPreviewOnlyResolvesOnly(t *testing.T) {
	g, o, done := newServers(t)
	defer done()
	cl := NewClientWithToken(o, "TOK-123")

	res, err := cl.Send(context.Background(), SendOptions{
		Targets:     []string{"tori@ext.example", "ghost@ext.example"},
		Message:     "x",
		Attachment:  []byte("payload"),
		PreviewOnly: true,
	})
	if err != nil {
		t.Fatalf("Send preview: %v", err)
	}
	if len(res) != 2 || !res[0].Exists || res[1].Exists {
		t.Fatalf("preview results = %+v", res)
	}
	// Preview must NOT upload, create chats, or send.
	for _, c := range g.calls {
		if strings.Contains(c, "/chats") || strings.Contains(c, "/content") || strings.Contains(c, "/messages") {
			t.Fatalf("preview mode performed a mutating call: %s", c)
		}
	}
}

func TestBuildMessagePersonalize(t *testing.T) {
	u := &UserInfo{DisplayName: "Alex <A>", Exists: true}
	body := buildMessage(SendOptions{Message: "see link", Personalize: true}, u, "https://x/y")
	if !strings.Contains(body, "Hi Alex &lt;A&gt;,") {
		t.Errorf("greeting not escaped/personalised: %s", body)
	}
	if !strings.Contains(body, `<a href="https://x/y">`) {
		t.Errorf("link missing: %s", body)
	}
}

func TestEnumUserNotFound(t *testing.T) {
	_, o, done := newServers(t)
	defer done()
	cl := NewClientWithToken(o, "TOK-123")
	u, err := cl.EnumUser(context.Background(), "ghost@ext.example")
	if err != nil {
		t.Fatalf("EnumUser: %v", err)
	}
	if u.Exists {
		t.Fatal("ghost should not resolve")
	}
}

// A slow token endpoint must not hang the flow past the context deadline.
func TestPollTokenRespectsContext(t *testing.T) {
	g := &graphMock{t: t, pollHits: -100} // never returns success
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/token") {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": "authorization_pending"})
			return
		}
		g.login(w, r)
	}))
	defer srv.Close()
	o := Options{LoginBase: srv.URL, GraphBase: srv.URL, client: srv.Client()}
	da := &DeviceAuth{Interval: 1, deviceCode: "x"}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := PollToken(ctx, o, da); err == nil {
		t.Fatal("expected context deadline error")
	}
	_ = io.Discard
}
