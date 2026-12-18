package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"internal/sync-mesh/pkg/engagement"
	"internal/sync-mesh/pkg/ipc"
)

// engagementAPI returns an httptest server serving only the engagement API
// (registerEngagementHandlers), so the endpoints can be driven without booting
// the full graph server.
func engagementAPI(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	registerEngagementHandlers(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// fakeRascal is a minimal in-process stand-in for the rascal daemon's IPC
// handler: it records the last eng-set-head payload and returns a scripted
// eng-adopt / eng-sync-status response. It lets the controller-side engsync
// glue (pushEngagementHead / adoptEngagement) be exercised over the REAL IPC
// transport without booting a mesh.
type fakeRascal struct {
	mu           sync.Mutex
	lastSetHead  string // raw JSON last received on eng-set-head
	setHeadCalls int    // how many eng-set-head arrived
	adoptReply   string // scripted reply for eng-adopt (JSON head, or "error: ...")
	statusReply  string // scripted reply for eng-sync-status
	// allCalls records EVERY command that arrived, for guards whose claim is
	// that a code path reached no peer at all. Without it, "no send happened"
	// can only be shown for the handful of commands the switch below names.
	allCalls []string
}

// calls returns every command this rascal was sent, newest last.
func (f *fakeRascal) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.allCalls...)
}

func (f *fakeRascal) handle(cmd string, args []string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.allCalls = append(f.allCalls, strings.TrimSpace(cmd+" "+strings.Join(args, " ")))
	switch cmd {
	case "eng-set-head":
		f.setHeadCalls++
		if len(args) > 0 {
			f.lastSetHead = args[0]
		}
		return ""
	case "eng-adopt":
		return f.adoptReply
	case "eng-sync-status":
		return f.statusReply
	default:
		return "error: unknown command"
	}
}

// startFakeRascal wires a fresh IPC socket + server backed by fake, connects a
// real ControllerClient, and points the package-global `client` at it. Cleanup
// tears both down and restores the global.
func startFakeRascal(t *testing.T, fake *fakeRascal) {
	t.Helper()
	// A short base dir: macOS caps unix socket paths at ~104 bytes, and the
	// default t.TempDir() path overflows it.
	dir, err := os.MkdirTemp("/tmp", "rd")
	if err != nil {
		t.Fatalf("mkdir temp socket dir: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	ipc.SetSocketPath(filepath.Join(dir, "r.sock"))
	srv, err := ipc.NewRascalServer(fake.handle)
	if err != nil {
		t.Fatalf("NewRascalServer: %v", err)
	}
	c, err := ipc.NewControllerClient()
	if err != nil {
		srv.Stop()
		t.Fatalf("NewControllerClient: %v", err)
	}
	client = c
	t.Cleanup(func() {
		client = nil
		c.Close()
		srv.Stop()
	})
}

// TestPushEngagementHeadSendsSanitizedHead: activating an engagement pushes only
// its identity (name/status/scope) to the daemon — never the keys dir or any
// secret — and an empty name clears the remote head.
func TestPushEngagementHeadSendsSanitizedHead(t *testing.T) {
	hermeticEngagements(t)
	fake := &fakeRascal{}
	startFakeRascal(t, fake)

	if _, err := engagement.New("op-push", []string{"10.0.0.0/24", "host.corp"}); err != nil {
		t.Fatal(err)
	}

	pushEngagementHead("op-push")

	fake.mu.Lock()
	raw := fake.lastSetHead
	fake.mu.Unlock()

	var head struct {
		Name     string   `json:"name"`
		Status   string   `json:"status"`
		Operator string   `json:"operator"`
		Scope    []string `json:"scope"`
	}
	if err := json.Unmarshal([]byte(raw), &head); err != nil {
		t.Fatalf("daemon got unparseable head %q: %v", raw, err)
	}
	if head.Name != "op-push" {
		t.Errorf("pushed name = %q, want op-push", head.Name)
	}
	if len(head.Scope) != 2 || head.Scope[0] != "10.0.0.0/24" {
		t.Errorf("pushed scope = %v, want the engagement's scope", head.Scope)
	}
	// No secret ever leaves: the payload must not carry a key/keys field.
	if got := string(raw); jsonHasKey(got, "key") || jsonHasKey(got, "keys") {
		t.Errorf("pushed head leaked a key field: %s", got)
	}

	// Clearing (empty name) still notifies the daemon with an empty name.
	pushEngagementHead("")
	fake.mu.Lock()
	cleared := fake.lastSetHead
	fake.mu.Unlock()
	var clr struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal([]byte(cleared), &clr); err != nil || clr.Name != "" {
		t.Errorf("clear push = %q, want empty name", cleared)
	}
}

// TestAdoptEngagementMaterializesAndActivates: adopting a peer's head over IPC
// inherits the peer's owner, creates the on-disk engagement if absent, and
// switches to it as the active session.
func TestAdoptEngagementMaterializesAndActivates(t *testing.T) {
	hermeticEngagements(t)
	fake := &fakeRascal{
		adoptReply: `{"name":"op-adopt","owner_kid":"alicekid00000000","version":1,"status":"active","scope":["10.0.0.0/24"]}`,
	}
	startFakeRascal(t, fake)

	head, err := adoptEngagement("op-adopt")
	if err != nil {
		t.Fatalf("adoptEngagement: %v", err)
	}
	if head.OwnerKID != "alicekid00000000" {
		t.Errorf("adopted owner = %q, want the peer's KID", head.OwnerKID)
	}
	// The engagement now exists on disk...
	if _, err := engagement.Open("op-adopt"); err != nil {
		t.Errorf("adopted engagement not materialised on disk: %v", err)
	}
	// ...and is the active session.
	if getActiveEngagement() != "op-adopt" {
		t.Errorf("active = %q, want op-adopt", getActiveEngagement())
	}
}

// TestAdoptEngagementEmptyNameErrors: an empty name is a usage error, no IPC.
func TestAdoptEngagementEmptyNameErrors(t *testing.T) {
	hermeticEngagements(t)
	startFakeRascal(t, &fakeRascal{})
	if _, err := adoptEngagement(""); err == nil {
		t.Error("adoptEngagement(\"\") must return a usage error")
	}
}

// TestAdoptEngagementDaemonErrorPropagates: when the daemon reports no such peer
// head, adopt fails cleanly — nothing is created and no engagement is activated.
func TestAdoptEngagementDaemonErrorPropagates(t *testing.T) {
	hermeticEngagements(t)
	fake := &fakeRascal{adoptReply: "error: no peer head named op-ghost"}
	startFakeRascal(t, fake)

	if _, err := adoptEngagement("op-ghost"); err == nil {
		t.Fatal("adoptEngagement must surface the daemon error")
	}
	if getActiveEngagement() != "" {
		t.Errorf("active engagement changed to %q on a failed adopt", getActiveEngagement())
	}
	if _, err := engagement.Open("op-ghost"); err == nil {
		t.Error("a failed adopt must not create the engagement on disk")
	}
}

// TestAPIEngagementFoldsSyncStatus: GET /api/engagement folds the daemon's
// engagement-sync view under a "sync" key so the UI can surface a peer's
// engagement that has no local on-disk tree yet.
func TestAPIEngagementFoldsSyncStatus(t *testing.T) {
	hermeticEngagements(t)
	fake := &fakeRascal{
		statusReply: `{"signed_in":true,"has_local":false,"local":{"name":"","owner_kid":"","version":0,"status":""},"peers":[{"sender_kid":"alicekid00000000","sender_name":"alice","engagement":"op-falcon","owner_kid":"alicekid00000000","version":1,"status":"active","class":"no-local-engagement"}],"in_sync":0,"mismatch":false}`,
	}
	startFakeRascal(t, fake)
	srv := engagementAPI(t)

	resp, err := http.Get(srv.URL + "/api/engagement")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	var out struct {
		Engagements []map[string]interface{} `json:"engagements"`
		Active      string                   `json:"active"`
		Sync        struct {
			SignedIn bool `json:"signed_in"`
			Peers    []struct {
				Engagement string `json:"engagement"`
				OwnerKID   string `json:"owner_kid"`
				Class      string `json:"class"`
			} `json:"peers"`
		} `json:"sync"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !out.Sync.SignedIn || len(out.Sync.Peers) != 1 {
		t.Fatalf("sync not folded in: %+v", out.Sync)
	}
	p := out.Sync.Peers[0]
	if p.Engagement != "op-falcon" || p.OwnerKID != "alicekid00000000" || p.Class != "no-local-engagement" {
		t.Fatalf("peer head not conveyed to UI: %+v", p)
	}
}

// TestAPIEngagementAdopt: POST /api/engagement/adopt drives the adopt flow and
// returns the inherited owner; the engagement becomes active on disk.
func TestAPIEngagementAdopt(t *testing.T) {
	hermeticEngagements(t)
	fake := &fakeRascal{
		adoptReply: `{"name":"op-falcon","owner_kid":"alicekid00000000","version":1,"status":"active","scope":["10.0.0.0/24"]}`,
	}
	startFakeRascal(t, fake)
	srv := engagementAPI(t)

	resp, err := http.Post(srv.URL+"/api/engagement/adopt", "application/json",
		strings.NewReader(`{"name":"op-falcon"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	var out struct {
		OK     bool   `json:"ok"`
		Active string `json:"active"`
		Owner  string `json:"owner"`
		Error  string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Error != "" {
		t.Fatalf("adopt endpoint error: %s", out.Error)
	}
	if !out.OK || out.Active != "op-falcon" || out.Owner != "alicekid00000000" {
		t.Fatalf("adopt response wrong: %+v", out)
	}
	if getActiveEngagement() != "op-falcon" {
		t.Errorf("active engagement = %q, want op-falcon", getActiveEngagement())
	}
}

// TestAPIEngagementAdoptRejectsGET: the adopt endpoint is POST-only.
func TestAPIEngagementAdoptRejectsGET(t *testing.T) {
	hermeticEngagements(t)
	startFakeRascal(t, &fakeRascal{})
	srv := engagementAPI(t)

	resp, err := http.Get(srv.URL + "/api/engagement/adopt")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct {
		Error string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !strings.Contains(out.Error, "POST") {
		t.Fatalf("GET to adopt should be refused, got error=%q", out.Error)
	}
}

// TestShortKID pins the display trimming of operator KIDs.
func TestShortKID(t *testing.T) {
	cases := map[string]string{
		"":                 "?",
		"abcd":             "abcd",
		"0123456789abcdef": "01234567",
	}
	for in, want := range cases {
		if got := shortKID(in); got != want {
			t.Errorf("shortKID(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestPrintEngSyncStatusRenders is a smoke test over the REPL status renderer:
// with a populated status (in-sync + conflicting peers) it must render without
// panicking. It exercises the Status unmarshal + per-class formatting + shortKID.
func TestPrintEngSyncStatusRenders(t *testing.T) {
	hermeticEngagements(t)
	fake := &fakeRascal{
		statusReply: `{"signed_in":true,"has_local":true,"local":{"name":"op-x","owner_kid":"0123456789abcdef","version":2,"status":"active","scope":["10.0.0.0/24"]},"peers":[{"sender_kid":"aaaa111122223333","sender_name":"bob","engagement":"op-x","owner_kid":"0123456789abcdef","version":2,"status":"active","class":"in-sync"},{"sender_kid":"bbbb444455556666","sender_name":"","engagement":"op-y","owner_kid":"bbbb444455556666","version":1,"status":"active","class":"different-engagement"}],"in_sync":1,"mismatch":true}`,
	}
	startFakeRascal(t, fake)
	printEngSyncStatus() // must not panic; output goes to stdout (captured by go test)
}

// jsonHasKey reports whether a JSON object literally contains a `"<key>":` field
// at any depth — a crude but sufficient leak check for the head payload.
func jsonHasKey(s, key string) bool {
	needle := "\"" + key + "\":"
	for i := 0; i+len(needle) <= len(s); i++ {
		if s[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}
