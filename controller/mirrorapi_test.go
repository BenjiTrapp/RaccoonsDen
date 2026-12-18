package main

// The Page Mirror viewer displays HTML from a host the operator does not control, inside
// the console that signs commands and holds the engagement store. Its failure modes are
// therefore not cosmetic, and these tests pin the ones that matter:
//
//   * the response must be unrunnable (CSP + sandbox), whether it is framed or opened;
//   * the body must be served VERBATIM, because a viewer that silently rewrites what the
//     server sent is useless as evidence;
//   * the analysis has to survive hostile and malformed input without panicking.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMirrorViewIsServedUnrunnable(t *testing.T) {
	// No listener is needed: the error page takes the same lockdown path, and it is the
	// one an operator sees most often (a task that has not answered yet).
	rec := httptest.NewRecorder()
	handleMirrorView(rec, httptest.NewRequest(http.MethodGet, "/api/hook/mirror/view?session=x&task=y", nil))

	csp := rec.Header().Get("Content-Security-Policy")
	if csp == "" {
		t.Fatal("the mirror view carries no CSP — hostile HTML would run with the console's origin")
	}
	for _, want := range []string{"default-src 'none'", "sandbox"} {
		if !strings.Contains(csp, want) {
			t.Errorf("the mirror CSP is missing %q (got %q)", want, csp)
		}
	}
	// `sandbox` must not be relaxed. allow-scripts would hand code execution to the
	// target; allow-same-origin would hand it this origin.
	for _, bad := range []string{"allow-scripts", "allow-same-origin"} {
		if strings.Contains(csp, bad) {
			t.Errorf("the mirror CSP relaxes the sandbox with %q", bad)
		}
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error("the mirror view does not set nosniff, so a text/plain source view could be " +
			"sniffed back into HTML")
	}
	if rec.Code != http.StatusOK {
		t.Errorf("the error page returned %d; the frame then shows the browser's own error "+
			"page instead of the reason", rec.Code)
	}
	// And the message an operator sees while a mirror is in flight must read as "waiting",
	// not as "failed" — the beacon delay is a documented cost of not holding a socket open.
	if !strings.Contains(mirrorPendingMsg, "beacon") {
		t.Errorf("the pending message does not mention the beacon: %q", mirrorPendingMsg)
	}
}

func TestMirrorErrorPageEscapesWhatItQuotes(t *testing.T) {
	rec := httptest.NewRecorder()
	mirrorErrorPage(rec, `cross-origin: <img src=x onerror="alert(1)">`)
	body := rec.Body.String()
	if strings.Contains(body, "<img") {
		t.Error("the mirror error page interpolated markup from the message; a module error " +
			"carries target-controlled text (a URL, a hostname) and must be escaped")
	}
	if !strings.Contains(body, "&lt;img") {
		t.Error("the message was not escaped into the page at all")
	}
}

func TestMirrorAnalyseResolvesLinksAndReportsWhatDidNotLoad(t *testing.T) {
	body := `<!DOCTYPE html><html><head><title>  Support Desk — Queue  </title>
<link rel="stylesheet" href="/static/app.css">
<script src="/static/app.js"></script></head>
<body>
<nav><a href="/agents">Agents</a> <a href="settings">Settings</a>
<a href="https://cdn.example.com/x">external</a>
<a href="#top">anchor</a> <a href="javascript:alert(1)">js</a></nav>
<img src="/logo.png"><img src="data:image/gif;base64,R0lGOD">
<form method="post" action="/login"><input name="u"><input type="password" name="p"></form>
<a href="/agents">Agents again</a>
</body></html>`

	title, links, forms, blocked := mirrorAnalyse(body, "http://app.internal:8080/queue")

	if title != "Support Desk — Queue" {
		t.Errorf("title = %q, want it trimmed and collapsed", title)
	}

	got := map[string]bool{}
	for _, l := range links {
		got[l.URL] = l.Local
	}
	if local, ok := got["http://app.internal:8080/agents"]; !ok || !local {
		t.Errorf("an absolute-path link was not resolved against the mirrored URL and flagged "+
			"same-origin: %+v", links)
	}
	if local, ok := got["http://app.internal:8080/settings"]; !ok || !local {
		t.Error("a RELATIVE link was not resolved against the mirrored URL")
	}
	if local, ok := got["https://cdn.example.com/x"]; !ok || local {
		t.Error("a cross-origin link must be listed but NOT flagged local — the mirror cannot " +
			"read it, and the card has to be able to say so before the operator clicks")
	}
	for _, skip := range []string{"#top", "javascript:alert(1)"} {
		if _, ok := got[skip]; ok {
			t.Errorf("%q should not be offered as a navigation target", skip)
		}
	}
	if len(links) != 3 {
		t.Errorf("got %d links, want 3 (the duplicate /agents must be collapsed): %+v", len(links), links)
	}

	if len(forms) != 1 {
		t.Fatalf("got %d forms, want 1", len(forms))
	}
	f := forms[0]
	if f.Method != "POST" || f.Action != "http://app.internal:8080/login" || f.Fields != 2 || !f.HasPW {
		t.Errorf("form analysis is wrong: %+v — the password flag is the part an operator acts on", f)
	}

	for kind, want := range map[string]int{"stylesheet": 1, "script": 1, "image": 1} {
		if blocked[kind] != want {
			t.Errorf("blocked[%s] = %d, want %d", kind, blocked[kind], want)
		}
	}
	// A data: image needs no network, so counting it as blocked would overstate the damage.
	if blocked["image"] > 1 {
		t.Error("a data: URI image was counted as a blocked subresource")
	}
}

func TestMirrorAnalyseSurvivesHostileAndBrokenInput(t *testing.T) {
	for name, body := range map[string]string{
		"empty":           "",
		"not html":        "\x00\x01\x02 binary",
		"unclosed":        `<html><body><a href="/a">a<div><form><input type=password`,
		"nested forms":    `<form><form><input type="password"></form></form>`,
		"huge attribute":  `<a href="/` + strings.Repeat("a", 20000) + `">x</a>`,
		"bad base anchor": `<a href="/ok">ok</a>`,
	} {
		t.Run(name, func(t *testing.T) {
			// A malformed mirrored URL must not take the analysis down either.
			title, links, forms, blocked := mirrorAnalyse(body, "::not a url::")
			_, _, _, _ = title, links, forms, blocked
			title, links, forms, blocked = mirrorAnalyse(body, "http://h/x")
			if links == nil || forms == nil || blocked == nil {
				t.Error("analysis returned nil slices/maps; the JSON would then encode null " +
					"and the card would iterate over nothing")
			}
		})
	}
}

func TestMirrorLinkTextIsALabelNotADocument(t *testing.T) {
	body := `<a href="/x">` + strings.Repeat("word ", 400) + `</a>`
	_, links, _, _ := mirrorAnalyse(body, "http://h/")
	if len(links) != 1 {
		t.Fatalf("got %d links", len(links))
	}
	if len(links[0].Text) > 80 {
		t.Errorf("link text is %d bytes; a link list is not a place to render a page", len(links[0].Text))
	}
}

func TestMirrorTaskRefusesWithoutAUrl(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/hook/mirror", strings.NewReader(`{"session":"x"}`))
	handleMirrorTask(rec, req)
	if !strings.Contains(rec.Body.String(), "no url") {
		t.Errorf("a mirror task without a URL should be refused by name, got %s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/hook/mirror", nil)
	handleMirrorTask(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET on the mirror task endpoint = %d, want 405", rec.Code)
	}
}

// TestMirrorApiDrivesTheWholeChain exercises task → hook fetch → state → view against a
// REAL http server and a real hook payload, driven by the same node shim the toolkit test
// uses. No browser: what is being tested here is the controller half, and the browser half
// is covered by scripts/browser-e2e.sh.
func TestMirrorApiDrivesTheWholeChain(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	t.Setenv("MESH_PSK", "mirror-chain-test-psk-0123456789")

	// The page the mirror will fetch. An EXTERNAL stylesheet on purpose: the viewer blocks
	// subresources, and the operator has to be told so rather than left wondering why the
	// render looks wrong.
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/admin":
			fmt.Fprint(w, `<!DOCTYPE html><html><head><title>Admin — Gated</title>`+
				`<link rel="stylesheet" href="/app.css"></head><body>`+
				`<a href="/agents">Agents</a> <a href="https://elsewhere.example/x">off-site</a>`+
				`<form method="post" action="/reauth"><input name="username">`+
				`<input type="password" name="password"></form>`+
				`<p>MIRROR-CHAIN-MARKER</p></body></html>`)
		default:
			fmt.Fprint(w, `<!DOCTYPE html><html><body>other</body></html>`)
		}
	}))
	defer target.Close()

	if _, err := runHookOp([]string{"start", "--listen", "127.0.0.1:0", "--interval", "250", "--jitter", "5"}); err != nil {
		t.Fatal(err)
	}
	defer runHookOp([]string{"stop"})
	l, err := hookRunning()
	if err != nil {
		t.Fatal(err)
	}

	// A node "browser" whose origin IS the target server, so `mirror`'s same-origin check
	// passes the way it would in a real page on that host.
	script := `
globalThis.window = globalThis;
globalThis.location = { origin: 'ORIGIN', href: 'ORIGIN/start' };
Object.defineProperty(globalThis, 'navigator', { value: { userAgent: 'MirrorChain/1.0' }, configurable: true });
const st = () => { const m = new Map(); return { get length(){return m.size;}, key: i=>[...m.keys()][i],
  getItem: k=>m.get(k)??null, setItem:(k,v)=>m.set(k,String(v)), removeItem:k=>m.delete(k) }; };
globalThis.localStorage = st(); globalThis.sessionStorage = st();
globalThis.document = { cookie:'ui=dark', title:'Start', referrer:'',
  documentElement:{ outerHTML:'<html><body>start</body></html>' },
  querySelector:()=>null, createElement:()=>({style:{}}), body:{appendChild(){}} };
globalThis.addEventListener = () => {};
(async () => { new Function(await (await fetch(HOOK)).text())();
  setTimeout(()=>process.exit(0), 25000); })();
`
	script = strings.ReplaceAll(script, "ORIGIN", target.URL)
	script = strings.Replace(script, "HOOK", "'"+"http://"+l.Addr()+l.Paths().Hook+"'", 1)
	f := filepath.Join(t.TempDir(), "mirror-browser.js")
	if err := os.WriteFile(f, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, f)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Process.Wait() }()

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) && len(l.Sessions()) == 0 {
		time.Sleep(50 * time.Millisecond)
	}
	if len(l.Sessions()) == 0 {
		t.Fatal("no browser hooked")
	}
	sid := l.Sessions()[0].ID

	// 1. queue the mirror through the API the card uses
	rec := httptest.NewRecorder()
	handleMirrorTask(rec, httptest.NewRequest(http.MethodPost, "/api/hook/mirror",
		strings.NewReader(`{"session":"`+sid+`","url":"/admin"}`)))
	var queued struct {
		TaskID string `json:"task_id"`
		Error  string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &queued); err != nil {
		t.Fatal(err)
	}
	if queued.Error != "" || queued.TaskID == "" {
		t.Fatalf("queueing a mirror failed: %s", rec.Body.String())
	}

	// 2. poll state the way the card does
	var st mirrorStateView
	deadline = time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		rec = httptest.NewRecorder()
		handleMirrorState(rec, httptest.NewRequest(http.MethodGet,
			"/api/hook/mirror/state?session="+sid+"&task="+queued.TaskID, nil))
		st = mirrorStateView{}
		if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
			t.Fatal(err)
		}
		if st.Ready {
			break
		}
		if !st.Pending {
			t.Fatalf("state is neither ready nor pending: %s", rec.Body.String())
		}
		time.Sleep(120 * time.Millisecond)
	}
	if !st.Ready {
		t.Fatal("the mirror never answered")
	}
	if st.Err != "" {
		t.Fatalf("mirror error: %s", st.Err)
	}
	if st.Status != 200 || st.Title != "Admin — Gated" {
		t.Errorf("status=%d title=%q — the response metadata did not survive the round trip",
			st.Status, st.Title)
	}
	var local, ext int
	for _, lk := range st.Links {
		if lk.Local {
			local++
		} else {
			ext++
		}
	}
	if local != 1 || ext != 1 {
		t.Errorf("links: %d local / %d external, want 1 and 1 — %+v", local, ext, st.Links)
	}
	if len(st.Forms) != 1 || !st.Forms[0].HasPW {
		t.Errorf("the password form was not reported: %+v", st.Forms)
	}
	if st.Blocked["stylesheet"] != 1 {
		t.Errorf("the external stylesheet was not counted as not-loaded: %+v", st.Blocked)
	}

	// 3. the view must hand back the body VERBATIM, under the lockdown
	rec = httptest.NewRecorder()
	handleMirrorView(rec, httptest.NewRequest(http.MethodGet,
		"/api/hook/mirror/view?session="+sid+"&task="+queued.TaskID, nil))
	if !strings.Contains(rec.Body.String(), "MIRROR-CHAIN-MARKER") {
		t.Errorf("the mirrored body did not reach the viewer: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "sandbox") {
		t.Error("the view served the mirrored body without the sandbox CSP")
	}

	// 4. the source view must DISPLAY the markup rather than parse it, and be readable
	rec = httptest.NewRecorder()
	handleMirrorView(rec, httptest.NewRequest(http.MethodGet,
		"/api/hook/mirror/view?session="+sid+"&task="+queued.TaskID+"&source=1", nil))
	src := rec.Body.String()
	if !strings.Contains(src, "&lt;form") || !strings.Contains(src, "&lt;link") {
		t.Errorf("the source view did not ESCAPE the mirrored markup, so it is being parsed "+
			"instead of read: %s", src[:min(len(src), 300)])
	}
	if strings.Contains(src, "<form") || strings.Contains(src, "<link") {
		t.Error("unescaped target markup leaked into the source view document")
	}
	if !strings.Contains(src, "<pre") {
		t.Error("the source view is not wrapped for readability — a text/plain document is " +
			"painted black-on-transparent over the console's near-black frame, and a parent " +
			"cannot style a document with an opaque origin")
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "sandbox") {
		t.Error("the source view skipped the sandbox CSP")
	}

	// 5. a cross-origin target must be REFUSED by the hook, and the refusal must arrive as
	//    a finding rather than as an empty page.
	rec = httptest.NewRecorder()
	handleMirrorTask(rec, httptest.NewRequest(http.MethodPost, "/api/hook/mirror",
		strings.NewReader(`{"session":"`+sid+`","url":"https://elsewhere.example/x"}`)))
	queued.TaskID = ""
	json.Unmarshal(rec.Body.Bytes(), &queued)
	if queued.TaskID == "" {
		t.Fatalf("the cross-origin mirror was not queued: %s", rec.Body.String())
	}
	deadline = time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		rec = httptest.NewRecorder()
		handleMirrorState(rec, httptest.NewRequest(http.MethodGet,
			"/api/hook/mirror/state?session="+sid+"&task="+queued.TaskID, nil))
		st = mirrorStateView{}
		json.Unmarshal(rec.Body.Bytes(), &st)
		if st.Ready {
			break
		}
		time.Sleep(120 * time.Millisecond)
	}
	if !strings.Contains(st.Err, "cross-origin") || !strings.Contains(st.Err, "Same-Origin") {
		t.Errorf("a cross-origin mirror must come back NAMING the Same-Origin Policy, got %q", st.Err)
	}
}
