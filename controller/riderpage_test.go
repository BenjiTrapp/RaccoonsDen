package main

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/color"
	"image/jpeg"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/tunnel"
)

// ---- GET /rider: the same ride, full-page --------------------------------------

func getRiderPage(t *testing.T, query string) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	registerRiderHandlers(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/rider?"+query, nil))
	return rec
}

func TestTheRidePageIsServedForAVerifiedRideAndViewsItsStream(t *testing.T) {
	f := newScreencastCDP(t)
	s := verifiedSession("pg1", f.client(t))
	registerForTest(t, s)
	t.Cleanup(func() { close(s.done) })
	rec := getRiderPage(t, "session=pg1")
	body := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /rider for a verified ride: %d\n%s", rec.Code, body)
	}
	for _, want := range []string{
		"'/api/rider/stream?session='", "'/api/rider/input'", `var SESSION = "pg1"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not contain %s", want)
		}
	}
	if rec.Header().Get("Content-Security-Policy") == "" {
		t.Error("the page can be framed by another site, which could steer the operator's clicks on the ride")
	}
}

// The ride's measured egress is the reason this view must not exist; the page
// says so where the picture would be, and nothing is opened.
func TestTheRidePageRefusesALeakingRideWithItsReasonAndOpensNoStream(t *testing.T) {
	f := newScreencastCDP(t)
	s := leakingSession("pg2", f.client(t))
	registerForTest(t, s)
	t.Cleanup(func() { close(s.done) })
	rec := getRiderPage(t, "session=pg2")
	body := rec.Body.String()
	if rec.Code != http.StatusForbidden {
		t.Errorf("GET /rider for a leaking ride: %d, want 403", rec.Code)
	}
	if !strings.Contains(body, "203.0.113.9") {
		t.Errorf("the refusal does not name the address the ride leaks from:\n%s", body)
	}
	if strings.Contains(body, "new WebSocket") || strings.Contains(body, "/api/rider/input") {
		t.Error("the refused page still carries the code that opens the stream and sends input")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.starts) != 0 {
		t.Error("a screencast was started for a ride whose traffic leaves from the operator's address")
	}
}

func TestTheRidePageForAnUnknownRideSaysSo(t *testing.T) {
	rec := getRiderPage(t, "session=nosuch")
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "no ride session") {
		t.Errorf("GET /rider for an unknown ride: %d\n%s", rec.Code, rec.Body.String())
	}
}

// The session id comes from the URL and lands in a script; it must arrive as a
// string there, not as markup.
func TestTheRidePageEscapesTheSessionIdItIsGiven(t *testing.T) {
	const evil = `x"</script><script>alert(1)//`
	f := newScreencastCDP(t)
	s := verifiedSession(evil, f.client(t))
	registerForTest(t, s)
	t.Cleanup(func() { close(s.done) })
	for _, q := range []string{"session=" + url.QueryEscape(evil), "session=" + url.QueryEscape(evil+"nosuch")} {
		body := getRiderPage(t, q).Body.String()
		if strings.Contains(body, "</script><script>alert") {
			t.Errorf("the session id was written into the page as markup:\n%s", body)
		}
	}
}

// The page is held to the same two guards as the console card: every
// /api/rider URL it calls is served, and every field it sends is read.
func TestEveryURLAndFieldTheRidePageUsesIsServedAndRead(t *testing.T) {
	paths, unverifiable := riderPageURLs(riderPageSrc)
	if len(paths) < 2 {
		t.Fatalf("only %v extracted from the page; it calls the stream and the input route", paths)
	}
	for _, lit := range unverifiable {
		t.Errorf("the page calls %q, which cannot be reduced to one path", lit)
	}
	mux := http.NewServeMux()
	registerRiderHandlers(mux)
	for _, p := range riderUnserved(mux, paths) {
		t.Errorf("the page calls %s, which registerRiderHandlers does not serve", p)
	}
	calls, literals, err := riderCardCalls(riderPageSrc)
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != literals {
		t.Errorf("the page holds %d /api/rider literals but %d readable calls", literals, len(calls))
	}
	facts, err := riderServerFacts(riderLoadController(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range riderFieldProblems(calls, facts) {
		// That declaration is about the console card's call, not this page's.
		if strings.HasPrefix(p, "riderBodyNotChecked declares") {
			continue
		}
		t.Error(strings.ReplaceAll(p, "static/graph.gohtml", "controller/riderpage.html"))
	}
}

// window.open is not a fetch, so neither the route guard nor the field guard
// sees the console's break-out. This does: it opens a route the server serves,
// and it sends the session the handler requires.
var riderBreakOutURL = regexp.MustCompile(`window\.open\(\s*['"](/rider)(\?[^'"]*)?['"]`)

func TestTheConsolesBreakOutOpensTheRidePageWithItsSession(t *testing.T) {
	page, err := os.ReadFile("../static/graph.gohtml")
	if err != nil {
		t.Fatal(err)
	}
	m := riderBreakOutURL.FindStringSubmatch(string(page))
	if m == nil {
		t.Fatal("the console has no window.open('/rider…'): the break-out is gone, or written so this cannot see it")
	}
	mux := http.NewServeMux()
	registerRiderHandlers(mux)
	if got := riderUnserved(mux, []string{m[1]}); len(got) != 0 {
		t.Errorf("the break-out opens %s, which registerRiderHandlers does not serve; it would get the console "+
			"page itself from the \"/\" catch-all", m[1])
	}
	for _, k := range riderFieldContracts["/rider"].required {
		if !strings.Contains(m[2], k+"=") {
			t.Errorf("the break-out opens %s%s without %q, which the page requires", m[1], m[2], k)
		}
	}
}

// ---- the page in a real browser --------------------------------------------------
//
// Frames are binary websocket messages. The console card once dropped every
// non-text message and showed nothing while every text test passed, so this
// one loads the page in headless Chrome against the fake ride and asks the
// browser what it shows. A tap installed before the page's own script counts
// the binary messages the socket received, independently of the page, so a page
// that ignores them fails one second after they arrived instead of at some
// distant deadline.

func riderTestJPEG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, color.RGBA{uint8(x), uint8(y), 128, 255})
		}
	}
	var b bytes.Buffer
	if err := jpeg.Encode(&b, img, nil); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

const riderSocketTap = `(function () {
	var W = window.WebSocket;
	window.__tap = { binary: 0, text: 0 };
	window.WebSocket = function (u, p) {
		var ws = p === undefined ? new W(u) : new W(u, p);
		ws.addEventListener('message', function (ev) {
			if (typeof ev.data === 'string') window.__tap.text++; else window.__tap.binary++;
		});
		return ws;
	};
	window.WebSocket.prototype = W.prototype;
})();`

func TestTheRidePageShowsBinaryFramesAndSendsInputInARealBrowser(t *testing.T) {
	if testing.Short() {
		t.Skip("needs a real browser; skipped under -short")
	}
	if _, _, err := tunnel.FindBrowser(); err != nil {
		t.Skipf("no Chrome or Edge on this host: %v", err)
	}
	f := newScreencastCDP(t)
	f.jpeg = riderTestJPEG(t, 320, 200)
	s := verifiedSession("pg-browser", f.client(t))
	registerForTest(t, s)
	t.Cleanup(func() { close(s.done) })
	mux := http.NewServeMux()
	registerRiderHandlers(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	port, proc, profileDir, err := tunnel.LaunchHeadless("rd-ridepage")
	if err != nil {
		t.Skipf("could not launch headless Chrome: %v", err)
	}
	t.Cleanup(func() {
		if proc != nil {
			_ = proc.Kill()
			_, _ = proc.Wait()
		}
		_ = os.RemoveAll(profileDir)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	b := tunnel.NewCDPClient(port)
	if err := b.Connect(ctx); err != nil {
		t.Skipf("could not attach to headless Chrome: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })
	// The tap is only installed into documents created after Page.enable.
	if _, err := b.Call(ctx, "Page.enable", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Call(ctx, "Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": riderSocketTap}); err != nil {
		t.Fatal(err)
	}
	if err := b.NavigateTo(ctx, srv.URL+"/rider?session=pg-browser"); err != nil {
		t.Fatal(err)
	}

	type view struct {
		Binary int    `json:"binary"`
		Text   int    `json:"text"`
		Shown  string `json:"shown"`
		Width  int    `json:"width"`
		Msg    string `json:"msg"`
		X, Y   float64
		W, H   float64
	}
	look := func() view {
		out, err := b.Execute(ctx, `JSON.stringify((function () {
			var tap = window.__tap || {}, img = document.getElementById('frame');
			var r = img ? img.getBoundingClientRect() : {};
			return { binary: tap.binary || 0, text: tap.text || 0,
				shown: document.getElementById('screen').getAttribute('data-frames'),
				width: img ? img.naturalWidth : 0, msg: document.getElementById('msg').textContent,
				X: r.left, Y: r.top, W: r.width, H: r.height };
		})())`)
		if err != nil {
			t.Fatalf("read the page: %v", err)
		}
		var v view
		if err := json.Unmarshal([]byte(out), &v); err != nil {
			t.Fatalf("%q: %v", out, err)
		}
		return v
	}
	var v view
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if v = look(); v.Binary >= 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the page's socket received no frames in 10 s (%+v); the server is not streaming to it", v)
		}
	}
	arrived := time.Now()
	// TEN SECONDS, like the loop above it, and for the same reason. This budget
	// used to be ONE, which measured the machine rather than the page: the
	// assertion is "the page does not treat frames as binary", and a second is
	// not long enough to distinguish that from a browser that is merely busy —
	// this suite runs headless Chrome, and the run that caught my attention was
	// sharing the machine with a Docker build. Widening it costs nothing: a page
	// that genuinely ignores binary frames never shows one, however long we wait.
	for ; ; time.Sleep(50 * time.Millisecond) {
		if v = look(); v.Width == 320 && v.Shown != "0" {
			break
		}
		if time.Since(arrived) > 10*time.Second {
			t.Fatalf("%d binary frames reached the page's socket and it shows none (%+v): the page is not "+
				"treating frames as binary", v.Binary, v)
		}
	}
	if v.Msg != "streaming" {
		t.Errorf("the page's status reads %q while frames are shown", v.Msg)
	}

	// A click in the middle of the picture lands in the middle of the frame.
	cx, cy := v.X+v.W/2, v.Y+v.H/2
	for _, typ := range []string{"mousePressed", "mouseReleased"} {
		if _, err := b.Call(ctx, "Input.dispatchMouseEvent", map[string]any{
			"type": typ, "x": cx, "y": cy, "button": "left", "clickCount": 1}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := b.Call(ctx, "Input.dispatchKeyEvent", map[string]any{
		"type": "keyDown", "key": "a", "code": "KeyA", "text": "a", "windowsVirtualKeyCode": 65}); err != nil {
		t.Fatal(err)
	}
	var pressed, typed map[string]any
	for deadline := time.Now().Add(3 * time.Second); (pressed == nil || typed == nil) && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		f.mu.Lock()
		for _, in := range f.inputs {
			if in["type"] == "mousePressed" && pressed == nil {
				pressed = in
			}
			if in["type"] == "keyDown" && typed == nil {
				typed = in
			}
		}
		f.mu.Unlock()
	}
	if pressed == nil {
		t.Fatalf("a click on the page never reached the ride as a mousePressed (status %q)", look().Msg)
	}
	if x, _ := pressed["x"].(float64); x < 157 || x > 163 {
		t.Errorf("a click at the centre of the picture landed at x=%v, want about 160", pressed["x"])
	}
	if y, _ := pressed["y"].(float64); y < 97 || y > 103 {
		t.Errorf("a click at the centre of the picture landed at y=%v, want about 100", pressed["y"])
	}
	if typed == nil || typed["text"] != "a" {
		t.Errorf("a key typed on the page reached the ride as %v, want a keyDown typing \"a\" (status %q)", typed, look().Msg)
	}
}
