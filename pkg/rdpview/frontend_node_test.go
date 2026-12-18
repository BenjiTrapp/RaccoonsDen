package rdpview

// The viewer's message handling, RUN rather than read.
//
// Textual assertions about JavaScript can only say that a string is present.
// They cannot say what `viewer.canvas.width = msg.width` does when the message
// carries no width — the answer is `undefined`, which the DOM stores as 0, so
// the operator gets an empty viewer until the first frame resizes it back. That
// is precisely the class of fault this file is for, and the only way to see it
// is to execute the branch.
//
// The handler is extracted from graph.gohtml and driven in node, with the few
// globals it touches stubbed. The precedent is static/output_dispatch_test.go.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// runViewerMessages feeds the given JSON messages to the real ws.onmessage and
// returns what the handler did to the page.
func runViewerMessages(t *testing.T, msgs ...string) viewerState {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}

	// frontend() yields the BODY of rdpViewerConnect (brace matched), so the
	// declaration is put back around it here.
	body := "function rdpViewerConnect(viewer) {\n" + frontend(t) + "\n}\n"

	const stubs = `
var __status = [];
var __els = {};
function __el(id) {
  if (!__els[id]) {
    __els[id] = { id: id, innerHTML: '', style: {},
      addEventListener: function () {},
      querySelector: function () { return { innerHTML: '' }; } };
  }
  return __els[id];
}
globalThis.document = {
  getElementById: __el,
  addEventListener: function () {},
  activeElement: null
};
// A no-op: the real one is an FPS ticker that would keep node alive forever.
globalThis.setInterval = function () { return 0; };
globalThis.WebSocket = function (url) { this.url = url; globalThis.__ws = this; };
globalThis.location = { protocol: 'http:', host: 'localhost' };
function rdpViewerSetStatus(v, state, text) { __status.push([state, text]); }
function escHtml(s) { return String(s); }
function rdpViewerMapMouse() { return { x: 0, y: 0 }; }
function rdpViewerSendInput() {}
`
	const drive = `
var viewer = {
  id: 'v1',
  wsUrl: 'ws://localhost/ws/screen?peer=p',
  opts: {},
  // A canvas that already has a size, so a zeroing assignment is visible.
  canvas: { width: 800, height: 600 },
  ctx: {},
  frameCount: 0,
  lastFpsTime: Date.now()
};
rdpViewerConnect(viewer);
__MESSAGES__.forEach(function (m) { __ws.onmessage({ data: m }); });
console.log(JSON.stringify({
  canvasW: viewer.canvas.width,
  canvasH: viewer.canvas.height,
  resolution: viewer.resolution === undefined ? null : String(viewer.resolution),
  resField: __el('v1_res').innerHTML,
  inputField: __el('v1_input').innerHTML,
  status: __status
}));
`
	enc, err := json.Marshal(msgs)
	if err != nil {
		t.Fatal(err)
	}
	script := stubs + body + replaceOnce(drive, "__MESSAGES__", string(enc))

	f := filepath.Join(t.TempDir(), "viewer.js")
	if err := os.WriteFile(f, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, f).CombinedOutput()
	if err != nil {
		t.Fatalf("the viewer's message handler threw:\n%s", out)
	}
	var st viewerState
	if err := json.Unmarshal(out, &st); err != nil {
		t.Fatalf("handler output is not the expected JSON: %v\n%s", err, out)
	}
	return st
}

type viewerState struct {
	CanvasW    int        `json:"canvasW"`
	CanvasH    int        `json:"canvasH"`
	Resolution *string    `json:"resolution"`
	ResField   string     `json:"resField"`
	InputField string     `json:"inputField"`
	Status     [][]string `json:"status"`
}

func replaceOnce(s, old, new string) string {
	for i := 0; i+len(old) <= len(s); i++ {
		if s[i:i+len(old)] == old {
			return s[:i] + new + s[i+len(old):]
		}
	}
	return s
}

// "ready" without a resolution must not zero the canvas and must not print a
// number. The server stopped claiming 1920x1080 for every peer — a figure it
// cannot measure — and this is the half of that change that lives in the page.
func TestReadyWithoutAResolutionNeitherZeroesTheCanvasNorInventsANumber(t *testing.T) {
	st := runViewerMessages(t, `{"type":"ready"}`)

	if st.CanvasW != 800 || st.CanvasH != 600 {
		t.Errorf("the canvas became %dx%d; a 'ready' that carries no size must leave "+
			"it alone — assigning msg.width stores undefined, which the DOM turns "+
			"into 0 and the operator sees as an empty viewer",
			st.CanvasW, st.CanvasH)
	}
	for _, bad := range []string{"1920", "undefined", "NaN", "0x0"} {
		if containsStr(st.ResField, bad) {
			t.Errorf("the resolution field reads %q, which contains %q — a measurement "+
				"nobody took", st.ResField, bad)
		}
	}
	if st.ResField == "" {
		t.Error("the resolution field is empty; it should say that the size is not " +
			"known yet rather than nothing at all")
	}
	// The session is connected. That part was never in doubt and must stay true.
	if len(st.Status) == 0 || st.Status[len(st.Status)-1][0] != "connected" {
		t.Errorf("'ready' did not leave the viewer connected: %v", st.Status)
	}
}

// A resolution that IS sent is still used — the guard must not have turned the
// field off for the case it was built for.
func TestReadyWithAResolutionStillSizesTheCanvas(t *testing.T) {
	st := runViewerMessages(t, `{"type":"ready","width":2560,"height":1440}`)

	if st.CanvasW != 2560 || st.CanvasH != 1440 {
		t.Errorf("the canvas is %dx%d, want 2560x1440", st.CanvasW, st.CanvasH)
	}
	if st.ResField != "2560x1440" {
		t.Errorf("the resolution field reads %q, want \"2560x1440\"", st.ResField)
	}
}

// The input notice updates its own field and leaves the connection alone. The
// behavioural twin of the textual check: this one would have caught the notice
// being sent as "status", because the pill would read "connecting" afterwards.
func TestTheInputNoticeLeavesAConnectedSessionConnected(t *testing.T) {
	st := runViewerMessages(t,
		`{"type":"ready"}`,
		`{"type":"input","message":"input: BOF (one SendInput per batch)"}`)

	if !containsStr(st.InputField, "BOF") {
		t.Errorf("the input field reads %q; the notice did not land in it", st.InputField)
	}
	last := st.Status[len(st.Status)-1]
	if last[0] != "connected" {
		t.Errorf("after the input notice the viewer reads %v — a live session was "+
			"pushed back to %q by a message about the input path", last, last[0])
	}
}

func containsStr(haystack, needle string) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}
