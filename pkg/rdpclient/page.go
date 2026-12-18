package rdpclient

import "net/http"

// Page serves the viewer itself.
//
// IT IS SELF-CONTAINED ON PURPOSE: no framework, no CDN, no fonts. A viewer that
// fetched anything from the internet would make the operator's browser talk to a
// third party during an engagement.
//
// THE CANVAS IS THE DESKTOP'S OWN SIZE and is scaled by CSS. Scaling the canvas
// instead would resample every tile in JavaScript and blur the text an operator
// is trying to read.
func Page() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")

		// WITHOUT A TARGET THERE IS A FORM, NOT A BLANK CANVAS. The page is
		// embedded in the console as a card, and a card that opens onto black
		// with no way to say where to connect is the kind of dead end this
		// package exists to replace. The form is served from here rather than
		// built in the console's own HTML so there is ONE copy of it, and the
		// standalone cmd/rdpview gets it too.
		q := r.URL.Query()
		if q.Get("addr") == "" || q.Get("user") == "" {
			_, _ = w.Write([]byte(connectHTML))
			return
		}
		_, _ = w.Write([]byte(viewerHTML))
	}
}

// connectHTML asks for the target. It states the one thing an operator cannot
// guess: the connection is made FROM THIS CONSOLE, not from a peer.
const connectHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>RDP Viewer</title>
<style>
  :root {
    color-scheme: dark;
    /* THE OPERATOR CONSOLE'S OWN VOCABULARY (static/graph.gohtml :root). The
       console frames this page as an embed card, and until 2026-11-25 it was the
       one frame speaking a different palette outright: 15 colours, 27 uses, ZERO
       custom properties, on a blue-grey scale -- a near-black with a blue cast,
       a pale blue-grey text and a muted mint accent -- where the console is
       near-black and green. (The old hex values are deliberately NOT written
       here: an earlier revision of this comment named them, the substitution
       that replaced them ran over this comment too, and it then read
       "a blue-grey scale (var(--bg) / var(--text) / var(--primary))". The same
       mistake had already happened once that day in another file. git log is
       where the old values belong.)
       where the console is near-black and green. docs/UI_STYLEGUIDE.md rules 9
       and 10 name this page as the last frame they could not reach, because the
       lints iterate static/*.gohtml and this page is Go source. */
    --bg:          #0a0a0f;
    --bg-raised:   #111118;
    --border:      rgba(255,255,255,0.06);
    --text:        #e0e0e0;
    --text-dim:    #8a8aa0;
    --primary:     #00ff88;
    --primary-rgb: 0, 255, 136;
    --warning:     #ffaa00;
    --danger:      #ff4466;
    --mono:        'SF Mono', 'Cascadia Code', 'Fira Code', 'Consolas', 'Monaco', monospace;
  }
  body { margin:0; background:var(--bg); color:var(--text);
         font:13px/1.5 var(--mono); padding:18px; }
  h1 { font-size:0.95rem; color:var(--primary); margin:0 0 4px; }
  p.sub { color:var(--text-dim); margin:0 0 16px; }
  form { display:grid; grid-template-columns:auto 1fr; gap:8px 10px; max-width:560px;
         align-items:center; }
  label { color:var(--text-dim); }
  input { background:var(--bg-raised); border:1px solid var(--border); color:var(--text); padding:6px 8px;
          border-radius:4px; font:inherit; width:100%; box-sizing:border-box; }
  .row { grid-column:1/-1; display:flex; gap:10px; align-items:center; margin-top:6px; }
  button { background:var(--primary); border:1px solid var(--primary); color:var(--bg); padding:7px 16px;
           border-radius:4px; font:inherit; cursor:pointer; }
  .note { max-width:560px; margin-top:20px; padding:11px 13px; border:1px solid var(--border);
          border-left:3px solid var(--warning); border-radius:6px; color:var(--text-dim); }
  .note b { color:var(--warning); }
  code { background:var(--bg-raised); padding:1px 5px; border-radius:3px; color:var(--primary); }
  .small { font-size:0.78rem; }
  /* The card head already says RDP Viewer; see the ?embedded=1 script. */
  html.embedded h1, html.embedded p.sub { display:none; }
</style>
<script>
// ?embedded=1 — the console's card head already names this page, so the page
// must not name itself a second time. The class goes on documentElement from
// <head> so the rule applies before anything paints; body does not exist yet.
if (new URLSearchParams(location.search).get('embedded') === '1') {
  document.documentElement.classList.add('embedded');
}
</script>
<script>
// Adopt the operator's accent colour (chosen in the console's Settings) so this
// frame matches instead of staying default-green. Same origin as the console: we
// read the same localStorage pref it writes and live-update on its storage
// event. No pref -> brand green. Byte-for-byte the adopter the five .gohtml
// embeds carry, on purpose: uniformity is the interface.
(function () {
  var PREFS_KEY = 'raccden-prefs';
  function applyAccent() {
    var accent;
    try {
      var st = JSON.parse(localStorage.getItem(PREFS_KEY) || '{}');
      if (typeof st.accent === 'string' && /^#[0-9a-f]{6}$/i.test(st.accent)) accent = st.accent;
    } catch (e) { return; }
    if (!accent) return;
    var m = /^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(accent);
    var root = document.documentElement.style;
    root.setProperty('--primary', accent);
    root.setProperty('--success', accent);
    if (m) {
      root.setProperty('--primary-rgb',
        parseInt(m[1], 16) + ', ' + parseInt(m[2], 16) + ', ' + parseInt(m[3], 16));
    }
  }
  applyAccent();
  window.addEventListener('storage', function (e) {
    if (e.key === PREFS_KEY) applyAccent();
  });
})();
</script>
</head>
<body>
<h1>RDP Viewer</h1>
<p class="sub">A real RDP session — NLA, bitmap updates, keyboard and mouse.</p>
<form method="get" action="">
  <label for="addr">host:port</label><input id="addr" name="addr" placeholder="10.0.0.5:3389" required autofocus>
  <label for="user">user</label><input id="user" name="user" placeholder="Administrator" required>
  <label for="domain">domain</label><input id="domain" name="domain" placeholder="empty for a local account">
  <label for="pass">password</label><input id="pass" name="pass" type="password">
  <label for="peer">via peer</label><input id="peer" name="peer" placeholder="peer ID — only if the console cannot reach the target itself">
  <label for="w">width</label><input id="w" name="w" value="1280">
  <label for="h">height</label><input id="h" name="h" value="800">
  <div class="row"><button type="submit">Connect</button>
    <span class="small">NLA authenticates before any picture exists, so the user is required.</span></div>
</form>
<div class="note">
  <b>The connection is made from THIS console</b> unless you name a peer. For a host the console
  cannot reach, put a peer ID in <i>via peer</i>: the viewer then opens a mesh forward on your own
  rascal (<code>forward start … --port any</code>), dials the local port it reports, and stops it
  again when the session ends. The exit peer makes the final connection, so the target sees it
  from there.
  <div style="margin-top:7px">Equivalent by hand, if you want the forward to outlive the viewer:</div>
  <div style="margin-top:4px"><code>forward start 10.0.0.5:3389 &lt;peer&gt; --port 33389</code>
  → connect to <code>127.0.0.1:33389</code></div>
  <div class="small" style="margin-top:9px">No audio, clipboard, drive redirection or
  multi-monitor: for those, point mstsc or xfreerdp at the same forward instead.</div>
</div>
</body></html>`

const viewerHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>RDP Viewer</title>
<style>
  :root {
    color-scheme: dark;
    /* THE OPERATOR CONSOLE'S OWN VOCABULARY (static/graph.gohtml :root). The
       console frames this page as an embed card, and until 2026-11-25 it was the
       one frame speaking a different palette outright: 15 colours, 27 uses, ZERO
       custom properties, on a blue-grey scale -- a near-black with a blue cast,
       a pale blue-grey text and a muted mint accent -- where the console is
       near-black and green. (The old hex values are deliberately NOT written
       here: an earlier revision of this comment named them, the substitution
       that replaced them ran over this comment too, and it then read
       "a blue-grey scale (var(--bg) / var(--text) / var(--primary))". The same
       mistake had already happened once that day in another file. git log is
       where the old values belong.)
       where the console is near-black and green. docs/UI_STYLEGUIDE.md rules 9
       and 10 name this page as the last frame they could not reach, because the
       lints iterate static/*.gohtml and this page is Go source. */
    --bg:          #0a0a0f;
    --bg-raised:   #111118;
    --border:      rgba(255,255,255,0.06);
    --text:        #e0e0e0;
    --text-dim:    #8a8aa0;
    --primary:     #00ff88;
    --primary-rgb: 0, 255, 136;
    --warning:     #ffaa00;
    --danger:      #ff4466;
    --mono:        'SF Mono', 'Cascadia Code', 'Fira Code', 'Consolas', 'Monaco', monospace;
  }
  body { margin:0; background:var(--bg); color:var(--text);
         font:13px/1.45 var(--mono); }
  header { display:flex; gap:14px; align-items:center; padding:8px 12px;
           background:var(--bg-raised); border-bottom:1px solid var(--border); }
  header b { color:var(--primary); font-weight:600; }
  #stage { display:flex; justify-content:center; padding:10px; }
  canvas { background:#000; max-width:100%; height:auto; outline:1px solid var(--border);
           image-rendering:pixelated; cursor:none; }
  #log { padding:6px 12px; color:var(--text-dim); white-space:pre-wrap; }
  .err { color:var(--danger); }
  .fp { color:var(--text-dim); font-size:11px; }
</style>
<script>
// ?embedded=1 — the console's card head already names this page, so the page
// must not name itself a second time. The class goes on documentElement from
// <head> so the rule applies before anything paints; body does not exist yet.
if (new URLSearchParams(location.search).get('embedded') === '1') {
  document.documentElement.classList.add('embedded');
}
</script>
<script>
// Adopt the operator's accent colour (chosen in the console's Settings) so this
// frame matches instead of staying default-green. Same origin as the console: we
// read the same localStorage pref it writes and live-update on its storage
// event. No pref -> brand green. Byte-for-byte the adopter the five .gohtml
// embeds carry, on purpose: uniformity is the interface.
(function () {
  var PREFS_KEY = 'raccden-prefs';
  function applyAccent() {
    var accent;
    try {
      var st = JSON.parse(localStorage.getItem(PREFS_KEY) || '{}');
      if (typeof st.accent === 'string' && /^#[0-9a-f]{6}$/i.test(st.accent)) accent = st.accent;
    } catch (e) { return; }
    if (!accent) return;
    var m = /^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(accent);
    var root = document.documentElement.style;
    root.setProperty('--primary', accent);
    root.setProperty('--success', accent);
    if (m) {
      root.setProperty('--primary-rgb',
        parseInt(m[1], 16) + ', ' + parseInt(m[2], 16) + ', ' + parseInt(m[3], 16));
    }
  }
  applyAccent();
  window.addEventListener('storage', function (e) {
    if (e.key === PREFS_KEY) applyAccent();
  });
})();
</script>
</head>
<body>
<header>
  <b>RDP</b>
  <span id="target"></span>
  <span id="size"></span>
  <span class="fp" id="fp"></span>
  <span id="rate"></span>
</header>
<div id="stage"><canvas id="c" width="1280" height="800" tabindex="0"></canvas></div>
<div id="log"></div>
<script>
(function () {
  var cv = document.getElementById('c');
  var ctx = cv.getContext('2d', { alpha: false });
  var log = document.getElementById('log');
  var qs = new URLSearchParams(location.search);
  document.getElementById('target').textContent = qs.get('addr') || '';

  function say(msg, cls) {
    var d = document.createElement('div');
    if (cls) d.className = cls;
    d.textContent = msg;
    log.appendChild(d);
  }

  var proto = location.protocol === 'https:' ? 'wss://' : 'ws://';
  var ws = new WebSocket(proto + location.host + '/ws/rdp?' + qs.toString());
  ws.binaryType = 'arraybuffer';

  var tiles = 0, bytes = 0, t0 = Date.now();
  setInterval(function () {
    var secs = (Date.now() - t0) / 1000;
    if (secs > 0) {
      document.getElementById('rate').textContent =
        tiles + ' tiles  ' + (bytes / 1024 / secs).toFixed(0) + ' KiB/s';
    }
  }, 1000);

  ws.onmessage = function (ev) {
    if (typeof ev.data === 'string') {
      var j = JSON.parse(ev.data);
      if (j.error) { say(j.error, 'err'); return; }
      if (j.stage === 'tls') {
        document.getElementById('fp').textContent = j.tls + '  ' + j.fingerprint;
      }
      return;
    }
    var b = new Uint8Array(ev.data);
    if (b[0] === 2) { // hello: desktop size
      var w = (b[1] << 8) | b[2], h = (b[3] << 8) | b[4];
      cv.width = w; cv.height = h;
      document.getElementById('size').textContent = w + 'x' + h;
      cv.focus();
      return;
    }
    if (b[0] !== 1) return; // tile
    var x = (b[1] << 8) | b[2], y = (b[3] << 8) | b[4];
    var png = ev.data.slice(9);
    bytes += png.byteLength; tiles++;
    // createImageBitmap decodes off the main thread, which matters when the
    // server emits a few hundred tiles during a window drag.
    createImageBitmap(new Blob([png], { type: 'image/png' })).then(function (bm) {
      ctx.drawImage(bm, x, y);
      bm.close();
    }).catch(function () {});
  };
  ws.onclose = function () { say('connection closed'); };
  ws.onerror = function () { say('websocket error', 'err'); };

  function send(o) { if (ws.readyState === 1) ws.send(JSON.stringify(o)); }

  // Pointer position is mapped from the CSS box back to desktop pixels, because
  // the canvas is displayed scaled.
  function pos(e) {
    var r = cv.getBoundingClientRect();
    return {
      x: Math.max(0, Math.min(cv.width - 1, Math.round((e.clientX - r.left) * cv.width / r.width))),
      y: Math.max(0, Math.min(cv.height - 1, Math.round((e.clientY - r.top) * cv.height / r.height)))
    };
  }

  var lastMove = 0;
  cv.addEventListener('mousemove', function (e) {
    // Moves are throttled: a mouse emits ~120 events a second and every one
    // would be an RDP input PDU and a round trip.
    var now = Date.now();
    if (now - lastMove < 25) return;
    lastMove = now;
    var p = pos(e);
    send({ type: 'pointer', x: p.x, y: p.y, buttons: 0 });
  });
  function btn(e) { return e.button === 2 ? 2 : (e.button === 1 ? 4 : 1); }
  cv.addEventListener('mousedown', function (e) {
    e.preventDefault(); cv.focus();
    var p = pos(e);
    send({ type: 'pointer', x: p.x, y: p.y, buttons: btn(e), down: true });
  });
  cv.addEventListener('mouseup', function (e) {
    e.preventDefault();
    var p = pos(e);
    send({ type: 'pointer', x: p.x, y: p.y, buttons: btn(e), down: false });
  });
  cv.addEventListener('contextmenu', function (e) { e.preventDefault(); });
  cv.addEventListener('wheel', function (e) {
    e.preventDefault();
    var p = pos(e);
    send({ type: 'pointer', x: p.x, y: p.y, wheel: e.deltaY > 0 ? -120 : 120 });
  }, { passive: false });

  // A PRINTABLE CHARACTER GOES AS TEXT, A NON-PRINTABLE ONE AS A SCANCODE.
  // Sending everything as a scancode would retype characters through the
  // server's keyboard layout: "z" on a German host arrives as "y".
  var SCAN = {
    Enter: 28, Backspace: 14, Tab: 15, Escape: 1, Delete: 83,
    ArrowUp: 72, ArrowDown: 80, ArrowLeft: 75, ArrowRight: 77,
    Home: 71, End: 79, PageUp: 73, PageDown: 81, Insert: 82,
    ShiftLeft: 42, ShiftRight: 54, ControlLeft: 29, ControlRight: 29,
    AltLeft: 56, AltRight: 56, MetaLeft: 91, MetaRight: 92,
    F1: 59, F2: 60, F3: 61, F4: 62, F5: 63, F6: 64,
    F7: 65, F8: 66, F9: 67, F10: 68, F11: 87, F12: 88
  };
  var EXTENDED = { ArrowUp:1, ArrowDown:1, ArrowLeft:1, ArrowRight:1, Home:1, End:1,
                   PageUp:1, PageDown:1, Insert:1, Delete:1, ControlRight:1,
                   AltRight:1, MetaLeft:1, MetaRight:1 };

  cv.addEventListener('keydown', function (e) {
    e.preventDefault();
    var sc = SCAN[e.code];
    if (sc) { send({ type: 'key', scancode: sc, down: true, extended: !!EXTENDED[e.code] }); return; }
    if (e.key.length === 1 && !e.ctrlKey && !e.altKey && !e.metaKey) {
      send({ type: 'text', text: e.key });
    }
  });
  cv.addEventListener('keyup', function (e) {
    e.preventDefault();
    var sc = SCAN[e.code];
    if (sc) send({ type: 'key', scancode: sc, down: false, extended: !!EXTENDED[e.code] });
  });

  window.addEventListener('keydown', function (e) {
    // F5 would reload the page and drop the session.
    if (e.key === 'F5') e.preventDefault();
  });
})();
</script>
</body></html>`
