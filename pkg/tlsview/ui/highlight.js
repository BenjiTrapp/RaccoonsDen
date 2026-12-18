'use strict';

// Syntax highlighting for the detail pane.
//
// Everything works on "runs": short pieces of text carrying an optional CSS
// class. Keeping the intermediate form structured rather than splicing HTML
// strings is what lets the diff layer cut precise ranges out of an already
// highlighted line without ever producing broken markup.

// run: { t: text, c: class or null }
function run(t, c) { return { t: t, c: c || null }; }

function runsText(runs) {
  let s = '';
  for (const r of runs) s += r.t;
  return s;
}

function runsToHTML(runs) {
  let out = '';
  for (const r of runs) {
    const body = esc(r.t);
    if (!body) continue;
    out += r.c ? `<span class="${r.c}">${body}</span>` : body;
  }
  return out;
}

// ------------------------------------------------------------------- JSON

const JSON_TOKEN = /("(?:[^"\\]|\\.)*"\s*:)|("(?:[^"\\]|\\.)*")|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)|\b(true|false|null)\b|([{}\[\],:])/g;

// jsonRuns highlights a JSON fragment. It is regex-based on purpose: the input
// is untrusted and frequently truncated mid-value, so a real parser would just
// refuse where this still produces something readable.
function jsonRuns(text) {
  const out = [];
  let last = 0;
  let m;
  JSON_TOKEN.lastIndex = 0;
  while ((m = JSON_TOKEN.exec(text)) !== null) {
    if (m.index > last) out.push(run(text.slice(last, m.index)));
    if (m[1]) {
      // A key keeps its trailing colon and whitespace, so offsets stay exact.
      const colon = m[1].indexOf(':');
      out.push(run(m[1].slice(0, colon), 'hl-key'));
      out.push(run(m[1].slice(colon), 'hl-punct'));
    } else if (m[2]) {
      out.push(run(m[2], 'hl-str'));
    } else if (m[3]) {
      out.push(run(m[3], 'hl-num'));
    } else if (m[4]) {
      out.push(run(m[4], m[4] === 'null' ? 'hl-null' : 'hl-bool'));
    } else if (m[5]) {
      out.push(run(m[5], 'hl-punct'));
    }
    last = m.index + m[0].length;
  }
  if (last < text.length) out.push(run(text.slice(last)));
  return out;
}

function looksLikeJSON(text) {
  const t = text.trim();
  if (t.length < 2) return false;
  return (t[0] === '{' && t.includes('"')) || (t[0] === '[' && t.length > 2);
}

// ------------------------------------------------------------------- HTTP

const HTTP_METHODS = new Set([
  'GET', 'POST', 'PUT', 'HEAD', 'DELETE', 'OPTIONS', 'PATCH', 'TRACE',
  'CONNECT', 'PROPFIND', 'MKCOL', 'MOVE', 'LOCK', 'UNLOCK', 'REPORT', 'SEARCH',
]);

function startLineRuns(line) {
  // Response: HTTP/1.1 200 OK
  if (line.startsWith('HTTP/')) {
    const m = line.match(/^(HTTP\/\d(?:\.\d)?)(\s+)(\d{3})(\s*)(.*)$/);
    if (!m) return [run(line)];
    const cls = 'hl-status hl-status-' + m[3][0];
    return [
      run(m[1], 'hl-version'), run(m[2]),
      run(m[3], cls), run(m[4]),
      run(m[5], 'hl-reason'),
    ];
  }
  // Request: GET /path HTTP/1.1
  const m = line.match(/^(\S+)(\s+)(\S+)(\s*)(.*)$/);
  if (!m || !HTTP_METHODS.has(m[1])) return [run(line)];
  return [
    run(m[1], 'hl-method'), run(m[2]),
    run(m[3], 'hl-path'), run(m[4]),
    run(m[5], 'hl-version'),
  ];
}

function headerRuns(line) {
  const i = line.indexOf(':');
  if (i <= 0) return [run(line)];
  const name = line.slice(0, i);
  const rest = line.slice(i + 1);
  const lead = rest.match(/^\s*/)[0];
  const value = rest.slice(lead.length);
  return [
    run(name, 'hl-hname'),
    run(':' + lead, 'hl-punct'),
    run(value, 'hl-hvalue'),
  ];
}

/*
 * httpRuns splits a whole HTTP message into one run array per line.
 *
 * Returns { lines: [[run, ...], ...], eol: "\r\n" or "\n" }, so the diff layer
 * can work line by line and the renderer can rebuild the text exactly.
 */
function httpRuns(text) {
  const eol = text.includes('\r\n') ? '\r\n' : '\n';
  const rawLines = text.split(eol);

  const lines = [];
  let state = 'start'; // start -> headers -> body
  let bodyIsJSON = false;
  let bodyBuffer = [];

  for (let i = 0; i < rawLines.length; i++) {
    const line = rawLines[i];

    if (state === 'start') {
      lines.push(startLineRuns(line));
      state = 'headers';
      continue;
    }
    if (state === 'headers') {
      if (line === '') {
        lines.push([run('')]);
        state = 'body';
        // Decide once, from the headers we just saw.
        const head = lines.map(runsText).join('\n').toLowerCase();
        bodyIsJSON = head.includes('application/json') || head.includes('+json');
        continue;
      }
      lines.push(headerRuns(line));
      continue;
    }
    bodyBuffer.push(line);
  }

  if (bodyBuffer.length) {
    const body = bodyBuffer.join(eol);
    if (bodyIsJSON || looksLikeJSON(body)) {
      // Highlight the body as a whole so multi-line JSON works, then split it
      // back into lines, keeping run boundaries intact.
      for (const lineRuns of splitRunsByLine(jsonRuns(body), eol)) {
        lines.push(lineRuns);
      }
    } else {
      for (const l of bodyBuffer) lines.push([run(l)]);
    }
  }

  return { lines: lines, eol: eol };
}

// splitRunsByLine breaks a run array at newlines, so a highlighter that ran
// over a multi-line block can still be rendered and diffed per line.
function splitRunsByLine(runs, eol) {
  const out = [[]];
  for (const r of runs) {
    const parts = r.t.split(eol);
    for (let i = 0; i < parts.length; i++) {
      if (i > 0) out.push([]);
      if (parts[i] !== '') out[out.length - 1].push(run(parts[i], r.c));
    }
  }
  return out;
}

// highlightHTTP is the simple entry point: text in, highlighted HTML out.
function highlightHTTP(text) {
  const { lines, eol } = httpRuns(text);
  const shown = eol === '\r\n' ? '\n' : eol;
  return lines.map(runsToHTML).join(shown);
}

// highlightBody picks JSON highlighting when the payload looks like JSON, and
// leaves anything else alone. Used for WebSocket payloads and HTTP/2 DATA.
function highlightBody(text) {
  if (looksLikeJSON(text)) return runsToHTML(jsonRuns(text));
  return esc(text);
}
