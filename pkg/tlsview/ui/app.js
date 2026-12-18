'use strict';

// ---------------------------------------------------------------- state

const MAX_ROWS = 5000; // keep the DOM bounded; the store holds the history

const state = {
  sessions: new Map(),
  selectedSession: '',   // '' means all sessions
  rows: [],
  paused: false,
  filter: '',
  selectedSeq: null,
  detailTab: 'parsed',
  detail: null,
  rules: [],
};

const $ = (id) => document.getElementById(id);

const el = {
  rows: $('rows'),
  tableWrap: $('table-wrap'),
  sessionList: $('session-list'),
  filter: $('filter'),
  status: $('status'),
  linkDot: $('link-dot'),
  emptyHint: $('empty-hint'),
  detail: $('detail'),
  detailMeta: $('detail-meta'),
  detailBody: $('detail-body'),
  rulesPanel: $('rules-panel'),
  ruleList: $('rule-list'),
  ruleForm: $('rule-form'),
};

// ---------------------------------------------------------------- helpers

function esc(s) {
  return String(s ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

// Go encodes []byte as base64 in JSON.
function b64bytes(s) {
  if (!s) return new Uint8Array(0);
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToText(bytes) {
  // Try UTF-8 first; fall back to latin-1 so binary payloads still render as
  // something stable instead of replacement characters everywhere.
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    let s = '';
    for (const b of bytes) s += String.fromCharCode(b);
    return s;
  }
}

function humanSize(n) {
  if (n < 1024) return String(n);
  if (n < 1024 * 1024) return (n / 1024).toFixed(1).replace(/\.0$/, '') + 'K';
  return (n / 1048576).toFixed(1).replace(/\.0$/, '') + 'M';
}

function clockTime(iso) {
  const d = new Date(iso);
  const p = (n) => String(n).padStart(2, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

function shortConn(id) {
  return (id >>> 0).toString(16).padStart(6, '0').slice(-6);
}

function hexDump(bytes, limit = 64 * 1024) {
  const clipped = bytes.length > limit;
  const view = clipped ? bytes.subarray(0, limit) : bytes;
  const lines = [];
  for (let off = 0; off < view.length; off += 16) {
    const chunk = view.subarray(off, off + 16);
    let hex = '';
    let ascii = '';
    for (let i = 0; i < 16; i++) {
      hex += i < chunk.length ? chunk[i].toString(16).padStart(2, '0') + ' ' : '   ';
      if (i === 7) hex += ' ';
      if (i < chunk.length) {
        const c = chunk[i];
        ascii += c >= 0x20 && c < 0x7f ? String.fromCharCode(c) : '.';
      }
    }
    lines.push(off.toString(16).padStart(8, '0') + '  ' + hex + ' |' + ascii + '|');
  }
  if (clipped) lines.push(`... clipped at ${limit} bytes`);
  return lines.join('\n');
}

async function api(path, opts) {
  const res = await fetch(path, opts);
  if (!res.ok) {
    const text = await res.text().catch(() => res.statusText);
    throw new Error(text || res.statusText);
  }
  if (res.status === 204) return null;
  return res.json();
}

// ---------------------------------------------------------------- sessions

function renderSessions() {
  const items = [...state.sessions.values()].sort((a, b) => b.pid - a.pid);
  el.sessionList.innerHTML = items.map((s) => {
    const cls = ['session'];
    if (state.selectedSession === s.id) cls.push('selected');
    const dot = s.live ? 'dot live' : 'dot';
    const dropped = s.dropped > 0
      ? ` <span class="session-warn" title="The agent's queue overflowed; this view is incomplete">${s.dropped} dropped</span>`
      : '';
    const malformed = s.malformed > 0
      ? ` <span class="session-error" title="The viewer could not decode these frames. The agent and viewer disagree about the wire format, so captures are being lost.">${s.malformed} undecodable</span>`
      : '';
    return `<li class="${cls.join(' ')}" data-session="${esc(s.id)}">
      <div class="session-head">
        <span class="${dot}"></span>
        <span class="session-name">${esc(s.hostname || 'host')}</span>
        <span class="session-proc">${esc(s.process || '?')}</span>
      </div>
      <div class="session-sub">
        PID ${s.pid} &middot; ${s.captures} caps &middot; ${humanSize(s.bytes)}${dropped}${malformed}
      </div>
    </li>`;
  }).join('');
}

el.sessionList.addEventListener('click', (ev) => {
  const li = ev.target.closest('.session');
  if (!li) return;
  const id = li.dataset.session;
  state.selectedSession = state.selectedSession === id ? '' : id;
  $('btn-all').classList.toggle('active', state.selectedSession === '');
  renderSessions();
  renderRows();
});

$('btn-all').addEventListener('click', () => {
  state.selectedSession = '';
  $('btn-all').classList.add('active');
  renderSessions();
  renderRows();
});

// ---------------------------------------------------------------- row list

function rowMatches(r) {
  if (state.selectedSession && r.sessionId !== state.selectedSession) return false;
  if (!state.filter) return true;
  const q = state.filter.toLowerCase();
  return (
    (r.summary || '').toLowerCase().includes(q) ||
    (r.host || '').toLowerCase().includes(q) ||
    (r.proto || '').toLowerCase().includes(q) ||
    String(r.pid).includes(q) ||
    (r.process || '').toLowerCase().includes(q)
  );
}

// tamperBadge returns the red marker shown wherever a message was touched by a
// rule. A drop rule suppresses the bytes entirely, which "modified" would
// describe badly, so it gets its own wording.
function tamperBadge(r) {
  if (!r.modified) return '';
  const dropped = r.size === 0;
  const label = dropped ? 'DROPPED' : 'MODIFIED';
  const title = dropped
    ? 'A drop rule suppressed this message; the peer never received it.'
    : 'A tamper rule rewrote these bytes. Open the row to diff them against the original.';
  return `<span class="badge badge-mod badge-inline" title="${esc(title)}">${label}</span>`;
}

function rowHTML(r) {
  const cls = ['row'];
  if (r.modified) cls.push('modified');
  if (r.seq === state.selectedSeq) cls.push('selected');
  const dirCls = r.dir === 'out' ? 'dir-out' : 'dir-in';
  return `<tr class="${cls.join(' ')}" data-seq="${r.seq}">
    <td class="t-time">${clockTime(r.ts)}</td>
    <td class="t-pid">${r.pid}</td>
    <td class="t-conn">${shortConn(r.connId)}</td>
    <td class="${dirCls}">${r.dir.toUpperCase()}</td>
    <td><span class="tag tag-${esc(r.proto)}">${esc(r.proto)}</span></td>
    <td class="t-host" title="${esc(r.host)}">${esc(r.host)}</td>
    <td class="t-size">${humanSize(r.size)}</td>
    <td class="t-summary" title="${esc(r.summary)}">${tamperBadge(r)}${esc(r.summary)}</td>
  </tr>`;
}

function atBottom() {
  const w = el.tableWrap;
  return w.scrollTop + w.clientHeight >= w.scrollHeight - 40;
}

function renderRows() {
  const visible = state.rows.filter(rowMatches);
  el.emptyHint.classList.toggle('hidden', visible.length > 0);
  el.rows.innerHTML = visible.map(rowHTML).join('');
  el.tableWrap.scrollTop = el.tableWrap.scrollHeight;
}

function appendRow(r) {
  state.rows.push(r);
  if (state.rows.length > MAX_ROWS) state.rows.splice(0, state.rows.length - MAX_ROWS);

  if (state.paused || !rowMatches(r)) return;

  const stick = atBottom();
  el.emptyHint.classList.add('hidden');
  el.rows.insertAdjacentHTML('beforeend', rowHTML(r));
  while (el.rows.children.length > MAX_ROWS) el.rows.removeChild(el.rows.firstChild);
  if (stick) el.tableWrap.scrollTop = el.tableWrap.scrollHeight;
}

el.rows.addEventListener('click', (ev) => {
  const tr = ev.target.closest('tr');
  if (!tr) return;
  selectRow(Number(tr.dataset.seq));
});

el.filter.addEventListener('input', () => {
  state.filter = el.filter.value.trim();
  renderRows();
});

$('btn-pause').addEventListener('click', () => {
  state.paused = !state.paused;
  const b = $('btn-pause');
  b.textContent = state.paused ? 'Resume' : 'Pause';
  b.classList.toggle('active', state.paused);
  if (!state.paused) renderRows();
});

$('btn-clear').addEventListener('click', async () => {
  await api('api/clear', { method: 'POST' });
  state.rows = [];
  state.selectedSeq = null;
  el.detail.classList.add('hidden');
  renderRows();
});

// ---------------------------------------------------------------- startup

async function boot() {
  try {
    const [sessions, rows] = await Promise.all([
      api('api/sessions'),
      api('api/rows?limit=2000'),
    ]);
    for (const s of sessions) state.sessions.set(s.id, s);
    state.rows = rows || [];
    renderSessions();
    renderRows();
    await loadRules();
  } catch (err) {
    el.status.textContent = 'load failed: ' + err.message;
  }
  connectEvents();
}

function connectEvents() {
  const src = new EventSource('api/events');

  src.addEventListener('open', () => {
    el.linkDot.classList.add('live');
    el.status.textContent = '';
  });

  src.addEventListener('error', () => {
    el.linkDot.classList.remove('live');
    el.status.textContent = 'reconnecting\u2026';
  });

  src.addEventListener('row', (ev) => {
    const data = JSON.parse(ev.data);
    if (data.row) appendRow(data.row);
  });

  src.addEventListener('session', (ev) => {
    const data = JSON.parse(ev.data);
    if (!data.session) return;
    state.sessions.set(data.session.id, data.session);
    renderSessions();
  });

  src.addEventListener('cleared', () => {
    state.rows = [];
    state.selectedSeq = null;
    el.detail.classList.add('hidden');
    renderRows();
  });
}

// Start once every script has been parsed, since boot() reaches into helpers
// defined in detail.js and rules.js.
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', boot, { once: true });
} else {
  boot();
}
