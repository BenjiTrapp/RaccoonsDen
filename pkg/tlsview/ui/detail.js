'use strict';

// Detail pane rendering. Loaded after app.js and shares its globals.

async function selectRow(seq) {
  state.selectedSeq = seq;
  for (const tr of el.rows.children) {
    tr.classList.toggle('selected', Number(tr.dataset.seq) === seq);
  }
  try {
    state.detail = await api('api/capture/' + seq);
  } catch (err) {
    state.detail = null;
    el.detail.classList.remove('hidden');
    el.detailBody.innerHTML = `<p class="error">${esc(err.message)}</p>`;
    return;
  }
  renderDetail();
}

function setTab(tab) {
  state.detailTab = tab;
  for (const t of ['parsed', 'text', 'hex']) {
    $('tab-' + t).classList.toggle('active', t === tab);
  }
  renderDetail();
}

$('tab-parsed').addEventListener('click', () => setTab('parsed'));
$('tab-text').addEventListener('click', () => setTab('text'));
$('tab-hex').addEventListener('click', () => setTab('hex'));
$('detail-close').addEventListener('click', () => {
  el.detail.classList.add('hidden');
  state.selectedSeq = null;
  for (const tr of el.rows.children) tr.classList.remove('selected');
});

function renderDetail() {
  const c = state.detail;
  if (!c) return;
  el.detail.classList.remove('hidden');

  const bits = [
    c.dir.toUpperCase(),
    c.proto,
    'conn=' + shortConn(c.connId),
    humanSize(c.size) + 'B',
    'pid ' + c.pid,
  ];
  if (c.rawTruncated) bits.push('[truncated]');
  // The meta line is textContent elsewhere, so build it as markup here and let
  // the badge be a real element rather than bracketed text.
  el.detailMeta.innerHTML = esc(bits.join('  |  '))
    + (c.modified ? '  ' + tamperBadge(c) : '');

  const raw = b64bytes(c.raw);
  const rawText = bytesToText(raw);
  const isHTTPish = c.proto === 'http';

  if (state.detailTab === 'hex') {
    el.detailBody.innerHTML = `<pre class="block hex">${esc(hexDump(raw))}</pre>`;
    return;
  }
  if (state.detailTab === 'text') {
    // Even the raw view is worth highlighting; it is the same bytes, just
    // without the structural split into headers and body.
    const body = isHTTPish ? highlightHTTP(rawText) : highlightBody(rawText);
    el.detailBody.innerHTML = `<pre class="block">${body}</pre>`;
    return;
  }

  let html = '';

  // A tampered message shows both versions side by side, the way a diff of
  // "what the peer sent" against "what the process saw" should read.
  if (c.modified && c.original) {
    const originalText = bytesToText(b64bytes(c.original));
    const delta = c.size - c.origSize;
    const deltaText = delta === 0 ? 'same length'
      : (delta > 0 ? '+' + delta : String(delta)) + ' bytes';
    const dropped = c.size === 0;

    html += `<h4>Original vs ${dropped ? 'Suppressed' : 'Modified'}`
      + ` <span class="note">(${c.origSize} \u2192 ${c.size} bytes, ${deltaText})</span></h4>`;
    html += '<div class="diff">';

    if (dropped) {
      html += `<div class="pane"><span class="badge badge-orig">Original</span>`
        + `<pre class="block">${highlightHTTP(originalText)}</pre></div>`;
      html += `<div class="pane"><span class="badge badge-mod">Dropped</span>`
        + `<p class="error">A drop rule suppressed this message. Nothing was`
        + ` delivered, so the peer never saw these bytes.</p></div>`;
    } else {
      const d = diffHighlightHTTP(originalText, rawText);
      html += `<div class="pane"><span class="badge badge-orig">Original</span>`
        + `<pre class="block">${d.original}</pre></div>`;
      html += `<div class="pane"><span class="badge badge-mod">Modified</span>`
        + `<pre class="block">${d.modified}</pre></div>`;
    }
    html += '</div>';
  }

  html += renderParsed(c);

  if (c.pair) {
    const label = c.pair.dir === 'out' ? 'Paired Request' : 'Paired Response';
    html += `<div class="pair"><h4>${label} (conn ${shortConn(c.pair.connId)})</h4>`;
    html += renderParsed(c.pair);
    html += '</div>';
  }

  el.detailBody.innerHTML = html;
}

function renderParsed(c) {
  const d = c.detail;
  if (!d) return renderOpaque(c);
  switch (c.proto) {
    case 'http': return renderHTTP(d);
    case 'h2': return renderH2(d);
    case 'ldap': return renderLDAP(d);
    case 'ws': return renderWS(d);
    default: return renderOpaque(c);
  }
}

function renderH2(d) {
  if (d.isPreface) {
    return '<h4>HTTP/2 connection preface</h4>'
      + '<p class="note">The 24-byte magic that opens every HTTP/2 connection.</p>';
  }

  const pairs = [
    ['frame', d.frame],
    ['streamId', String(d.streamId)],
    ['length', humanSize(d.length) + 'B'],
  ];
  if (d.flags && d.flags.length) pairs.push(['flags', d.flags.join(', ')]);
  if (d.promisedStreamId) pairs.push(['promisedStreamId', String(d.promisedStreamId)]);

  let html = `<h4>HTTP/2 ${esc(d.frame)}</h4>` + kvTable(pairs);

  if (d.headerError) {
    html += `<p class="error">HPACK: ${esc(d.headerError)}</p>`;
  }

  // Decoded headers, with the pseudo-headers first as they arrived on the wire.
  if (d.headers && d.headers.length) {
    html += `<h4>Headers (${d.headers.length})</h4>`;
    html += '<table class="kv">' + d.headers.map((h) => {
      // Pseudo-headers carry the request line and status, so they get their own
      // colour rather than blending into ordinary fields.
      const cls = h.name.charAt(0) === ':' ? 'hl-key' : 'hl-hname';
      return `<tr><td class="k"><span class="${cls}">${esc(h.name)}</span></td>`
        + `<td><span class="hl-hvalue">${esc(h.value)}</span></td></tr>`;
    }).join('') + '</table>';
  }

  if (d.fields && d.fields.length) {
    html += '<h4>Frame fields</h4>';
    html += kvTable(d.fields.map((f) => [f.name, f.value]));
  }

  if (d.payload) {
    const bytes = b64bytes(d.payload);
    html += d.frame === 'DATA' ? '<h4>Payload</h4>' : '<h4>Undecoded header block</h4>';
    html += (d.frame === 'DATA')
      ? `<pre class="block">${highlightBody(bytesToText(bytes))}</pre>`
      : `<pre class="block hex">${esc(hexDump(bytes))}</pre>`;
  }
  return html;
}

// Unclassified bytes: show text when they read as text, otherwise a hex dump.
// Rendering a binary protocol as latin-1 produces noise that hides structure a
// hex view makes obvious.
function renderOpaque(c) {
  const raw = b64bytes(c.raw);
  if (!raw.length) return '<p class="note">No payload.</p>';

  let printable = 0;
  for (const b of raw) {
    if (b === 9 || b === 10 || b === 13 || (b >= 0x20 && b < 0x7f)) printable++;
  }
  if (printable * 10 >= raw.length * 9) {
    return `<pre class="block">${highlightBody(bytesToText(raw))}</pre>`;
  }
  return `<p class="note">Not a recognised protocol and not text; shown as a hex dump.</p>`
    + `<pre class="block hex">${esc(hexDump(raw))}</pre>`;
}

function kvTable(pairs) {
  if (!pairs.length) return '';
  return '<table class="kv">' + pairs.map(
    ([k, v]) => `<tr><td class="k">${esc(k)}</td><td>${esc(v)}</td></tr>`
  ).join('') + '</table>';
}

// headerTable is kvTable with the header name coloured the same way it is in
// the raw view, so the two tabs read consistently.
function headerTable(headers) {
  if (!headers.length) return '';
  return '<table class="kv">' + headers.map(
    (h) => `<tr><td class="k"><span class="hl-hname">${esc(h.name)}</span></td>`
      + `<td><span class="hl-hvalue">${esc(h.value)}</span></td></tr>`
  ).join('') + '</table>';
}

function renderHTTP(d) {
  let html = '';
  if (d.kind === 'request') {
    html += `<h4>Request</h4><div class="startline">`
      + `<span class="hl-method">${esc(d.method)}</span> `
      + `<span class="hl-path">${esc(d.path)}</span> `
      + `<span class="hl-version">${esc(d.version)}</span></div>`;
  } else {
    const cls = 'hl-status hl-status-' + String(d.status).charAt(0);
    html += `<h4>Response</h4><div class="startline">`
      + `<span class="hl-version">${esc(d.version)}</span> `
      + `<span class="${cls}">${d.status}</span> `
      + `<span class="hl-reason">${esc(d.reason || '')}</span></div>`;
  }

  const headers = d.headers || [];
  html += `<h4>Headers (${headers.length})</h4>`;
  html += headerTable(headers);

  if (d.bodyLength > 0) {
    let label = `Body (${humanSize(d.bodyLength)}B)`;
    if (d.chunked) label += ' chunked';
    if (d.bodyTruncated) label += ' truncated';
    html += `<h4>${label}</h4>`;
    if (d.bodyIncomplete) {
      html += `<p class="error">The connection ended before the body was complete`
        + (d.declaredLength ? `; Content-Length declared ${d.declaredLength} bytes` : '')
        + `. What arrived is shown below.</p>`;
    }
    html += `<pre class="block">${highlightBody(bytesToText(b64bytes(d.body)))}</pre>`;
  } else {
    html += '<h4>Body</h4><p class="note">Empty.</p>';
  }
  return html;
}

function renderLDAP(d) {
  let html = `<h4>LDAP ${esc(d.op)} (msgid=${d.messageId})</h4>`;

  if (d.parseNote) {
    html += `<p class="error">${esc(d.parseNote)}</p>`;
  }
  if (d.objectName) {
    html += `<div class="startline">${esc(d.objectName)}</div>`;
  }
  if (d.resultCode !== undefined && d.resultCode !== null) {
    const pairs = [['resultCode', `${d.resultCode} (${d.resultName || '?'})`]];
    if (d.matchedDn) pairs.push(['matchedDN', d.matchedDn]);
    if (d.diagnosticMessage) pairs.push(['diagnosticMessage', d.diagnosticMessage]);
    html += kvTable(pairs);
  }
  if (d.fields && d.fields.length) {
    html += kvTable(d.fields.map((f) => [f.name, f.value]));
  }
  if (d.attributes && d.attributes.length) {
    html += `<h4>Attributes (${d.attributes.length})</h4>`;
    html += kvTable(d.attributes.map((a) => [a.name, a.values.join('\n')]));
  }
  return html;
}

function renderWS(d) {
  const pairs = [
    ['opcode', d.opcode],
    ['payloadLength', humanSize(d.payloadLength) + 'B'],
    ['wireLength', humanSize(d.wireLength) + 'B'],
    ['fragments', String(d.fragments)],
    ['compressed', d.compressed ? 'yes (permessage-deflate)' : 'no'],
    ['masked', d.masked ? 'yes' : 'no'],
  ];
  if (d.closeCode) {
    pairs.push(['closeCode', `${d.closeCode} ${d.closeReason || ''}`.trim()]);
  }
  if (d.truncated) pairs.push(['truncated', 'yes, clipped for display']);

  let html = `<h4>WebSocket ${esc(d.opcode)}</h4>` + kvTable(pairs);
  if (d.inflateError) {
    html += `<p class="error">Inflate failed: ${esc(d.inflateError)}.
      The payload below is still compressed.</p>`;
  }
  if (d.payload) {
    html += '<h4>Payload</h4>';
    html += `<pre class="block">${highlightBody(bytesToText(b64bytes(d.payload)))}</pre>`;
  }
  return html;
}
