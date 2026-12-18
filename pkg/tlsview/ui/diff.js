'use strict';

// Diff marking for the original-versus-modified panes.
//
// The goal is narrow: show exactly which bytes a tamper rule touched. A single
// rule usually changes two things in an HTTP response, the body and the
// Content-Length that describes it, so marking whole lines would be imprecise
// and marking the whole message would be useless.
//
// Strategy: line-level longest common subsequence to pair lines up, then a
// character-level prefix and suffix trim inside each changed pair to find the
// exact span. Two passes, both cheap, and the result is what an operator
// actually wants to see.

// lcsPairs matches lines of a to lines of b, returning operations:
//   { op: 'same'|'change'|'add'|'del', a: index or -1, b: index or -1 }
function lcsPairs(a, b) {
  const n = a.length, m = b.length;

  // Guard against pathological input: the table is O(n*m) and a megabyte of
  // single-character lines would be hostile. Fall back to a positional
  // comparison, which is still correct, just less clever about insertions.
  if (n * m > 4000000) {
    const ops = [];
    const len = Math.max(n, m);
    for (let i = 0; i < len; i++) {
      if (i >= n) ops.push({ op: 'add', a: -1, b: i });
      else if (i >= m) ops.push({ op: 'del', a: i, b: -1 });
      else ops.push({ op: a[i] === b[i] ? 'same' : 'change', a: i, b: i });
    }
    return ops;
  }

  const dp = new Array((n + 1) * (m + 1)).fill(0);
  const at = (i, j) => i * (m + 1) + j;
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      dp[at(i, j)] = a[i] === b[j]
        ? dp[at(i + 1, j + 1)] + 1
        : Math.max(dp[at(i + 1, j)], dp[at(i, j + 1)]);
    }
  }

  const ops = [];
  let i = 0, j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) {
      ops.push({ op: 'same', a: i, b: j });
      i++; j++;
    } else if (dp[at(i + 1, j)] >= dp[at(i, j + 1)]) {
      // Look ahead: a deletion immediately followed by an insertion reads much
      // better as one changed line than as two unrelated ones.
      if (j + 1 <= m && dp[at(i + 1, j + 1)] === dp[at(i + 1, j)]) {
        ops.push({ op: 'change', a: i, b: j });
        i++; j++;
      } else {
        ops.push({ op: 'del', a: i, b: -1 });
        i++;
      }
    } else {
      ops.push({ op: 'add', a: -1, b: j });
      j++;
    }
  }
  while (i < n) ops.push({ op: 'del', a: i++, b: -1 });
  while (j < m) ops.push({ op: 'add', a: -1, b: j++ });
  return ops;
}

// charSpan finds the differing middle of two strings by trimming the shared
// prefix and suffix. Returns null when they are identical.
//
// The raw span is then widened to whitespace-delimited token boundaries. Without
// that step, rewriting 18.197.40.201 into 1337 injected :D marks only
// "8.197.40.201" against "337 injected :D", because both happen to start with a
// 1. Marking whole changed tokens is a rule that is easy to state and reads the
// way a person would describe the change.
function charSpan(x, y) {
  if (x === y) return null;
  let start = 0;
  const max = Math.min(x.length, y.length);
  while (start < max && x[start] === y[start]) start++;

  let endX = x.length, endY = y.length;
  while (endX > start && endY > start && x[endX - 1] === y[endY - 1]) {
    endX--; endY--;
  }

  const a = widenToTokens(x, start, endX);
  const b = widenToTokens(y, start, endY);
  return { aStart: a[0], aEnd: a[1], bStart: b[0], bEnd: b[1] };
}

const WS = /\s/;

function widenToTokens(s, start, end) {
  let lo = start, hi = end;
  while (lo > 0 && !WS.test(s[lo - 1])) lo--;
  while (hi < s.length && !WS.test(s[hi])) hi++;
  return [lo, hi];
}

/*
 * markRuns splits a run array so the character range [from, to) carries an
 * extra "marked" flag, then renders it. Splitting rather than wrapping is what
 * keeps the syntax spans and the mark element properly nested.
 */
function markRunsToHTML(runs, from, to) {
  if (from == null || from >= to) return runsToHTML(runs);

  let out = '';
  let pos = 0;
  let open = false;

  const emit = (text, cls, inMark) => {
    if (!text) return;
    if (inMark && !open) { out += '<mark class="hl-mark">'; open = true; }
    if (!inMark && open) { out += '</mark>'; open = false; }
    out += cls ? `<span class="${cls}">${esc(text)}</span>` : esc(text);
  };

  for (const r of runs) {
    const start = pos;
    const end = pos + r.t.length;
    pos = end;
    if (end <= from || start >= to) {
      emit(r.t, r.c, false);
      continue;
    }
    // This run straddles the marked range; cut it into up to three pieces.
    const preLen = Math.max(0, from - start);
    const markLen = Math.min(end, to) - Math.max(start, from);
    emit(r.t.slice(0, preLen), r.c, false);
    emit(r.t.slice(preLen, preLen + markLen), r.c, true);
    emit(r.t.slice(preLen + markLen), r.c, false);
  }
  if (open) out += '</mark>';
  return out;
}

/*
 * diffHighlightHTTP highlights both versions of a message and marks what
 * changed. Returns { original, modified } as HTML.
 */
function diffHighlightHTTP(originalText, modifiedText) {
  const A = httpRuns(originalText);
  const B = httpRuns(modifiedText);
  const aLines = A.lines.map(runsText);
  const bLines = B.lines.map(runsText);

  const ops = lcsPairs(aLines, bLines);
  const aOut = new Array(A.lines.length).fill(null);
  const bOut = new Array(B.lines.length).fill(null);

  for (const op of ops) {
    if (op.op === 'same') {
      aOut[op.a] = runsToHTML(A.lines[op.a]);
      bOut[op.b] = runsToHTML(B.lines[op.b]);
      continue;
    }
    if (op.op === 'change') {
      const span = charSpan(aLines[op.a], bLines[op.b]);
      aOut[op.a] = markRunsToHTML(A.lines[op.a], span && span.aStart, span && span.aEnd);
      bOut[op.b] = markRunsToHTML(B.lines[op.b], span && span.bStart, span && span.bEnd);
      continue;
    }
    // A line present on one side only: mark all of it.
    if (op.op === 'del') {
      aOut[op.a] = markRunsToHTML(A.lines[op.a], 0, aLines[op.a].length || 1);
    } else {
      bOut[op.b] = markRunsToHTML(B.lines[op.b], 0, bLines[op.b].length || 1);
    }
  }

  const join = (arr, eol) => arr.map((h) => (h == null ? '' : h))
    .join(eol === '\r\n' ? '\n' : eol);

  return { original: join(aOut, A.eol), modified: join(bOut, B.eol) };
}
