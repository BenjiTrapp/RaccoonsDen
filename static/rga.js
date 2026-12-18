// static/rga.js — the browser's half of the report editor's CRDT.
//
// THIS FILE MUST AGREE WITH pkg/rga/rga.go CHARACTER FOR CHARACTER in its
// observable behaviour. Not approximately: a disagreement about sibling order
// or about how a run expands produces text that is stable in the browser,
// stable on the server, and DIFFERENT between them — the one failure that looks
// like nothing is wrong on either side.
//
// That is why it is its own file rather than more inline script: it is the only
// code in static/ with a Go counterpart that must match, and
// static/rga_conformance_test.go runs BOTH implementations over the same
// randomly generated operation sets in a real browser and compares the text. If
// the two ever drift, that test says so.
//
// The algorithm, mirrored from the Go side:
//   · every character carries an identifier "site:seq" where seq is a LAMPORT
//     CLOCK — not a per-site counter. Per-site counters are not comparable
//     across sites, which makes sibling order arbitrary with respect to
//     causality; the Go side shipped that bug and it was convergent-but-wrong.
//   · a character records its parent (the character it was typed after), and
//     siblings are ordered: higher seq first, then higher site label.
//   · the text is a depth-first walk, skipping tombstones. It is therefore a
//     pure function of the operation set, which is what makes delivery order
//     irrelevant.
//   · an operation whose referent has not arrived is PARKED and retried.
//
// Deliberately dependency-free and ES5-compatible, like the rest of this
// console's script: it has to run in whatever the operator's browser is.

(function (global) {
    'use strict';

    // ── identifiers ──

    // The wire form is one string, "site:seq", for the same reason as in Go:
    // it survives a JSON round trip through two languages and is usable as an
    // object key in both.
    function idOf(site, seq) { return site + ':' + seq; }

    function parseID(s) {
        if (s === '' || s === undefined || s === null) return { site: '', seq: 0 };
        const i = s.lastIndexOf(':');
        if (i <= 0 || i === s.length - 1) return null;
        const seq = Number(s.slice(i + 1));
        if (!isFinite(seq) || seq < 0 || Math.floor(seq) !== seq) return null;
        return { site: s.slice(0, i), seq: seq };
    }

    // less is THE TOTAL ORDER ON SIBLINGS and the single most important thing
    // to keep identical to Go's ID.Less. Higher seq first, then higher site:
    // a character typed later by a concurrent writer sorts to the LEFT.
    //
    // The site comparison must be byte-wise, which for these labels (ASCII,
    // validated server-side) is what JS string < gives. A locale-aware compare
    // would disagree with Go on case and is exactly the kind of difference that
    // would never show in a single-language test.
    function less(a, b) {
        if (a.seq !== b.seq) return a.seq > b.seq;
        return a.site > b.site;
    }

    // ── the document ──

    function Doc(site) {
        this.site = site;
        // clock is this replica's Lamport clock: the highest seq seen from
        // anybody, so the next local operation sorts after all of them.
        this.clock = 0;
        this.root = { id: '', ch: '', deleted: false, kids: [] };
        this.index = { '': this.root };
        this.pending = [];
    }

    // text renders the document. ITERATIVE, not recursive: a document typed one
    // character at a time is a linked list as deep as the text is long, and a
    // recursive walk over a 40 kB chapter would blow the stack — that is the
    // normal case here, not a pathological one.
    Doc.prototype.text = function () {
        const out = [];
        this.walk(function (n) { if (!n.deleted && n.id !== '') out.push(n.ch); });
        return out.join('');
    };

    // ids returns the identifiers of the VISIBLE characters in document order.
    // The editor maps a caret offset through this, so an off-by-one here puts a
    // keystroke in the wrong place.
    Doc.prototype.ids = function () {
        const out = [];
        this.walk(function (n) { if (!n.deleted && n.id !== '') out.push(n.id); });
        return out;
    };

    Doc.prototype.walk = function (visit) {
        const stack = [{ n: this.root, i: 0 }];
        visit(this.root);
        while (stack.length) {
            const top = stack[stack.length - 1];
            if (top.i >= top.n.kids.length) { stack.pop(); continue; }
            const kid = top.n.kids[top.i];
            top.i++;
            visit(kid);
            stack.push({ n: kid, i: 0 });
        }
    };

    Doc.prototype.len = function () {
        let n = 0;
        this.walk(function (e) { if (!e.deleted && e.id !== '') n++; });
        return n;
    };

    // insert adds text after the given identifier ('' for the start of the
    // document) and returns the operation to send. It is applied locally
    // first: a keystroke must appear immediately, and waiting for the server to
    // echo it is what makes a collaborative editor feel broken on a slow link.
    Doc.prototype.insert = function (after, text) {
        if (!text) return null;
        if (!(after in this.index)) return null;
        this.clock++;
        const op = { t: 'ins', id: idOf(this.site, this.clock), ch: text };
        if (after !== '') op.af = after;
        // Advance past the whole run so a following local insert sorts after
        // every character this one creates.
        this.clock += Array.from(text).length - 1;
        if (!this.apply(op)) return null;
        return op;
    };

    Doc.prototype.remove = function (ids) {
        if (!ids || !ids.length) return null;
        const op = { t: 'del', ids: ids.slice() };
        if (!this.apply(op)) return null;
        return op;
    };

    // apply merges one operation, local or remote. Idempotent and commutative:
    // a reconnect replays operations the replica already has, and a mesh
    // delivers them out of order.
    Doc.prototype.apply = function (op) {
        if (!this.applyOne(op)) return false;
        this.drain();
        return true;
    };

    Doc.prototype.applyAll = function (ops) {
        if (!ops) return true;
        let ok = true;
        for (let i = 0; i < ops.length; i++) {
            if (!this.applyOne(ops[i])) ok = false;
        }
        this.drain();
        return ok;
    };

    Doc.prototype.applyOne = function (op) {
        if (!op || !op.t) return false;
        if (op.t === 'ins') {
            const id = parseID(op.id);
            if (!id || id.site === '') return false;
            if (!op.ch) return false;
            const after = op.af === undefined ? '' : op.af;
            if (parseID(after) === null) return false;

            const runes = Array.from(op.ch);
            // Idempotence is checked on the LAST character of the run, not the
            // first: a replay can deliver a run whose prefix is already
            // present, and short-circuiting on the first id would silently
            // drop the remainder.
            const lastID = idOf(id.site, id.seq + runes.length - 1);
            if (lastID in this.index) return true;

            const parent = this.index[after];
            if (!parent) { this.park(op); return true; }

            let cur = parent;
            for (let i = 0; i < runes.length; i++) {
                const cid = idOf(id.site, id.seq + i);
                if (cid in this.index) { cur = this.index[cid]; continue; }
                const node = { id: cid, ch: runes[i], deleted: false, kids: [] };
                this.index[cid] = node;
                insertKid(cur, node);
                cur = node;
            }
            // Advance the clock past everything this operation created,
            // whoever created it: for a remote operation that orders the next
            // local keystroke after it, and for an echo of our own it stops a
            // reconnected replica from reissuing identifiers it already used.
            const end = id.seq + runes.length - 1;
            if (end > this.clock) this.clock = end;
            return true;
        }
        if (op.t === 'del') {
            if (!op.ids || !op.ids.length) return false;
            const missing = [];
            for (let i = 0; i < op.ids.length; i++) {
                const id = parseID(op.ids[i]);
                if (!id) return false;
                if (id.seq > this.clock) this.clock = id.seq;
                const node = this.index[op.ids[i]];
                if (!node) { missing.push(op.ids[i]); continue; }
                node.deleted = true;
            }
            if (missing.length) this.park({ t: 'del', ids: missing });
            return true;
        }
        return false;
    };

    Doc.prototype.park = function (op) {
        if (this.pending.length >= 100000) return;
        this.pending.push(op);
    };

    Doc.prototype.drain = function () {
        while (this.pending.length) {
            const before = this.pending.length;
            const queue = this.pending;
            this.pending = [];
            for (let i = 0; i < queue.length; i++) this.applyOne(queue[i]);
            if (this.pending.length >= before) return;
        }
    };

    function insertKid(parent, node) {
        const nid = parseID(node.id);
        let lo = 0, hi = parent.kids.length;
        while (lo < hi) {
            const mid = (lo + hi) >> 1;
            if (!less(parseID(parent.kids[mid].id), nid)) hi = mid;
            else lo = mid + 1;
        }
        parent.kids.splice(lo, 0, node);
    }

    // ── turning an edited textarea into operations ──
    //
    // The editor hands over whole values, not keystrokes. A common
    // prefix/suffix diff is enough for everything a person does in a text
    // field — typing, backspacing, selecting and replacing, pasting — and it
    // produces at most one delete and one insert.
    //
    // THE ANCHOR IS THE CHARACTER BEFORE THE CHANGE, and it may well be one
    // this very edit deletes. That is correct and is the reason deletion
    // leaves a tombstone: a deleted character keeps its position in the tree,
    // so it remains a usable anchor. Anchoring to the character before the
    // deleted range instead would be wrong when the range starts at 0.
    //
    // Returns the operations to send, already applied to doc.
    function diffToOps(doc, oldText, newText) {
        const ops = [];
        if (oldText === newText) return ops;

        const a = Array.from(oldText), b = Array.from(newText);
        let p = 0;
        while (p < a.length && p < b.length && a[p] === b[p]) p++;
        let s = 0;
        while (s < a.length - p && s < b.length - p &&
               a[a.length - 1 - s] === b[b.length - 1 - s]) s++;

        const ids = doc.ids(); // BEFORE the change, so offsets line up
        const removed = ids.slice(p, a.length - s);
        const added = b.slice(p, b.length - s).join('');

        // Delete first, then insert: the insert anchors on a character that
        // still holds its tree position whether or not it was just tombstoned.
        if (removed.length) {
            const op = doc.remove(removed);
            if (op) ops.push(op);
        }
        if (added) {
            const after = p > 0 ? ids[p - 1] : '';
            const op = doc.insert(after, added);
            if (op) ops.push(op);
        }
        return ops;
    }

    // ── caret anchoring ──
    //
    // An offset is the WRONG unit for a caret in a shared document, and the
    // first version used one: it adjusted by the length change, which is right
    // only when every remote edit landed strictly before the caret. A remote
    // insert and a remote delete in the same batch, or a delete that spans the
    // caret, and the caret drifts — silently, by a few characters, which is
    // worse than visibly because the operator notices only after typing into
    // the wrong place.
    //
    // An IDENTIFIER is the right unit: it names a character, not a position,
    // and that is exactly what a caret means to the person holding it. The
    // caret is "before character X", remote edits move X around, and the new
    // offset is wherever X ended up.
    //
    // Two cases need naming. A caret at the very end of the text sits before no
    // character, so it anchors to the LAST one with a flag saying "after it". A
    // caret whose anchor is deleted by somebody else has to land somewhere: it
    // walks backwards through the pre-edit order to the nearest character that
    // still exists, which keeps it in the sentence the operator was in rather
    // than sending it to position zero.

    // anchorAt captures a caret as an identifier, before remote operations are
    // applied. offset counts VISIBLE characters, as a textarea does.
    function anchorAt(doc, offset) {
        const ids = doc.ids();
        if (!ids.length) return { kind: 'start' };
        if (offset <= 0) return { kind: 'start' };
        if (offset >= ids.length) return { kind: 'after', id: ids[ids.length - 1], prior: ids };
        // "Before the character at offset" — the natural reading of a caret.
        return { kind: 'before', id: ids[offset], prior: ids };
    }

    // resolveAnchor turns an anchor back into an offset after the document has
    // changed.
    function resolveAnchor(doc, anchor) {
        if (!anchor || anchor.kind === 'start') return 0;
        const ids = doc.ids();
        if (!ids.length) return 0;

        const pos = {};
        for (let i = 0; i < ids.length; i++) pos[ids[i]] = i;

        if (anchor.kind === 'after') {
            if (anchor.id in pos) return pos[anchor.id] + 1;
            // The last character was deleted: fall back to the end, which is
            // where "after the last character" now is.
            return ids.length;
        }
        if (anchor.id in pos) return pos[anchor.id];

        // The anchored character is gone. Walk back through the order the
        // caret was captured in to the nearest survivor, and sit after it.
        const prior = anchor.prior || [];
        let i = prior.indexOf(anchor.id);
        for (i = i - 1; i >= 0; i--) {
            if (prior[i] in pos) return pos[prior[i]] + 1;
        }
        return 0;
    }

    global.RGA = {
        Doc: Doc,
        anchorAt: anchorAt,
        resolveAnchor: resolveAnchor,
        parseID: parseID,
        less: less,
        diffToOps: diffToOps,
        // Exposed for the conformance test, which drives the two
        // implementations over the same operation sets.
        _idOf: idOf
    };
})(typeof window !== 'undefined' ? window : this);
