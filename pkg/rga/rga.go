// Package rga is a replicated growable array for text: a sequence CRDT that
// converges without a central authority and without caring in which order
// operations arrive.
//
// WHY A CRDT AND NOT LOCKS OR OT. Recorded in docs/REPORT_ENGINE_BLUEPRINT.md
// §2 with the two designs that lost. Two reasons decide it: this framework is
// mesh-first with no single point of failure, and operational transformation
// needs exactly the central authority that contradicts — a CRDT is the only
// option that can later converge over GossipSub between two consoles with no
// server at all. And an operator console whose IPC socket is documented to drop
// cannot treat "the socket went away mid-paragraph" as data loss.
//
// THE STRUCTURE, AND WHY THIS SHAPE. RGA is usually written as a flat sequence
// where an insert scans forward past concurrent siblings AND their subtrees.
// That scan is where naive implementations are subtly wrong, and the error only
// shows under concurrency, which is the hardest thing to test. So this is the
// TREE formulation of the same algorithm: every character records its parent
// (the character it was typed after), siblings are ordered by a total order on
// their identifiers, and the document text is a depth-first walk.
//
// The consequence is worth stating plainly: the text is a PURE FUNCTION of the
// set of operations. Not of their order, not of who applied them first. An
// insert attaches a child; applying it twice is the same as once; two replicas
// holding the same set of operations cannot disagree. Convergence stops being
// something to prove about the merge code and becomes a property of the data
// structure — which is why this file can be tested by throwing random
// interleavings at it rather than by reasoning about transform functions.
//
// WHAT IT DOES NOT DO.
//   - No garbage collection. A deleted character becomes a tombstone and stays,
//     so a long editing session grows monotonically. Recorded as a Layer-4
//     rest-gap in the blueprint; it bounds a session, not a document.
//   - It converges CONTENT, not INTENT. Two operators rewriting one sentence
//     get a merged sentence neither of them wrote. Locks would have prevented
//     that; the trade was made deliberately and is stated in the UI.
//
// THE JS HALF MUST AGREE EXACTLY. Everything about the wire format and the
// sibling order is therefore specified here rather than left to the
// implementation: identifiers are strings on the wire, the comparison is
// defined on the decoded parts, and the tests in rga_test.go are written so the
// JS implementation can be checked against the same vectors.
package rga

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// ID identifies one character, uniquely and for all time.
//
// Site is the replica that created it — an opaque label, not an authorisation:
// a forged site ID can only mislabel attribution, never gain access
// (blueprint §6, Spoofing).
//
// SEQ IS A LAMPORT CLOCK, NOT A PER-SITE COUNTER, and the difference is not
// academic. A per-site counter is not comparable across sites, so the sibling
// order it produces is arbitrary with respect to causality — and this package
// had exactly that bug. With the counter, "AB" plus alice inserting x after A
// and bob inserting y after A rendered as "AxBy": bob's y, carrying his local
// counter value 1, sorted BELOW the 'B' that already existed with value 2, so
// the walk emitted B's subtree first and y landed after B. Both replicas agreed
// on that text, which is the dangerous part — convergent and wrong.
//
// A Lamport clock advances past everything the site has seen, so a character
// typed after B necessarily carries a higher value than B and cannot sort
// behind it. Uniqueness still comes from the (Site, Seq) pair.
type ID struct {
	Site string
	Seq  uint64
}

// String is the canonical wire form: "site:seq".
//
// ONE STRING, because it has to survive a JSON round trip through two
// languages and be usable as a map key in both. A two-field object would
// double the wire size of every operation and invite one side to omit a field.
func (id ID) String() string {
	if id.Site == "" && id.Seq == 0 {
		return ""
	}
	return id.Site + ":" + strconv.FormatUint(id.Seq, 10)
}

// ParseID reads the canonical form. An empty string is the document root,
// which is a valid parent and not an error.
func ParseID(s string) (ID, error) {
	if s == "" {
		return ID{}, nil
	}
	i := strings.LastIndexByte(s, ':')
	if i <= 0 || i == len(s)-1 {
		return ID{}, fmt.Errorf("rga: malformed id %q", s)
	}
	seq, err := strconv.ParseUint(s[i+1:], 10, 64)
	if err != nil {
		return ID{}, fmt.Errorf("rga: malformed id %q: %w", s, err)
	}
	return ID{Site: s[:i], Seq: seq}, nil
}

// IsRoot reports whether this is the document-start sentinel.
func (id ID) IsRoot() bool { return id.Site == "" && id.Seq == 0 }

// Less is the TOTAL ORDER ON SIBLINGS, and it is the one thing the Go and JS
// implementations must agree about character for character.
//
// Higher Seq first, then higher Site. "Higher first" means a character typed
// later by a concurrent writer sorts BEFORE one typed earlier at the same
// position — so when two operators type into the same gap, the later keystroke
// ends up to the left. Either rule converges; this one is RGA's conventional
// choice and is written down here because a disagreement about it between two
// implementations produces text that is stable on each side and different
// between them, which is the worst failure this package could have.
func (id ID) Less(other ID) bool {
	if id.Seq != other.Seq {
		return id.Seq > other.Seq
	}
	return id.Site > other.Site
}

// OpKind is the operation type on the wire.
type OpKind string

const (
	// OpInsert attaches Text after After. Text may be several characters: a
	// paste is one operation rather than five thousand, and it expands
	// deterministically into a chain of single-character nodes whose Seqs run
	// consecutively from the operation's ID.
	OpInsert OpKind = "ins"
	// OpDelete tombstones every id in IDs. A run, for the same reason.
	OpDelete OpKind = "del"
)

// Op is one operation, in its wire form.
type Op struct {
	Kind OpKind `json:"t"`
	// ID is the identifier of the first character an insert creates.
	ID string `json:"id,omitempty"`
	// After is the parent: the character this insert follows, or "" for the
	// start of the document.
	After string `json:"af,omitempty"`
	// Text is what an insert adds.
	Text string `json:"ch,omitempty"`
	// IDs is what a delete removes.
	IDs []string `json:"ids,omitempty"`
}

// node is one character in the tree.
type node struct {
	id      ID
	ch      rune
	deleted bool
	// kids are the characters typed directly after this one, kept sorted by
	// ID.Less so the walk is deterministic without re-sorting.
	kids []*node
}

// Doc is one replica of one text.
//
// NOT SAFE FOR CONCURRENT USE. A Doc belongs to one goroutine or sits behind
// the caller's lock — the server owns one per file and serialises access, which
// is cheaper and clearer than a mutex per character.
type Doc struct {
	site string
	// clock is this replica's Lamport clock: the highest Seq it has seen from
	// anybody, so the next local operation is ordered after all of them.
	clock uint64

	root  *node
	index map[ID]*node

	// pending holds operations that arrived before the characters they refer
	// to. THIS IS WHAT MAKES "ORDER DOES NOT MATTER" TRUE rather than
	// aspirational: a websocket reconnect replays a log from an arbitrary
	// point, and an insert whose parent has not arrived yet must wait instead
	// of being dropped. Without this the structure converges only for
	// causally-ordered delivery, which is a much weaker promise than the one
	// the blueprint makes.
	pending []Op
}

// New creates an empty replica for the given site label.
func New(site string) *Doc {
	root := &node{}
	return &Doc{
		site:  site,
		root:  root,
		index: map[ID]*node{{}: root},
	}
}

// NewFromText creates a replica whose content is text, as a single local
// insert. Used to seed a document from a file that already exists.
func NewFromText(site, text string) (*Doc, Op) {
	d := New(site)
	op, _ := d.Insert(ID{}, text)
	return d, op
}

// Site is this replica's label.
func (d *Doc) Site() string { return d.site }

// Text renders the document: a depth-first walk, skipping tombstones.
func (d *Doc) Text() string {
	var b strings.Builder
	d.walk(d.root, func(n *node) {
		if !n.deleted && !n.id.IsRoot() {
			b.WriteRune(n.ch)
		}
	})
	return b.String()
}

// Len is the number of visible characters.
func (d *Doc) Len() int {
	n := 0
	d.walk(d.root, func(e *node) {
		if !e.deleted && !e.id.IsRoot() {
			n++
		}
	})
	return n
}

// IDs returns the identifiers of the visible characters, in document order.
// The editor needs this to turn a caret offset into an identifier.
func (d *Doc) IDs() []ID {
	out := make([]ID, 0, len(d.index))
	d.walk(d.root, func(n *node) {
		if !n.deleted && !n.id.IsRoot() {
			out = append(out, n.id)
		}
	})
	return out
}

// walk is the linearisation: a node, then its children in sibling order.
// Iterative rather than recursive, because a document built one character at a
// time is a LINKED LIST of depth n — a recursive walk over a 40 kB chapter
// would be 40 000 frames deep, and that is the normal case here, not a
// pathological one.
func (d *Doc) walk(start *node, visit func(*node)) {
	type frame struct {
		n *node
		i int
	}
	stack := []frame{{start, 0}}
	visit(start)
	for len(stack) > 0 {
		top := &stack[len(stack)-1]
		if top.i >= len(top.n.kids) {
			stack = stack[:len(stack)-1]
			continue
		}
		kid := top.n.kids[top.i]
		top.i++
		visit(kid)
		stack = append(stack, frame{kid, 0})
	}
}

// Insert adds text after the character identified by after ("" / zero value for
// the start of the document) and returns the operation to broadcast.
//
// The operation is already applied locally when this returns: a local keystroke
// must appear immediately, and waiting for an echo from the server is what
// makes a collaborative editor feel broken on a slow link.
func (d *Doc) Insert(after ID, text string) (Op, error) {
	if text == "" {
		return Op{}, fmt.Errorf("rga: empty insert")
	}
	if _, ok := d.index[after]; !ok {
		return Op{}, fmt.Errorf("rga: insert after unknown id %s", after)
	}
	d.clock++
	op := Op{Kind: OpInsert, ID: ID{Site: d.site, Seq: d.clock}.String(),
		After: after.String(), Text: text}
	// Advance past the whole run, so a following local insert is ordered after
	// every character this one created.
	d.clock += uint64(len([]rune(text))) - 1
	if err := d.Apply(op); err != nil {
		return Op{}, err
	}
	return op, nil
}

// Delete tombstones the given identifiers and returns the operation.
func (d *Doc) Delete(ids []ID) (Op, error) {
	if len(ids) == 0 {
		return Op{}, fmt.Errorf("rga: empty delete")
	}
	strs := make([]string, 0, len(ids))
	for _, id := range ids {
		strs = append(strs, id.String())
	}
	op := Op{Kind: OpDelete, IDs: strs}
	if err := d.Apply(op); err != nil {
		return Op{}, err
	}
	return op, nil
}

// Apply merges one operation, local or remote.
//
// IDEMPOTENT AND COMMUTATIVE, both on purpose and both tested: a websocket that
// reconnects and replays will deliver operations the replica already has, and a
// mesh will deliver them out of order. An operation that cannot be applied yet
// is parked, not rejected.
func (d *Doc) Apply(op Op) error {
	if err := d.applyOne(op); err != nil {
		return err
	}
	d.drainPending()
	return nil
}

// ApplyAll merges a batch, then drains once. Cheaper than Apply per operation
// when replaying a log, where every operation would otherwise trigger a sweep
// of the pending list.
func (d *Doc) ApplyAll(ops []Op) error {
	for _, op := range ops {
		if err := d.applyOne(op); err != nil {
			return err
		}
	}
	d.drainPending()
	return nil
}

// applyOne merges without draining; it parks what is not ready.
func (d *Doc) applyOne(op Op) error {
	switch op.Kind {
	case OpInsert:
		id, err := ParseID(op.ID)
		if err != nil {
			return err
		}
		if id.IsRoot() {
			return fmt.Errorf("rga: insert with the root id")
		}
		after, err := ParseID(op.After)
		if err != nil {
			return err
		}
		if op.Text == "" {
			return fmt.Errorf("rga: insert with no text")
		}
		// Idempotence, checked on the LAST character of the run rather than
		// the first: a run is delivered whole over a socket, but a replay can
		// deliver one whose prefix is already present, and short-circuiting on
		// the first id would drop the rest silently.
		runes := []rune(op.Text)
		last := ID{Site: id.Site, Seq: id.Seq + uint64(len(runes)) - 1}
		if _, seen := d.index[last]; seen {
			return nil
		}
		parent, ok := d.index[after]
		if !ok {
			d.park(op)
			return nil
		}
		// Expand the run: each character after the first is parented to the
		// one before it, with consecutive sequence numbers. Deterministic, so
		// both implementations build the same tree from the same operation.
		cur := parent
		for i, ch := range runes {
			cid := ID{Site: id.Site, Seq: id.Seq + uint64(i)}
			if existing, seen := d.index[cid]; seen {
				cur = existing // partially applied; keep going
				continue
			}
			n := &node{id: cid, ch: ch}
			d.index[cid] = n
			insertKid(cur, n)
			cur = n
		}
		// Advance the Lamport clock past everything this operation created,
		// whoever created it. For a remote operation this is what orders the
		// next local keystroke after it; for an echo of our own it is what
		// stops a reconnected replica from reissuing identifiers it already
		// used — the one way this structure can be made to diverge from the
		// inside.
		if end := id.Seq + uint64(len(runes)) - 1; end > d.clock {
			d.clock = end
		}
		return nil

	case OpDelete:
		var missing []string
		for _, s := range op.IDs {
			id, err := ParseID(s)
			if err != nil {
				return err
			}
			if id.Seq > d.clock {
				d.clock = id.Seq
			}
			n, ok := d.index[id]
			if !ok {
				missing = append(missing, s)
				continue
			}
			n.deleted = true
		}
		if len(missing) > 0 {
			// Park only the part that could not be applied, so the rest is not
			// re-applied on every drain.
			d.park(Op{Kind: OpDelete, IDs: missing})
		}
		return nil
	}
	return fmt.Errorf("rga: unknown op kind %q", op.Kind)
}

// park holds an operation whose referent has not arrived.
func (d *Doc) park(op Op) {
	const maxPending = 100000
	if len(d.pending) >= maxPending {
		// A bound, because a malformed peer could otherwise grow this without
		// limit. Dropping is the lesser evil and is visible: the document
		// stops converging with that peer rather than exhausting memory.
		return
	}
	d.pending = append(d.pending, op)
}

// drainPending retries parked operations until nothing more can be applied.
func (d *Doc) drainPending() {
	for len(d.pending) > 0 {
		before := len(d.pending)
		queue := d.pending
		d.pending = nil
		for _, op := range queue {
			_ = d.applyOne(op) // a parked op that is still not ready re-parks
		}
		if len(d.pending) >= before {
			return // no progress: the rest is waiting on something absent
		}
	}
}

// Pending is how many operations are waiting for characters they refer to. A
// steady non-zero value means a replica is missing part of the log, which is
// worth surfacing rather than hiding.
func (d *Doc) Pending() int { return len(d.pending) }

// insertKid places n among parent's children, keeping them ordered by ID.Less.
func insertKid(parent, n *node) {
	i := sort.Search(len(parent.kids), func(i int) bool {
		return !parent.kids[i].id.Less(n.id)
	})
	parent.kids = append(parent.kids, nil)
	copy(parent.kids[i+1:], parent.kids[i:])
	parent.kids[i] = n
}

// ── wire helpers ──

// EncodeOps marshals a batch for the socket.
func EncodeOps(ops []Op) ([]byte, error) { return json.Marshal(ops) }

// DecodeOps unmarshals a batch from the socket.
func DecodeOps(b []byte) ([]Op, error) {
	var ops []Op
	if err := json.Unmarshal(b, &ops); err != nil {
		return nil, err
	}
	return ops, nil
}

// OpsForText is the operation set that builds text from nothing, as one
// insert. Used to seed a file into the op log the first time it is opened for
// editing.
func OpsForText(site, text string) []Op {
	if text == "" {
		return nil
	}
	return []Op{{Kind: OpInsert, ID: ID{Site: site, Seq: 1}.String(), Text: text}}
}
