package rga

// Tests for the sequence CRDT.
//
// A CRDT is the kind of code that looks right and is wrong under concurrency,
// so these tests do not check that the happy path works — they attack the three
// properties the whole design rests on:
//
//	CONVERGENCE   replicas holding the same operation set agree on the text
//	COMMUTATIVITY the order operations arrive in does not matter
//	IDEMPOTENCE   delivering an operation twice changes nothing
//
// The fuzz tests are the load-bearing ones. The examples exist to name specific
// failures that happened, so nobody has to rediscover them.

import (
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"testing"
)

func mustInsert(t *testing.T, d *Doc, after ID, text string) Op {
	t.Helper()
	op, err := d.Insert(after, text)
	if err != nil {
		t.Fatalf("Insert(%s, %q): %v", after, text, err)
	}
	return op
}

// idAt returns the identifier of the i-th visible character.
func idAt(t *testing.T, d *Doc, i int) ID {
	t.Helper()
	ids := d.IDs()
	if i < 0 || i >= len(ids) {
		t.Fatalf("index %d out of range (%d visible)", i, len(ids))
	}
	return ids[i]
}

// ── the basics, so a failure above has a floor to stand on ──

func TestInsertAndRender(t *testing.T) {
	d := New("a")
	mustInsert(t, d, ID{}, "Hallo")
	if got := d.Text(); got != "Hallo" {
		t.Fatalf("Text() = %q", got)
	}
	// Append after the last character.
	mustInsert(t, d, idAt(t, d, 4), " Welt")
	if got := d.Text(); got != "Hallo Welt" {
		t.Errorf("Text() = %q, want %q", got, "Hallo Welt")
	}
	// Insert in the middle.
	mustInsert(t, d, idAt(t, d, 4), ",")
	if got := d.Text(); got != "Hallo, Welt" {
		t.Errorf("Text() = %q, want %q", got, "Hallo, Welt")
	}
	if d.Len() != 11 {
		t.Errorf("Len() = %d, want 11", d.Len())
	}
}

func TestDeleteLeavesATombstoneAndIsIdempotent(t *testing.T) {
	d := New("a")
	mustInsert(t, d, ID{}, "abcdef")
	target := []ID{idAt(t, d, 1), idAt(t, d, 2)}
	op, err := d.Delete(target)
	if err != nil {
		t.Fatal(err)
	}
	if got := d.Text(); got != "adef" {
		t.Fatalf("Text() = %q, want %q", got, "adef")
	}
	// Applying the same delete again must change nothing.
	for i := 0; i < 3; i++ {
		if err := d.Apply(op); err != nil {
			t.Fatal(err)
		}
	}
	if got := d.Text(); got != "adef" {
		t.Errorf("a repeated delete changed the text: %q", got)
	}
	// An insert after a TOMBSTONE still lands in the right place: the deleted
	// character keeps its position in the tree, which is the point of a
	// tombstone and the reason deletion cannot be a removal.
	mustInsert(t, d, target[0], "X")
	if got := d.Text(); got != "aXdef" {
		t.Errorf("insert after a tombstone gave %q, want %q", got, "aXdef")
	}
}

func TestUnicodeIsPerRuneNotPerByte(t *testing.T) {
	d := New("a")
	mustInsert(t, d, ID{}, "Größe→")
	if d.Len() != 6 {
		t.Errorf("Len() = %d, want 6 runes", d.Len())
	}
	// Delete the umlaut only.
	if _, err := d.Delete([]ID{idAt(t, d, 2)}); err != nil {
		t.Fatal(err)
	}
	if got := d.Text(); got != "Grße→" {
		t.Errorf("Text() = %q, want %q", got, "Grße→")
	}
}

// ── the properties ──

// Two replicas that end up with the same operations must show the same text,
// whatever order they received them in. This is the whole claim of the design.
func TestConcurrentInsertsAtTheSamePositionConverge(t *testing.T) {
	a := New("alice")
	b := New("bob")

	seed := mustInsert(t, a, ID{}, "Hallo Welt")
	if err := b.Apply(seed); err != nil {
		t.Fatal(err)
	}

	// Both type into the same gap, neither having seen the other.
	at := idAt(t, a, 4) // after "Hallo"
	opA := mustInsert(t, a, at, " schöne")
	opB := mustInsert(t, b, at, " weite")

	if err := a.Apply(opB); err != nil {
		t.Fatal(err)
	}
	if err := b.Apply(opA); err != nil {
		t.Fatal(err)
	}

	if a.Text() != b.Text() {
		t.Fatalf("replicas diverged:\n  alice: %q\n  bob:   %q", a.Text(), b.Text())
	}
	// Both insertions survive — a CRDT merges content, it does not pick a
	// winner. That is the documented trade and it has to be visible.
	text := a.Text()
	for _, want := range []string{"schöne", "weite", "Hallo", "Welt"} {
		if !strings.Contains(text, want) {
			t.Errorf("the merged text lost %q: %q", want, text)
		}
	}
}

// Order of arrival must not matter — including fully reversed, which is what a
// replay from the middle of a log looks like.
func TestApplyOrderDoesNotMatter(t *testing.T) {
	ops := buildOpLog(t, 4, 60, 1)

	forward := New("z")
	if err := forward.ApplyAll(ops); err != nil {
		t.Fatal(err)
	}

	reversed := make([]Op, len(ops))
	for i := range ops {
		reversed[i] = ops[len(ops)-1-i]
	}
	backward := New("z")
	if err := backward.ApplyAll(reversed); err != nil {
		t.Fatal(err)
	}

	if forward.Text() != backward.Text() {
		t.Fatalf("reversing the log changed the text:\n  forward:  %q\n  backward: %q",
			forward.Text(), backward.Text())
	}
	if backward.Pending() != 0 {
		t.Errorf("%d operations never became applicable", backward.Pending())
	}
}

// The real test: random operation sets, delivered to many replicas in random
// orders, with duplicates. Every replica must end on the same text.
func TestFuzzConvergenceUnderRandomDelivery(t *testing.T) {
	for round := 0; round < 60; round++ {
		seed := int64(round)
		ops := buildOpLog(t, 5, 80, seed)
		rnd := rand.New(rand.NewSource(seed * 7919))

		var want string
		for replica := 0; replica < 5; replica++ {
			// A random permutation, with every fifth operation duplicated.
			shuffled := make([]Op, len(ops))
			copy(shuffled, ops)
			rnd.Shuffle(len(shuffled), func(i, j int) {
				shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
			})
			var delivered []Op
			for i, op := range shuffled {
				delivered = append(delivered, op)
				if i%5 == 0 {
					delivered = append(delivered, op)
				}
			}

			d := New(fmt.Sprintf("r%d", replica))
			if err := d.ApplyAll(delivered); err != nil {
				t.Fatalf("round %d replica %d: %v", round, replica, err)
			}
			if d.Pending() != 0 {
				t.Fatalf("round %d replica %d: %d operations stuck pending",
					round, replica, d.Pending())
			}
			got := d.Text()
			if replica == 0 {
				want = got
				continue
			}
			if got != want {
				t.Fatalf("round %d: replica %d diverged\n  want: %q\n  got:  %q",
					round, replica, want, got)
			}
		}
	}
}

// buildOpLog simulates sites editing independently and produces the union of
// their operations — the set a server would have in its log.
//
// Each site starts from the same seed document so the operations genuinely
// interleave, and each site only ever references identifiers it can see, which
// is what a real client does.
func buildOpLog(t *testing.T, sites, edits int, seed int64) []Op {
	t.Helper()
	rnd := rand.New(rand.NewSource(seed))

	base := New("seed")
	seedOp, err := base.Insert(ID{}, "Der Auftrag begann am Montag.")
	if err != nil {
		t.Fatal(err)
	}
	all := []Op{seedOp}

	docs := make([]*Doc, sites)
	for i := range docs {
		docs[i] = New(fmt.Sprintf("s%d", i))
		if err := docs[i].Apply(seedOp); err != nil {
			t.Fatal(err)
		}
	}

	words := []string{" kurz", " laut", "X", ", ", " sehr", "—", "ß"}
	for e := 0; e < edits; e++ {
		d := docs[rnd.Intn(sites)]
		ids := d.IDs()
		if len(ids) == 0 {
			continue
		}
		if rnd.Intn(4) == 0 && len(ids) > 3 {
			// Delete a short run.
			start := rnd.Intn(len(ids) - 2)
			n := 1 + rnd.Intn(2)
			op, err := d.Delete(ids[start : start+n])
			if err != nil {
				t.Fatal(err)
			}
			all = append(all, op)
			continue
		}
		after := ID{}
		if rnd.Intn(8) > 0 {
			after = ids[rnd.Intn(len(ids))]
		}
		op, err := d.Insert(after, words[rnd.Intn(len(words))])
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, op)
	}
	return all
}

// ── the sibling order, which the JS half must match exactly ──

// These vectors exist so the JavaScript implementation can be checked against
// the same expectations. A disagreement about sibling order produces text that
// is stable on each side and DIFFERENT between them, which is the worst failure
// this package could have — and the one that would never show in a single-
// language test.
func TestSiblingOrderIsTotalAndPinned(t *testing.T) {
	cases := []struct {
		a, b string
		less bool
	}{
		// Higher sequence number first.
		{"alice:5", "alice:4", true},
		{"alice:4", "alice:5", false},
		// Equal sequence: higher site label first.
		{"bob:7", "alice:7", true},
		{"alice:7", "bob:7", false},
		// Site comparison is byte-wise, so case matters and is pinned.
		{"B:1", "a:1", false},
		{"a:1", "B:1", true},
	}
	for _, c := range cases {
		a, err := ParseID(c.a)
		if err != nil {
			t.Fatal(err)
		}
		b, err := ParseID(c.b)
		if err != nil {
			t.Fatal(err)
		}
		if got := a.Less(b); got != c.less {
			t.Errorf("%s.Less(%s) = %v, want %v", c.a, c.b, got, c.less)
		}
	}

	// And the order must be a strict total order: never both, never neither
	// for distinct ids.
	ids := []string{"a:1", "a:2", "b:1", "b:2", "aa:1", "A:9"}
	for _, x := range ids {
		for _, y := range ids {
			ix, _ := ParseID(x)
			iy, _ := ParseID(y)
			if x == y {
				if ix.Less(iy) {
					t.Errorf("%s is less than itself", x)
				}
				continue
			}
			if ix.Less(iy) == iy.Less(ix) {
				t.Errorf("%s and %s are not comparable (both %v)", x, y, ix.Less(iy))
			}
		}
	}
}

// A concrete, hand-checkable vector for the JS half: two sites insert at the
// same parent and the result is pinned by name.
func TestConcurrentOrderVector(t *testing.T) {
	a := New("alice")
	seed := mustInsert(t, a, ID{}, "AB")
	b := New("bob")
	if err := b.Apply(seed); err != nil {
		t.Fatal(err)
	}

	afterA := idAt(t, a, 0) // the "A"
	opA := mustInsert(t, a, afterA, "x")
	opB := mustInsert(t, b, afterA, "y")

	for _, d := range []*Doc{a, b} {
		if err := d.ApplyAll([]Op{opA, opB}); err != nil {
			t.Fatal(err)
		}
	}
	// WHY "AyxB", derived rather than observed:
	//
	// The seed run "AB" is alice:1='A' with alice:2='B' as its child, so an
	// insert after 'A' competes with 'B' for the same parent.
	//
	// Both sites have seen up to clock 2, so BOTH new characters carry Lamport
	// clock 3 — above 'B', which is what keeps them from sliding behind it.
	// (With a per-site counter bob's would have been 1 and landed after 'B';
	// that was the bug this vector caught.)
	//
	// Equal clocks tie-break on the site label, higher first: "bob" > "alice",
	// so bob's 'y' precedes alice's 'x'.
	const want = "AyxB"
	if a.Text() != want || b.Text() != want {
		t.Errorf("order vector: alice=%q bob=%q, want %q", a.Text(), b.Text(), want)
	}
}

// ── wire format ──

func TestIDRoundTrip(t *testing.T) {
	for _, s := range []string{"", "a:1", "alice:999999", "a-b_c.d:42"} {
		id, err := ParseID(s)
		if err != nil {
			t.Fatalf("ParseID(%q): %v", s, err)
		}
		if got := id.String(); got != s {
			t.Errorf("round trip of %q gave %q", s, got)
		}
	}
	for _, bad := range []string{":", "a:", ":1", "nocolon", "a:x", "a:-1"} {
		if _, err := ParseID(bad); err == nil {
			t.Errorf("ParseID(%q) accepted a malformed id", bad)
		}
	}
}

func TestOpsEncodeCompactly(t *testing.T) {
	d := New("a")
	op, err := d.Insert(ID{}, "Hallo")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := EncodeOps([]Op{op})
	if err != nil {
		t.Fatal(err)
	}
	// Pinned because the JS half parses this: single-letter keys, the id as one
	// string, and no "after" field at all for an insert at the document start.
	const want = `[{"t":"ins","id":"a:1","ch":"Hallo"}]`
	if string(raw) != want {
		t.Errorf("wire form changed:\n got  %s\n want %s", raw, want)
	}
	back, err := DecodeOps(raw)
	if err != nil {
		t.Fatal(err)
	}
	e := New("b")
	if err := e.ApplyAll(back); err != nil {
		t.Fatal(err)
	}
	if e.Text() != "Hallo" {
		t.Errorf("a decoded op produced %q", e.Text())
	}
}

// ── the awkward cases ──

// An operation referring to a character that has not arrived must WAIT. This is
// what makes the ordering promise true rather than aspirational.
func TestOperationsArrivingBeforeTheirParentAreNotLost(t *testing.T) {
	a := New("a")
	first := mustInsert(t, a, ID{}, "Hallo")
	second := mustInsert(t, a, idAt(t, a, 4), " Welt")
	del, err := a.Delete([]ID{idAt(t, a, 0)})
	if err != nil {
		t.Fatal(err)
	}

	// Deliver in exactly the wrong order: the delete first, then the second
	// insert, then the first.
	b := New("b")
	if err := b.ApplyAll([]Op{del, second, first}); err != nil {
		t.Fatal(err)
	}
	if b.Pending() != 0 {
		t.Errorf("%d operations never applied", b.Pending())
	}
	if b.Text() != a.Text() {
		t.Errorf("out-of-order delivery diverged:\n  want %q\n  got  %q", a.Text(), b.Text())
	}
}

// A partially applied run must complete rather than duplicate: a reconnect can
// deliver the same multi-character insert after some of its characters are
// already present.
func TestPartiallyAppliedRunCompletes(t *testing.T) {
	a := New("a")
	run := mustInsert(t, a, ID{}, "abcdef")

	// Build a replica that has only the first two characters of the run, by
	// hand-crafting the prefix operations the way a truncated delivery would.
	b := New("b")
	if err := b.Apply(Op{Kind: OpInsert, ID: "a:1", Text: "ab"}); err != nil {
		t.Fatal(err)
	}
	if b.Text() != "ab" {
		t.Fatalf("prefix replica has %q", b.Text())
	}
	if err := b.Apply(run); err != nil {
		t.Fatal(err)
	}
	if b.Text() != "abcdef" {
		t.Errorf("completing a partial run gave %q, want %q", b.Text(), "abcdef")
	}
}

// A site that sees its own operation echoed back must not reissue those
// sequence numbers, or two different characters would share an identifier —
// the one way this structure can be made to diverge from the inside.
func TestEchoedOwnOpsDoNotReuseSequenceNumbers(t *testing.T) {
	a := New("a")
	op := mustInsert(t, a, ID{}, "abc")

	// A fresh replica with the SAME site label, as a reconnect would be.
	b := New("a")
	if err := b.Apply(op); err != nil {
		t.Fatal(err)
	}
	next, err := b.Insert(ID{}, "Z")
	if err != nil {
		t.Fatal(err)
	}
	nextID, _ := ParseID(next.ID)
	if nextID.Seq <= 3 {
		t.Fatalf("reissued sequence number %d after an echoed run of 3", nextID.Seq)
	}

	// And the two replicas still converge.
	if err := a.Apply(next); err != nil {
		t.Fatal(err)
	}
	if a.Text() != b.Text() {
		t.Errorf("diverged after a reconnect: %q vs %q", a.Text(), b.Text())
	}
}

func TestRejectsMalformedOperations(t *testing.T) {
	d := New("a")
	bad := []Op{
		{Kind: OpInsert, ID: "a:1"},                 // no text
		{Kind: OpInsert, ID: "", Text: "x"},         // root id
		{Kind: OpInsert, ID: "nonsense", Text: "x"}, // malformed id
		{Kind: OpInsert, ID: "a:1", After: "bad", Text: "x"},
		{Kind: OpDelete, IDs: []string{"nope"}}, // malformed id
		{Kind: "sing", ID: "a:1", Text: "x"},    // unknown kind
	}
	for i, op := range bad {
		if err := d.Apply(op); err == nil {
			t.Errorf("case %d: accepted a malformed op %+v", i, op)
		}
	}
	if d.Text() != "" {
		t.Errorf("a malformed op changed the document: %q", d.Text())
	}
}

// A document built one character at a time is a linked list as deep as the
// text is long. The walk must be iterative, or a 40 kB chapter — the normal
// case — overflows the stack.
func TestDeepDocumentDoesNotOverflowTheStack(t *testing.T) {
	d := New("a")
	after := ID{}
	for i := 0; i < 20000; i++ {
		op, err := d.Insert(after, "x")
		if err != nil {
			t.Fatal(err)
		}
		id, _ := ParseID(op.ID)
		after = id
	}
	if got := d.Len(); got != 20000 {
		t.Errorf("Len() = %d, want 20000", got)
	}
	if n := len(d.Text()); n != 20000 {
		t.Errorf("Text() is %d bytes, want 20000", n)
	}
}

// IDs() must agree with Text(): the editor maps a caret offset through it, and
// an off-by-one there puts a keystroke in the wrong place.
func TestIDsLineUpWithTheText(t *testing.T) {
	ops := buildOpLog(t, 3, 40, 99)
	d := New("x")
	if err := d.ApplyAll(ops); err != nil {
		t.Fatal(err)
	}
	text := []rune(d.Text())
	ids := d.IDs()
	if len(text) != len(ids) {
		t.Fatalf("Text() has %d runes but IDs() has %d entries", len(text), len(ids))
	}
	// Deleting the character at a given offset must remove exactly that rune.
	i := len(ids) / 2
	want := string(append(append([]rune{}, text[:i]...), text[i+1:]...))
	if _, err := d.Delete([]ID{ids[i]}); err != nil {
		t.Fatal(err)
	}
	if got := d.Text(); got != want {
		t.Errorf("deleting offset %d gave %q, want %q", i, got, want)
	}
}

// Sanity: the identifiers in document order are not sorted by sequence — if
// they were, the tree walk would be doing nothing and the test above would
// pass for the wrong reason.
func TestDocumentOrderIsNotSequenceOrder(t *testing.T) {
	d := New("a")
	mustInsert(t, d, ID{}, "AB")
	mustInsert(t, d, idAt(t, d, 0), "Z") // typed last, sits in the middle
	ids := d.IDs()
	seqs := make([]uint64, len(ids))
	for i, id := range ids {
		seqs[i] = id.Seq
	}
	sorted := append([]uint64{}, seqs...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	same := true
	for i := range seqs {
		if seqs[i] != sorted[i] {
			same = false
		}
	}
	if same {
		t.Errorf("document order happens to equal sequence order (%v) — this test "+
			"cannot distinguish a working walk from a no-op", seqs)
	}
}
