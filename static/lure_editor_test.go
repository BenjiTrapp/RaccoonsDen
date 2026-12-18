package static

// The lure-page editor's assembly operations are pure model logic: insert-after-selected,
// duplicate, and the drag-and-drop reorder. They are also the operations the "easier to
// assemble" claim rests on, and the ones where an off-by-one is invisible in a screenshot
// — a block list that looks plausible while the page is wrong.
//
// The shipped functions are extracted from graph.gohtml and executed in `node`, the same
// way the ClickFix language note is tested. No DOM is stubbed beyond what they touch,
// because anything else they reached for would throw and that is itself an assertion.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestLureEditorAssemblyOperations(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	var src strings.Builder
	for _, fn := range []string{"bbInsertAt", "bbDupBlock", "bbMoveTo"} {
		src.WriteString(extractJSFunc(t, page, fn))
		src.WriteString("\n")
	}

	// Only what those three touch. bbSelect/bbRenderBlockList/bbShowEditor/bbRefresh are
	// view updates; recording the selection is enough to assert it moved with the block.
	const harness = `
var bbPage={layout:'card',blocks:[{kind:'a'},{kind:'b'},{kind:'c'}]};
var bbSel=-1;
function bbSelect(i){bbSel=i;}
function bbRenderBlockList(){}
function bbShowEditor(){}
function bbRefresh(){}
function kinds(){return bbPage.blocks.map(function(b){return b.kind;}).join('');}
`
	run := func(script string) map[string]interface{} {
		t.Helper()
		f := filepath.Join(t.TempDir(), "e.js")
		if err := os.WriteFile(f, []byte(harness+src.String()+script), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(node, f).CombinedOutput()
		if err != nil {
			t.Fatalf("the editor operations threw: %s", out)
		}
		var m map[string]interface{}
		if err := json.Unmarshal(out, &m); err != nil {
			t.Fatalf("harness output %q: %v", out, err)
		}
		return m
	}

	// An insert goes AFTER the selected block, not at the end. Appending is what made
	// every mid-page insert cost a reorder afterwards.
	r := run(`bbSel=0; bbInsertAt([{kind:'X'},{kind:'Y'}]);
console.log(JSON.stringify({k:kinds(),sel:bbSel}));`)
	if r["k"] != "aXYbc" {
		t.Errorf("insert after the selected block produced %v, want aXYbc", r["k"])
	}
	// And the first inserted block is selected, so it is immediately editable.
	if r["sel"] != float64(1) {
		t.Errorf("selection after insert = %v, want 1", r["sel"])
	}

	// With nothing selected it appends, which is the only sensible fallback.
	r = run(`bbSel=-1; bbInsertAt([{kind:'Z'}]);
console.log(JSON.stringify({k:kinds(),sel:bbSel}));`)
	if r["k"] != "abcZ" {
		t.Errorf("insert with no selection produced %v, want abcZ", r["k"])
	}

	// An empty section (an unknown key server-side) must not disturb the page.
	r = run(`bbSel=1; bbInsertAt([]); bbInsertAt(null);
console.log(JSON.stringify({k:kinds()}));`)
	if r["k"] != "abc" {
		t.Errorf("an empty insert changed the page to %v", r["k"])
	}

	// Duplicate lands right after the original and must be a COPY: sharing the object
	// would make editing one block silently edit two.
	r = run(`bbPage.blocks[1].text='orig'; bbDupBlock(1); bbPage.blocks[2].text='changed';
console.log(JSON.stringify({k:kinds(),sel:bbSel,first:bbPage.blocks[1].text,second:bbPage.blocks[2].text}));`)
	if r["k"] != "abbc" {
		t.Errorf("duplicate produced %v, want abbc", r["k"])
	}
	if r["sel"] != float64(2) {
		t.Errorf("selection after duplicate = %v, want the copy at 2", r["sel"])
	}
	if r["first"] != "orig" || r["second"] != "changed" {
		t.Errorf("the duplicate shares state with the original: %v / %v", r["first"], r["second"])
	}

	// Drag-and-drop reorder, both directions, and the selection follows the block.
	r = run(`bbMoveTo(0,2); console.log(JSON.stringify({k:kinds(),sel:bbSel}));`)
	if r["k"] != "bca" {
		t.Errorf("moving the first block to the end produced %v, want bca", r["k"])
	}
	if r["sel"] != float64(2) {
		t.Errorf("selection after a move = %v, want the dragged block at 2", r["sel"])
	}
	r = run(`bbMoveTo(2,0); console.log(JSON.stringify({k:kinds(),sel:bbSel}));`)
	if r["k"] != "cab" {
		t.Errorf("moving the last block to the front produced %v, want cab", r["k"])
	}

	// A drop onto itself must be a no-op rather than a corruption.
	r = run(`bbMoveTo(1,1); console.log(JSON.stringify({k:kinds()}));`)
	if r["k"] != "abc" {
		t.Errorf("dropping a block on itself changed the page to %v", r["k"])
	}
}

// The arrow buttons were removed in favour of dragging; nothing may still call them.
func TestNoDanglingReorderHelper(t *testing.T) {
	page := string(GraphHTML)
	if strings.Contains(page, "bbMove(") && !strings.Contains(page, "bbMoveTo(") {
		t.Error("bbMove is referenced but no longer defined")
	}
	for _, call := range []string{"bbMove(i, -1)", "bbMove(i, 1)"} {
		if strings.Contains(page, call) {
			t.Errorf("the removed arrow handler is still wired: %s", call)
		}
	}
	// And the drag affordances must actually be there.
	for _, want := range []string{"row.draggable = true", "dragstart", "drop", "bbMoveTo(bbDragFrom, i)"} {
		if !strings.Contains(page, want) {
			t.Errorf("the block list is missing the drag affordance %q", want)
		}
	}
}
