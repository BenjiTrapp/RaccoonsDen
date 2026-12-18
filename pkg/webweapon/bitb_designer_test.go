package webweapon

// The designer bridge is the whole "WYSIWYG" claim: click an element on the canvas and
// the right block is selected; drag the window and that position is what gets built. It
// runs inside a cross-origin sandboxed iframe, so no browser-automation tool can click
// into it — the sandbox exists precisely to prevent that. Reading the code is not
// verification, so the shipped bridge is executed here against a stub DOM.
//
// This is the same approach that caught the Node-21 `navigator` problem in the ClickFix
// localisation tests: a bridge that silently does nothing looks identical to a working
// one from the outside.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// bitbBridgeHarness is a DOM stub with exactly the surface the bridge touches. Anything
// it does not implement would throw, which is itself a useful assertion.
const bitbBridgeHarness = `
var posted=[];
var listeners={};
function mkEl(attrs){
  var cls=[];
  return {
    _attrs:attrs||{}, style:{}, children:[],
    classList:{add:function(c){if(cls.indexOf(c)<0){cls.push(c);}},
               remove:function(c){var i=cls.indexOf(c);if(i>=0){cls.splice(i,1);}},
               contains:function(c){return cls.indexOf(c)>=0;}, _list:cls},
    getAttribute:function(k){return this._attrs[k];},
    setAttribute:function(k,v){this._attrs[k]=v;},
    appendChild:function(c){this.children.push(c);return c;},
    addEventListener:function(t,f){(this._ls=this._ls||{})[t]=f;},
    getBoundingClientRect:function(){return {left:this._r?this._r.x:0,top:this._r?this._r.y:0,
      width:this._r?this._r.w:660,height:this._r?this._r.h:600};},
    closest:function(sel){ return /data-lp/.test(sel)&&this._attrs['data-lp']!==undefined?this:null; }
  };
}
var win=mkEl({id:'pop-window'}); win.style.display='block'; win._r={x:40,y:24,w:700,h:520};
var dim=mkEl({id:'bitb-dim'});
var blocks=[mkEl({'data-lp':'0'}),mkEl({'data-lp':'1'}),mkEl({'data-lp':'2'})];
globalThis.window=globalThis;
globalThis.parent={postMessage:function(m){posted.push(m);}};
globalThis.place=function(x,y,w,h){ win._r={x:x,y:y,w:w,h:h}; };
globalThis.document={
  getElementById:function(id){ if(id==='pop-window'){return win;} if(id==='bitb-dim'){return dim;} return null; },
  querySelectorAll:function(){ return blocks; },
  querySelector:function(sel){ var m=/data-lp="(\d+)"/.exec(sel); return m?blocks[+m[1]]||null:null; },
  createElement:function(){ return mkEl({}); },
  addEventListener:function(t,f){ listeners[t]=f; }
};
globalThis.addEventListener=function(t,f){ listeners[t]=f; };
`

func TestDesignerBridgeExecutes(t *testing.T) {
	node := nodeBin(t)

	type result struct {
		Posted   []map[string]interface{} `json:"posted"`
		DimPE    string                   `json:"dimPE"`
		SelAfter []string                 `json:"selAfter"`
		GripCur  string                   `json:"gripCur"`
	}
	run := func(script string) result {
		t.Helper()
		f := filepath.Join(t.TempDir(), "h.js")
		if err := os.WriteFile(f, []byte(bitbBridgeHarness+bitbDesignerJS+script), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(node, f).CombinedOutput()
		if err != nil {
			t.Fatalf("the designer bridge threw: %s", out)
		}
		var r result
		if err := json.Unmarshal(out, &r); err != nil {
			t.Fatalf("harness output %q: %v", out, err)
		}
		return r
	}

	report := `
function report(){
  console.log(JSON.stringify({posted:posted,dimPE:dim.style.pointerEvents||'',
    selAfter:blocks.map(function(b){return b.classList._list.join(',');}),
    gripCur:(win.children[0]&&win.children[0]._attrs&&win.children[0]._attrs.style)||''}));
}
`

	// 1. On load the bridge announces itself and neutralises the dimming sheet, which
	//    would otherwise swallow every click meant for a lure block.
	r := run(report + "report();")
	if r.DimPE != "none" {
		t.Errorf("the dim sheet still swallows clicks (pointer-events=%q)", r.DimPE)
	}
	if len(r.Posted) == 0 || r.Posted[0]["t"] != "ready" {
		t.Errorf("the bridge did not announce itself: %v", r.Posted)
	}

	// 2. Clicking a lure block selects it on the canvas AND reports the index upwards.
	r = run(report + `
listeners['click']({target:blocks[1],preventDefault:function(){},stopPropagation:function(){}});
report();`)
	var blockMsg map[string]interface{}
	for _, m := range r.Posted {
		if m["t"] == "block" {
			blockMsg = m
		}
	}
	if blockMsg == nil {
		t.Fatalf("a click on a lure block reported nothing: %v", r.Posted)
	}
	if blockMsg["i"] != float64(1) {
		t.Errorf("reported block index %v, want 1", blockMsg["i"])
	}
	if r.SelAfter[1] != "lp-sel" {
		t.Errorf("the clicked block was not highlighted: %v", r.SelAfter)
	}
	if r.SelAfter[0] != "" || r.SelAfter[2] != "" {
		t.Errorf("more than one block is highlighted: %v", r.SelAfter)
	}

	// 3. The designer selecting a block in its form highlights it on the canvas — the
	//    other half of the two-way link.
	r = run(report + `
listeners['message']({data:{t:'sel',i:2}});
report();`)
	if r.SelAfter[2] != "lp-sel" {
		t.Errorf("a sel message did not highlight the block: %v", r.SelAfter)
	}

	// 4. After a drag the geometry is reported, which is what makes the dragged position
	//    end up in the artifact instead of being a preview-only illusion.
	r = run(report + `
listeners['mouseup']({});
setTimeout(report,0);`)
	var geom map[string]interface{}
	for _, m := range r.Posted {
		if m["t"] == "geom" {
			geom = m
		}
	}
	if geom == nil {
		t.Fatalf("no geometry was reported after a drag: %v", r.Posted)
	}
	for k, want := range map[string]float64{"x": 40, "y": 24, "w": 700, "h": 520} {
		if geom[k] != want {
			t.Errorf("geometry %s = %v, want %v", k, geom[k], want)
		}
	}

	// 5. The resize grip exists and is wired. It is a designer affordance: a real
	//    browser window is resized by its OS frame, and a live build has no grip.
	r = run(report + "report();")
	if !strings.Contains(r.GripCur, "nwse-resize") {
		t.Errorf("no resize grip was added to the window: %q", r.GripCur)
	}
}

// And the inverse: the bridge must not exist in a delivered lure. A page that can
// postMessage to whatever framed it is a channel out of the page nobody asked for.
func TestDesignerBridgeIsAbsentFromLiveBuilds(t *testing.T) {
	page := LurePage{Blocks: []LureBlock{{Kind: KindButton, Text: "go", Action: "open"}}}
	for _, o := range []BITBOptions{
		{Page: &page},
		{Page: &page, Chrome: ChromeMac, ChromeMode: "dark"},
		{Landing: "<div>own</div>"},
		{},
	} {
		b, err := BITB(bitbOpts(o))
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		for _, bad := range []string{"postMessage", "parent.", "data-lp", "nwse-resize", "lp-sel"} {
			if strings.Contains(s, bad) {
				t.Errorf("a live build contains %q", bad)
			}
		}
	}
}
