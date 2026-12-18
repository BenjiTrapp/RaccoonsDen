package static

// The ClickFix designer's language note is the operator-facing honesty surface for
// the translations: it says whether the SELECTED BRAND has its own authored wording
// in the chosen language or falls back to that language's generic verification
// vocabulary. Getting that backwards would quietly mislead the operator about how
// convincing their lure is, which is worse than having no note.
//
// A <select> cannot be driven by the harness's browser tooling, so the shipped
// function is extracted from graph.gohtml and executed in `node` against a stub DOM
// and a stub catalogue. That tests the real code path, not a copy of it.

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// jsFuncRe pulls a top-level `function name() { … }` out of the page: the body runs
// to the first closing brace in column 1, which is how every function in the inline
// script is formatted.
func extractJSFunc(t *testing.T, page, name string) string {
	t.Helper()
	// Matches `function x(` and `async function x(`. Without the async form a test that
	// asks for an async handler fails with "not found", which reads like the handler is
	// missing rather than like the helper being too narrow.
	re := regexp.MustCompile(`(?ms)^(?:async )?function ` + regexp.QuoteMeta(name) + `\(.*?^\}`)
	m := re.FindString(page)
	if m == "" {
		t.Fatalf("function %s() not found in graph.gohtml (looked for both `function` and `async function`)", name)
	}
	return m
}

func TestClickFixLanguageNoteReportsCoverage(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	fn := extractJSFunc(t, page, "cfOnLang")

	// Mirrors what /api/initaccess/clickfix/catalogue reports: Cloudflare has authored
	// copy in German and Polish, Fastly only in German.
	const stub = `
var noteText='';
var sel={value:'',options:[{value:'',dataset:{note:'EN note.'}},
                           {value:'de',dataset:{note:'DE note.'}},
                           {value:'pl',dataset:{note:'PL note.'}},
                           {value:'auto',dataset:{note:'AUTO note.'}}],selectedIndex:0};
var brandSel={value:'cloudflare'};
var noteEl={set textContent(v){noteText=v;},get textContent(){return noteText;}};
globalThis.cfCatalogue={localeCoverage:{de:['cloudflare','fastly'],pl:['cloudflare']}};
globalThis.cfRefresh=function(){};
globalThis.document={getElementById:function(id){
  if(id==='ia-cf-lang'){return sel;}
  if(id==='ia-cf-langnote'){return noteEl;}
  if(id==='ia-cf-brand'){return brandSel;}
  return null;}};
function pick(lang,brand){
  brandSel.value=brand;
  sel.value=lang;
  for(var i=0;i<sel.options.length;i++){if(sel.options[i].value===lang){sel.selectedIndex=i;}}
  cfOnLang();
  return noteText;
}
`
	const checks = `
var out={
  de_covered:   pick('de','cloudflare'),
  de_uncovered: pick('de','github'),
  pl_uncovered: pick('pl','fastly'),
  auto_some:    pick('auto','fastly'),
  auto_none:    pick('auto','generic'),
  english:      pick('','cloudflare')
};
console.log(JSON.stringify(out));
`
	f := filepath.Join(t.TempDir(), "note.js")
	if err := os.WriteFile(f, []byte(stub+fn+"\n"+checks), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, f).CombinedOutput()
	if err != nil {
		t.Fatalf("cfOnLang threw: %s", out)
	}
	got := string(out)

	type want struct{ substr, reject string }
	cases := map[string]want{
		// A brand WITH authored German copy must say so.
		"de_covered": {substr: "OWN authored wording"},
		// A brand WITHOUT it must say the wording is generic — the useful warning.
		"de_uncovered": {substr: "no authored copy", reject: "OWN authored"},
		"pl_uncovered": {substr: "no authored copy"},
		// Auto mode lists which languages this brand is branded in.
		"auto_some": {substr: "Brand-specific wording for this brand: de"},
		"auto_none": {substr: "generic verification wording in every language"},
		// English is the base: no coverage claim at all.
		"english": {substr: "EN note.", reject: "authored"},
	}
	for key, w := range cases {
		// Pull the value of this key out of the JSON line.
		re := regexp.MustCompile(`"` + key + `":"((?:[^"\\]|\\.)*)"`)
		m := re.FindStringSubmatch(got)
		if m == nil {
			t.Fatalf("no %s in harness output %s", key, got)
		}
		v := m[1]
		if !strings.Contains(v, w.substr) {
			t.Errorf("%s: note %q does not state %q", key, v, w.substr)
		}
		if w.reject != "" && strings.Contains(v, w.reject) {
			t.Errorf("%s: note %q wrongly claims %q", key, v, w.reject)
		}
	}
}
