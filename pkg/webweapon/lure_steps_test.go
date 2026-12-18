package webweapon

// The two-step sign-in layout.
//
// WHY IT EXISTS: every major identity provider asks for the account name, then
// the password on a SECOND screen. A one-page username+password form is the most
// visible tell left in a Microsoft or Google lure, because the real thing has
// not looked like that for years.
//
// WHY THESE TESTS EXECUTE THE SCRIPT. The switching is JavaScript — :target or a
// hidden radio could swap two panels without it, but neither can carry the
// ACCOUNT NAME to the second screen, and a password screen that has forgotten
// who is signing in is the exact tell this layout removes. A panel switcher that
// silently does nothing looks identical to a working one in a screenshot, which
// is the same reason the designer bridge is executed rather than read.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The preset must produce the SHAPE: two steps, the second one hidden, and the
// account name's own slot on it.
func TestTwoStepPresetRendersBothStepsWithTheSecondHidden(t *testing.T) {
	page := LurePresetPage("idp-signin", LocaleFor("en"))
	if page.Layout != "steps" {
		t.Fatalf("the preset's layout is %q, not \"steps\" — the blocks would render as one card", page.Layout)
	}
	html, err := RenderLure(page, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`data-lp-step="1"`,
		`data-lp-step="2" hidden`, // the second screen starts closed
		`data-lp-acct`,            // where the account name goes
		`data-lp-back`,            // and the way back
	} {
		if !strings.Contains(html, want) {
			t.Errorf("the rendered page has no %q:\n%s", want, trunc(html, 400))
		}
	}
	// The break itself must not render as content.
	if strings.Contains(html, "lp-break") {
		t.Error("the step separator rendered as a visible element")
	}
}

// ONE form, not two with the same id.
//
// Each fields block used to emit its own `<form id="lp-f">`, and a two-step page
// has two fields blocks — so there would be two elements with the SAME id, and
// the `form="lp-f"` a live call-to-action carries resolves to the FIRST one.
// Step two's "Sign in" would submit step one's form, and the overlay that reads
// the live form would harvest the account name without the password.
func TestTwoStepLiveModeHasExactlyOneForm(t *testing.T) {
	page := LurePresetPage("idp-signin", LocaleFor("en"))
	page.Live = true
	html, err := RenderLure(page, false)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(html, "<form"); n != 1 {
		t.Errorf("%d form elements in a two-step live page, want exactly 1:\n%s", n, trunc(html, 600))
	}
	if n := strings.Count(html, `id="`+liveFormID+`"`); n != 1 {
		t.Errorf("the live form id appears %d times, want 1 — duplicate ids make "+
			"form=\"%s\" resolve to whichever came first", n, liveFormID)
	}
	// Both fields are inside it, which is the point: one submit carries both.
	if !strings.Contains(html, `name="username"`) || !strings.Contains(html, `name="password"`) {
		t.Errorf("the single form does not carry both fields:\n%s", trunc(html, 600))
	}
}

// The secret field must be masked in every language. IsPasswordLabel decides
// that, and it compares against each locale's PasswordLabel — so the preset has
// to use that string rather than one of its own.
func TestTwoStepPasswordFieldIsMaskedInEveryLanguage(t *testing.T) {
	for _, code := range LocaleKeys() {
		page := LurePresetPage("idp-signin", LocaleFor(code))
		page.Live = true
		html, err := RenderLure(page, false)
		if err != nil {
			t.Fatalf("%s: %v", code, err)
		}
		if !strings.Contains(html, `type="password" name="password"`) {
			t.Errorf("%s: the secret field is not masked — a live overlay would show "+
				"the victim their own password in clear", code)
		}
		// And the account field is not accidentally masked.
		if !strings.Contains(html, `name="username"`) {
			t.Errorf("%s: no account field rendered", code)
		}
		lt := LureTextFor(code)
		for _, s := range []string{lt.StepTitle, lt.StepAccount, lt.StepNext, lt.StepPwTitle, lt.StepForgot} {
			if strings.TrimSpace(s) == "" {
				t.Errorf("%s: a two-step string is empty, so the page renders a blank label", code)
			}
		}
	}
}

// stepsHarness is a DOM stub with exactly the surface lureStepsJS touches.
const stepsHarness = `
var focused=[], prevented=false;
function mkInput(type,name,val){
  return {type:type,name:name,value:val,hidden:false,
          focus:function(){focused.push(this.name);},
          getAttribute:function(){return null;},hasAttribute:function(){return false;}};
}
function mkStep(n){
  var self={
    _n:n, hidden:false, _ls:{}, _acct:{textContent:''},
    _inputs:[], _back:null,
    addEventListener:function(t,f){this._ls[t]=f;},
    querySelector:function(sel){
      if(/data-lp-acct/.test(sel)){return this._acct;}
      if(/data-lp-back/.test(sel)){return this._back;}
      if(/name="username"/.test(sel)){return this._inputs.filter(function(i){return i.name==='username';})[0]||null;}
      if(/type=password/.test(sel)){return this._inputs.filter(function(i){return i.type==='password';})[0]||null;}
      if(/^input/.test(sel)){return this._inputs[0]||null;}
      return null;
    }
  };
  return self;
}
var s1=mkStep(1), s2=mkStep(2);
s1._inputs=[mkInput('text','username','victim@contoso.com')];
s2._inputs=[mkInput('password','password','')];
s2._back={addEventListener:function(t,f){this._f=f;},hasAttribute:function(k){return k==='data-lp-back';}};
var card={
  querySelector:function(sel){
    if(/data-lp-step="1"/.test(sel)){return s1;}
    if(/data-lp-step="2"/.test(sel)){return s2;}
    return null;
  }
};
globalThis.window=globalThis;
globalThis.document={currentScript:{parentNode:card}};
`

// stepsRun executes the SHIPPED switcher and reports what the stub DOM saw.
func stepsRun(t *testing.T, drive string) map[string]any {
	t.Helper()
	node := nodeBin(t)
	m := regexp.MustCompile(`(?s)<script>(.*)</script>`).FindStringSubmatch(lureStepsJS)
	if m == nil {
		t.Fatal("could not extract the steps script")
	}
	script := stepsHarness + m[1] + "\n" + drive + `
console.log(JSON.stringify({
  s1Hidden: s1.hidden, s2Hidden: s2.hidden,
  acct: s2._acct.textContent, focused: focused, prevented: prevented
}));`
	f := filepath.Join(t.TempDir(), "steps.js")
	if err := os.WriteFile(f, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, f).CombinedOutput()
	if err != nil {
		t.Fatalf("node failed: %s\n--- script ---\n%s", out, script)
	}
	var r map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(out))), &r); err != nil {
		t.Fatalf("harness output %q: %v", out, err)
	}
	return r
}

// The script must start on step one, advance on the call to action, and CARRY
// THE ACCOUNT NAME — which is the whole reason it is a script and not CSS.
func TestTheSwitcherAdvancesAndCarriesTheAccountName(t *testing.T) {
	// At rest.
	r := stepsRun(t, "")
	if r["s1Hidden"] != false || r["s2Hidden"] != true {
		t.Fatalf("at rest: step1 hidden=%v, step2 hidden=%v — want the account screen "+
			"open and the password screen closed", r["s1Hidden"], r["s2Hidden"])
	}

	// Clicking the Next button.
	click := `
var btn={closest:function(){return btn;},hasAttribute:function(){return false;}};
s1._ls['click']({target:btn, preventDefault:function(){}});`
	r = stepsRun(t, click)
	if r["s1Hidden"] != true || r["s2Hidden"] != false {
		t.Errorf("after Next: step1 hidden=%v, step2 hidden=%v", r["s1Hidden"], r["s2Hidden"])
	}
	if r["acct"] != "victim@contoso.com" {
		t.Errorf("the password screen shows the account as %q — a second screen that has "+
			"forgotten who is signing in is the tell this layout exists to remove", r["acct"])
	}
	// The password field takes focus, as the real thing does.
	if f, _ := r["focused"].([]any); len(f) == 0 || f[0] != "password" {
		t.Errorf("focus after advancing = %v, want the password field", r["focused"])
	}
}

// Enter in the account field means "next", not "sign in". Without this the
// shared form submits with an empty password on the first Enter key.
func TestEnterOnTheAccountScreenAdvancesInsteadOfSubmitting(t *testing.T) {
	r := stepsRun(t, `
s1._ls['keydown']({key:'Enter', preventDefault:function(){ prevented=true; }});`)
	if r["s2Hidden"] != false {
		t.Error("Enter on the account screen did not advance to the password screen")
	}
	if r["prevented"] != true {
		t.Error("Enter was not prevented, so the shared form submits with an empty password")
	}
	// A different key must do nothing.
	r2 := stepsRun(t, `s1._ls['keydown']({key:'a', preventDefault:function(){ prevented=true; }});`)
	if r2["s2Hidden"] != true {
		t.Error("an ordinary keystroke advanced the page")
	}
}

// And back again, because a victim who mistyped their address must be able to
// correct it — a dead end is a lost credential.
func TestTheBackButtonReturnsToTheAccountScreen(t *testing.T) {
	r := stepsRun(t, `
var btn={closest:function(){return btn;},hasAttribute:function(){return false;}};
s1._ls['click']({target:btn, preventDefault:function(){}});
s2._back._f({preventDefault:function(){}});`)
	if r["s1Hidden"] != false || r["s2Hidden"] != true {
		t.Errorf("after back: step1 hidden=%v, step2 hidden=%v", r["s1Hidden"], r["s2Hidden"])
	}
}

// The back button itself must not also advance: it lives inside step two, but
// the click handler is on step one — and an earlier version matched any button.
func TestTheBackButtonIsNotTreatedAsACallToAction(t *testing.T) {
	r := stepsRun(t, `
var back={closest:function(){return back;},hasAttribute:function(k){return k==='data-lp-back';}};
s1._ls['click']({target:back, preventDefault:function(){}});`)
	if r["s2Hidden"] != true {
		t.Error("a data-lp-back click advanced the page, so the back button would be a second Next")
	}
}

// Only the steps layout emits the switcher. Every other layout would get a
// script that finds nothing and does nothing — dead weight in a delivered page,
// and one more string for a scanner.
func TestOnlyTheStepsLayoutEmitsTheSwitcher(t *testing.T) {
	for _, layout := range []string{"card", "page", "split", "gate", ""} {
		page := LurePresetPage("doc-portal", LocaleFor("en"))
		page.Layout = layout
		html, err := RenderLure(page, false)
		if err != nil {
			t.Fatalf("%s: %v", layout, err)
		}
		if strings.Contains(html, "data-lp-step") {
			t.Errorf("layout %q emitted the step switcher", layout)
		}
	}
}
