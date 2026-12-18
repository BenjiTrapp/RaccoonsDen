package static

// THE STYLE GUIDE, ENFORCED.
//
// WHY THIS FILE EXISTS. Four UI defects in four rounds had the same shape: a
// class name that matched no CSS rule, or a rule that matched something other
// than the element wearing the class. None produced an error, because
// **unstyled markup and undefined CSS are both perfectly legal**. Each was found
// by an operator looking at a screenshot:
//
//	btn-sm          no rule at all        → a white Arial system button (twice)
//	a.btn           rule, but inline      → its border drawn through the text above
//	intel-stat      rule scoped to #intel-card → the × 753px from the header edge
//
// A test asserting the class NAME would have passed on all four. So this asks
// the browser which rules actually matched which elements.
//
// WHAT IT CANNOT SEE, stated here rather than discovered later:
//
//   - an element that is never created. The lint walks the live DOM, so a card
//     nobody opens is not checked. It opens every registered window first and
//     reports how many elements it looked at, because a clean result over a
//     small DOM is worthless.
//   - whether a rule that matched does anything useful. A class with a rule
//     setting one irrelevant property passes.
//   - a class used only as a JavaScript hook, which legitimately has no styling.
//     Those are in styleHookClasses with a reason each — an allowlist without
//     reasons becomes the place defects go to be forgotten.

import (
	"sort"
	"strings"
	"testing"
)

// classMatchLintJS collects every selector in the page's stylesheets, indexes
// them by the classes they mention, and then asks each element whether any
// selector mentioning one of ITS classes actually matches it.
//
// PSEUDO-STATES ARE STRIPPED before matching. `:hover` never matches an element
// that is not hovered, so leaving them in would report every hover-only class as
// broken — the lint's first version did exactly that.
const classMatchLintJS = `(function(){
	var byClass = {};
	function note(sel){
		var bare = sel.replace(/::?[a-zA-Z-]+(\([^)]*\))?/g, '');
		(bare.match(/\.[-_a-zA-Z0-9]+/g) || []).forEach(function(c){
			var name = c.slice(1);
			(byClass[name] = byClass[name] || []).push(bare);
		});
	}
	function walk(rules){
		if (!rules) return;
		for (var j = 0; j < rules.length; j++){
			var r = rules[j];
			if (r.selectorText) {
				r.selectorText.split(',').forEach(function(s){ note(s.trim()); });
			} else if (r.cssRules) {
				walk(r.cssRules);
			}
		}
	}
	for (var i = 0; i < document.styleSheets.length; i++){
		try { walk(document.styleSheets[i].cssRules); } catch (e) {}
	}

	/* lastCompound is the part of a selector that targets the element itself,
	   i.e. everything after the final combinator. It is what separates the two
	   ways a rule can fail to apply, and the distinction matters because only
	   one of them is a defect:

	     #intel-card .intel-stat   last compound ".intel-stat" — the span DOES
	                               match it, so the rule is meant for exactly
	                               this element and is merely scoped to an
	                               ancestor it is not inside. A DEFECT, and the
	                               one that left the AD Breaker's × adrift.

	     .settings-btn.ghost.on    last compound is the whole thing — an <a
	                               class="settings-btn ghost"> does NOT match it,
	                               because 'ghost' is a MODIFIER that only has
	                               meaning combined with '.on'. Legitimate, and
	                               reporting it would bury the real finding. */
	function lastCompound(sel){
		var parts = sel.split(/[\s>+~]+/).filter(function(x){ return x; });
		return parts.length ? parts[parts.length - 1] : sel;
	}

	var noRule = {}, scopeMiss = {}, modifierOnly = {}, elements = 0;
	Array.prototype.forEach.call(document.querySelectorAll('[class]'), function(el){
		var cn = (typeof el.className === 'string') ? el.className : '';
		if (!cn) return;
		elements++;
		cn.split(/\s+/).forEach(function(c){
			if (!c) return;
			var sels = byClass[c];
			var key = c + ' (on <' + el.tagName.toLowerCase() + '>)';
			if (!sels) { noRule[key] = (noRule[key] || 0) + 1; return; }
			var hit = sels.some(function(s){
				try { return el.matches(s); } catch (e) { return true; }
			});
			if (hit) return;
			/* It did not match. Which kind? */
			var selfShaped = sels.some(function(s){
				var lc = lastCompound(s);
				if (lc.indexOf('.' + c) < 0) return false;
				try { return el.matches(lc); } catch (e) { return false; }
			});
			/* The KEY is class + tag only. The selector text belongs in the
			   message, not in the identity: a baseline keyed on selector text
			   would churn every time a rule is reworded. */
			if (selfShaped) {
				scopeMiss[key] = sels.slice(0, 2).join(' / ');
			} else {
				modifierOnly[key] = 1;
			}
		});
	});
	function keys(o){ return Object.keys(o).sort(); }
	return JSON.stringify({
		ruleClasses: Object.keys(byClass).length,
		elements: elements,
		noRule: keys(noRule),
		scopeMiss: keys(scopeMiss),
		scopeRules: scopeMiss,
		modifierOnly: keys(modifierOnly)
	});
})()`

// styleHookClasses are classes that legitimately carry no styling, each with the
// reason it is here.
//
// EVERY ENTRY IS A PROMISE that the class is a behaviour hook and not a missed
// style. An allowlist without reasons is where defects go to be forgotten, so a
// bare name is not accepted — the test checks each entry has one.
var styleHookClasses = map[string]string{
	// Monaco / CodeMirror-style editor internals, injected by the editor widget
	// and styled by its own stylesheet which is not part of this page.
	"active-line-number":         "editor widget internal",
	"blockDecorations-container": "editor widget internal",
	"contentWidgets":             "editor widget internal",
	"context-view":               "editor widget internal",
	"current-line-margin-both":   "editor widget internal",
	"cursor-line-style":          "editor widget internal",
	"cursors-layer":              "editor widget internal",
	"decorationsOverviewRuler":   "editor widget internal",
	"editor-scrollable":          "editor widget internal",
	"glyph-margin":               "editor widget internal",
	"invisible":                  "editor widget internal",
	"lines-content":              "editor widget internal",
	"margin-view-overlays":       "editor widget internal",
	"minimap-decorations-layer":  "editor widget internal",
	"minimap-shadow-hidden":      "editor widget internal",
	"minimap-slider":             "editor widget internal",
	"monaco-mouse-cursor-text":   "editor widget internal",
	"overflow-guard":             "editor widget internal",
	"overflowingContentWidgets":  "editor widget internal",
	"overlayWidgets":             "editor widget internal",
	"slider":                     "editor widget internal",
	"view-line":                  "editor widget internal",
	"view-lines":                 "editor widget internal",
	"view-overlays":              "editor widget internal",
	"view-zones":                 "editor widget internal",
}

// knownUnstyled is the DEBT LIST: classes that today match no rule, or a rule
// scoped somewhere they are not. It is a ratchet, not an exemption.
//
// WHY A BASELINE AND NOT A GREEN TEST. Twenty findings remain after the three I
// introduced were fixed, and they sit in six different areas of the console. A
// test that fails for all of them is a test somebody disables within a week, and
// then the fifth occurrence of this defect ships exactly as the first four did.
// So the lint fails on anything NOT on this list — which is the whole point, the
// next one is caught — and it ALSO fails when an entry here stops occurring, so
// the list cannot quietly rot into a permanent exemption.
//
// HOW TO USE IT. Styling the class is the fix; adding a line here is the
// deferral. Deferring is allowed — pretending is not.
var knownUnstyled = map[string]string{
	// Each value is the area it belongs to, so a reader can tell whose debt it
	// is without going looking.
	"bof-mbody (on <div>)":       "BOF Designer",
	"bof-opsec-cb (on <input>)":  "BOF Designer",
	"c-summary (on <th>)":        "ATT&CK coverage matrix",
	"hint (on <div>)":            "scoped to #morph-panel, used outside it",
	"hook-col-mid (on <div>)":    "Browser Hooks",
	"jf-flag-max (on <div>)":     "jitter/sleep editor",
	"jf-flag-min (on <div>)":     "jitter/sleep editor",
	"jf-range-hi (on <input>)":   "jitter/sleep editor",
	"jf-range-lo (on <input>)":   "jitter/sleep editor",
	"k8s-tabwrap (on <div>)":     "K8s Attack Paths",
	"num-down (on <button>)":     "number stepper",
	"pf-controls (on <details>)": "Planner card",
	"secondary (on <button>)":    "button variant styled in evasion.gohtml but not here",
	"sf-range-hi (on <input>)":   "sleep/jitter editor",
	"sf-range-lo (on <input>)":   "sleep/jitter editor",
	"sm (on <button>)":           "button size variant, scoped elsewhere",
	"tp-actions (on <div>)":      "Threat Profile editor",
	"tp-eng (on <span>)":         "Threat Profile editor",
	"tp-spacer (on <span>)":      "Threat Profile editor",
	"vc-pre (on <pre>)":          "VersionChecker",
}

type classLintResult struct {
	RuleClasses int      `json:"ruleClasses"`
	Elements    int      `json:"elements"`
	NoRule      []string `json:"noRule"`
	ScopeMiss   []string `json:"scopeMiss"`
	// ScopeRules maps a scopeMiss key to the selectors that exist for it, so the
	// message can name the rule the operator has to move.
	ScopeRules map[string]string `json:"scopeRules"`
	// ModifierOnly is reported for information and NOT failed on: a class whose
	// only rules require another class or state on the same element is a
	// modifier, and its not matching while that state is absent is correct.
	ModifierOnly []string `json:"modifierOnly"`
}

// filterHooks drops allowlisted classes and returns what remains.
func filterHooks(items []string) []string {
	var out []string
	for _, it := range items {
		name := it
		if i := strings.Index(name, " "); i > 0 {
			name = name[:i]
		}
		if _, ok := styleHookClasses[name]; ok {
			continue
		}
		out = append(out, it)
	}
	sort.Strings(out)
	return out
}

// EVERY CLASS ON EVERY ELEMENT IS MATCHED BY A RULE THAT MENTIONS IT.
//
// Two failures, told apart because they need different fixes:
//
//	noRule      the class is styled nowhere. btn-sm, twice.
//	wrongScope  a rule exists and matches something else. intel-stat, scoped to
//	            #intel-card and used on two other cards.
func TestEveryClassOnScreenIsMatchedByARule(t *testing.T) {
	b := newDockBrowser(t)

	// Open everything, so the lint walks a DOM that contains the console rather
	// than its login screen.
	b.eval(`(function(){
		DOCK_WINDOWS.forEach(function (e) { try { if (e.open) e.open(); } catch (x) {} });
		['files','smb','evasion','rdp'].forEach(function (k) {
			try { openEmbed(k); } catch (x) {}
		});
		return "null";
	})()`, nil)

	var res classLintResult
	b.eval(classMatchLintJS, &res)

	// A CLEAN RESULT OVER A SMALL DOM IS WORTHLESS, so the size is asserted.
	if res.RuleClasses < 500 {
		t.Fatalf("only %d classes appear in the page's stylesheets; the lint is not "+
			"reading them and a pass would mean nothing", res.RuleClasses)
	}
	if res.Elements < 500 {
		t.Fatalf("only %d classed elements were inspected; the console is not open "+
			"and a pass would mean nothing", res.Elements)
	}

	seen := map[string]bool{}
	for _, c := range filterHooks(res.NoRule) {
		seen[c] = true
		if _, known := knownUnstyled[c]; known {
			continue
		}
		t.Errorf("NO RULE AT ALL: %s. A class matching no rule produces no error — "+
			"it renders as unstyled markup, which is how btn-sm shipped twice as a "+
			"white Arial system button. Style it, add it to styleHookClasses if it "+
			"is a behaviour hook, or add it to knownUnstyled to defer it on "+
			"purpose", c)
	}
	for _, c := range filterHooks(res.ScopeMiss) {
		seen[c] = true
		if _, known := knownUnstyled[c]; known {
			continue
		}
		t.Errorf("SCOPED SOMEWHERE ELSE: %s (rules: %s). A rule targets exactly this "+
			"kind of element and is confined to an ancestor it is not inside, so the "+
			"class does nothing here. That is how .intel-stat, styled only under "+
			"#intel-card, left the AD Breaker's × 753px from its header's edge",
			c, res.ScopeRules[c])
	}

	// THE DEBT LIST MUST NOT ROT. An entry that no longer occurs is either fixed
	// — in which case the line is misleading — or the element stopped being
	// rendered, in which case the lint is no longer looking at it and nobody
	// would know.
	for c, area := range knownUnstyled {
		if !seen[c] {
			t.Errorf("knownUnstyled lists %q (%s) and the lint no longer finds it. "+
				"Either it was styled — delete the line — or the element is no longer "+
				"rendered and this lint has stopped checking it, which is worse, "+
				"because the exemption now hides a class nobody looks at", c, area)
		}
	}
	// Reported, never failed on — see ModifierOnly.
	if len(res.ModifierOnly) > 0 {
		t.Logf("%d modifier class(es) carry no rule of their own, which is correct: "+
			"they are only meaningful combined with another class or state. Listed "+
			"so the list can be questioned: %s",
			len(res.ModifierOnly), strings.Join(res.ModifierOnly, ", "))
	}
}

// THE ALLOWLIST CARRIES A REASON FOR EVERY ENTRY.
//
// An allowlist is where a lint's exceptions live, and an exception without a
// reason is indistinguishable from a defect somebody silenced.
func TestEveryStyleHookExemptionHasAReason(t *testing.T) {
	if len(styleHookClasses) == 0 {
		return
	}
	for name, why := range styleHookClasses {
		if strings.TrimSpace(why) == "" {
			t.Errorf("%q is exempted from the class lint with no reason given", name)
		}
		if len(strings.TrimSpace(why)) < 8 {
			t.Errorf("%q is exempted with %q, which does not say why it carries no "+
				"styling", name, why)
		}
	}
}
