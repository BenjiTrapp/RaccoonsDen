package loginclone

// The DOM-serialising script that produces a clone.
//
// WHY THESE ARE STRUCTURAL CHECKS ON THE SOURCE RATHER THAN A BEHAVIOUR TEST.
// cloneJS runs inside a real page and touches document.styleSheets,
// cloneNode, getComputedStyle, fetch and FileReader — a stub DOM faithful
// enough to execute it would be most of a browser, and a thin one would pass
// while the real thing fails. What IS worth pinning is the two faults that
// actually happened, both of which are visible in the source and neither of
// which `node --check` can see:
//
//  1. The asset embedding pairs the clone with the original BY INDEX, which
//     only holds while the two trees have the same shape. For as long as the
//     passes ran AFTER the <script>/<link> removals and the <style> injection,
//     the counts could never match: the embedding silently bailed out and a
//     cloned tenant wallpaper stayed a link to Microsoft's CDN. Measured on a
//     real Entra page — 5 664 of 294 KB embedded.
//  2. `head` was used by the embedding block before `var head` was reached,
//     which is a hoisted-but-undefined TypeError at runtime. Valid syntax, so
//     node --check passed it, and the clone failed with the CDP client's
//     uninformative "JS exception: Uncaught".

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// jsIndex is the offset of a marker in cloneJS, or -1.
func jsIndex(marker string) int { return strings.Index(cloneJS, marker) }

// cloneJSCode is cloneJS with its // comments removed.
//
// A "this must not come back" check has to run against the CODE. The first
// version of TestCloneScriptDoesNotUseACanvasToReadAssets matched the word
// anywhere in the constant and therefore failed on the comment that EXPLAINS
// the dead data-clone-id lookup — a test that forbids documenting the bug it
// guards against.
func cloneJSCode() string {
	var b strings.Builder
	for _, line := range strings.Split(cloneJS, "\n") {
		if i := strings.Index(line, "//"); i >= 0 {
			line = line[:i]
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

// The embedding has to happen BEFORE anything is added to or removed from the
// clone, or pairing by index is meaningless.
func TestCloneScriptEmbedsBeforeItMutatesTheClone(t *testing.T) {
	embed := jsIndex("EMBED ASSETS FIRST")
	pair := jsIndex("var origEls = document.documentElement.querySelectorAll")
	removeScripts := jsIndex("clone.querySelectorAll('script')")
	removeLinks := jsIndex(`clone.querySelectorAll('link[rel="stylesheet"]')`)
	injectStyles := jsIndex("head.insertAdjacentHTML('afterbegin', styles)")
	addBase := jsIndex("head.insertBefore(base, head.firstChild)")

	for name, i := range map[string]int{
		"embed marker": embed, "index pairing": pair, "script removal": removeScripts,
		"link removal": removeLinks, "style injection": injectStyles, "base insertion": addBase,
	} {
		if i < 0 {
			t.Fatalf("%s not found in cloneJS — the test cannot check an order it cannot locate", name)
		}
	}

	for _, m := range []struct {
		name string
		at   int
	}{
		{"script removal", removeScripts},
		{"link removal", removeLinks},
		{"style injection", injectStyles},
		{"base insertion", addBase},
	} {
		if m.at < pair {
			t.Errorf("%s happens BEFORE the clone/original index pairing — the element "+
				"counts then differ and the background pass silently embeds nothing", m.name)
		}
	}
	if embed > removeScripts {
		t.Error("the embedding block is placed after the mutations")
	}
}

// Every variable the embedding block relies on must be declared before it.
func TestCloneScriptDeclaresHeadBeforeTheEmbeddingUsesIt(t *testing.T) {
	decl := strings.Index(cloneJS, "var head = clone.querySelector")
	if decl < 0 {
		t.Fatal("no `var head` declaration in cloneJS")
	}
	if n := strings.Count(cloneJS, "var head = clone.querySelector"); n != 1 {
		t.Errorf("head is declared %d times; a second `var head` is how it ended up "+
			"being used before its initialiser", n)
	}
	firstUse := strings.Index(cloneJS, "head.insertAdjacentHTML")
	if firstUse < 0 {
		t.Fatal("head is never used, so the balance note is missing")
	}
	if firstUse < decl {
		t.Error("head is used before it is initialised — a hoisted-but-undefined " +
			"TypeError at runtime, which node --check cannot see")
	}
	// The clone itself has to exist first.
	if cl := strings.Index(cloneJS, "var clone = document.documentElement.cloneNode"); cl < 0 || cl > decl {
		t.Error("head is derived from clone before clone is assigned")
	}
}

// The canvas path cannot read a cross-origin asset, and an identity provider's
// branding always is cross-origin. It must not come back.
func TestCloneScriptDoesNotUseACanvasToReadAssets(t *testing.T) {
	code := cloneJSCode()
	for _, bad := range []string{"toDataURL", "getContext('2d')", "drawImage"} {
		if strings.Contains(code, bad) {
			t.Errorf("cloneJS uses %q again — a canvas taints on a cross-origin image "+
				"and throws, which is why nothing was ever embedded from an IdP's CDN", bad)
		}
	}
	if !strings.Contains(code, "readAsDataURL") || !strings.Contains(code, "await fetch(") {
		t.Error("the fetch + FileReader path is gone")
	}
	// The dead lookup that made the background pass a no-op.
	if strings.Contains(code, "data-clone-id") {
		t.Error("the data-clone-id lookup is back; nothing ever sets that attribute")
	}
}

// Budgets, because this runs against a page the operator did not write.
func TestCloneScriptBoundsWhatItEmbeds(t *testing.T) {
	for _, want := range []string{"var budget =", "var perAsset =", "embedded + b.size > budget"} {
		if !strings.Contains(cloneJS, want) {
			t.Errorf("cloneJS has no %q — an unbounded page could produce a clone of any size", want)
		}
	}
	// And it has to say what it left behind, by host.
	if !strings.Contains(cloneJS, "leftHosts") || !strings.Contains(cloneJS, "left as URLs") {
		t.Error("the clone does not report which hosts it failed to embed, so a page " +
			"that still calls a third party looks self-contained")
	}
}

// It must parse. The one thing node CAN tell us, and it caught two broken
// edits during development.
func TestCloneScriptParses(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	f := filepath.Join(t.TempDir(), "clone.js")
	if err := os.WriteFile(f, []byte("(function(){ var f = "+cloneJS+"; })();"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(node, "--check", f).CombinedOutput(); err != nil {
		t.Fatalf("cloneJS does not parse: %s", out)
	}
}
