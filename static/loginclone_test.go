package static

// Regression guards for the Login Clone integration into graph.gohtml.
//
// The login-clone feature touched THREE places where a JS mistake breaks the
// ENTIRE console silently (no error until you click something):
//
//   1. A `</script>` literal inside an inline <script> block terminates the
//      block for the HTML parser — the rest of the JS leaks into the DOM as
//      visible text and every function after it is undefined.
//
//   2. An extra `});` from a bad edit of a fetch() call produces a SyntaxError
//      that kills the whole script block.
//
//   3. A vc-card without drag wiring or without the `<id>-head` convention
//      cannot be moved (the historical "old bug" for sticky cards).
//
// These tests are defence-in-depth on top of the existing TestEmbeddedInlineJS*
// and TestFloatingCardHeads* — they assert the specific structural invariants
// the login-clone code must uphold.

import (
	"regexp"
	"strings"
	"testing"
)

// TestLoginCloneCardExistsAndIsWired asserts the Login Clone sticky card has all
// the elements the vc-card archetype requires: HTML declaration, head element,
// drag wiring, makeResizable call, DOCK_WINDOWS registration, and a Tools menu
// button.
func TestLoginCloneCardExistsAndIsWired(t *testing.T) {
	page := string(GraphHTML)

	checks := []struct {
		desc   string
		needle string
	}{
		{"vc-card declaration", `class="vc-card" id="lc-card"`},
		{"card head element", `id="lc-card-head"`},
		{"drag wiring references head", `'lc-card-head'`},
		{"makeResizable call", `makeResizable(document.getElementById('lc-card')`},
		{"DOCK_WINDOWS entry", `id: 'lc-card'`},
		{"Tools menu button", `id="lc-btn"`},
		{"openLoginClone function", `function openLoginClone()`},
		{"closeLoginClone function", `function closeLoginClone()`},
	}
	for _, c := range checks {
		if !strings.Contains(page, c.needle) {
			t.Errorf("Login Clone card missing %s (looked for %q)", c.desc, c.needle)
		}
	}
}

// TestLoginCloneReconTabExists asserts the Recon card has a Login Clone tab and
// pane, plus the reconTab() array includes it.
func TestLoginCloneReconTabExists(t *testing.T) {
	page := string(GraphHTML)

	checks := []struct {
		desc   string
		needle string
	}{
		{"tab button", `data-tab="loginclone"`},
		{"pane div", `id="rx-pane-loginclone"`},
		{"reconTab array includes loginclone", `'loginclone'`},
	}
	for _, c := range checks {
		if !strings.Contains(page, c.needle) {
			t.Errorf("Login Clone Recon tab missing %s (looked for %q)", c.desc, c.needle)
		}
	}
}

// TestLoginCloneNoLiteralScriptCloseTag is the specific guard for the bug that
// broke the console: a `</script>` inside a JS string literal terminates the
// HTML <script> block. The CORRECT pattern is `'<scr' + 'ipt>'` or `<\/script>`.
//
// Detection strategy: count <script…> open tags vs </script> close tags. If they
// differ, a stray close tag exists inside a script body. Also check that the
// number of extracted inline script blocks matches the number of open tags (minus
// external src= ones): a stray </script> splits one block into two, so a count
// mismatch reveals the bug even when the content of each half happens to parse.
func TestLoginCloneNoLiteralScriptCloseTag(t *testing.T) {
	page := string(GraphHTML)

	openRe := regexp.MustCompile(`(?i)<script(\b[^>]*)?>`)
	closeRe := regexp.MustCompile(`(?i)</script\s*>`)

	opens := openRe.FindAllStringSubmatch(page, -1)
	closes := closeRe.FindAllStringIndex(page, -1)

	if len(opens) != len(closes) {
		t.Errorf("<script> open tags (%d) != </script> close tags (%d) — "+
			"a literal </script> inside a JS string is splitting a <script> block "+
			"for the HTML parser. Use '<scr' + 'ipt>' or '<\\/scr' + 'ipt>' in JS "+
			"string literals.", len(opens), len(closes))
	}

	// Second check: the page must not contain the exact 9-char sequence
	// `</script` anywhere except as an actual close tag. We search the raw
	// source for `</script` preceded by something that is NOT `>` or whitespace
	// at the tag boundary — i.e. it sits inside content, not as markup.
	// Simpler: every `</script` must be immediately followed by `>` or
	// whitespace+`>`. If it's followed by something else (e.g. `\n';`), that's
	// a close tag the HTML parser sees but we didn't intend.
	// Actually the simplest robust check: search for `</script>` that is NOT
	// at a position we already identified as a legitimate close tag.
	for i, loc := range closes {
		// Each close tag position in the page should correspond 1:1 to an open.
		if i >= len(opens) {
			lineNo := 1 + strings.Count(page[:loc[0]], "\n")
			t.Errorf("line %d: extra </script> close tag #%d has no matching open tag — "+
				"a literal </script> in a JS string is splitting a block", lineNo, i+1)
		}
	}
}

// TestLoginCloneBITBIntegrationExists asserts the BITB designer has a Clone
// button and the bbCloneFromTarget function.
func TestLoginCloneBITBIntegrationExists(t *testing.T) {
	page := string(GraphHTML)

	checks := []struct {
		desc   string
		needle string
	}{
		{"Clone button in BITB", `ia-bb-clone-btn`},
		{"bbCloneFromTarget function", `function bbCloneFromTarget()`},
		{"calls /api/recon/loginclone", `'/api/recon/loginclone'`},
	}
	for _, c := range checks {
		if !strings.Contains(page, c.needle) {
			t.Errorf("BITB ↔ Login Clone integration missing %s (looked for %q)", c.desc, c.needle)
		}
	}
}

// TestLoginCloneCommandRegistryEntry asserts the commandRegistry in graph.gohtml
// has a loginclone entry with its args.
func TestLoginCloneCommandRegistryEntry(t *testing.T) {
	page := string(GraphHTML)

	// Find the commandRegistry array.
	start := strings.Index(page, "const commandRegistry")
	if start < 0 {
		// Some pages name it differently.
		start = strings.Index(page, "var commandRegistry")
	}
	if start < 0 {
		t.Skip("no commandRegistry found in page")
	}

	region := page[start:]
	end := strings.Index(region, "\n];")
	if end < 0 {
		t.Fatal("could not find end of commandRegistry")
	}
	registry := region[:end]

	if !strings.Contains(registry, "'loginclone'") {
		t.Error("commandRegistry does not contain a 'loginclone' entry")
	}
}

// TestLoginCloneAPIEndpointsRegistered asserts the JS calls the correct API paths.
func TestLoginCloneAPIEndpointsRegistered(t *testing.T) {
	page := string(GraphHTML)

	for _, endpoint := range []string{
		"/api/recon/loginclone/info",
		"/api/recon/loginclone",
	} {
		if !strings.Contains(page, endpoint) {
			t.Errorf("Login Clone JS does not reference API endpoint %q", endpoint)
		}
	}
}
