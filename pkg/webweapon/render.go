package webweapon

import (
	"fmt"
	"html"
	"regexp"
	"sort"
	"strings"
)

// Template renderer for the ClickFix brand layouts.
//
// WHY NOT fmt.Sprintf. The layouts are ported faithfully from ClickMyPayload
// (MIT), which uses Python str.format with NAMED placeholders and therefore has to
// double every CSS brace (`body{{…}}`). Reproducing that with Go positional verbs
// would mean 7 templates × ~15 anonymous `%s` in the right order, plus doubling
// every literal `%` in the CSS — unreadable and a standing invitation to silent
// mis-ordering. A `{{name}}` renderer keeps each template readable as the HTML it
// is, lets the layouts stay independently editable, and makes an unresolved
// placeholder a hard error instead of a `%!s(MISSING)` shipped to a target.
// Digits are allowed: the ported JS uses names like v_b64. Leaving them out of the
// class silently turned {{v_b64}} into an unsubstituted literal — which the
// unused-value check then reported, which is exactly why that check exists.
var placeholderRe = regexp.MustCompile(`\{\{([a-z0-9_]+)\}\}`)

// render substitutes {{name}} placeholders.
//
// A placeholder with NO value is an error: an unsubstituted "{{heading}}" shipped
// to a target is a dead giveaway, and silently emitting it would be worse than
// failing the build. The reverse — a value no layout uses — is NOT an error here:
// the layouts are genuinely different documents and only Microsoft's needs
// accent_dark, only Cloudflare's a ray-id line. That invariant (every layout
// consumes the MANDATORY keys, and nothing unresolved survives a render) is
// asserted across all seven layouts in the tests, where it belongs.
func render(tmpl string, vars map[string]string) (string, error) {
	var missing []string
	out := placeholderRe.ReplaceAllStringFunc(tmpl, func(m string) string {
		key := m[2 : len(m)-2]
		v, ok := vars[key]
		if !ok {
			missing = append(missing, key)
			return m
		}
		return v
	})
	if len(missing) > 0 {
		sort.Strings(missing)
		return "", fmt.Errorf("webweapon: template placeholders without a value: %s",
			strings.Join(dedupe(missing), ", "))
	}
	return out, nil
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// mandatoryLayoutKeys are the placeholders EVERY layout must consume. A
// half-ported template that drops one would render a page missing its heading or,
// worse, its behaviour block — so the test asserts each layout contains all of
// them. Keys outside this set are per-brand (accent_dark, used only by the
// Microsoft layout's button hover).
var mandatoryLayoutKeys = []string{
	"title", "font", "mono", "logo", "brand",
	"accent", "bg", "card", "border", "text", "sub", "cmd_bg", "cmd_text",
	"heading", "subtext", "steps", "decoy", "button", "footer", "status_msgs", "js", "banner",
}

// allLayouts maps every brand key to its layout source, for the table-driven tests.
func allLayouts() map[Brand]string {
	out := map[Brand]string{}
	for k, th := range themes {
		out[k] = th.Layout
	}
	return out
}

// htmlEscape is html.EscapeString, re-exported inside the package so tests can
// assert against exactly what the renderer emitted.
func htmlEscape(s string) string { return html.EscapeString(s) }
