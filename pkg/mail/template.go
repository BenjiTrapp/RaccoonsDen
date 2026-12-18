package mail

import (
	"fmt"
	"html"
	"regexp"
	"strings"
)

// TemplateMeta is the metadata carried in a phishing template's leading HTML
// comments:
//
//	<!-- Meta: subject=Your password expires in 24 hours -->
//	<!-- Meta: vars=ResetLink,Helpdesk,CompanyName -->
type TemplateMeta struct {
	Subject string
	Vars    []string // variables the template expects the operator to supply
}

var metaLine = regexp.MustCompile(`(?i)<!--\s*Meta:\s*([a-z]+)\s*=\s*(.*?)\s*-->`)
var varToken = regexp.MustCompile(`\{\{\.([A-Za-z0-9_]+)\}\}`)

// ParseMeta extracts the subject + declared vars from a template's Meta
// comments.
func ParseMeta(tpl string) TemplateMeta {
	var m TemplateMeta
	for _, mt := range metaLine.FindAllStringSubmatch(tpl, -1) {
		key := strings.ToLower(strings.TrimSpace(mt[1]))
		val := strings.TrimSpace(mt[2])
		switch key {
		case "subject":
			m.Subject = val
		case "vars":
			for _, v := range strings.Split(val, ",") {
				if v = strings.TrimSpace(v); v != "" {
					m.Vars = append(m.Vars, v)
				}
			}
		}
	}
	return m
}

// TemplateVars returns every {{.Name}} placeholder actually referenced in the
// template body, so a caller/UI can render input fields even for a template
// that omitted (or under-declared) its Meta vars line.
func TemplateVars(tpl string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, m := range varToken.FindAllStringSubmatch(tpl, -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			out = append(out, m[1])
		}
	}
	return out
}

// RenderTemplate substitutes {{.Var}} placeholders in tpl with vars and returns
// the subject (from Meta, itself var-substituted) and the rendered HTML body.
//
// Substituted values are HTML-escaped so an operator-supplied value cannot break
// out of the surrounding markup — EXCEPT values whose var name ends in "Link"
// or "Url"/"URL", which are treated as URLs and only attribute-escaped, so a
// query string with '&' renders correctly inside href="…". Unresolved
// placeholders are left intact (visible), never silently blanked, so a missing
// --var is obvious in the preview rather than shipping an empty gap.
func RenderTemplate(tpl string, vars map[string]string) (subject, body string, err error) {
	meta := ParseMeta(tpl)
	subject = meta.Subject
	body = tpl

	for k, v := range vars {
		placeholder := "{{." + k + "}}"
		rendered := escapeFor(k, v)
		body = strings.ReplaceAll(body, placeholder, rendered)
		// Subject placeholders take the plain value (no HTML context).
		subject = strings.ReplaceAll(subject, placeholder, v)
	}

	if strings.TrimSpace(subject) == "" {
		return "", "", fmt.Errorf("template has no subject (add a <!-- Meta: subject=… --> line or pass --subject)")
	}
	return subject, body, nil
}

// escapeFor picks the right escaping for a value based on its variable name.
func escapeFor(name, val string) string {
	lower := strings.ToLower(name)
	if strings.HasSuffix(lower, "link") || strings.HasSuffix(lower, "url") {
		// URL in an href/attribute context: escape quotes/angles but keep &, =, ?.
		r := strings.NewReplacer(`"`, "%22", `<`, "%3C", `>`, "%3E")
		return r.Replace(val)
	}
	return html.EscapeString(val)
}
