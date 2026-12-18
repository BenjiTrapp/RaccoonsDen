// Package phishtpl embeds the operator-side internal spear-phishing template
// library. These templates are compiled into the CONTROLLER only (rendering
// happens operator-side); they are deliberately NOT linked into the rascal, so
// the implant carries none of this German-language lure text and stays small.
//
// A template is plain HTML with leading Meta comments the renderer reads:
//
//	<!-- Meta: subject=Ihr Passwort läuft ab -->
//	<!-- Meta: vars=ResetLink,Helpdesk,CompanyName -->
//
// See pkg/mail.RenderTemplate for the {{.Var}} substitution + escaping rules.
package phishtpl

import (
	"embed"
	"io/fs"
	"sort"
	"strings"
)

//go:embed phish/*.html
var files embed.FS

// List returns the available template names (filename without ".html"), sorted.
func List() []string {
	entries, err := fs.ReadDir(files, "phish")
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		name := strings.TrimSuffix(e.Name(), ".html")
		if name != e.Name() { // only .html files
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// Load returns the raw HTML for a template name, or an error if it doesn't exist.
func Load(name string) ([]byte, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".html")
	return files.ReadFile("phish/" + name + ".html")
}

// Has reports whether a template with this name exists.
func Has(name string) bool {
	_, err := Load(name)
	return err == nil
}
