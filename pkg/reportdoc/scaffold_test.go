package reportdoc

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

// A scaffolded project must be COMPLETE: every \input in main.tex and in the
// content chapters has to resolve to a file the scaffold produced. This is the
// test that matters most, because the failure it catches — a missing include —
// is a hard LaTeX error on a brand-new project, i.e. the worst possible first
// impression of a report engine.
func TestScaffoldResolvesEveryInput(t *testing.T) {
	files, err := Scaffold(Branding{Engagement: "acme-q1-2026"})
	if err != nil {
		t.Fatalf("Scaffold: %v", err)
	}
	have := map[string]bool{}
	for _, f := range files {
		have[f.Path] = true
	}

	var inputs int
	for _, f := range files {
		for _, macro := range []string{`\input{`, `\addbibresource{`} {
			rest := f.Body
			for {
				i := strings.Index(rest, macro)
				if i < 0 {
					break
				}
				rest = rest[i+len(macro):]
				j := strings.Index(rest, "}")
				if j < 0 {
					t.Errorf("%s: unterminated %s", f.Path, macro)
					break
				}
				ref := strings.TrimSpace(rest[:j])
				inputs++
				// \input takes a name without the .tex extension; the
				// bibliography resource carries its own.
				candidates := []string{ref, ref + ".tex"}
				found := false
				for _, c := range candidates {
					if have[c] {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("%s references %q, which the scaffold does not create", f.Path, ref)
				}
			}
		}
	}
	if inputs < 10 {
		t.Fatalf("only %d includes found — the scan is wrong, not the scaffold", inputs)
	}
}

// Ownership is the core of the design: a sync must be able to tell what it may
// overwrite. If main.tex were ever marked generated, a sync would eat the
// operator's chapter order.
func TestScaffoldFileOwnership(t *testing.T) {
	files, err := Scaffold(Branding{Engagement: "acme"})
	if err != nil {
		t.Fatalf("Scaffold: %v", err)
	}
	byPath := map[string]File{}
	for _, f := range files {
		byPath[f.Path] = f
	}

	for _, p := range []string{MainTeX, "preamble.tex", "content/00-introduction.tex"} {
		f, ok := byPath[p]
		if !ok {
			t.Fatalf("scaffold is missing %s", p)
		}
		if f.Kind != KindAuthored {
			t.Errorf("%s is %q, want authored — a sync would overwrite operator prose", p, f.Kind)
		}
		if IsGenerated(p) {
			t.Errorf("IsGenerated(%q) is true for an authored file", p)
		}
	}
	for _, p := range []string{ConfigTeX, BibPath, "generated/findings.tex"} {
		f, ok := byPath[p]
		if !ok {
			t.Fatalf("scaffold is missing %s", p)
		}
		if f.Kind != KindGenerated {
			t.Errorf("%s is %q, want generated", p, f.Kind)
		}
		if !IsGenerated(p) {
			t.Errorf("IsGenerated(%q) is false for a generated file", p)
		}
	}
}

// Placeholder substitution replaces text/template (LaTeX's `{{` breaks a Go
// template). An unsubstituted @@…@@ must be a hard error, not a literal that
// reaches \documentclass.
func TestScaffoldSubstitutesPlaceholders(t *testing.T) {
	files, err := Scaffold(Branding{Engagement: "acme", FontSize: "12pt", Paper: "letterpaper", BibStyle: "alphabetic"})
	if err != nil {
		t.Fatalf("Scaffold: %v", err)
	}
	for _, f := range files {
		if strings.Contains(f.Body, "@@") {
			t.Errorf("%s still contains a placeholder", f.Path)
		}
	}
	main := bodyOf(t, files, MainTeX)
	if !strings.Contains(main, `\documentclass[12pt,letterpaper]{article}`) {
		t.Errorf("documentclass not substituted:\n%s", firstLinesContaining(main, "documentclass"))
	}
	pre := bodyOf(t, files, "preamble.tex")
	if !strings.Contains(pre, "style=alphabetic") {
		t.Errorf("bibliography style not substituted:\n%s", firstLinesContaining(pre, "biblatex"))
	}
}

// The clean-room constraint is binding (blueprint §3), so it gets a test rather
// than a promise. No employer identity, no third-party asset reference, and no
// hardcoded client may appear anywhere in the shipped template.
//
// The identities this guards against are deliberately NOT spelled out as
// plaintext in this file: they are the employer, product and asset names of
// the real baseline document this engine's clean-room design was checked
// against, and writing them out here would commit exactly the leak this test
// exists to prevent — a source file is read (and grepped, and indexed) far
// more widely than a generated report ever is. Each is instead pinned by the
// SHA-256 of its lowercased form plus its byte length, and
// containsForbiddenIdentity slides a window of that length across the
// generated body and hashes each window — the same "does this substring
// occur" check as strings.Contains, just without the substring itself ever
// appearing in cleartext in version control.
var forbiddenIdentityHashes = []struct {
	sha256 string
	length int
}{
	{"d1b5ac4c218440d0e7e9467d676845c043a85ed181b0cbd5d9fa4dce6514c5ee", 4},
	{"abbb46906b92bbe9e2d06e7f12faf63f959a96ab53d947b3d4df9a6681d969b6", 12},
	{"caeea2bfad307979778f1eabd4188069e97886da85a44354707b162a579ecfc0", 4},
	{"08bfbb763c3c3ceef115857d04ab55246d69345f11dba5af374f59c427956249", 12},
	{"f806fb87d93931b28f7c3fd594e54fc1e8d2f0f0e21ea6c198dff5cc843ef565", 12},
	{"77add605972a979bf7b31805a6dabec84c67a2361ee6ed1fd03394810a9f08b8", 4},
	{"6171b6243aaf7ac82744791b84f89eb393dc40a203bf740047a7564eff072471", 11},
	{"1a5bd42feb2f2f1fc0bad0bdc12e11782f164f8750f681d1a749ab74fff8136d", 6},
	{"00ec359f96758e13f07bd88b5f75d98fbfc8b65b7ad4e663a72e8c4d698fbb97", 16},
	{"a3aad69abe38ad8c1727527a03aebc58900591ff6149fbf0df886b732a7eb308", 12},
	{"668c70960fe4a2bc25e144d830bb3406f64684f10c575401e4777d9398ca8bc0", 27},
	{"c1c8d5f27a722cab88c1cb4aba26eef015d2e4747a2e5924835fb4d00af18192", 6},
	{"5ad811a3dd0e6dfc9a5a88e70e0347cc9cdedff328edab9953878082707362d4", 9},
}

// containsForbiddenIdentity reports whether low (already lower-cased) contains
// any of forbiddenIdentityHashes' protected substrings, and that hash for the
// failure message — never the substring itself, which would undo the point.
func containsForbiddenIdentity(low string) (hash string, found bool) {
	for _, f := range forbiddenIdentityHashes {
		if f.length > len(low) {
			continue
		}
		for i := 0; i+f.length <= len(low); i++ {
			sum := sha256.Sum256([]byte(low[i : i+f.length]))
			if hex.EncodeToString(sum[:]) == f.sha256 {
				return f.sha256, true
			}
		}
	}
	return "", false
}

func TestScaffoldIsCleanRoom(t *testing.T) {
	files, err := Scaffold(Branding{Engagement: "acme"})
	if err != nil {
		t.Fatalf("Scaffold: %v", err)
	}
	for _, f := range files {
		if f.Path == BibPath {
			continue // the ATT&CK corpus is MITRE's text, checked separately
		}
		low := strings.ToLower(f.Body)
		if hash, found := containsForbiddenIdentity(low); found {
			t.Errorf("%s contains a protected identity substring (sha256 %s…) — "+
				"the template must carry no employer or third-party identity", f.Path, hash[:12])
		}
	}
}

// Nothing in the template may hardcode an identity: every client-facing string
// has to arrive through a \rd… macro, or "configurable" is a claim the document
// does not honour.
func TestTemplateCarriesNoHardcodedIdentity(t *testing.T) {
	files, err := Scaffold(Branding{Engagement: "acme-q1-2026", Company: "Globex"})
	if err != nil {
		t.Fatalf("Scaffold: %v", err)
	}
	for _, f := range files {
		if f.Kind == KindGenerated {
			continue // config.tex is where the identity is SUPPOSED to be
		}
		if strings.Contains(f.Body, "Globex") {
			t.Errorf("%s has the company name baked in — it must reference \\rdCompany", f.Path)
		}
		if strings.Contains(f.Body, "ACME-Q1-2026") {
			t.Errorf("%s has the assessment id baked in — it must reference \\rdAssessment", f.Path)
		}
	}
	cfg := bodyOf(t, files, ConfigTeX)
	if !strings.Contains(cfg, "Globex") {
		t.Error("config.tex does not carry the company name, so nothing does")
	}
}

// The LaTeX balance mistakes that break a compile are invisible in a diff.
// A brace-balance check per file is cheap and catches the one class of template
// typo no other test here would. braceDepth lives in sync_test.go — one
// implementation, used by both the template and the generator checks.
func TestScaffoldBracesBalance(t *testing.T) {
	files, err := Scaffold(Branding{Engagement: "acme"})
	if err != nil {
		t.Fatalf("Scaffold: %v", err)
	}
	for _, f := range files {
		if f.Path == BibPath {
			continue // generated, and checked by the bibliography test
		}
		if d, line := braceDepth(f.Body); d != 0 {
			t.Errorf("%s is brace-unbalanced (%+d); first unmatched close near line %d",
				f.Path, d, line)
		}
	}
}

// Every \rd… macro a template file uses must be defined somewhere, or the
// compile dies on an undefined control sequence.
func TestEveryRdMacroIsDefined(t *testing.T) {
	files, err := Scaffold(Branding{Engagement: "acme"})
	if err != nil {
		t.Fatalf("Scaffold: %v", err)
	}
	defined := map[string]bool{}
	for _, f := range files {
		// \newlength and \newdimen declare a macro just as the others do, and
		// were missing: the page-edge bars use a \newlength for their height and
		// this test reported it as undefined.
		for _, decl := range []string{`\newcommand{\`, `\providecommand{\`, `\def\`,
			`\newcounter{`, `\newlength{\`, `\newdimen\`} {
			rest := f.Body
			for {
				i := strings.Index(rest, decl)
				if i < 0 {
					break
				}
				rest = rest[i+len(decl):]
				name := takeMacroName(rest)
				if name != "" {
					defined[name] = true
				}
			}
		}
	}
	// Macros the LaTeX kernel or a loaded package provides.
	for _, k := range []string{"rdFigure", "rdIfSet", "rdIfText"} {
		if !defined[k] {
			t.Fatalf("%s is not declared anywhere — the scan is wrong, not the template", k)
		}
	}

	var used int
	for _, f := range files {
		if f.Path == BibPath {
			continue
		}
		// Comments mention macros in prose ("the \rd… macros come from
		// config.tex"), and a prose mention is not a use.
		rest := stripTeXComments(f.Body)
		for {
			i := strings.Index(rest, `\rd`)
			if i < 0 {
				break
			}
			rest = rest[i+1:]
			name := takeMacroName(rest)
			if name == "" {
				continue
			}
			used++
			if !defined[name] {
				t.Errorf("%s uses \\%s, which nothing defines", f.Path, name)
			}
		}
	}
	if used < 20 {
		t.Fatalf("only %d \\rd macro uses found — the scan is wrong", used)
	}
}

// stripTeXComments removes everything from an unescaped % to end of line.
func stripTeXComments(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && (i == 0 || s[i-1] != '\\') {
			for i < len(s) && s[i] != '\n' {
				i++
			}
			b.WriteByte('\n')
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// takeMacroName reads a LaTeX macro name (letters only) from the front of s.
func takeMacroName(s string) string {
	end := 0
	for end < len(s) {
		c := s[end]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			end++
			continue
		}
		break
	}
	return s[:end]
}

func TestValidPathRefusesTraversalAndAcceptsRealPaths(t *testing.T) {
	bad := []string{
		"", "/etc/passwd", "../escape.tex", "content/../../x.tex",
		`content\win.tex`, "C:/x.tex", "content//double.tex", "content/.",
		"-rf.tex", "content/sp ace.tex", "a/b/c/d/e/f/g/ü.tex",
		strings.Repeat("a", 250) + ".tex",
	}
	for _, p := range bad {
		if err := ValidPath(p); err == nil {
			t.Errorf("ValidPath(%q) accepted a path it must refuse", p)
		}
	}
	good := []string{
		"main.tex", "config.tex", "content/00-introduction.tex",
		"generated/findings.tex", "bib/mitre_ttps.bib", "assets/shot_1.png",
	}
	for _, p := range good {
		if err := ValidPath(p); err != nil {
			t.Errorf("ValidPath(%q) refused a legitimate path: %v", p, err)
		}
	}
	// Every path the scaffold itself produces must pass, or the engine cannot
	// store its own project.
	files, err := Scaffold(Branding{Engagement: "acme"})
	if err != nil {
		t.Fatalf("Scaffold: %v", err)
	}
	for _, f := range files {
		if err := ValidPath(f.Path); err != nil {
			t.Errorf("scaffold produced %q, which ValidPath refuses: %v", f.Path, err)
		}
	}
}

func bodyOf(t *testing.T, files []File, path string) string {
	t.Helper()
	for _, f := range files {
		if f.Path == path {
			return f.Body
		}
	}
	t.Fatalf("scaffold has no %s", path)
	return ""
}

// biber must version-match the biblatex it is driven by, and the two travel
// separately: a system biber against a distribution's bundled biblatex aborts
// the compile with "Found biblatex control file version 3.8, expected version
// 3.11". That is what the shipped template did on a machine with an ordinary
// TeX setup, and it produced no PDF at all.
//
// bibtex has no such coupling. The template therefore pins it, and this test
// exists so nobody "fixes" it back to the biblatex default without reading why.
func TestTemplatePinsTheBibtexBackend(t *testing.T) {
	files, err := Scaffold(Branding{Engagement: "acme", Company: "Acme"})
	if err != nil {
		t.Fatal(err)
	}
	var preamble string
	for _, f := range files {
		if f.Path == "preamble.tex" {
			preamble = f.Body
		}
	}
	if preamble == "" {
		t.Fatal("no preamble.tex in the scaffold")
	}
	if !strings.Contains(preamble, "backend=bibtex") {
		t.Error("the template does not pin backend=bibtex; a version-mismatched " +
			"system biber then aborts the compile and no PDF is produced")
	}
	if strings.Contains(preamble, "backend=biber,") || strings.Contains(preamble, "backend=biber]") {
		t.Error("the template requests the biber backend again")
	}
}
