package reportdoc

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

// Branding derivation is the answer to "the client name can come from the
// engagement name". These are the shapes an engagement name actually takes in
// this tree (its validator allows letters, digits and - _ . +).
func TestDeriveCompanyDropsDateTokensAndKeepsAcronyms(t *testing.T) {
	cases := []struct{ in, company, id string }{
		{"acme-q1-2026", "Acme", "ACME-Q1-2026"},
		{"northwind_trading-2026", "Northwind Trading", "NORTHWIND-TRADING-2026"},
		{"ACME", "ACME", "ACME"},                                  // an acronym must not become "Acme"
		{"op-blue.whale-v3", "Op Blue Whale", "OP-BLUE-WHALE-V3"}, // v3 is a sequence, not a name
		{"contoso-h2", "Contoso", "CONTOSO-H2"},
		{"2026", "", "2026"}, // all-numeric is not a company name
		{"", "", ""},         // and an empty engagement derives nothing
		{"globex", "Globex", "GLOBEX"},
	}
	for _, c := range cases {
		if got := DeriveCompany(c.in); got != c.company {
			t.Errorf("DeriveCompany(%q) = %q, want %q", c.in, got, c.company)
		}
		if got := DeriveAssessmentID(c.in); got != c.id {
			t.Errorf("DeriveAssessmentID(%q) = %q, want %q", c.in, got, c.id)
		}
	}
}

// An all-numeric engagement name derives no company, and Normalize must not
// then leave the field empty — a report whose cover says nothing is worse than
// one that says the engagement name.
func TestNormalizeNeverLeavesCompanyEmpty(t *testing.T) {
	b := Branding{}
	b.Normalize("2026")
	if strings.TrimSpace(b.Company) == "" {
		t.Fatal("Company is empty after Normalize — the cover page would render blank")
	}
}

func TestNormalizeIsIdempotentAndClampsGarbage(t *testing.T) {
	b := Branding{
		ColorPrimary: "not-a-colour",
		ColorAccent:  "#ABCDEF",
		Paper:        "scroll",
		FontSize:     "42pt",
		BibStyle:     "interpretive-dance",
		SecNumDepth:  99,
		TocDepth:     -4,
	}
	b.Normalize("acme-2026")

	if b.ColorPrimary != defPrimary {
		t.Errorf("invalid colour not reset: %q", b.ColorPrimary)
	}
	if b.ColorAccent != "#ABCDEF" {
		t.Errorf("valid colour was clobbered: %q", b.ColorAccent)
	}
	if b.Paper != "a4paper" || b.FontSize != "11pt" || b.BibStyle != "numeric" {
		t.Errorf("enum not clamped: paper=%q font=%q bib=%q",
			b.Paper, b.FontSize, b.BibStyle)
	}
	if b.SecNumDepth < 0 || b.SecNumDepth > 3 || b.TocDepth < 0 || b.TocDepth > 3 {
		t.Errorf("depth not clamped: secnum=%d toc=%d", b.SecNumDepth, b.TocDepth)
	}

	// Idempotence: normalizing an already-normal Branding must not change it,
	// or every load would mutate the stored document.
	before := b
	b.Normalize("acme-2026")
	if b.Company != before.Company || b.Assessment != before.Assessment ||
		b.ColorPrimary != before.ColorPrimary || b.Paper != before.Paper ||
		len(b.Sections) != len(before.Sections) {
		t.Error("Normalize is not idempotent")
	}
}

// An operator-set value must survive derivation — the derived name is a default,
// not an override.
func TestNormalizeKeepsOperatorValues(t *testing.T) {
	b := Branding{Company: "Totally Different GmbH", Assessment: "XX-1"}
	b.Normalize("acme-q1-2026")
	if b.Company != "Totally Different GmbH" {
		t.Errorf("operator company overwritten by derivation: %q", b.Company)
	}
	if b.Assessment != "XX-1" {
		t.Errorf("operator assessment id overwritten: %q", b.Assessment)
	}
}

// Section switches: unknown keys must be dropped (a stale setting cannot
// resurrect a section we no longer ship) and explicit false must survive
// (otherwise "off" silently becomes "on" on the next load).
func TestNormalizeSectionSwitches(t *testing.T) {
	b := Branding{Sections: map[string]bool{"findings": false, "a_section_we_removed": true}}
	b.Normalize("acme")
	if on, ok := b.Sections["findings"]; !ok || on {
		t.Error("an explicitly disabled section was re-enabled")
	}
	if _, ok := b.Sections["a_section_we_removed"]; ok {
		t.Error("an unknown section key survived Normalize")
	}
	for _, k := range SectionKeys {
		if _, ok := b.Sections[k]; !ok {
			t.Errorf("section %q missing after Normalize", k)
		}
	}
	if !b.SectionOn("introduction") {
		t.Error("introduction should default on")
	}
	if b.SectionOn("findings") {
		t.Error("SectionOn disagrees with the stored switch")
	}
}

// Escaping is a correctness AND a security control: unescaped operator text is
// how a pasted company name turns into a macro call.
func TestEscapeTeXNeutralisesEverySpecialCharacter(t *testing.T) {
	in := `Acme & Co. 100% {braces} \macro #1 ~tilde ^caret $5 under_score`
	got := EscapeTeX(in)

	// Every special must be escaped. Checking "the character is absent" is
	// wrong (`\&` contains `&`), and so is "preceded by a backslash" (the
	// braces inside `\textbackslash{}` are part of the escape). So: remove
	// every escape sequence we are supposed to emit, then assert that no
	// special character is left behind.
	stripped := got
	for _, esc := range []string{
		`\textbackslash{}`, `\textasciitilde{}`, `\textasciicircum{}`,
		`\&`, `\%`, `\{`, `\}`, `\#`, `\$`, `\_`,
	} {
		stripped = strings.ReplaceAll(stripped, esc, "")
	}
	if i := strings.IndexAny(stripped, "\\{}$&#_%~^"); i >= 0 {
		t.Errorf("unescaped %q survives\n  residue: %q\n  full:    %q",
			stripped[i], stripped, got)
	}
	if strings.Contains(got, `\macro`) {
		t.Errorf("EscapeTeX left a live macro call: %q", got)
	}
	if !strings.Contains(got, `\textbackslash{}macro`) {
		t.Errorf("backslash not escaped to \\textbackslash{}: %q", got)
	}
	// Double-escaping would be just as broken as none: the escape for & must be
	// \& and not \textbackslash{}&.
	if strings.Contains(got, `\textbackslash{}&`) {
		t.Errorf("EscapeTeX double-escaped: %q", got)
	}
	// And the tilde/caret forms must be the text-mode commands, not bare chars.
	if !strings.Contains(got, `\textasciitilde{}tilde`) ||
		!strings.Contains(got, `\textasciicircum{}caret`) {
		t.Errorf("tilde/caret not escaped to their text commands: %q", got)
	}
}

func TestEscapeTeXMultilinePreservesParagraphs(t *testing.T) {
	got := EscapeTeXMultiline("first line\nsame paragraph\n\n\nsecond paragraph & more")
	if !strings.Contains(got, "first line same paragraph") {
		t.Errorf("a single newline should join into one paragraph: %q", got)
	}
	if strings.Count(got, "\n\n") != 1 {
		t.Errorf("want exactly one paragraph break, got %q", got)
	}
	if !strings.Contains(got, `\&`) {
		t.Errorf("escaping not applied to a later paragraph: %q", got)
	}
}

// config.tex is the only file carrying an identity, and it must use \def
// rather than \newcommand: preamble.tex \providecommand's the same macros so a
// project without config still builds, which makes \newcommand a hard LaTeX
// error ("command already defined"). This test exists because that bug shipped
// in the first draft of this file.
func TestTexConfigUsesDefNotNewcommand(t *testing.T) {
	b := Branding{Engagement: "acme-q1-2026"}
	b.Normalize("acme-q1-2026")
	cfg := b.TexConfig()

	if strings.Contains(cfg, `\newcommand`) {
		t.Error(`config.tex uses \newcommand — it collides with preamble.tex's \providecommand`)
	}
	for _, want := range []string{
		`\def\rdCompany{Acme}`,
		`\def\rdAssessment{ACME-Q1-2026}`,
		`\definecolor{rdprimary}{HTML}{1F3A5F}`,
		`\geometry{a4paper}`,
		`\def\rdShowAttackFlow{1}`,
		`\def\rdShowExecutiveSummary{1}`,
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("config.tex missing %q\n--- got ---\n%s", want, cfg)
		}
	}
}

// A company name with LaTeX specials must reach config.tex escaped, or the
// document does not compile for exactly the clients whose names need it.
func TestTexConfigEscapesIdentityFields(t *testing.T) {
	b := Branding{Engagement: "x", Company: `Smith & Sons 50% {Holdings}`}
	b.Normalize("x")
	cfg := b.TexConfig()
	if !strings.Contains(cfg, `\def\rdCompany{Smith \& Sons 50\% \{Holdings\}}`) {
		t.Errorf("identity field not escaped into config.tex:\n%s", firstLinesContaining(cfg, "rdCompany"))
	}
}

// Section switches must actually reach the document as the \rdShow… macros
// main.tex guards its \input calls with — a disabled section that still renders
// is the whole feature failing silently.
func TestTexConfigEmitsDisabledSwitch(t *testing.T) {
	b := Branding{Engagement: "x", Sections: map[string]bool{"appendix": false}}
	b.Normalize("x")
	cfg := b.TexConfig()
	if !strings.Contains(cfg, `\def\rdShowAppendix{0}`) {
		t.Errorf("disabled section did not reach config.tex:\n%s", cfg)
	}
}

// ShowTechCite is only meaningful if it emits the biblatex field format that
// turns [3] into [T1059.001 — PowerShell].
func TestTexConfigTechCiteSwitch(t *testing.T) {
	on := Branding{Engagement: "x", ShowTechCite: true}
	on.Normalize("x")
	if !strings.Contains(on.TexConfig(), `\DeclareFieldFormat{labelnumber}`) {
		t.Error("ShowTechCite=true did not emit the citation label format")
	}
	off := Branding{Engagement: "x"}
	off.Normalize("x")
	if strings.Contains(off.TexConfig(), `\DeclareFieldFormat`) {
		t.Error("ShowTechCite=false still emitted the citation label format")
	}
}

func firstLinesContaining(s, needle string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, needle) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// EVERY \def'd MACRO NAME MUST BE LETTERS ONLY.
//
// TeX macro names are made of letters. `\def\rdC2{x}` does not define a macro
// called "rdC2" — it defines `\rdC` with a delimited parameter text of "2",
// which happens to expand correctly at the one call site that writes `\rdC2`
// and fails outright under `\providecommand`. The console's own renderer, whose
// scanner reads a name as a run of letters, sees `\rdC` and a stray "2".
//
// That combination — silently right in one place, wrong in another, and
// different between the two renderers — is why this is a test and not a
// comment. It cost a debugging session on the cover's C2 line.
func TestConfigMacroNamesAreLettersOnly(t *testing.T) {
	b := Branding{Engagement: "acme", Company: "Acme", C2: "Raccoon's Den"}
	b.Normalize("acme")
	cfg := b.TexConfig()

	defRe := regexp.MustCompile(`\\def\\([A-Za-z0-9@]+)\{`)
	found := 0
	for _, m := range defRe.FindAllStringSubmatch(cfg, -1) {
		found++
		for _, r := range m[1] {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
				continue
			}
			t.Errorf(`\def\%s: a TeX macro name may only contain letters, so this `+
				`defines a different macro than it looks like`, m[1])
			break
		}
	}
	if found < 10 {
		t.Fatalf("only found %d \\def in config.tex — the scan is wrong, not the file", found)
	}
	// And the C2 value must actually be in there under a usable name.
	if !strings.Contains(cfg, `\def\rdCommandControl{Raccoon's Den}`) {
		t.Errorf("the C2 platform is not in config.tex:\n%s", cfg)
	}
}

// The cover grid is on by default and off when switched off — and the switch is
// inverted precisely so a project created before the field existed does not
// silently lose it.
func TestCoverGridDefaultsOnAndIsSwitchable(t *testing.T) {
	var on Branding
	on.Normalize("acme")
	if !strings.Contains(on.TexConfig(), `\def\rdCoverGrid{1}`) {
		t.Error("the cover grid is not on by default")
	}

	off := Branding{NoCoverGrid: true}
	off.Normalize("acme")
	if !strings.Contains(off.TexConfig(), `\def\rdCoverGrid{0}`) {
		t.Error("NoCoverGrid did not switch the grid off")
	}

	// A project whose branding JSON predates the field must still get the grid:
	// that is the whole reason the flag is inverted.
	var old Branding
	if err := json.Unmarshal([]byte(`{"company":"Acme","title":"X"}`), &old); err != nil {
		t.Fatal(err)
	}
	old.Normalize("acme")
	if !strings.Contains(old.TexConfig(), `\def\rdCoverGrid{1}`) {
		t.Error("branding from before the field existed lost the cover grid")
	}
}
