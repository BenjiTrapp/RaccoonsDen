package reportdoc

import (
	"strings"
	"testing"

	"internal/sync-mesh/pkg/attackgroups"
)

// The bibliography replaces a Python script that downloaded mitre/cti at
// runtime. The claim that matters is that it produces a real, complete,
// citable bibliography from the EMBEDDED corpus — so the test reads the corpus.
func TestBibliographyCoversTheCorpus(t *testing.T) {
	techs, err := attackgroups.Techniques()
	if err != nil {
		t.Fatalf("Techniques: %v", err)
	}
	if len(techs) < 400 {
		t.Fatalf("only %d techniques in the embedded corpus — the bundle is not being read", len(techs))
	}

	bib, err := Bibliography(nil)
	if err != nil {
		t.Fatalf("Bibliography: %v", err)
	}
	if got := strings.Count(bib, "@book{"); got != len(techs) {
		t.Errorf("bibliography has %d entries for %d techniques", got, len(techs))
	}

	// Spot-check entries an operator will actually cite, including a
	// subtechnique (whose URL must use the /T1059/001/ path form).
	for _, want := range []string{
		"@book{T1059,",
		"@book{T1059.001,",
		"@book{T1003.001,",
		"https://attack.mitre.org/techniques/T1059/001/",
	} {
		if !strings.Contains(bib, want) {
			t.Errorf("bibliography is missing %q", want)
		}
	}
}

// An unescaped & or % in an entry breaks the whole bibliography, and ATT&CK
// prose is full of both. Likewise an unbalanced brace.
func TestBibliographyEscapesCorpusProse(t *testing.T) {
	bib, err := Bibliography(nil)
	if err != nil {
		t.Fatalf("Bibliography: %v", err)
	}
	body := stripTeXComments(bib)

	for i := 0; i < len(body); i++ {
		switch body[i] {
		case '&', '%', '#', '_', '$':
			if i == 0 || body[i-1] != '\\' {
				t.Fatalf("unescaped %q at offset %d: …%s…",
					body[i], i, excerpt(body, i))
			}
		}
	}

	depth := 0
	for i := 0; i < len(body); i++ {
		if i > 0 && body[i-1] == '\\' {
			continue
		}
		switch body[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth < 0 {
				t.Fatalf("unbalanced brace at offset %d: …%s…", i, excerpt(body, i))
			}
		}
	}
	if depth != 0 {
		t.Errorf("bibliography ends with %d unclosed brace(s)", depth)
	}
}

// ATT&CK descriptions contain inline HTML (<code>…</code> appears in hundreds
// of them). In a web card that is harmless; in a PDF it renders literally.
func TestBibliographyStripsInlineHTML(t *testing.T) {
	bib, err := Bibliography(nil)
	if err != nil {
		t.Fatalf("Bibliography: %v", err)
	}
	for _, tag := range []string{"<code>", "</code>", "<br>", "<b>"} {
		if strings.Contains(bib, tag) {
			t.Errorf("bibliography contains the literal HTML tag %q", tag)
		}
	}
}

// Narrowing must pull in the parent of every requested subtechnique: a report
// citing T1059.001 nearly always cites T1059 too, and a dangling parent renders
// as "?" in the PDF.
func TestBibliographyNarrowingIncludesParents(t *testing.T) {
	bib, err := Bibliography([]string{"T1059.001", "t1003", "T1021/002", "not-a-technique", ""})
	if err != nil {
		t.Fatalf("Bibliography: %v", err)
	}
	for _, want := range []string{
		"@book{T1059.001,", "@book{T1059,", // parent pulled in
		"@book{T1003,",
		"@book{T1021.002,", "@book{T1021,", // slash form normalised
	} {
		if !strings.Contains(bib, want) {
			t.Errorf("narrowed bibliography is missing %q", want)
		}
	}
	if got := strings.Count(bib, "@book{"); got != 5 {
		t.Errorf("want exactly 5 entries, got %d", got)
	}
}

// Regenerating the file must not change it, or every sync produces a spurious
// diff and two builds of the same report differ.
func TestBibliographyIsDeterministic(t *testing.T) {
	a, err := Bibliography([]string{"T1059", "T1003"})
	if err != nil {
		t.Fatalf("Bibliography: %v", err)
	}
	b, err := Bibliography([]string{"T1003", "T1059"}) // different request order
	if err != nil {
		t.Fatalf("Bibliography: %v", err)
	}
	if a != b {
		t.Error("bibliography depends on the order ids were requested in")
	}
	if strings.Contains(a, "year         = {"+"2026") {
		t.Error("the entry year tracks the clock — two builds of one report would differ")
	}
}

// Entries must be ordered so a parent precedes its subtechniques and 10 sorts
// after 2 — a plain string sort gets the latter wrong.
func TestBibliographyOrdersTechniqueIDsNumerically(t *testing.T) {
	bib, err := Bibliography([]string{"T1059.010", "T1059.002", "T1059", "T1003"})
	if err != nil {
		t.Fatalf("Bibliography: %v", err)
	}
	order := []string{"@book{T1003,", "@book{T1059,", "@book{T1059.002,", "@book{T1059.010,"}
	at := -1
	for _, key := range order {
		i := strings.Index(bib, key)
		if i < 0 {
			t.Fatalf("missing %q", key)
		}
		if i < at {
			t.Errorf("%q is out of order", key)
		}
		at = i
	}
}

// \cite extraction decides which entries a narrowed bibliography needs. A
// technique id mentioned in prose is NOT a citation, and treating it as one
// would silently pad the bibliography.
func TestCitedTechniquesReadsOnlyRealCitations(t *testing.T) {
	body := `
		Prose mentioning T1218 and T1055 should not count.
		Execution used \cite{T1059} and \cite{T1059.001}.
		A multi-key cite: \cite{T1003.001, T1003.002}.
		With an option: \cite[p.~4]{T1021.002}.
		Other commands: \parencite{T1105} \autocite{T1570} \textcite{T1082}.
		A non-technique key must be ignored: \cite{someBookKey}.
	`
	got := CitedTechniques(body)
	want := []string{
		"T1003.001", "T1003.002", "T1021.002", "T1059", "T1059.001",
		"T1082", "T1105", "T1570",
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("CitedTechniques =\n  %v\nwant\n  %v", got, want)
	}
}

func TestNormalizeTechniqueID(t *testing.T) {
	cases := map[string]string{
		"t1059":      "T1059",
		" T1059 ":    "T1059",
		"T1059/001":  "T1059.001",
		"T1059.001.": "T1059.001",
		"someKey":    "",
		"T":          "",
		"1059":       "",
		"":           "",
	}
	for in, want := range cases {
		if got := normalizeTechniqueID(in); got != want {
			t.Errorf("normalizeTechniqueID(%q) = %q, want %q", in, got, want)
		}
	}
}

// excerpt returns a short window around an offset for error messages.
func excerpt(s string, at int) string {
	lo, hi := at-40, at+40
	if lo < 0 {
		lo = 0
	}
	if hi > len(s) {
		hi = len(s)
	}
	return strings.ReplaceAll(s[lo:hi], "\n", " ")
}
