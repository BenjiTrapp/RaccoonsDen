package reportdoc

// Tests for the .zip export.

import (
	"archive/zip"
	"bytes"
	"io"
	"strings"
	"testing"
	"time"
)

func readZip(t *testing.T, data []byte) map[string]string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("the archive is not a valid zip: %v", err)
	}
	out := map[string]string{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("opening %s: %v", f.Name, err)
		}
		body, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatalf("reading %s: %v", f.Name, err)
		}
		out[f.Name] = string(body)
	}
	return out
}

func TestZipCarriesEveryFileAndAsset(t *testing.T) {
	in := ExportInput{
		Files: map[string]string{
			"main.tex":                    "\\input{preamble}",
			"content/00-introduction.tex": "Intro.",
			"config.tex":                  "\\def\\rdCompany{Acme}",
		},
		Assets:     map[string][]byte{"assets/shot-01.png": []byte("\x89PNG\x0d\x0a\x1a\x0afake")},
		Branding:   Branding{Company: "Acme GmbH"},
		Engagement: "demo-engagement",
		Now:        time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC),
	}
	data, err := Zip(in)
	if err != nil {
		t.Fatalf("Zip: %v", err)
	}
	got := readZip(t, data)

	for path, want := range in.Files {
		if got[path] != want {
			t.Errorf("%s: body = %q, want %q", path, got[path], want)
		}
	}
	if got["assets/shot-01.png"] != string(in.Assets["assets/shot-01.png"]) {
		t.Error("the asset's bytes did not survive the archive")
	}
	if _, ok := got["README.md"]; !ok {
		t.Error("no README.md — an archive nobody can build is not an export")
	}
	if _, ok := got["report.pdf"]; ok {
		t.Error("report.pdf was included although no PDF was given")
	}
}

// The README must name the engine, because a rebuild with a different one
// produces different pagination — and a client quoting a page number is how
// that gets discovered otherwise.
func TestZipReadmeNamesTheEngineAndTheShellEscapeRule(t *testing.T) {
	data, err := Zip(ExportInput{
		Files:  map[string]string{"main.tex": "x"},
		PDF:    []byte("%PDF-1.7 fake"),
		Engine: "tectonic",
		Now:    time.Unix(0, 0).UTC(),
	})
	if err != nil {
		t.Fatalf("Zip: %v", err)
	}
	got := readZip(t, data)
	readme := got["README.md"]
	if !strings.Contains(readme, "tectonic") {
		t.Error("the README does not name the engine that produced the PDF")
	}
	if !strings.Contains(readme, "-no-shell-escape") {
		t.Error("the README does not tell the reader to disable shell escape — " +
			"these sources contain target-derived text")
	}
	if got["report.pdf"] != "%PDF-1.7 fake" {
		t.Error("the PDF was not included although one was given")
	}
	// The generated/authored split has to be stated, or an editor loses work
	// to the next sync and blames the tool.
	for _, want := range []string{"authored", "generated"} {
		if !strings.Contains(readme, want) {
			t.Errorf("the README does not explain %q files", want)
		}
	}
}

// Two exports of the same project must be byte-identical, so an operator can
// tell whether anything changed by comparing hashes.
func TestZipIsDeterministic(t *testing.T) {
	in := ExportInput{
		Files: map[string]string{
			"main.tex":      "a",
			"config.tex":    "b",
			"content/x.tex": "c",
		},
		Assets: map[string][]byte{"assets/a.png": []byte("1"), "assets/b.png": []byte("2")},
		Now:    time.Date(2026, 5, 5, 5, 5, 5, 0, time.UTC),
	}
	first, err := Zip(in)
	if err != nil {
		t.Fatalf("Zip: %v", err)
	}
	for i := 0; i < 5; i++ {
		again, err := Zip(in)
		if err != nil {
			t.Fatalf("Zip: %v", err)
		}
		if !bytes.Equal(first, again) {
			t.Fatalf("export %d differs from the first — map iteration order leaked "+
				"into the archive", i+2)
		}
	}
}

// A switch set to 0 must show as dropped in the README, or a reader wonders
// where a chapter went.
func TestZipReadmeReportsSectionSwitches(t *testing.T) {
	b := Branding{Sections: map[string]bool{"findings": false, "appendix": true}}
	data, err := Zip(ExportInput{Files: map[string]string{"main.tex": "x"}, Branding: b})
	if err != nil {
		t.Fatalf("Zip: %v", err)
	}
	readme := readZip(t, data)["README.md"]
	if !strings.Contains(readme, `\rdShowFindings`+"` = 0 (dropped)") {
		t.Errorf("a switched-off section is not reported as dropped:\n%s", readme)
	}
	if !strings.Contains(readme, `\rdShowAppendix`+"` = 1 (included)") {
		t.Errorf("a switched-on section is not reported as included:\n%s", readme)
	}
	// Every section must be listed, so the list cannot silently fall behind
	// SectionKeys.
	for _, key := range SectionKeys {
		if !strings.Contains(readme, sectionMacro(key)) {
			t.Errorf("section %q is missing from the README", key)
		}
	}
}

// The archive is the one moment the deliverable leaves the encrypted store in
// plaintext. It has to say so.
func TestZipReadmeStatesTheConfidentialityChange(t *testing.T) {
	data, _ := Zip(ExportInput{Files: map[string]string{"main.tex": "x"}})
	readme := readZip(t, data)["README.md"]
	if !strings.Contains(strings.ToLower(readme), "encrypted store") {
		t.Errorf("the README does not state that the archive is unencrypted:\n%s", readme)
	}
}
