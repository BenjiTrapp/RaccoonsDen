//go:build !nosqlite

package main

// Compile and export, against a REAL encrypted engagement store and the real
// handlers.
//
// What these tests are for: the compile path is the one place in the report
// engine that produces the deliverable and the one place that can run another
// program. The properties that matter are not "does it emit bytes" — that is
// pkg/texpdf's problem — but the ones this layer owns: the artifact names its
// engine, a stale preview says it is stale, and the export is honest about
// what it contains.

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/engagement"
	"internal/sync-mesh/pkg/reportdoc"
	"internal/sync-mesh/pkg/store"
)

// createProject scaffolds a project the way the UI's create button does.
func createProject(t *testing.T, branding string) {
	t.Helper()
	body := `{}`
	if branding != "" {
		body = `{"branding":` + branding + `}`
	}
	rec := doReq(t, handleReportCreate, http.MethodPost, "/api/report/create", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("create: status %d: %s", rec.Code, rec.Body.String())
	}
}

func TestReportEnginesAlwaysOffersTheBuiltinFirst(t *testing.T) {
	withReportEngagement(t)
	rec := doReq(t, handleReportEngines, http.MethodGet, "/api/report/engines", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var got struct {
		Engines []struct {
			Name     string `json:"name"`
			External bool   `json:"external"`
		} `json:"engines"`
		Default string `json:"default"`
		Note    string `json:"note"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(got.Engines) == 0 || got.Engines[0].Name != "built-in" || got.Engines[0].External {
		t.Fatalf("the built-in engine is not offered first: %+v", got.Engines)
	}
	if got.Default != "built-in" {
		t.Errorf("default engine = %q", got.Default)
	}
	// The UI must be able to tell the operator WHY the choice matters.
	if !strings.Contains(got.Note, "pagination") {
		t.Error("the engine list does not warn that engines paginate differently")
	}
}

// A compile must produce a PDF, store it, and record which engine made it.
func TestReportCompileStoresPDFAndNamesItsEngine(t *testing.T) {
	s := withReportEngagement(t)
	createProject(t, `{"company":"Nordbrücke Finanz AG","title":"Red Team Assessment"}`)

	rec := doReq(t, handleReportCompile, http.MethodPost, "/api/report/compile", `{}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("compile: status %d: %s", rec.Code, rec.Body.String())
	}
	var got struct {
		OK         bool     `json:"ok"`
		Engine     string   `json:"engine"`
		Pages      int      `json:"pages"`
		Size       int      `json:"size"`
		Log        string   `json:"log"`
		SourceHash string   `json:"source_hash"`
		Warnings   []string `json:"warnings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !got.OK {
		t.Fatalf("compile reported failure: %s", rec.Body.String())
	}
	if got.Engine != "built-in" {
		t.Errorf("engine = %q, want %q", got.Engine, "built-in")
	}
	if got.Pages < 2 {
		t.Errorf("a scaffolded report compiled to %d page(s)", got.Pages)
	}
	if got.Log == "" {
		t.Error("no compile log — an operator cannot fix what they cannot read")
	}
	if got.SourceHash == "" {
		t.Error("no source hash, so staleness can never be detected")
	}

	// The store must hold the bytes and the provenance.
	build, err := s.ReportBuildGet()
	if err != nil {
		t.Fatalf("ReportBuildGet: %v", err)
	}
	if !build.Exists || build.Size != got.Size || build.Engine != "built-in" {
		t.Errorf("stored build does not match the response: %+v", build)
	}
	proj, err := s.ReportProjectGet()
	if err != nil {
		t.Fatalf("ReportProjectGet: %v", err)
	}
	if proj.Engine != "built-in" {
		t.Errorf("the project header does not record the engine: %q", proj.Engine)
	}

	pdf, err := s.ReportBuildPDF()
	if err != nil {
		t.Fatalf("ReportBuildPDF: %v", err)
	}
	if !bytes.HasPrefix(pdf, []byte("%PDF-")) {
		t.Errorf("the stored bytes are not a PDF: %q", pdf[:min(16, len(pdf))])
	}
}

// The compiled document must actually contain the CLIENT'S name — that is the
// whole point of the identity living in config.tex, and it is the one thing
// nobody would notice being wrong until a client did.
func TestReportCompileRendersTheConfiguredClient(t *testing.T) {
	withReportEngagement(t)
	createProject(t, `{"company":"Globex Pharma AG","title":"Purple Team Assessment"}`)
	doReq(t, handleReportCompile, http.MethodPost, "/api/report/compile", `{}`)

	rec := doReq(t, handleReportPDF, http.MethodGet, "/api/report/pdf", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("pdf: status %d: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/pdf" {
		t.Errorf("Content-Type = %q", ct)
	}
	if rec.Header().Get("X-Report-Engine") != "built-in" {
		t.Errorf("the download does not name its engine: %q", rec.Header().Get("X-Report-Engine"))
	}
	// The deliverable must not be cached by anything between here and the
	// operator's viewer.
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	if !strings.Contains(pdfText(t, rec.Body.Bytes()), "Globex") {
		t.Error("the client's name is not in the rendered PDF")
	}
}

// A preview that silently predates an edit is worse than no preview.
func TestReportPDFMetaReportsStaleness(t *testing.T) {
	withReportEngagement(t)
	createProject(t, "")
	doReq(t, handleReportCompile, http.MethodPost, "/api/report/compile", `{}`)

	meta := func() (exists, stale bool) {
		rec := doReq(t, handleReportPDF, http.MethodGet, "/api/report/pdf?meta=1", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("meta: status %d: %s", rec.Code, rec.Body.String())
		}
		var got struct {
			Build struct {
				Exists bool `json:"exists"`
			} `json:"build"`
			Stale bool `json:"stale"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return got.Build.Exists, got.Stale
	}

	exists, stale := meta()
	if !exists {
		t.Fatal("no build after a compile")
	}
	if stale {
		t.Fatal("a freshly compiled PDF is reported as stale")
	}

	// Edit an authored file; the preview is now out of date.
	rec := doReq(t, handleReportFile, http.MethodPost, "/api/report/file",
		`{"path":"content/30-executive-summary.tex","body":"The objective was reached."}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("save: status %d: %s", rec.Code, rec.Body.String())
	}
	if _, stale = meta(); !stale {
		t.Error("the preview is not reported as stale after an edit")
	}
}

func TestReportPDFBeforeAnyCompileIs404(t *testing.T) {
	withReportEngagement(t)
	createProject(t, "")
	rec := doReq(t, handleReportPDF, http.MethodGet, "/api/report/pdf", "")
	if rec.Code != http.StatusNotFound {
		t.Errorf("status %d, want 404: %s", rec.Code, rec.Body.String())
	}
}

func TestReportCompileRefusesAnUninstalledEngine(t *testing.T) {
	withReportEngagement(t)
	createProject(t, "")
	rec := doReq(t, handleReportCompile, http.MethodPost, "/api/report/compile",
		`{"engine":"definitely-not-installed"}`)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status %d, want 400: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "available") {
		t.Error("the refusal does not say what IS available")
	}
}

func TestReportCompileWithoutAProjectIs409(t *testing.T) {
	withReportEngagement(t)
	rec := doReq(t, handleReportCompile, http.MethodPost, "/api/report/compile", `{}`)
	if rec.Code != http.StatusConflict {
		t.Errorf("status %d, want 409: %s", rec.Code, rec.Body.String())
	}
}

// The export is the one path on which the deliverable leaves the encrypted
// store. It must carry everything needed to rebuild, and say what it is.
func TestReportExportCarriesTheWholeProject(t *testing.T) {
	withReportEngagement(t)
	createProject(t, `{"company":"Initech Systems GmbH"}`)
	doReq(t, handleReportCompile, http.MethodPost, "/api/report/compile", `{}`)

	rec := doReq(t, handleReportExport, http.MethodGet, "/api/report/export?pdf=1", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("export: status %d: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/zip" {
		t.Errorf("Content-Type = %q", ct)
	}
	cd := rec.Header().Get("Content-Disposition")
	if !strings.Contains(cd, "attachment") || !strings.Contains(cd, ".zip") {
		t.Errorf("Content-Disposition = %q", cd)
	}

	data := rec.Body.Bytes()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("the export is not a valid zip: %v", err)
	}
	names := map[string]bool{}
	for _, f := range zr.File {
		names[f.Name] = true
	}
	for _, want := range []string{"main.tex", "preamble.tex", "config.tex",
		"README.md", "report.pdf"} {
		if !names[want] {
			t.Errorf("the archive is missing %s (has %d entries)", want, len(names))
		}
	}
	// The ATT&CK bibliography is generated offline and is what makes the
	// citations resolve without a network; an export without it does not build.
	if !names["bib/mitre_ttps.bib"] {
		t.Error("the archive is missing the generated bibliography")
	}
}

func TestReportExportWithoutPDFOmitsIt(t *testing.T) {
	withReportEngagement(t)
	createProject(t, "")
	rec := doReq(t, handleReportExport, http.MethodGet, "/api/report/export", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("export: status %d: %s", rec.Code, rec.Body.String())
	}
	data := rec.Body.Bytes()
	zr, _ := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	for _, f := range zr.File {
		if f.Name == "report.pdf" {
			t.Error("report.pdf was included although it was not asked for")
		}
	}
}

// A client's organisation name can contain a quote, a slash or a newline. Any
// of the three turns a Content-Disposition header into something other than a
// filename.
func TestArtifactFilenameIsSanitised(t *testing.T) {
	cases := map[string]string{
		"ACME-Q1-2026":         "ACME-Q1-2026",
		`bad"name`:             "badname",
		"with/slash":           "withslash",
		"line\nbreak":          "linebreak",
		"  spaces  here  ":     "spaces--here",
		"../../etc/passwd":     "etcpasswd",
		"":                     "report",
		"///":                  "report",
		"Nordbrücke Finanz AG": "Nordbrcke-Finanz-AG",
	}
	for in, want := range cases {
		if got := safeFilename(in); got != want {
			t.Errorf("safeFilename(%q) = %q, want %q", in, got, want)
		}
	}
}

// The hash must change when the project changes and not otherwise, or
// staleness detection is noise in one direction or blindness in the other.
func TestReportSourceHashTracksContentAndPaths(t *testing.T) {
	files := map[string]string{"main.tex": "a", "content/x.tex": "b"}
	assets := map[string][]byte{"assets/s.png": []byte("1")}
	base := reportSourceHash(files, assets)

	if again := reportSourceHash(files, assets); again != base {
		t.Error("the same project hashed differently twice")
	}
	// A different map order must not matter.
	reordered := map[string]string{"content/x.tex": "b", "main.tex": "a"}
	if reportSourceHash(reordered, assets) != base {
		t.Error("map iteration order leaked into the hash")
	}
	// Content change.
	if reportSourceHash(map[string]string{"main.tex": "a!", "content/x.tex": "b"}, assets) == base {
		t.Error("an edit did not change the hash")
	}
	// A RENAME with identical content must change it: an \input points at a
	// path, so moving a file changes the document.
	if reportSourceHash(map[string]string{"main.tex": "a", "content/y.tex": "b"}, assets) == base {
		t.Error("a rename did not change the hash")
	}
	// An asset change must count too — a replaced screenshot is a changed report.
	if reportSourceHash(files, map[string][]byte{"assets/s.png": []byte("2")}) == base {
		t.Error("a changed asset did not change the hash")
	}
	// Moving content between a file and an asset of the same name must not
	// collide (the length prefix is what prevents it).
	a := reportSourceHash(map[string]string{"x": "ab"}, map[string][]byte{"y": []byte("c")})
	b := reportSourceHash(map[string]string{"x": "a"}, map[string][]byte{"y": []byte("bc")})
	if a == b {
		t.Error("concatenation ambiguity: two different projects hash the same")
	}
}

// ── helpers ──

// pdfText pulls the literal strings out of a PDF's content streams, so a test
// can assert on what a reader will see.
func pdfText(t *testing.T, pdf []byte) string {
	t.Helper()
	var out strings.Builder
	for _, chunk := range strings.Split(string(pdf), "\nstream\n")[1:] {
		end := strings.Index(chunk, "\nendstream")
		if end < 0 {
			continue
		}
		zr, err := zlib.NewReader(strings.NewReader(chunk[:end]))
		if err != nil {
			continue
		}
		raw, _ := io.ReadAll(zr)
		zr.Close()
		out.Write(raw)
	}
	return out.String()
}

// ── template drift ──

// A project created now is up to date, and the endpoint says so without
// changing anything.
func TestTemplateEndpointReportsAFreshProjectAsCurrent(t *testing.T) {
	withReportEngagement(t)
	createProject(t, `{"company":"Drift GmbH"}`)

	rec := doReq(t, handleReportTemplate, http.MethodGet, "/api/report/template", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var got struct {
		Exists bool `json:"exists"`
		Drift  struct {
			UpToDate bool `json:"up_to_date"`
			Behind   int  `json:"behind"`
			Unknown  int  `json:"unknown"`
		} `json:"drift"`
		Note string `json:"note"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Exists {
		t.Fatal("the endpoint does not see the project")
	}
	if !got.Drift.UpToDate {
		t.Errorf("a freshly created project reports drift (behind=%d unknown=%d)",
			got.Drift.Behind, got.Drift.Unknown)
	}
	// The pane needs the reason stated, or "behind" reads as an error.
	if !strings.Contains(got.Note, "machinery") {
		t.Errorf("the note does not explain the machinery/prose split: %q", got.Note)
	}
}

// THE WHOLE POINT, end to end: a project whose preamble is behind the engine
// gets it refreshed, and the refresh is recorded so it does not report drift
// afterwards.
func TestTemplateUpdateRefreshesMachineryAndClearsTheDrift(t *testing.T) {
	s := withReportEngagement(t)
	createProject(t, `{"company":"Drift GmbH"}`)

	// Make the stored preamble look like it came from an OLDER template:
	// the body is the old one and the fingerprint matches it, which is exactly
	// the state a project created before a template fix is in.
	old, err := s.ReportFile("preamble.tex")
	if err != nil {
		t.Fatal(err)
	}
	olderBody := old.Body + "\n% this is what an older template said\n"
	if err := s.ReportFilesPut([]store.ReportFile{{
		Path: "preamble.tex", Kind: old.Kind, Body: olderBody,
		TmplHash: reportdoc.TemplateHash(olderBody),
	}}, "test"); err != nil {
		t.Fatal(err)
	}

	rec := doReq(t, handleReportTemplate, http.MethodGet, "/api/report/template", "")
	var before struct {
		Drift struct {
			Behind   int  `json:"behind"`
			UpToDate bool `json:"up_to_date"`
		} `json:"drift"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &before); err != nil {
		t.Fatal(err)
	}
	if before.Drift.Behind != 1 {
		t.Fatalf("expected exactly one file behind, got %d (up_to_date=%v)",
			before.Drift.Behind, before.Drift.UpToDate)
	}

	rec = doReq(t, handleReportTemplateUpdate, http.MethodPost,
		"/api/report/template/update", `{"paths":["preamble.tex"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("update: status %d: %s", rec.Code, rec.Body.String())
	}
	var res struct {
		OK      bool     `json:"ok"`
		Updated []string `json:"updated"`
		Drift   struct {
			UpToDate bool `json:"up_to_date"`
		} `json:"drift"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if !res.OK || len(res.Updated) != 1 {
		t.Fatalf("unexpected result: %s", rec.Body.String())
	}
	if !res.Drift.UpToDate {
		t.Error("the project still reports drift after the refresh")
	}

	// The stored body is now the current template, AND the fingerprint was
	// re-recorded — without that, the very next check would call it edited.
	now, err := s.ReportFile("preamble.tex")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(now.Body, "older template") {
		t.Error("the old body survived the refresh")
	}
	if now.TmplHash != reportdoc.TemplateHash(now.Body) {
		t.Error("the refresh did not re-record the fingerprint, so the next check " +
			"would report this file as edited")
	}
}

// AN EDITED FILE IS REFUSED, and the refusal names the file and the reason.
// This is the guard that stops a convenience button from eating a day's work.
func TestTemplateUpdateRefusesAnEditedFileWithoutForce(t *testing.T) {
	s := withReportEngagement(t)
	createProject(t, "")
	// MACHINERY, deliberately: a hand-patched preamble is the case where the
	// engine does claim an edit. Prose has its own verdict and its own refusal
	// — see TestTemplateUpdateCallsProseWhatItIs.
	const path = "preamble.tex"

	// An operator edit goes through the single-file path, which deliberately
	// leaves the fingerprint pointing at what the template gave.
	if _, err := s.ReportFilePut(path, "authored", "% von Hand angepasst.\n", "alice"); err != nil {
		t.Fatal(err)
	}

	rec := doReq(t, handleReportTemplateUpdate, http.MethodPost,
		"/api/report/template/update", `{"paths":["`+path+`"]}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status %d, want 409: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, path) {
		t.Errorf("the refusal does not name the file: %s", body)
	}
	// "Pass force" is the exact string the pane keys its confirm() on. If this
	// wording moves, the browser silently stops offering the operator the
	// choice and the refusal becomes a dead end.
	if !strings.Contains(body, "Pass force") {
		t.Errorf("the refusal does not say how to proceed deliberately, and the "+
			"pane's confirm() will not fire: %s", body)
	}
	// And the work is still there.
	f, err := s.ReportFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.Body, "von Hand angepasst") {
		t.Error("the refused refresh still overwrote the file")
	}

	// With force it goes through — the operator decided.
	rec = doReq(t, handleReportTemplateUpdate, http.MethodPost,
		"/api/report/template/update", `{"paths":["`+path+`"],"force":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("forced update: status %d: %s", rec.Code, rec.Body.String())
	}
	f, err = s.ReportFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.Body, "von Hand angepasst") {
		t.Error("force did not replace the file")
	}
}

// There is deliberately no "update everything": an empty request is an error,
// not a wildcard.
func TestTemplateUpdateHasNoUpdateEverything(t *testing.T) {
	withReportEngagement(t)
	createProject(t, "")
	rec := doReq(t, handleReportTemplateUpdate, http.MethodPost,
		"/api/report/template/update", `{}`)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("an empty path list gave status %d, want 400: %s",
			rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "update everything") {
		t.Errorf("the refusal does not say why: %s", rec.Body.String())
	}
}

// A partial refresh would leave a preamble from one version and a main.tex from
// another — a combination nobody tested. So one bad path refuses the whole
// request rather than doing the rest.
func TestTemplateUpdateRefusesTheWholeRequestOnOneBadPath(t *testing.T) {
	s := withReportEngagement(t)
	createProject(t, "")
	before, err := s.ReportFile("preamble.tex")
	if err != nil {
		t.Fatal(err)
	}

	rec := doReq(t, handleReportTemplateUpdate, http.MethodPost,
		"/api/report/template/update",
		`{"paths":["preamble.tex","content/99-does-not-exist.tex"]}`)
	if rec.Code == http.StatusOK {
		t.Fatalf("a request naming an unknown file succeeded: %s", rec.Body.String())
	}
	after, err := s.ReportFile("preamble.tex")
	if err != nil {
		t.Fatal(err)
	}
	if after.Version != before.Version {
		t.Error("the good half of a refused request was written anyway")
	}
}

// A generated file cannot be refreshed from the template: Sync owns it, and
// template content there would be discarded by the next sync while the refresh
// looked like it worked.
func TestTemplateUpdateRefusesGeneratedFiles(t *testing.T) {
	withReportEngagement(t)
	createProject(t, "")
	rec := doReq(t, handleReportTemplateUpdate, http.MethodPost,
		"/api/report/template/update", `{"paths":["config.tex"]}`)
	if rec.Code == http.StatusOK {
		t.Fatalf("a generated file was refreshed from the template: %s", rec.Body.String())
	}
}

// A closed engagement is read-only everywhere else; a template refresh is a
// write and is no exception.
func TestTemplateUpdateRefusedOnAClosedEngagement(t *testing.T) {
	withReportEngagement(t)
	createProject(t, "")
	// Close it the way the console does: the config's status is the gate every
	// report write consults.
	cfg, err := engagement.Open(getActiveEngagement())
	if err != nil {
		t.Fatal(err)
	}
	cfg.Status = engagement.StatusClosed
	if err := engagement.Save(cfg); err != nil {
		t.Fatal(err)
	}

	rec := doReq(t, handleReportTemplateUpdate, http.MethodPost,
		"/api/report/template/update", `{"paths":["preamble.tex"]}`)
	if rec.Code != http.StatusConflict {
		t.Errorf("status %d, want 409 on a closed engagement: %s",
			rec.Code, rec.Body.String())
	}
	// Reading the comparison is still fine: it changes nothing.
	rec = doReq(t, handleReportTemplate, http.MethodGet, "/api/report/template", "")
	if rec.Code != http.StatusOK {
		t.Errorf("reading the drift report on a closed engagement gave %d", rec.Code)
	}
}

// A project created before the fingerprint existed must be refused DIFFERENTLY:
// it is not known to have been edited, and saying so would be a false claim.
// An operator told they changed a file they never touched learns to click
// through the warning, which is how the next real one gets ignored.
func TestTemplateUpdateDoesNotAccuseAnUnattributableFile(t *testing.T) {
	s := withReportEngagement(t)
	createProject(t, "")

	// The pre-fingerprint era: a body that differs, with no recorded origin.
	old, err := s.ReportFile("preamble.tex")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ReportFilesPut([]store.ReportFile{{
		Path: "preamble.tex", Kind: old.Kind,
		Body: old.Body + "\n% from somewhere\n", TmplHash: "",
	}}, "test"); err != nil {
		t.Fatal(err)
	}

	rec := doReq(t, handleReportTemplateUpdate, http.MethodPost,
		"/api/report/template/update", `{"paths":["preamble.tex"]}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status %d, want 409: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "has been changed since it was scaffolded") {
		t.Errorf("the refusal claims an edit it cannot know about: %s", body)
	}
	if !strings.Contains(body, "before the engine recorded where files came from") {
		t.Errorf("the refusal does not explain that the origin is unrecorded: %s", body)
	}
	if !strings.Contains(body, "Pass force") {
		t.Errorf("the refusal offers no way forward: %s", body)
	}

	// And force still works: the operator has looked and decided.
	rec = doReq(t, handleReportTemplateUpdate, http.MethodPost,
		"/api/report/template/update", `{"paths":["preamble.tex"],"force":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("forced update: status %d: %s", rec.Code, rec.Body.String())
	}
	now, err := s.ReportFile("preamble.tex")
	if err != nil {
		t.Fatal(err)
	}
	if now.TmplHash != reportdoc.TemplateHash(now.Body) {
		t.Error("a forced refresh left the file unattributable, so it would be " +
			"refused again next time for the same reason")
	}
}

// A refusal on PROSE must say what it actually is. "You changed this and it
// would be discarded" is the wrong sentence for a chapter somebody wrote on
// purpose: the engine never had a template for that text, and pretending the
// placeholder was one invites the operator to overwrite their own work to make
// a warning go away.
func TestTemplateUpdateCallsProseWhatItIs(t *testing.T) {
	s := withReportEngagement(t)
	createProject(t, "")
	const path = "content/40-narrative.tex"
	if _, err := s.ReportFilePut(path, "authored", "Mein Kapitel.\n", "alice"); err != nil {
		t.Fatal(err)
	}

	rec := doReq(t, handleReportTemplateUpdate, http.MethodPost,
		"/api/report/template/update", `{"paths":["`+path+`"]}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status %d, want 409: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "it is your chapter") {
		t.Errorf("the refusal does not say the chapter is the operator's: %s", body)
	}
	if strings.Contains(body, "has been changed since it was scaffolded") {
		t.Errorf("the refusal frames written prose as an edit to be discarded: %s", body)
	}
	if !strings.Contains(body, "Pass force") {
		t.Errorf("the refusal offers no way forward: %s", body)
	}
	if f, err := s.ReportFile(path); err != nil {
		t.Fatal(err)
	} else if !strings.Contains(f.Body, "Mein Kapitel") {
		t.Error("the refused refresh overwrote the chapter anyway")
	}
}

// AND THE COUNTS STAY QUIET. A project whose prose has been written is not
// drifted. Measured on the real demo project, the opposite behaviour produced
// nine entries and eighty lines of diff around one actionable line, in a state
// that could never clear.
func TestTemplateEndpointStaysQuietOnceTheProseIsWritten(t *testing.T) {
	s := withReportEngagement(t)
	createProject(t, "")
	for _, p := range []string{
		"content/00-introduction.tex", "content/30-executive-summary.tex",
		"content/40-narrative.tex",
	} {
		if _, err := s.ReportFilePut(p, "authored", "Eigener Text für "+p+".\n", "alice"); err != nil {
			t.Fatal(err)
		}
	}

	rec := doReq(t, handleReportTemplate, http.MethodGet, "/api/report/template", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var got struct {
		Drift struct {
			UpToDate bool `json:"up_to_date"`
			Edited   int  `json:"edited"`
			Unknown  int  `json:"unknown"`
			Entries  []struct {
				Path  string   `json:"path"`
				State string   `json:"state"`
				Added []string `json:"added"`
			} `json:"entries"`
		} `json:"drift"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Drift.UpToDate {
		t.Errorf("writing three chapters made the project report drift "+
			"(edited=%d unknown=%d)", got.Drift.Edited, got.Drift.Unknown)
	}
	for _, e := range got.Drift.Entries {
		if e.State == "yours" && len(e.Added) != 0 {
			t.Errorf("%s ships a diff nobody can act on", e.Path)
		}
	}
}

// A REFRESH MUST NOT LEAVE THE PROJECT'S TWO HALVES DISAGREEING.
//
// This is a reproduced defect, not a hypothetical. preamble.tex USES colours
// and macros that config.tex DEFINES, and a template that moved on can have
// moved that contract. Refreshing the demo project's preamble on its own left
// it referencing \textcolor{rdtlp} — a colour only the current generator emits
// — against a config.tex written before that colour existed. The built-in
// renderer did not care and reported 20 pages with no errors; tectonic died
// with "Undefined color `rdtlp'". A button labelled "refresh" would have handed
// the operator a project that only breaks in the engine they ship with.
//
// The invariant asserted here is general rather than about rdtlp: every rd
// colour any file REFERENCES must be DEFINED by some file in the project.
func TestTemplateUpdateLeavesNoDanglingDefinitions(t *testing.T) {
	s := withReportEngagement(t)
	createProject(t, `{"company":"Drift GmbH","tlp":"AMBER"}`)

	// Put the project in the state the demo was in: a stale generated half.
	// An older generator emitted fewer colours, so strip them and let the
	// preamble be refreshed against that.
	cfg, err := s.ReportFile("config.tex")
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	for _, l := range strings.Split(cfg.Body, "\n") {
		if strings.Contains(l, `\definecolor{rdtlp}`) {
			continue // the colour the old generator did not have
		}
		kept = append(kept, l)
	}
	if len(kept) == len(strings.Split(cfg.Body, "\n")) {
		t.Fatal("config.tex does not define rdtlp, so this test no longer " +
			"reproduces the stale-generated-half state it exists for")
	}
	if _, err := s.ReportFilePut("config.tex", cfg.Kind,
		strings.Join(kept, "\n"), "old-generator"); err != nil {
		t.Fatal(err)
	}

	// Refresh the machinery, forced: the point is what happens to the OTHER
	// half, not whether this file was attributable.
	rec := doReq(t, handleReportTemplateUpdate, http.MethodPost,
		"/api/report/template/update", `{"paths":["preamble.tex"],"force":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}

	files, err := s.ReportFiles()
	if err != nil {
		t.Fatal(err)
	}
	defined := map[string]bool{}
	used := map[string][]string{}
	defRe := regexp.MustCompile(`\\definecolor\{(rd[a-zA-Z]+)\}`)
	useRe := regexp.MustCompile(`\\(?:text|cell|row|page|)color\{(rd[a-zA-Z]+)\}`)
	for _, f := range files {
		for _, m := range defRe.FindAllStringSubmatch(f.Body, -1) {
			defined[m[1]] = true
		}
		for _, m := range useRe.FindAllStringSubmatch(f.Body, -1) {
			used[m[1]] = append(used[m[1]], f.Path)
		}
	}
	if len(used) == 0 {
		t.Fatal("no colour references found at all, so this test asserts nothing")
	}
	for name, where := range used {
		if !defined[name] {
			t.Errorf("after the refresh, %s is used by %v but defined by no file — "+
				"a real TeX engine fails with \"Undefined color\" while the "+
				"built-in renderer reports success",
				name, where)
		}
	}
}
