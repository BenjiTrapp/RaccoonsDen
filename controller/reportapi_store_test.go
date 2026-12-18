//go:build !nosqlite

package main

// The report engine's API against a REAL encrypted engagement store, driven
// through the real handlers.
//
// What these tests are for: the engine's value is that generated sections come
// from the engagement instead of being retyped, and that an operator's prose is
// never overwritten. Both are properties of this layer, not of pkg/reportdoc —
// they depend on which store rows are read, which files are written, and what
// the API refuses.

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/engagement"
	"internal/sync-mesh/pkg/reportdoc"
	"internal/sync-mesh/pkg/store"
)

// withReportEngagement gives a test a real engagement directory AND an open
// encrypted store, which the report handlers both need: the store holds the
// project, and engagement.Open gates writes on the engagement being open.
func withReportEngagement(t *testing.T) *store.Store {
	t.Helper()
	t.Setenv(engagement.EnvRoot, t.TempDir())
	if _, err := engagement.New("test-eng", []string{"10.20.0.0/16", "acme.example"}); err != nil {
		t.Fatalf("create engagement: %v", err)
	}
	return withStore(t)
}

func TestReportProjectStartsAbsentAndSuggestsDerivedNames(t *testing.T) {
	withReportEngagement(t)
	rec := doReq(t, handleReportProject, http.MethodGet, "/api/report/project", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var got struct {
		Exists    bool               `json:"exists"`
		Active    string             `json:"active"`
		Branding  reportdoc.Branding `json:"branding"`
		Suggested map[string]string  `json:"suggested"`
		Sections  []string           `json:"sections"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Exists {
		t.Error("a fresh engagement reports an existing project")
	}
	if got.Active != "test-eng" {
		t.Errorf("active engagement is %q", got.Active)
	}
	// The create dialog must be able to show what it WOULD use as a
	// placeholder — that is the whole "name comes from the engagement" story.
	if got.Suggested["company"] != "Test Eng" {
		t.Errorf("suggested company = %q, want %q", got.Suggested["company"], "Test Eng")
	}
	if got.Suggested["assessment"] != "TEST-ENG" {
		t.Errorf("suggested assessment = %q", got.Suggested["assessment"])
	}
	if len(got.Sections) == 0 {
		t.Error("the section list is not in the payload, so the settings card cannot render its switches")
	}
	// Branding must arrive complete even with no project, or the settings form
	// renders empty colour pickers.
	if got.Branding.ColorPrimary == "" || got.Branding.Paper == "" {
		t.Error("branding was not normalised for a project that does not exist yet")
	}
}

func TestReportCreateScaffoldsAndRefusesToClobber(t *testing.T) {
	s := withReportEngagement(t)

	rec := doReq(t, handleReportCreate, http.MethodPost, "/api/report/create",
		`{"branding":{"company":"Globex & Sons","title":"Purple Team Assessment"}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create: status %d: %s", rec.Code, rec.Body.String())
	}

	files, err := s.ReportFiles()
	if err != nil {
		t.Fatalf("ReportFiles: %v", err)
	}
	if len(files) < 15 {
		t.Fatalf("only %d files scaffolded", len(files))
	}
	byPath := map[string]store.ReportFile{}
	for _, f := range files {
		byPath[f.Path] = f
	}
	if _, ok := byPath["main.tex"]; !ok {
		t.Error("no main.tex")
	}
	cfg, ok := byPath["config.tex"]
	if !ok {
		t.Fatal("no config.tex")
	}
	// The operator's company must be in config.tex, escaped, and nowhere else.
	if !strings.Contains(cfg.Body, `\def\rdCompany{Globex \& Sons}`) {
		t.Errorf("config.tex does not carry the escaped company:\n%s", cfg.Body)
	}
	if !strings.Contains(cfg.Body, `\def\rdTitle{Purple Team Assessment}`) {
		t.Error("config.tex does not carry the operator's title")
	}

	// A second create must refuse: the project holds authored prose.
	rec = doReq(t, handleReportCreate, http.MethodPost, "/api/report/create", `{}`)
	if rec.Code != http.StatusConflict {
		t.Errorf("a second create returned %d, want 409 — it would discard authored prose", rec.Code)
	}
	// ...unless forced.
	rec = doReq(t, handleReportCreate, http.MethodPost, "/api/report/create", `{"force":true}`)
	if rec.Code != http.StatusOK {
		t.Errorf("forced create returned %d: %s", rec.Code, rec.Body.String())
	}
}

// The core promise of the authored/generated split: a sync must never overwrite
// a file the operator wrote, and must always overwrite the ones it owns.
func TestReportSyncLeavesAuthoredProseAloneAndRebuildsGenerated(t *testing.T) {
	s := withReportEngagement(t)
	mustCreateProject(t)

	const prose = `\section{Executive Summary}
The objective was reached in four days, and nobody noticed until we told them.`
	rec := doReq(t, handleReportFile, http.MethodPost, "/api/report/file",
		mustJSON(t, map[string]string{
			"path": "content/30-executive-summary.tex", "body": prose,
		}))
	if rec.Code != http.StatusOK {
		t.Fatalf("save authored file: %d %s", rec.Code, rec.Body.String())
	}

	// Give the sync something to find.
	if _, err := s.AddReportFinding(store.ReportFinding{
		Title: "Domain admin via delegation", Severity: "critical",
		Observation: "Coerced auth then T1558.001 to forge a ticket.",
		Affected:    "Full domain compromise",
		Remediation: "Remove unconstrained delegation",
		Evidence:    "PS> Rubeus.exe monitor\n  psk=SuperSecretValue123456",
	}); err != nil {
		t.Fatalf("AddReportFinding: %v", err)
	}
	if err := s.SetAttackFlow(`{"nodes":[
		{"id":"n1","label":"Phish","status":"done","technique":"T1566.001","x":100,"y":100},
		{"id":"n2","label":"Dump LSASS","status":"failed","technique":"T1003.001","x":500,"y":220}],
		"edges":[{"from":"n1","to":"n2"}]}`); err != nil {
		t.Fatalf("SetAttackFlow: %v", err)
	}
	if _, err := engagement.AddNote("test-eng", engagement.Note{
		Text: "Caught a TGT on the print server.", Tags: []string{"milestone"}, Operator: "alice_r",
	}); err != nil {
		t.Fatalf("AddNote: %v", err)
	}

	rec = doReq(t, handleReportSync, http.MethodPost, "/api/report/sync", `{}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("sync: %d %s", rec.Code, rec.Body.String())
	}
	var syncRes struct {
		Files    []string `json:"files"`
		Stats    []string `json:"stats"`
		Warnings []string `json:"warnings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &syncRes); err != nil {
		t.Fatalf("decode sync: %v", err)
	}
	if len(syncRes.Stats) == 0 {
		t.Error("sync reported no stats — the operator cannot tell it did anything")
	}

	// 1. Authored prose survived.
	f, err := s.ReportFile("content/30-executive-summary.tex")
	if err != nil {
		t.Fatalf("read authored file: %v", err)
	}
	if f.Body != prose {
		t.Errorf("SYNC OVERWROTE AUTHORED PROSE:\n--- got ---\n%s\n--- want ---\n%s", f.Body, prose)
	}

	// 2. The findings register reached the document, with a stable id and the
	//    secret in the evidence masked.
	fin, err := s.ReportFile("generated/findings.tex")
	if err != nil {
		t.Fatalf("read generated findings: %v", err)
	}
	if !strings.Contains(fin.Body, "Domain admin via delegation") {
		t.Errorf("the finding did not reach generated/findings.tex:\n%s", fin.Body)
	}
	if !strings.Contains(fin.Body, "TEST-ENG-001") {
		t.Error("the finding carries no stable identifier")
	}
	if strings.Contains(fin.Body, "SuperSecretValue123456") {
		t.Error("a pasted credential reached the generated document unmasked")
	}
	if !strings.Contains(fin.Body, `\cite{T1558.001}`) {
		t.Errorf("the technique named in the finding was not turned into a citation:\n%s", fin.Body)
	}

	// 3. The attack flow became a figure.
	flow, err := s.ReportFile("generated/attackflow.tex")
	if err != nil {
		t.Fatalf("read generated attackflow: %v", err)
	}
	if !strings.Contains(flow.Body, `\rdFigure{attackflow}`) {
		t.Error("the attack flow is not wrapped in the native-figure marker")
	}
	if !strings.Contains(flow.Body, "Dump LSASS") {
		t.Error("an attack-flow step is missing from the figure")
	}

	// 4. The notepad reached the appendix.
	notes, err := s.ReportFile("generated/notes.tex")
	if err != nil {
		t.Fatalf("read generated notes: %v", err)
	}
	if !strings.Contains(notes.Body, "Caught a TGT") {
		t.Error("the operator journal did not reach the report")
	}
	if !strings.Contains(notes.Body, `@alice\_r`) {
		t.Error("the note's operator attribution is missing or unescaped")
	}

	// 5. The bibliography resolves what the document now cites.
	bib, err := s.ReportFile("bib/mitre_ttps.bib")
	if err != nil {
		t.Fatalf("read bibliography: %v", err)
	}
	for _, key := range []string{"@book{T1558.001,", "@book{T1566.001,", "@book{T1003.001,"} {
		if !strings.Contains(bib.Body, key) {
			t.Errorf("bibliography is missing %s, so the citation renders as ?", key)
		}
	}
}

// A notepad screenshot must become a stored asset AND a figure, because that is
// the "assets from the notepad are integrated automatically" claim.
func TestReportSyncImportsNotepadScreenshots(t *testing.T) {
	s := withReportEngagement(t)
	mustCreateProject(t)

	png := onePixelPNG()
	rel, err := engagement.SaveScreenshot("test-eng", "proof.png", png)
	if err != nil {
		t.Fatalf("SaveScreenshot: %v", err)
	}
	note, err := engagement.AddNote("test-eng", engagement.Note{
		Screenshot: rel, Caption: "Rubeus output", Operator: "bob",
	})
	if err != nil {
		t.Fatalf("AddNote: %v", err)
	}

	rec := doReq(t, handleReportSync, http.MethodPost, "/api/report/sync", `{}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("sync: %d %s", rec.Code, rec.Body.String())
	}

	assets, err := s.ReportAssets()
	if err != nil {
		t.Fatalf("ReportAssets: %v", err)
	}
	if len(assets) != 1 {
		t.Fatalf("want 1 imported asset, got %d", len(assets))
	}
	a := assets[0]
	if a.Source != reportdoc.AssetSourceNotepad || a.Origin != note.ID {
		t.Errorf("asset provenance is wrong: source=%q origin=%q", a.Source, a.Origin)
	}
	if a.Mime != "image/png" {
		t.Errorf("asset mime = %q", a.Mime)
	}

	notes, err := s.ReportFile("generated/notes.tex")
	if err != nil {
		t.Fatalf("read notes: %v", err)
	}
	// \rdImage, not \includegraphics: the template's wrapper tests for the file
	// first, because \includegraphics on an asset the store has lost is a HARD
	// error in a real TeX engine — the operator loses the whole PDF over one
	// missing screenshot. The reference itself is what this check is about; the
	// second assertion pins the safer macro so a change back would be caught.
	if !strings.Contains(notes.Body, `\rdImage`) || !strings.Contains(notes.Body, a.Path) {
		t.Errorf("the screenshot was stored but never referenced:\n%s", notes.Body)
	}
	if strings.Contains(notes.Body, `\includegraphics`) {
		t.Error("a generated chapter calls \\includegraphics directly; a missing asset " +
			"would then stop a real engine with no PDF at all")
	}
	if !strings.Contains(notes.Body, "Rubeus output") {
		t.Error("the screenshot caption is missing")
	}

	// It must be servable, because the editor previews it.
	rec = doReq(t, handleReportAsset, http.MethodGet, "/api/report/asset?path="+a.Path, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET asset: %d %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "image/png" {
		t.Errorf("served Content-Type %q", ct)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error("asset served without nosniff")
	}
}

// Accepting a write to a generated file would be a lie: the next sync discards
// it. The refusal has to name the file and the alternative.
func TestReportFileRefusesWritingGeneratedFiles(t *testing.T) {
	withReportEngagement(t)
	mustCreateProject(t)

	for _, path := range []string{
		"config.tex", "generated/findings.tex", "bib/mitre_ttps.bib",
	} {
		rec := doReq(t, handleReportFile, http.MethodPost, "/api/report/file",
			mustJSON(t, map[string]string{"path": path, "body": "mine now"}))
		if rec.Code != http.StatusConflict {
			t.Errorf("writing %s returned %d, want 409", path, rec.Code)
			continue
		}
		if !strings.Contains(rec.Body.String(), path) {
			t.Errorf("the refusal for %s does not name the file: %s", path, rec.Body.String())
		}
	}
}

func TestReportFileValidatesPathsAndExtensions(t *testing.T) {
	withReportEngagement(t)
	mustCreateProject(t)

	bad := []struct{ path, why string }{
		{"../escape.tex", "traversal"},
		{"/etc/passwd", "absolute"},
		{`content\win.tex`, "backslash"},
		{"content/notes.txt", "wrong extension"},
		{"", "empty"},
	}
	for _, c := range bad {
		rec := doReq(t, handleReportFile, http.MethodPost, "/api/report/file",
			mustJSON(t, map[string]string{"path": c.path, "body": "x"}))
		if rec.Code == http.StatusOK {
			t.Errorf("accepted %s path %q", c.why, c.path)
		}
	}
	// main.tex must not be deletable: it is the entry point.
	rec := doReq(t, handleReportFileDelete, http.MethodPost, "/api/report/file/delete",
		mustJSON(t, map[string]string{"path": "main.tex"}))
	if rec.Code != http.StatusConflict {
		t.Errorf("deleting main.tex returned %d, want 409", rec.Code)
	}
}

// Settings are the "freely choose the company" surface, and saving them must
// rewrite config.tex immediately — a change the document does not show until an
// unrelated button is pressed looks like a bug.
func TestReportSettingsRewriteConfigImmediately(t *testing.T) {
	s := withReportEngagement(t)
	mustCreateProject(t)

	rec := doReq(t, handleReportSettings, http.MethodPost, "/api/report/settings",
		`{"branding":{"company":"Initech","color_primary":"#AABBCC","sections":{"appendix":false}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("settings: %d %s", rec.Code, rec.Body.String())
	}
	cfg, err := s.ReportFile("config.tex")
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	if !strings.Contains(cfg.Body, `\def\rdCompany{Initech}`) {
		t.Errorf("config.tex was not rewritten with the new company:\n%s", cfg.Body)
	}
	if !strings.Contains(cfg.Body, `\definecolor{rdprimary}{HTML}{AABBCC}`) {
		t.Error("the palette change did not reach config.tex")
	}
	if !strings.Contains(cfg.Body, `\def\rdShowAppendix{0}`) {
		t.Error("a disabled section did not reach config.tex")
	}

	// And it must come back out of the GET, or the form cannot round-trip.
	rec = doReq(t, handleReportSettings, http.MethodGet, "/api/report/settings", "")
	var got struct {
		Branding reportdoc.Branding `json:"branding"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Branding.Company != "Initech" || got.Branding.ColorPrimary != "#AABBCC" {
		t.Errorf("settings did not round-trip: %+v", got.Branding)
	}
	if on := got.Branding.Sections["appendix"]; on {
		t.Error("the disabled section came back enabled")
	}
}

// An asset upload is trusted by its BYTES, not its name — \includegraphics will
// reject a .png that is not one, and so must the API.
func TestReportAssetUploadChecksMagicBytes(t *testing.T) {
	withReportEngagement(t)
	mustCreateProject(t)

	rec := doReq(t, handleReportAsset, http.MethodPost, "/api/report/asset",
		mustJSON(t, map[string]string{
			"path":     "assets/logo.png",
			"data_b64": base64.StdEncoding.EncodeToString([]byte("#!/bin/sh\necho not an image\n")),
		}))
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("a shell script named .png returned %d, want 415", rec.Code)
	}

	rec = doReq(t, handleReportAsset, http.MethodPost, "/api/report/asset",
		mustJSON(t, map[string]string{
			"path":     "assets/logo.png",
			"data_b64": base64.StdEncoding.EncodeToString(onePixelPNG()),
		}))
	if rec.Code != http.StatusOK {
		t.Errorf("a real PNG returned %d: %s", rec.Code, rec.Body.String())
	}

	// An asset must live under assets/ so it cannot shadow a document file.
	rec = doReq(t, handleReportAsset, http.MethodPost, "/api/report/asset",
		mustJSON(t, map[string]string{
			"path":     "main.tex",
			"data_b64": base64.StdEncoding.EncodeToString(onePixelPNG()),
		}))
	if rec.Code == http.StatusOK {
		t.Error("an asset was accepted outside assets/")
	}
}

// A closed engagement is read-only everywhere else in this tree; a report is no
// exception, or a closed engagement's deliverable could be rewritten after the
// fact without reopening it.
func TestReportRefusesWritesOnAClosedEngagement(t *testing.T) {
	withReportEngagement(t)
	mustCreateProject(t)

	if _, err := engagement.Close("test-eng"); err != nil {
		t.Fatalf("close engagement: %v", err)
	}
	for name, call := range map[string]func() int{
		"file": func() int {
			return doReq(t, handleReportFile, http.MethodPost, "/api/report/file",
				mustJSON(t, map[string]string{"path": "content/40-narrative.tex", "body": "x"})).Code
		},
		"settings": func() int {
			return doReq(t, handleReportSettings, http.MethodPost, "/api/report/settings",
				`{"branding":{"company":"X"}}`).Code
		},
		"sync": func() int {
			return doReq(t, handleReportSync, http.MethodPost, "/api/report/sync", `{}`).Code
		},
	} {
		if code := call(); code != http.StatusConflict {
			t.Errorf("%s on a closed engagement returned %d, want 409", name, code)
		}
	}
}

// With no store (no engagement, no PSK, or a nosqlite build) every endpoint
// must answer 409 with a reason rather than pretending to work.
func TestReportAPI409WithoutAStore(t *testing.T) {
	mu.Lock()
	engStore = nil
	activeEngagement = ""
	mu.Unlock()

	for name, h := range map[string]http.HandlerFunc{
		"project":  handleReportProject,
		"settings": handleReportSettings,
		"file":     handleReportFile,
	} {
		rec := doReq(t, h, http.MethodGet, "/api/report/"+name, "")
		if rec.Code != http.StatusConflict {
			t.Errorf("%s returned %d without a store, want 409", name, rec.Code)
		}
	}
}

// ── helpers ──

func mustCreateProject(t *testing.T) {
	t.Helper()
	rec := doReq(t, handleReportCreate, http.MethodPost, "/api/report/create", `{}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create project: %d %s", rec.Code, rec.Body.String())
	}
}

// onePixelPNG is the smallest valid PNG, so asset tests exercise the real
// magic-byte path instead of a stub the checker would reject.
func onePixelPNG() []byte {
	return []byte{
		0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a,
		0x00, 0x00, 0x00, 0x0d, 'I', 'H', 'D', 'R',
		0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
		0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
		0x89, 0x00, 0x00, 0x00, 0x0a, 'I', 'D', 'A', 'T',
		0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05,
		0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00,
		0x00, 0x00, 'I', 'E', 'N', 'D', 0xae, 0x42, 0x60, 0x82,
	}
}

// Deriving the client name from the engagement directory is the LAST resort.
// When the engagement already has a client on file, that record carries the
// organisation's real, properly spelled name — and an operator who filled in
// the planner should not have to type it again into the report.
func TestReportBrandingPrefersTheClientOnFile(t *testing.T) {
	s := withReportEngagement(t)

	// With no client, derivation from the engagement name is correct.
	rec := doReq(t, handleReportProject, http.MethodGet, "/api/report/project", "")
	var before struct {
		Suggested map[string]string `json:"suggested"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &before); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if before.Suggested["company"] != "Test Eng" {
		t.Errorf("with no client on file, want the derived name, got %q", before.Suggested["company"])
	}

	// Add two clients and select the second in the plan: the planner's choice
	// must win over "the first one on file".
	for _, c := range []store.Client{
		{ID: "other", Company: "Someone Else GmbH"},
		{ID: "real", Company: "Nordbrücke Finanz AG"},
	} {
		if err := s.UpsertClient(c); err != nil {
			t.Fatalf("UpsertClient: %v", err)
		}
	}
	if err := s.SetPlan("client_id", "real"); err != nil {
		t.Fatalf("SetPlan: %v", err)
	}

	rec = doReq(t, handleReportProject, http.MethodGet, "/api/report/project", "")
	var after struct {
		Suggested map[string]string  `json:"suggested"`
		Branding  reportdoc.Branding `json:"branding"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &after); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if after.Suggested["company"] != "Nordbrücke Finanz AG" {
		t.Errorf("suggested company = %q, want the planner's client", after.Suggested["company"])
	}
	if after.Branding.Company != "Nordbrücke Finanz AG" {
		t.Errorf("branding company = %q, want the planner's client", after.Branding.Company)
	}

	// An explicit operator value still beats both.
	rec = doReq(t, handleReportSettings, http.MethodPost, "/api/report/settings",
		`{"branding":{"company":"What The Operator Typed"}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("settings: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, handleReportSettings, http.MethodGet, "/api/report/settings", "")
	var typed struct {
		Branding reportdoc.Branding `json:"branding"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &typed); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if typed.Branding.Company != "What The Operator Typed" {
		t.Errorf("the operator's own company was overridden by the client record: %q",
			typed.Branding.Company)
	}
}

// Two audit sinks exist and the report must read both. An engagement whose
// history lives only in the encrypted store (an imported or seeded dossier)
// reported ZERO exercised techniques, even though every stored event already
// carried its ATT&CK ids — measured on the reporting-seed demo.
func TestReportSyncCountsTechniquesFromTheStoreAudit(t *testing.T) {
	s := withReportEngagement(t)
	mustCreateProject(t)

	for _, e := range []store.AuditEntry{
		{Event: "command", Actor: "alice", Command: "spearphish", Techniques: []string{"T1534"}},
		{Event: "command", Actor: "bob", Command: "lateral", Techniques: []string{"T1021.002", "T1078"}},
		{Event: "command", Actor: "bob", Command: "lateral", Techniques: []string{"T1021.002"}},
	} {
		if err := s.LogEvent(e); err != nil {
			t.Fatalf("LogEvent: %v", err)
		}
	}

	rec := doReq(t, handleReportSync, http.MethodPost, "/api/report/sync", `{}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("sync: %d %s", rec.Code, rec.Body.String())
	}
	var res struct {
		Stats []string `json:"stats"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("decode: %v", err)
	}
	for _, s := range res.Stats {
		if strings.Contains(s, "technique") && strings.HasPrefix(s, "0 ") {
			t.Errorf("sync reported %q while the store holds three audited events with ATT&CK ids", s)
		}
	}

	ttps, err := s.ReportFile("generated/ttps.tex")
	if err != nil {
		t.Fatalf("read ttps: %v", err)
	}
	// Each id must appear, with its resolved NAME (an id the reader cannot
	// interpret is the thing the mapping exists to avoid)…
	for _, want := range []string{"T1534", "T1021.002", "T1078", "Lateral Movement"} {
		if !strings.Contains(ttps.Body, want) {
			t.Errorf("generated/ttps.tex is missing %q:\n%s", want, ttps.Body)
		}
	}
	// …and the repeated technique must be counted twice, not listed twice.
	if n := strings.Count(ttps.Body, "T1021.002"); n != 1 {
		t.Errorf("T1021.002 appears %d times; it should be one row with a count of 2", n)
	}
	if !strings.Contains(ttps.Body, "& 2 \\\\") {
		t.Errorf("the repeated technique's count is not 2:\n%s", ttps.Body)
	}
}
