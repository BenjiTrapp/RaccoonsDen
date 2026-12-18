package main

// The compile half of the report engine: turning the stored project into a PDF,
// and the project into a .zip.
//
// WHY A SEPARATE FILE. reportapi.go is the document's CRUD; this is its build.
// They have different failure modes — a save either works or does not, a
// compile half-works all the time — and different security surfaces: this is
// the only place in the report engine that runs another program or writes the
// deliverable to a filesystem.
//
// THE RULE THIS FILE EXISTS TO ENFORCE: every artifact names its engine. The
// built-in Go renderer and a real TeX distribution do not produce the same
// document, above all not the same pagination. So the engine goes into the
// store with the PDF, into the API response, into the export README and into
// the UI — and a stale preview says it is stale instead of looking current.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/reportdoc"
	"internal/sync-mesh/pkg/store"
	"internal/sync-mesh/pkg/texpdf"
)

func registerReportCompileAPI(mux *http.ServeMux) {
	mux.HandleFunc("/api/report/engines", handleReportEngines)
	mux.HandleFunc("/api/report/compile", handleReportCompile)
	mux.HandleFunc("/api/report/pdf", handleReportPDF)
	mux.HandleFunc("/api/report/export", handleReportExport)
	mux.HandleFunc("/api/report/template", handleReportTemplate)
	mux.HandleFunc("/api/report/template/update", handleReportTemplateUpdate)
}

// ── GET /api/report/template ──
//
// How far this project's template is from the engine's.
//
// WHY THIS ENDPOINT EXISTS. A project is scaffolded once and never again: Sync
// rewrites config.tex, the bibliography and generated/*, and deliberately
// nothing else, because an operator's prose must never be overwritten. The
// side effect went unnoticed for several releases — preamble.tex is MACHINERY,
// not prose, and the same rule froze it. A project created before a template
// fix simply does not have it, and nobody finds out until a figure renders
// differently or a missing image takes down a compile that should have
// degraded to one line.
//
// This answers it out loud. It changes nothing.
func handleReportTemplate(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	name := getActiveEngagement()
	if name == "" {
		writeErr(w, http.StatusConflict, "no active engagement")
		return
	}
	proj, err := s.ReportProjectGet()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !proj.Exists {
		writeJSON(w, map[string]interface{}{"exists": false})
		return
	}

	rep, err := reportDrift(s, name)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, map[string]interface{}{
		"exists": true,
		"drift":  rep,
		"note": "Prose chapters are yours and are never refreshed by default. " +
			"preamble.tex and main.tex are the engine's machinery: nobody writes " +
			"a report in them, and they were frozen only because they are not " +
			"generated from engagement data.",
	})
}

// ── POST /api/report/template/update ──  {paths:[…], force?:bool}
//
// Rewrites the named files from the current template. EXPLICIT BY CONSTRUCTION:
// it takes a list, never a wildcard, and refuses a file the operator has edited
// unless force says otherwise.
//
// The one thing worse than a stale preamble is a console that silently replaced
// a chapter somebody spent a day on, so there is no "update everything" and no
// automatic run on open.
func handleReportTemplateUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	name, err := reportEngagementOpen()
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}

	var body struct {
		Paths []string `json:"paths"`
		Force bool     `json:"force"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if len(body.Paths) == 0 {
		writeErr(w, http.StatusBadRequest,
			"name the files to refresh — there is deliberately no \"update everything\"")
		return
	}

	rep, err := reportDrift(s, name)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	state := map[string]reportdoc.DriftEntry{}
	for _, e := range rep.Entries {
		state[e.Path] = e
	}

	// Refuse the whole request rather than half of it: a partial refresh leaves
	// a preamble from one version and a main.tex from another, which is a
	// combination nobody tested.
	for _, p := range body.Paths {
		e, known := state[p]
		if !known {
			writeErr(w, http.StatusBadRequest, p+" is not a file of this project")
			return
		}
		if e.State == reportdoc.DriftCurrent {
			continue // a no-op is not an error
		}
		if !e.Refreshable() && !body.Force {
			// The two refusals are different claims and must not be worded the
			// same. "Edited" is known: the body no longer matches the template
			// fingerprint, so there IS operator work in there. "Unknown" is the
			// absence of a claim — the project predates the fingerprint, so the
			// difference cannot be attributed either way. Telling an operator
			// they changed a file they never touched teaches them to ignore the
			// warning, which is how the next real one gets clicked through.
			reason := fmt.Sprintf("%s has been changed since it was scaffolded — "+
				"refreshing it would discard that work.", p)
			switch e.State {
			case reportdoc.DriftUnknown:
				reason = fmt.Sprintf("%s differs from the template, but this project "+
					"was created before the engine recorded where files came from, "+
					"so there is no way to tell an edit of yours from the template "+
					"having moved on.", p)
			case reportdoc.DriftYours:
				reason = fmt.Sprintf("%s is prose and no longer the placeholder it "+
					"was scaffolded as — it is your chapter, and the engine tracks "+
					"no template for what you wrote there.", p)
			}
			writeErr(w, http.StatusConflict, reason+
				" Pass force to do it anyway, after copying out what you want to keep.")
			return
		}
	}

	files, err := reportdoc.TemplateBodies(body.Paths, loadBranding(s, name))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.ReportFilesPut(toStoreFiles(files), operatorName); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	// AND THEN RE-SYNC, because the preamble and config.tex are two halves of
	// ONE contract: the preamble USES macros and colours that config.tex
	// DEFINES, and a template that moved on can have moved that contract.
	//
	// This is not a precaution, it is a defect that was reproduced. Refreshing
	// the demo project's preamble on its own left it referencing \textcolor
	// {rdtlp} — a colour only the current generator emits — against a
	// config.tex written before that colour existed. The built-in renderer did
	// not care and reported 20 pages with no errors; tectonic died with
	// "Undefined color `rdtlp'". The operator would have been handed a broken
	// project by a button labelled "refresh", with the breakage in a file they
	// are not supposed to edit.
	//
	// Sync is the right tool and is safe here: it owns exactly the generated
	// files and never touches prose. A sync failure does not undo the refresh —
	// the files written above are the current template, which is what was
	// asked for — but it IS reported, because a project whose halves disagree
	// must not look like a success.
	var syncWarnings []string
	in, warn := buildSyncInput(s, name, false)
	res := reportdoc.Sync(in)
	syncWarnings = append(syncWarnings, warn...)
	syncWarnings = append(syncWarnings, res.Warnings...)
	if err := s.ReportFilesPut(toStoreFiles(res.Files), operatorName); err != nil {
		writeErr(w, http.StatusInternalServerError, "the template was refreshed but "+
			"the generated files could not be rewritten, so the project's halves "+
			"now disagree: "+err.Error())
		return
	}

	// An updated template means the compiled PDF no longer matches its source;
	// the staleness check already covers that, because the source hash changed.
	if auditLog != nil {
		auditLog.Log(audit.EventExternalTool, "", "report-template-update",
			fmt.Sprintf("files=%d force=%v", len(files), body.Force))
	}

	after, err := reportDrift(s, name)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	paths := make([]string, 0, len(files))
	for _, f := range files {
		paths = append(paths, f.Path)
	}
	writeJSON(w, map[string]interface{}{
		"ok":      true,
		"updated": paths,
		"drift":   after,
		// Named so the pane can say the generated half was rewritten too. An
		// operator who sees only "preamble.tex updated" has no way to know the
		// bibliography and config.tex moved with it.
		"resynced": true,
		"warnings": syncWarnings,
	})
}

// reportDrift builds the comparison for the active project.
func reportDrift(s *store.Store, engagement string) (reportdoc.DriftReport, error) {
	rows, err := s.ReportFiles()
	if err != nil {
		return reportdoc.DriftReport{}, err
	}
	stored := make([]reportdoc.StoredFile, 0, len(rows))
	for _, f := range rows {
		stored = append(stored, reportdoc.StoredFile{
			Path: f.Path, Kind: reportdoc.Kind(f.Kind),
			Body: f.Body, TmplHash: f.TmplHash,
		})
	}
	return reportdoc.Drift(stored, loadBranding(s, engagement))
}

// ── GET /api/report/engines ──
//
// What this machine can typeset with. The built-in renderer is always first and
// is the default; an external engine appears only if it is actually installed,
// so the UI offers a choice that cannot fail at the moment it is used.
func handleReportEngines(w http.ResponseWriter, r *http.Request) {
	engines := texpdf.DetectEngines()
	out := make([]map[string]interface{}, 0, len(engines))
	for _, e := range engines {
		out = append(out, map[string]interface{}{
			"name":     e.Name,
			"external": e.External(),
			"path":     e.Path,
			"version":  e.Version,
		})
	}
	resp := map[string]interface{}{
		"engines": out,
		"default": texpdf.EngineBuiltin,
		"note": "The built-in renderer needs no TeX installation and cannot execute " +
			"anything. An external engine typesets better but produces a different " +
			"document — different pagination above all.",
	}
	// The project's packages belong to THIS question, not to a separate one:
	// "what can be rendered here" is answered by the engines available AND by
	// what the document asks for. An operator looking at the engine list is
	// deciding exactly that.
	if s := getStore(); s != nil {
		if files, _, err := reportSources(s); err == nil && len(files) > 0 {
			resp["packages"] = texpdf.Packages(files)
		}
	}
	writeJSON(w, resp)
}

// ── POST /api/report/compile ──  {engine?: "built-in"|"tectonic"|…}
//
// Compiles and stores the result. Answers with the log and the diagnostics
// rather than only a status, because a compile an operator cannot inspect is a
// compile they cannot fix.
func handleReportCompile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	// A compile is allowed on a CLOSED engagement, unlike every write in
	// reportapi.go: producing the PDF of a finished engagement is exactly what
	// an operator does after closing it, and rendering changes nothing. The
	// store write it performs is the build row, which is derived data.
	name := getActiveEngagement()
	if name == "" {
		writeErr(w, http.StatusConflict,
			"no active engagement — pick one in Settings ▸ Engagement first")
		return
	}

	var req struct {
		Engine string `json:"engine"`
	}
	if r.Body != nil {
		json.NewDecoder(r.Body).Decode(&req)
	}

	engine, err := texpdf.FindEngine(req.Engine)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	files, assets, err := reportSources(s)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if len(files) == 0 {
		writeErr(w, http.StatusConflict,
			"no report project for this engagement — create one first")
		return
	}

	opt := texpdf.DefaultOptions()
	opt.Files = files
	opt.Assets = assets
	opt.Entry = reportdoc.MainTeX
	// The paper size the project was scaffolded with decides the page box; the
	// built-in renderer has no \documentclass to read it from.
	if b := loadBranding(s, name); strings.EqualFold(b.Paper, "letterpaper") {
		opt.Paper = texpdf.Letter
	}

	res, cErr := texpdf.Compile(engine, opt)
	if cErr != nil {
		// The log still goes back: an external engine that failed wrote the
		// reason into it, and withholding it would make this endpoint less
		// useful than running the command by hand.
		writeJSON(w, map[string]interface{}{
			"ok":     false,
			"engine": engine.Name,
			"error":  cErr.Error(),
			"log":    res.Log,
			// The diagnostics matter MOST on a failed compile: that is when an
			// operator needs the line, not the log.
			"diagnostics": res.Diagnostics,
		})
		return
	}

	build := store.ReportBuild{
		PDF: res.PDF, Engine: res.Engine, EngineVersion: res.EngineVersion,
		Pages: res.Pages, Log: res.Log,
		SourceHash: reportSourceHash(files, assets),
		BuiltBy:    operatorName,
	}
	if err := s.ReportBuildPut(build); err != nil {
		writeErr(w, http.StatusInternalServerError, "storing the PDF: "+err.Error())
		return
	}
	if err := s.ReportProjectMarkCompiled(res.Engine); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// An EXTERNAL engine is a program this console ran; that belongs in the
	// audit log next to every other external tool, so a defender reading the
	// log sees what executed and a reviewer can match it to the artifact. The
	// built-in renderer executes nothing and is not an external-tool event.
	if auditLog != nil && engine.External() {
		auditLog.Log(audit.EventExternalTool, "", "report-compile "+engine.Name,
			fmt.Sprintf("pages=%d bytes=%d", res.Pages, len(res.PDF)))
	}

	writeJSON(w, map[string]interface{}{
		"ok":             true,
		"engine":         res.Engine,
		"engine_version": res.EngineVersion,
		"pages":          res.Pages,
		"size":           len(res.PDF),
		"ms":             res.Duration.Milliseconds(),
		"unsupported":    res.Unsupported,
		"warnings":       res.Warnings,
		"diagnostics":    res.Diagnostics,
		"log":            res.Log,
		"source_hash":    build.SourceHash,
	})
}

// ── GET /api/report/pdf ──  the stored PDF
//
// ?meta=1 returns the build record without the bytes, including whether it is
// stale. Inline rather than as an attachment so the card can show it in an
// <iframe>; ?download=1 switches to an attachment with a filename built from
// the assessment ID.
func handleReportPDF(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	build, err := s.ReportBuildGet()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	if r.URL.Query().Get("meta") == "1" {
		resp := map[string]interface{}{"build": build}
		if build.Exists {
			files, assets, err := reportSources(s)
			if err == nil {
				resp["stale"] = reportSourceHash(files, assets) != build.SourceHash
			}
		}
		writeJSON(w, resp)
		return
	}

	if !build.Exists {
		writeErr(w, http.StatusNotFound, "no compiled PDF yet — press Compile")
		return
	}
	pdf, err := s.ReportBuildPDF()
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}

	name := reportArtifactName(s, getActiveEngagement(), "pdf")
	w.Header().Set("Content-Type", "application/pdf")
	// The deliverable must not sit in a shared cache, and a PDF viewer that
	// re-requests it must get the current build rather than the one from
	// before the last compile.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Report-Engine", build.Engine)
	disp := "inline"
	if r.URL.Query().Get("download") == "1" {
		disp = "attachment"
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf("%s; filename=%q", disp, name))
	w.Write(pdf)
}

// ── GET /api/report/export ──  the project as a .zip
//
// ?pdf=1 includes the compiled PDF. This is the one path on which the
// deliverable leaves the encrypted store in plaintext, which the archive's own
// README says out loud.
func handleReportExport(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	name := getActiveEngagement()
	if name == "" {
		writeErr(w, http.StatusConflict, "no active engagement")
		return
	}
	files, assets, err := reportSources(s)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if len(files) == 0 {
		writeErr(w, http.StatusConflict, "no report project for this engagement")
		return
	}

	in := reportdoc.ExportInput{
		Files: files, Assets: assets,
		Branding: loadBranding(s, name), Engagement: name,
		Now: time.Now(),
	}
	if r.URL.Query().Get("pdf") == "1" {
		if build, err := s.ReportBuildGet(); err == nil && build.Exists {
			if pdf, err := s.ReportBuildPDF(); err == nil {
				in.PDF = pdf
				in.Engine = build.Engine
			}
		}
	}

	zipped, err := reportdoc.Zip(in)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// An export is the one moment the deliverable leaves the encrypted store
	// in plaintext. That is worth a log line whether or not anything went
	// wrong, because "who took the client's unredacted findings out of the
	// store, and when" is a question an engagement may have to answer.
	if auditLog != nil {
		auditLog.Log(audit.EventFileDownload, "", "report-export",
			fmt.Sprintf("files=%d assets=%d pdf=%v bytes=%d",
				len(files), len(assets), len(in.PDF) > 0, len(zipped)))
	}

	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q",
		reportArtifactName(s, name, "zip")))
	w.Write(zipped)
}

// ── helpers ──

// reportSources reads the project out of the store in the shape the renderer
// and the exporter both want.
func reportSources(s *store.Store) (map[string]string, map[string][]byte, error) {
	rows, err := s.ReportFiles()
	if err != nil {
		return nil, nil, err
	}
	files := make(map[string]string, len(rows))
	for _, f := range rows {
		files[f.Path] = f.Body
	}
	list, err := s.ReportAssets()
	if err != nil {
		return nil, nil, err
	}
	assets := make(map[string][]byte, len(list)+1)
	// The bundled cover logo, unless the project carries its own. Injected here
	// rather than written into the store at scaffold time: the store holds what
	// the OPERATOR put there, and a default that silently became a stored asset
	// would survive a re-branding that meant to remove it.
	assets[reportdoc.DefaultLogoPath] = reportdoc.DefaultLogo()
	for _, a := range list {
		data, _, err := s.ReportAssetBytes(a.Path)
		if err != nil {
			// A missing asset is not worth refusing the whole compile for: the
			// renderer draws a labelled placeholder and warns, which is more
			// useful than no document.
			continue
		}
		assets[a.Path] = data
	}
	return files, assets, nil
}

// reportSourceHash fingerprints the project so a preview can tell whether it
// still matches. Paths are sorted and both name and content are hashed, so a
// rename with identical content changes the hash — because it changes the
// document (an \input points at a path, not at a body).
func reportSourceHash(files map[string]string, assets map[string][]byte) string {
	h := sha256.New()
	paths := make([]string, 0, len(files)+len(assets))
	for p := range files {
		paths = append(paths, p)
	}
	for p := range assets {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		fmt.Fprintf(h, "%s\x00", p)
		if body, ok := files[p]; ok {
			fmt.Fprintf(h, "%d\x00", len(body))
			h.Write([]byte(body))
			continue
		}
		fmt.Fprintf(h, "%d\x00", len(assets[p]))
		h.Write(assets[p])
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// reportArtifactName builds the download filename from the assessment ID, so a
// client receiving three reports can tell them apart without opening them.
func reportArtifactName(s *store.Store, engagement, ext string) string {
	base := "report"
	if engagement != "" {
		b := loadBranding(s, engagement)
		if id := strings.TrimSpace(b.Assessment); id != "" {
			base = id
		} else if c := strings.TrimSpace(b.CompanyShort); c != "" {
			base = c
		}
	}
	return safeFilename(base) + "." + ext
}

// safeFilename keeps a Content-Disposition filename to characters that every
// filesystem and every browser agree on. A client's organisation name can
// contain a slash, a quote or a newline, and any of the three turns a download
// header into something other than a filename.
func safeFilename(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-' || r == '_' || r == '.':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-._")
	if out == "" {
		return "report"
	}
	if len(out) > 80 {
		out = out[:80]
	}
	return out
}
