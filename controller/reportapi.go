package main

// HTTP API for the LaTeX report engine (docs/REPORT_ENGINE_BLUEPRINT.md).
//
// Mounted under /api/report/* by registerReportAPI. Loopback-only, same posture
// as the rest of the console API. Every handler resolves the per-engagement
// encrypted store and answers 409 with a reason when there is none, so the UI
// can render an actionable hint instead of an empty panel.
//
// The project lives entirely inside the encrypted store. There is no working
// tree on disk: the report is the one artifact that deliberately contains the
// client's name, the unredacted finding text and the screenshots, and a
// plaintext directory beside the database would quietly undo the reason the
// database is encrypted. Files reach a filesystem only through an explicit
// export, which lands with the compiler in layer 5.
//
// WHAT THIS API REFUSES, AND WHY:
//   - writing a generated file (config.tex, generated/*, bib/*): the next sync
//     would discard the edit, so accepting it would be a lie. 409 + the reason.
//   - a path that is not canonical, relative and inside the project: paths
//     reach a filesystem on export, so they are validated here.
//   - a project in a closed engagement: a closed engagement is read-only
//     everywhere else in this tree, and a report is no exception.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"sort"
	"strings"

	"internal/sync-mesh/pkg/attack"
	"internal/sync-mesh/pkg/engagement"
	"internal/sync-mesh/pkg/reportdoc"
	"internal/sync-mesh/pkg/store"
)

// reportAssetCap bounds one stored asset. Screenshots come from the notepad,
// which already caps at 8 MiB; an operator upload gets the same ceiling.
const reportAssetCap = 8 << 20

// reportBodyCap bounds a file write. A LaTeX chapter is kilobytes; a megabyte
// is already pathological and almost certainly a paste accident.
const reportBodyCap = 1 << 20

func registerReportAPI(mux *http.ServeMux) {
	mux.HandleFunc("/api/report/project", handleReportProject)
	mux.HandleFunc("/api/report/create", handleReportCreate)
	mux.HandleFunc("/api/report/delete", handleReportDelete)
	mux.HandleFunc("/api/report/file", handleReportFile)
	mux.HandleFunc("/api/report/file/delete", handleReportFileDelete)
	mux.HandleFunc("/api/report/settings", handleReportSettings)
	mux.HandleFunc("/api/report/sync", handleReportSync)
	mux.HandleFunc("/api/report/asset", handleReportAsset)
	mux.HandleFunc("/api/report/asset/delete", handleReportAssetDelete)
}

// ── GET /api/report/project ──
//
// The whole project in one round trip: header, branding, every text file with
// its body, and the asset list without bytes. The editor wants it all at once
// (a few hundred kilobytes) because that is what lets it keep working — and
// keep a browser-session draft — when the socket drops.
func handleReportProject(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	proj, err := s.ReportProjectGet()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	name := getActiveEngagement()

	resp := map[string]interface{}{
		"active":   name,
		"exists":   proj.Exists,
		"project":  proj,
		"branding": loadBranding(s, name),
		"sections": reportdoc.SectionKeys,
	}
	if !proj.Exists {
		// Offer the derived defaults so the create dialog can show what it
		// WOULD use, as a placeholder rather than as typed input.
		resp["suggested"] = map[string]string{
			"company":    suggestedCompany(s, name),
			"assessment": reportdoc.DeriveAssessmentID(name),
		}
		writeJSON(w, resp)
		return
	}

	files, err := s.ReportFiles()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	assets, err := s.ReportAssets()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp["files"] = files
	resp["assets"] = assets
	// Live co-editing state per file: how many editors are in it and how long
	// its operation log has grown. The editor shows both — the first so an
	// operator knows before typing that somebody else is in the same chapter,
	// the second because an unbounded log is this layer's known rest-gap and
	// hiding it would not make it smaller.
	live := map[string]interface{}{}
	for _, f := range files {
		if st := reportLiveStats(f.Path); st != nil {
			live[f.Path] = st
		}
	}
	resp["live"] = live
	writeJSON(w, resp)
}

// ── POST /api/report/create ──  {branding?:{…}, force?:bool}
//
// Scaffolds a complete, immediately compilable project. Refuses to clobber an
// existing one unless force is set, because the project holds authored prose.
func handleReportCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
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
		Branding *reportdoc.Branding `json:"branding"`
		Force    bool                `json:"force"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}

	proj, err := s.ReportProjectGet()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if proj.Exists && !body.Force {
		writeErr(w, http.StatusConflict,
			"a report project already exists for this engagement — "+
				"open it, or pass force to replace it (this discards authored prose)")
		return
	}
	if proj.Exists && body.Force {
		if err := s.ReportProjectDelete(); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	b := reportdoc.Branding{}
	if body.Branding != nil {
		b = *body.Branding
	}
	b.Engagement = name
	if strings.TrimSpace(b.Author) == "" {
		b.Author = operatorName
	}
	b.Normalize(name)

	files, err := reportdoc.Scaffold(b)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "scaffold: "+err.Error())
		return
	}
	if err := saveBranding(s, b); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.ReportFilesPut(toStoreFiles(files), operatorName); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, map[string]interface{}{
		"ok":    true,
		"files": len(files),
		"note": "project created from the clean-room template; " +
			"press Sync to fill the generated sections from this engagement",
	})
}

// ── POST /api/report/delete ──
func handleReportDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
		return
	}
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	if err := s.ReportProjectDelete(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// ── /api/report/file ──  GET ?path=… → {file}   POST {path, body} → save
func handleReportFile(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		path := strings.TrimSpace(r.URL.Query().Get("path"))
		if err := reportdoc.ValidPath(path); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		f, err := s.ReportFile(path)
		if err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, map[string]interface{}{"file": f})

	case http.MethodPost:
		if _, err := reportEngagementOpen(); err != nil {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		var body struct {
			Path string `json:"path"`
			Body string `json:"body"`
			// Kind is accepted only when creating a new file, and only as
			// "authored" — the API does not let a client invent a generated
			// file that Sync does not own.
			Kind string `json:"kind"`
		}
		if err := decodeBody(r, &body); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
		path := strings.TrimSpace(body.Path)
		if err := reportdoc.ValidPath(path); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if len(body.Body) > reportBodyCap {
			writeErr(w, http.StatusRequestEntityTooLarge,
				fmt.Sprintf("file body is %d bytes (cap %d)", len(body.Body), reportBodyCap))
			return
		}
		if reportdoc.IsGenerated(path) {
			writeErr(w, http.StatusConflict,
				"refusing to write "+path+": it is generated from the engagement's "+
					"data and the next Sync would discard the edit — change the source instead "+
					"(the notepad, the findings register, the Attack Flow designer, or Report ▸ Settings)")
			return
		}
		if !strings.HasSuffix(path, ".tex") && !strings.HasSuffix(path, ".bib") {
			writeErr(w, http.StatusBadRequest,
				"a report file must be .tex or .bib (images go through /api/report/asset)")
			return
		}
		v, err := s.ReportFilePut(path, string(reportdoc.KindAuthored), body.Body, operatorName)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, map[string]interface{}{"ok": true, "path": path, "version": v})

	default:
		writeErr(w, http.StatusMethodNotAllowed, "GET or POST")
	}
}

// ── POST /api/report/file/delete ──  {path}
func handleReportFileDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
		return
	}
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	var body struct {
		Path string `json:"path"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	path := strings.TrimSpace(body.Path)
	if err := reportdoc.ValidPath(path); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// main.tex is the compiler's entry point; deleting it leaves a project that
	// cannot build and no obvious way back.
	if path == reportdoc.MainTeX {
		writeErr(w, http.StatusConflict,
			"refusing to delete main.tex — it is the document's entry point")
		return
	}
	if err := s.ReportFileDelete(path); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// ── /api/report/settings ──  GET → {branding}   POST {branding} → set
//
// Saving settings rewrites config.tex immediately, so the document reflects the
// change without a full sync. This is the "the company is freely choosable in
// the engagement settings" path.
func handleReportSettings(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	name := getActiveEngagement()

	switch r.Method {
	case http.MethodGet:
		writeJSON(w, map[string]interface{}{
			"branding": loadBranding(s, name),
			"sections": reportdoc.SectionKeys,
			"suggested": map[string]string{
				"company":    suggestedCompany(s, name),
				"assessment": reportdoc.DeriveAssessmentID(name),
			},
		})

	case http.MethodPost:
		if _, err := reportEngagementOpen(); err != nil {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		var body struct {
			Branding reportdoc.Branding `json:"branding"`
		}
		if err := decodeBody(r, &body); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
		b := body.Branding
		b.Engagement = name
		b.Normalize(name)
		if err := saveBranding(s, b); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		// Regenerate config.tex now: a settings change the document does not
		// show until an unrelated button is pressed looks like a bug.
		if proj, err := s.ReportProjectGet(); err == nil && proj.Exists {
			if _, err := s.ReportFilePut(reportdoc.ConfigTeX,
				string(reportdoc.KindGenerated), b.TexConfig(), operatorName); err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
		writeJSON(w, map[string]interface{}{"ok": true, "branding": b})

	default:
		writeErr(w, http.StatusMethodNotAllowed, "GET or POST")
	}
}

// ── POST /api/report/sync ──  {full_bib?:bool}
//
// The asset-integration path: notepad screenshots, the Attack Flow graph, the
// Threat Box, the findings register, ATT&CK counts and IOCs all become
// generated/*.tex, and the screenshots become stored assets.
func handleReportSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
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
	proj, err := s.ReportProjectGet()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !proj.Exists {
		writeErr(w, http.StatusConflict, "no report project for this engagement — create one first")
		return
	}

	var body struct {
		FullBib bool `json:"full_bib"`
	}
	_ = decodeBody(r, &body) // an empty body is a valid sync request

	in, warn := buildSyncInput(s, name, body.FullBib)
	res := reportdoc.Sync(in)
	res.Warnings = append(warn, res.Warnings...)

	if err := s.ReportFilesPut(toStoreFiles(res.Files), operatorName); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Notepad screenshots are replaced wholesale, so a deleted note's image
	// does not linger. An operator's own uploads carry a different source and
	// are untouched.
	if err := s.ReportAssetsDeleteBySource(reportdoc.AssetSourceNotepad); err != nil {
		res.Warnings = append(res.Warnings, "could not retire old notepad assets: "+err.Error())
	}
	stored := 0
	for _, a := range res.Assets {
		if err := s.ReportAssetPut(store.ReportAsset{
			Path: a.Path, Mime: a.Mime, Bytes: a.Bytes, Source: a.Source, Origin: a.Origin,
		}); err != nil {
			res.Warnings = append(res.Warnings,
				fmt.Sprintf("could not store %s: %v", a.Path, err))
			continue
		}
		stored++
	}
	if err := s.ReportProjectMarkSynced(); err != nil {
		res.Warnings = append(res.Warnings, err.Error())
	}

	paths := make([]string, 0, len(res.Files))
	for _, f := range res.Files {
		paths = append(paths, f.Path)
	}
	writeJSON(w, map[string]interface{}{
		"ok":       true,
		"files":    paths,
		"assets":   stored,
		"stats":    res.Stats,
		"warnings": res.Warnings,
	})
}

// ── /api/report/asset ──  GET ?path=… → raw bytes   POST {path, data_b64} → store
func handleReportAsset(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		path := strings.TrimSpace(r.URL.Query().Get("path"))
		if err := reportdoc.ValidPath(path); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		b, mime, err := s.ReportAssetBytes(path)
		if err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		w.Header().Set("Content-Type", mime)
		// The asset is report content: never cached by an intermediary, and
		// never sniffed into something executable.
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Write(b)

	case http.MethodPost:
		if _, err := reportEngagementOpen(); err != nil {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		var body struct {
			Path string `json:"path"`
			Data string `json:"data_b64"`
		}
		if err := decodeBody(r, &body); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
		path := strings.TrimSpace(body.Path)
		if err := reportdoc.ValidPath(path); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if !strings.HasPrefix(path, reportdoc.AssetDir) {
			writeErr(w, http.StatusBadRequest,
				"an asset path must start with "+reportdoc.AssetDir)
			return
		}
		raw, err := base64.StdEncoding.DecodeString(body.Data)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "data_b64 is not valid base64: "+err.Error())
			return
		}
		if len(raw) == 0 {
			writeErr(w, http.StatusBadRequest, "empty asset")
			return
		}
		if len(raw) > reportAssetCap {
			writeErr(w, http.StatusRequestEntityTooLarge,
				fmt.Sprintf("asset is %d bytes (cap %d)", len(raw), reportAssetCap))
			return
		}
		// Trust the bytes, not the name: \includegraphics will reject a file
		// whose content is not an image, and so does this.
		mime, ok := sniffImageMime(raw)
		if !ok {
			writeErr(w, http.StatusUnsupportedMediaType,
				"not a recognised image (want PNG, JPEG, GIF or WEBP)")
			return
		}
		if err := s.ReportAssetPut(store.ReportAsset{
			Path: path, Mime: mime, Bytes: raw, Source: "upload",
		}); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, map[string]interface{}{"ok": true, "path": path, "mime": mime, "size": len(raw)})

	default:
		writeErr(w, http.StatusMethodNotAllowed, "GET or POST")
	}
}

// ── POST /api/report/asset/delete ──  {path}
func handleReportAssetDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
		return
	}
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	var body struct {
		Path string `json:"path"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if err := reportdoc.ValidPath(strings.TrimSpace(body.Path)); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.ReportAssetDelete(body.Path); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// ── helpers ──

// reportEngagementOpen returns the active engagement name, refusing when there
// is none or when it is closed. A closed engagement is read-only everywhere
// else in this tree and a report is no exception — reopen it to keep writing.
func reportEngagementOpen() (string, error) {
	name := getActiveEngagement()
	if name == "" {
		return "", fmt.Errorf("no active engagement — pick one in Settings ▸ Engagement first")
	}
	cfg, err := engagement.Open(name)
	if err != nil {
		return "", err
	}
	if cfg.Status == engagement.StatusClosed {
		return "", fmt.Errorf("engagement %q is closed (read-only) — reopen it to edit the report", name)
	}
	return name, nil
}

// loadBranding reads the stored Branding, normalising it so the UI always gets
// a complete object (and so a project created before a field existed picks up
// its default instead of rendering blank).
func loadBranding(s *store.Store, name string) reportdoc.Branding {
	var b reportdoc.Branding
	if proj, err := s.ReportProjectGet(); err == nil && strings.TrimSpace(proj.Branding) != "" {
		if err := json.Unmarshal([]byte(proj.Branding), &b); err != nil {
			// A corrupt branding document must not make the card unopenable:
			// fall back to defaults, which the operator can then re-save.
			b = reportdoc.Branding{}
		}
	}
	b.Engagement = name
	// Derivation from the engagement name is the LAST resort, not the first.
	// If the engagement already has a client on file, that record carries the
	// organisation's real, properly spelled name — "Nordbrücke Finanz AG" beats
	// "Demo Nordbruecke" derived from a directory name, and an operator who
	// filled in the planner should not have to type it again.
	if strings.TrimSpace(b.Company) == "" {
		b.Company = suggestedCompany(s, name)
	}
	b.Normalize(name)
	return b
}

// suggestedCompany is the best available default for the client organisation:
// the planner's selected client, else the first client on file, else derived
// from the engagement name. Returns "" only when none of those exist.
func suggestedCompany(s *store.Store, name string) string {
	clients, err := s.Clients()
	if err == nil && len(clients) > 0 {
		chosen := clients[0]
		if plan, err := s.GetPlan(); err == nil {
			if id := plan["client_id"]; id != "" {
				for _, c := range clients {
					if c.ID == id {
						chosen = c
						break
					}
				}
			}
		}
		if strings.TrimSpace(chosen.Company) != "" {
			return chosen.Company
		}
	}
	return reportdoc.DeriveCompany(name)
}

func saveBranding(s *store.Store, b reportdoc.Branding) error {
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	return s.ReportProjectSetBranding(string(raw))
}

// toStoreFiles converts generator output into store rows.
//
// IT RECORDS THE TEMPLATE FINGERPRINT, and that is the point: every row written
// here came from the template, so its hash is the template's. An operator's own
// save goes through ReportFilePut, which does not touch the column — so a
// fingerprint that no longer matches the body means somebody edited the file.
// That asymmetry is what lets "behind the engine" be told from "the operator
// wrote something here", which no amount of comparing bodies can do.
func toStoreFiles(files []reportdoc.File) []store.ReportFile {
	out := make([]store.ReportFile, 0, len(files))
	for _, f := range files {
		out = append(out, store.ReportFile{
			Path: f.Path, Kind: string(f.Kind), Body: f.Body,
			TmplHash: reportdoc.TemplateHash(f.Body),
		})
	}
	return out
}

// sniffImageMime identifies an image by magic bytes, mirroring the notepad's
// own check (pkg/engagement.SaveScreenshot) so both paths accept exactly the
// same set.
func sniffImageMime(b []byte) (string, bool) {
	switch {
	case len(b) >= 8 && string(b[:8]) == "\x89PNG\x0d\x0a\x1a\x0a":
		return "image/png", true
	case len(b) >= 3 && b[0] == 0xff && b[1] == 0xd8 && b[2] == 0xff:
		return "image/jpeg", true
	case len(b) >= 6 && (string(b[:6]) == "GIF87a" || string(b[:6]) == "GIF89a"):
		return "image/gif", true
	case len(b) >= 12 && string(b[:4]) == "RIFF" && string(b[8:12]) == "WEBP":
		return "image/webp", true
	}
	return "", false
}

// buildSyncInput assembles everything Sync reads.
//
// Two sources, deliberately:
//
//   - The STORE directly, for client, findings, phases, actors, threat group
//     and the attack flow. Unredacted, so the project's own redaction policy
//     decides — which is what makes the "don't mangle my prose" switch mean
//     something.
//   - The AUDIT-DERIVED report (engagement.Generate JSON), for ATT&CK technique
//     counts and IOCs. That code already parses the audit log, tallies
//     techniques and derives indicators; duplicating it here would be a second
//     implementation of the engagement's own history. It arrives redacted at
//     write time, which is correct for machine-derived data.
//
// Returned warnings name what could not be assembled, so a sync that is missing
// a section says why instead of quietly producing a thinner report.
func buildSyncInput(s *store.Store, name string, fullBib bool) (reportdoc.SyncInput, []string) {
	var warn []string
	in := reportdoc.SyncInput{
		Engagement:       name,
		Branding:         loadBranding(s, name),
		FullBibliography: fullBib,
	}

	if cfg, err := engagement.Open(name); err == nil {
		in.Status = string(cfg.Status)
		in.Created = cfg.Created
		in.Closed = cfg.Closed
		in.Scope = cfg.Scope
	}

	plan, _ := s.GetPlan()

	// Client, chosen the same way the HTML report chooses it.
	if clients, err := s.Clients(); err == nil && len(clients) > 0 {
		chosen := clients[0]
		if id := plan["client_id"]; id != "" {
			for _, c := range clients {
				if c.ID == id {
					chosen = c
					break
				}
			}
		}
		sc := &reportdoc.SyncClient{
			Company: chosen.Company,
			Address: joinNonEmptyComma(chosen.Address, chosen.City, chosen.State, chosen.Zip),
			Website: chosen.Website,
		}
		if contacts, err := s.Contacts(chosen.ID); err == nil {
			for _, ct := range contacts {
				sc.Contacts = append(sc.Contacts, reportdoc.SyncContact{
					Name: ct.Name, Title: ct.Title, Email: ct.Email, Role: ct.Role,
				})
			}
		}
		in.Client = sc
	}

	for _, p := range phasesFromPlan(plan) {
		in.Phases = append(in.Phases, reportdoc.SyncPhase{Name: p.Name, Start: p.Start, End: p.End})
	}

	if fs, err := s.ReportFindings(); err == nil {
		for _, f := range fs {
			in.Findings = append(in.Findings, reportdoc.SyncFinding{
				ID: f.ID, Title: f.Title, Category: f.Category, Severity: f.Severity,
				Background: f.Background, Observation: f.Observation, Affected: f.Affected,
				Remediation: f.Remediation, Evidence: f.Evidence, Status: f.Status,
				SortOrder: f.SortOrder,
			})
		}
	} else {
		warn = append(warn, "findings register unavailable: "+err.Error())
	}

	actorName := map[string]string{}
	if actors, err := s.ThreatActors(); err == nil {
		for _, a := range actors {
			actorName[a.ID] = a.Name
			in.Actors = append(in.Actors, reportdoc.SyncActor{
				Name: a.Name, Alias: a.Alias, Role: a.Role, Category: a.Category,
				Motto: a.Motto, Capability: a.Capability, Intent: a.Intent,
				Details: splitLines(a.Details),
			})
		}
	}

	if g, err := s.GetThreatGroup(); err == nil && threatGroupNonEmpty(g) {
		tg := &reportdoc.SyncThreatGroup{
			Name: g.Name, APR: g.APR, ModeledAfter: g.ModeledAfter,
			Origin: g.Origin, Motivation: g.Motivation, FirstSeen: g.FirstSeen,
			Confidence: g.Confidence, Aliases: parseStrList(g.Aliases),
			Sectors: parseStrList(g.Sectors), Regions: parseStrList(g.Regions),
			Tools: parseStrList(g.Tools), CVEs: parseStrList(g.CVEs),
			Overview: g.Overview, Modus: g.Modus, NotableOps: g.NotableOps,
			References: splitLines(g.References),
		}
		for _, t := range parseTTPs(g.TTPs) {
			tg.TTPs = append(tg.TTPs, reportdoc.SyncTTP{Label: t.Label, Quotes: t.Quotes})
		}
		in.ThreatGroup = tg
	}

	if doc, err := s.GetAttackFlow(); err == nil {
		if af := parseAttackFlow(doc, actorName); af != nil {
			for _, n := range af.Nodes {
				in.FlowNodes = append(in.FlowNodes, reportdoc.SyncFlowNode{
					ID: n.ID, Label: n.Label, Status: n.Status, Technique: n.Technique,
					Actor: n.Actor, Notes: n.Notes, X: n.X, Y: n.Y,
				})
			}
			for _, e := range af.Edges {
				in.FlowEdges = append(in.FlowEdges, reportdoc.SyncFlowEdge{From: e.From, To: e.To})
			}
		}
	}

	// Techniques + IOCs from the audit-derived report.
	if techs, iocs, err := auditDerived(s, name); err != nil {
		warn = append(warn, "ATT&CK counts and indicators unavailable: "+err.Error())
	} else {
		in.Techniques = techs
		in.IOCs = iocs
	}

	// Notes, with their screenshots read from disk.
	notes, err := engagement.ListNotes(name)
	if err != nil {
		warn = append(warn, "operator journal unavailable: "+err.Error())
	}
	for _, n := range notes {
		sn := reportdoc.SyncNote{
			ID: n.ID, Timestamp: n.Timestamp, Text: n.Text, Tags: n.Tags,
			Operator: n.Operator, Caption: n.Caption, Screenshot: n.Screenshot,
		}
		if n.Screenshot != "" {
			if raw, mime, err := engagement.ReadNoteScreenshot(name, n.Screenshot); err == nil {
				sn.ScreenshotBytes, sn.ScreenshotMime = raw, mime
			}
			// A failure is reported by Sync itself (it sees the empty bytes
			// alongside the path), so it is not duplicated here.
		}
		in.Notes = append(in.Notes, sn)
	}

	// Technique ids the operator's own prose cites, so the narrowed
	// bibliography keeps resolving them after a sync.
	if files, err := s.ReportFiles(); err == nil {
		seen := map[string]bool{}
		for _, f := range files {
			if f.Kind != string(reportdoc.KindAuthored) {
				continue
			}
			for _, id := range reportdoc.CitedTechniques(f.Body) {
				if !seen[id] {
					seen[id] = true
					in.CitedExtra = append(in.CitedExtra, id)
				}
			}
		}
		sort.Strings(in.CitedExtra)
	}

	return in, warn
}

// auditDerived pulls the ATT&CK technique tally and the IOC list out of the
// engagement's own report generator, which already owns that analysis.
//
// TWO AUDIT SINKS EXIST, and this reads both. The engagement's audit.jsonl is
// what engagement.Generate parses; the encrypted store has its own `audit`
// table, which is where an imported or seeded engagement's history lives. An
// engagement whose events are only in the store reported ZERO techniques —
// measured on a seeded dossier with six audited events, every one of them
// already carrying its ATT&CK ids. So the store's rows are counted too and
// merged by technique id.
func auditDerived(s *store.Store, name string) ([]reportdoc.SyncTechnique, []reportdoc.SyncIOC, error) {
	techs, iocs, err := auditDerivedFromLog(name)
	if err != nil {
		// A missing/unreadable JSONL is not fatal when the store has history.
		techs, iocs = nil, nil
	}
	merged := mergeStoreTechniques(s, techs)
	if err != nil && len(merged) == 0 {
		return nil, nil, err
	}
	return merged, iocs, nil
}

// mergeStoreTechniques folds the store's audit table into a technique tally,
// keyed by id so an event present in both sinks is not counted twice as two
// separate rows. Counts are summed: the two sinks hold different events, not
// copies of the same ones.
func mergeStoreTechniques(s *store.Store, base []reportdoc.SyncTechnique) []reportdoc.SyncTechnique {
	idx := map[string]*reportdoc.SyncTechnique{}
	order := []string{}
	add := func(id string, n int) {
		id = strings.ToUpper(strings.TrimSpace(id))
		if id == "" {
			return
		}
		if cur, ok := idx[id]; ok {
			cur.Count += n
			return
		}
		t, _ := attack.Lookup(id)
		idx[id] = &reportdoc.SyncTechnique{ID: id, Name: t.Name, Tactic: t.Tactic, Count: n}
		order = append(order, id)
	}
	for _, t := range base {
		add(t.ID, t.Count)
		if cur := idx[strings.ToUpper(t.ID)]; cur != nil {
			// Keep the name the report generator resolved when ours is blank.
			if cur.Name == "" {
				cur.Name = t.Name
			}
			if cur.Tactic == "" {
				cur.Tactic = t.Tactic
			}
		}
	}
	if entries, err := s.QueryAudit(store.AuditFilter{}); err == nil {
		for _, e := range entries {
			for _, id := range e.Techniques {
				add(id, 1)
			}
		}
	}
	out := make([]reportdoc.SyncTechnique, 0, len(order))
	for _, id := range order {
		out = append(out, *idx[id])
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Tactic != out[j].Tactic {
			return out[i].Tactic < out[j].Tactic
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// auditDerivedFromLog is the original audit.jsonl path.
func auditDerivedFromLog(name string) ([]reportdoc.SyncTechnique, []reportdoc.SyncIOC, error) {
	raw, err := engagement.Generate(name, "json")
	if err != nil {
		return nil, nil, err
	}
	var model struct {
		Techniques []struct {
			ID     string `json:"id"`
			Name   string `json:"name"`
			Tactic string `json:"tactic"`
			Count  int    `json:"count"`
		} `json:"attack_techniques"`
		IOCs []struct {
			Type    string `json:"type"`
			Value   string `json:"value"`
			Context string `json:"context"`
			Count   int    `json:"count"`
		} `json:"iocs"`
	}
	if err := json.Unmarshal([]byte(raw), &model); err != nil {
		return nil, nil, err
	}
	techs := make([]reportdoc.SyncTechnique, 0, len(model.Techniques))
	for _, t := range model.Techniques {
		techs = append(techs, reportdoc.SyncTechnique{
			ID: t.ID, Name: t.Name, Tactic: t.Tactic, Count: t.Count,
		})
	}
	iocs := make([]reportdoc.SyncIOC, 0, len(model.IOCs))
	for _, c := range model.IOCs {
		iocs = append(iocs, reportdoc.SyncIOC{
			Type: c.Type, Value: c.Value, Context: c.Context, Count: c.Count,
		})
	}
	return techs, iocs, nil
}

// reportExportName is the base filename used when the project is exported.
// Kept here so the compile/export path in layer 5 and any CLI twin agree.
func reportExportName(b reportdoc.Branding) string {
	base := strings.TrimSpace(b.Assessment)
	if base == "" {
		base = strings.TrimSpace(b.Engagement)
	}
	if base == "" {
		base = "report"
	}
	var out []rune
	for _, r := range base {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			out = append(out, r)
		default:
			out = append(out, '-')
		}
	}
	return filepath.Base(strings.Trim(string(out), "-"))
}
