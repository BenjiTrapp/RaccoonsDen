package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"

	"internal/sync-mesh/pkg/store"
)

// HTTP API for the per-engagement encrypted store, mounted by
// registerStoreHandlers under /api/plan, /api/client(s), /api/findings and
// /api/report-finding(s). Loopback-only, same posture as the rest of the graph
// API (no auth beyond 127.0.0.1 + the IPC sign session).
//
// Every handler resolves the store via getStore() and returns 409 with a clear
// message when none is open (no engagement / no $MESH_PSK / nosqlite build), so
// the web UI can render an actionable hint instead of a silent empty panel.

const storeBodyLimit = 4 << 20 // 4 MiB — scan imports can be sizeable

func registerStoreHandlers(mux *http.ServeMux) {
	mux.HandleFunc("/api/plan", handlePlan)
	mux.HandleFunc("/api/clients", handleClients)
	mux.HandleFunc("/api/client", handleClient)
	mux.HandleFunc("/api/findings", handleFindings)
	mux.HandleFunc("/api/finding/config", handleFindingConfig)
	mux.HandleFunc("/api/finding/import", handleFindingImport)
	mux.HandleFunc("/api/report-findings", handleReportFindings)
	mux.HandleFunc("/api/report-finding", handleReportFinding)
	mux.HandleFunc("/api/threat-actors", handleThreatActors)
	mux.HandleFunc("/api/threat-actor", handleThreatActor)
	mux.HandleFunc("/api/threat-group", handleThreatGroup)
	mux.HandleFunc("/api/attack-flow", handleAttackFlow)
	// RaccoonWriter — the LaTeX report engine (docs/REPORT_ENGINE_BLUEPRINT.md).
	// The engagement's deliverable as a collaborative LaTeX project in the
	// encrypted store, with its generated sections injected from the notepad,
	// the Attack Flow designer, the findings register and the audit log.
	registerReportAPI(mux)
	registerReportCompileAPI(mux)
	registerReportLiveAPI(mux)
	// Pretext Designer (Engagement ▾): the baked pretext library (pkg/pretext)
	// plus the engagement's own workbook as an opaque doc. Authoring only —
	// nothing here sends, builds or dials anything.
	registerPretextAPI(mux)
	// The playbook library: ready-made flows for the designer, which otherwise starts
	// empty every time. Inserting one executes nothing.
	registerFlowPlaybookAPI(mux)
	// 🦝 RaccoonRoute — the pivot planner's card. Structured JSON, because the reasoning
	// text is the part most likely to change and a card that scrapes it breaks every time.
	registerRouteAPI(mux)
	// Threat-intel feeds: public sources in, operator keyword matches out, into
	// their OWN encrypted SQLite corpus (not the engagement store — the archive
	// outlives any single engagement).
	registerIntelAPI(mux)
	// ATT&CK coverage: offline matrix card + downloadable Navigator layer,
	// aggregated from audit (performed) / attack flow (planned) / CTI (intel).
	mux.HandleFunc("/api/attack/layer", handleAttackLayer)
	mux.HandleFunc("/api/attack/navigator", handleAttackNavigator)
	// Offline ATT&CK Groups ingest for the Threat Profile editor (embedded STIX
	// bundle, pkg/attackgroups): search + pull a group dossier. No phone-home.
	mux.HandleFunc("/api/attack/groups", handleAttackGroups)
	mux.HandleFunc("/api/attack/group", handleAttackGroupIngest)
	// Recon (Engagement Planner): passive attack-surface scan (pkg/osint),
	// native username hunt (pkg/osint), and the Maltego-style OSINT graph
	// persisted as an opaque doc (recon_graph). Scan/hunt egress directly.
	mux.HandleFunc("/api/recon/graph", handleReconGraph)
	mux.HandleFunc("/api/recon/providers", handleReconProviders)
	mux.HandleFunc("/api/recon/scan", handleReconScan)
	mux.HandleFunc("/api/recon/hunt", handleReconHunt)
	mux.HandleFunc("/api/recon/phone", handleReconPhone)
	mux.HandleFunc("/api/recon/dns", handleReconDNS)
	mux.HandleFunc("/api/recon/baddns", handleReconBadDNS)
	mux.HandleFunc("/api/recon/github", handleReconGitHub)
	mux.HandleFunc("/api/recon/vt", handleReconVT)
	mux.HandleFunc("/api/recon/dorks", handleReconDorks)
	mux.HandleFunc("/api/recon/geomap", handleReconGeomap)
	mux.HandleFunc("/api/recon/urlscan", handleReconURLScan)
	mux.HandleFunc("/api/recon/bgp", handleReconBGP)
	mux.HandleFunc("/api/recon/hibp", handleReconHIBP)
	mux.HandleFunc("/api/recon/jobs", handleReconJobs)
	mux.HandleFunc("/api/recon/jobdorks", handleReconJobDorks)
	mux.HandleFunc("/api/recon/fingerprint", handleReconFingerprint)
	// OSINT4ALL link hub: a static, OFFLINE curated catalog of public OSINT
	// resources (controller/osint4all.go), adapted from the OSINT4ALL start.me
	// board. Makes no outbound request of its own — the browser opens links.
	mux.HandleFunc("/api/recon/osint4all", handleReconOSINT4All)
	// Opt-in persisted OSINT service credentials (Shodan/Censys/BreachDirectory)
	// consumed as a second key source by the scan/hunt endpoints. Never echoes
	// a stored value — GET reports set/unset + source only.
	mux.HandleFunc("/api/recon/keys", handleReconKeys)
	// Recon Screenshots (Tools ▾ → Recon → Screenshots): controller-side wrapper
	// around the external gowitness headless-Chrome screenshotter (pkg/witness).
	// Renders target URLs (recon) or this console itself (self-doc). Egress is
	// direct from the operator host, or via the mesh SOCKS5 exit when active.
	mux.HandleFunc("/api/recon/witness/info", handleReconWitnessInfo)
	mux.HandleFunc("/api/recon/witness", handleReconWitness)
	// Login Page Cloner (Tools ▾ → Recon → Login Clone): controller-side login
	// page scraper/cloner using pkg/loginclone. Discovers Microsoft Entra tenant
	// URLs by company name, clones the rendered DOM, and captures a screenshot.
	registerLoginCloneAPI(mux)
	// VersionChecker (Tools ▾): stateless EOL triage (endoflife.date v1) +
	// multi-source exploit/PoC search (exploit-db, sploitus, NVD, GitHub). Not
	// engagement-gated, nothing persisted; egress is direct from this host.
	mux.HandleFunc("/api/vuln/eol/products", handleVulnEOLProducts)
	mux.HandleFunc("/api/vuln/eol", handleVulnEOL)
	mux.HandleFunc("/api/vuln/exploits", handleVulnExploits)
	// Initial Access (Tools ▾): local, no-egress payload builders. ExcelCoon
	// forced-auth .xlsx weaponizer (pkg/xlsxweapon, T1187) + the RaccShells /
	// RaccDrop self-contained HTML generators (served as pages in graph.go).
	mux.HandleFunc("/api/initaccess/info", handleInitAccessInfo)
	mux.HandleFunc("/api/initaccess/weaponize", handleInitAccessWeaponize)
	mux.HandleFunc("/api/initaccess/lnk", handleInitAccessLNK)
	mux.HandleFunc("/api/initaccess/ico", handleInitAccessICO)
	mux.HandleFunc("/api/initaccess/iso", handleInitAccessISO)
	mux.HandleFunc("/api/initaccess/vhd", handleInitAccessVHD)
	mux.HandleFunc("/api/initaccess/clickonce", handleInitAccessClickOnce)
	mux.HandleFunc("/api/initaccess/vscodeext", handleInitAccessVSCodeExt)

	// Bandit: a different implant with a different authority model, so a
	// different route prefix and a different tab rather than a mode flag on the
	// rascal builder.
	mux.HandleFunc("/api/bandit/info", handleBanditInfo)
	mux.HandleFunc("/api/bandit/build", handleBanditBuild)

	// Shellcode generation (pkg/scgen) + the container matrix (pkg/scfit) + the
	// native wrappers (pkg/scwrap). These were built, executed on real hosts and
	// then reachable only from a Go test — a capability nobody can invoke is
	// indistinguishable from one that does not exist.
	mux.HandleFunc("/api/scgen/info", handleSCGenInfo)
	mux.HandleFunc("/api/scgen/build", handleSCGenBuild)

	// Launchers and carriers that do NOT hold shellcode: an HTA runs script and
	// carries a command; a stego carrier holds bytes nothing executes. Grouped
	// away from the loader builders on purpose.
	mux.HandleFunc("/api/initaccess/hta", handleInitAccessHTA)
	mux.HandleFunc("/api/initaccess/wix", handleInitAccessWiX)
	mux.HandleFunc("/api/stego/info", handleStegoInfo)
	mux.HandleFunc("/api/stego/embed", handleStegoEmbed)
	mux.HandleFunc("/api/stego/extract", handleStegoExtract)
	mux.HandleFunc("/api/stego/analyse", handleStegoAnalyse)
	mux.HandleFunc("/api/initaccess/clickfix", handleInitAccessClickFix)
	mux.HandleFunc("/api/initaccess/clickfix/catalogue", handleInitAccessClickFixCatalogue)
	mux.HandleFunc("/api/initaccess/bitb", handleInitAccessBITB)
	mux.HandleFunc("/api/initaccess/bitb/catalogue", handleInitAccessBITBCatalogue)
	mux.HandleFunc("/api/initaccess/bitb/preset", handleInitAccessBITBPreset)
	mux.HandleFunc("/api/initaccess/bitb/section", handleInitAccessBITBSection)
	mux.HandleFunc("/api/initaccess/ical", handleInitAccessICal)

	// Teams External Phishing (pkg/teamsphish, T1566.001/.002 over the Microsoft
	// Teams external-messaging channel). Operator-side device-code auth + Graph
	// delivery; NOT a peer command.
	// Browser Hooks card (pkg/browserhook) — JSON, so the card never scrapes the
	// REPL's human-readable output. Every state change still routes through
	// runHookOp, so card and REPL cannot diverge in behaviour.
	registerHookHandlers(mux)

	mux.HandleFunc("/api/teamsphish/info", handleTeamsPhishInfo)
	mux.HandleFunc("/api/teamsphish/auth/start", handleTeamsPhishAuthStart)
	mux.HandleFunc("/api/teamsphish/auth/status", handleTeamsPhishAuthStatus)
	mux.HandleFunc("/api/teamsphish/send", handleTeamsPhishSend)
	registerLootHandlers(mux)
}

// storeOr409 writes a 409 JSON error and returns (nil,false) when no store is
// open, else returns the store.
func storeOr409(w http.ResponseWriter) (*store.Store, bool) {
	s := getStore()
	if s == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		reason := "no active engagement"
		if getActiveEngagement() != "" {
			reason = "engagement store unavailable (set $MESH_PSK, or this is a nosqlite build)"
		}
		json.NewEncoder(w).Encode(map[string]string{"error": reason})
		return nil, false
	}
	return s, true
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	// Live per-engagement state (plan, findings, threat profile). It must never
	// be served from the browser's heuristic cache, or rollups/phase go stale
	// between edits and the planner appears to "refresh slowly".
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func decodeBody(r *http.Request, v interface{}) error {
	return json.NewDecoder(io.LimitReader(r.Body, storeBodyLimit)).Decode(v)
}

// ── /api/plan ──  GET → {plan:{}}   POST {key,value} → set
func handlePlan(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		plan, err := s.GetPlan()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, map[string]interface{}{"plan": plan, "active": getActiveEngagement()})
	case http.MethodPost:
		var body struct{ Key, Value string }
		if err := decodeBody(r, &body); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
		if strings.TrimSpace(body.Key) == "" {
			writeErr(w, http.StatusBadRequest, "key required")
			return
		}
		if err := s.SetPlan(body.Key, body.Value); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "GET or POST")
	}
}

// ── /api/clients ──  GET → {clients:[{...,contacts:[]}]}
func handleClients(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	clients, err := s.Clients()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	type clientView struct {
		store.Client
		Contacts []store.Contact `json:"contacts"`
	}
	views := make([]clientView, 0, len(clients))
	for _, c := range clients {
		contacts, _ := s.Contacts(c.ID)
		if contacts == nil {
			contacts = []store.Contact{}
		}
		views = append(views, clientView{Client: c, Contacts: contacts})
	}
	writeJSON(w, map[string]interface{}{"clients": views})
}

// ── /api/client ──  POST client upsert / contact upsert / delete
//
//	{action:"client", client:{...}}
//	{action:"contact", contact:{...}}
//	{action:"delete", id:"..."}            (client, cascades)
//	{action:"delete-contact", id:"..."}
func handleClient(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var body struct {
		Action  string        `json:"action"`
		ID      string        `json:"id"`
		Client  store.Client  `json:"client"`
		Contact store.Contact `json:"contact"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	var err error
	switch body.Action {
	case "client", "":
		err = s.UpsertClient(body.Client)
	case "contact":
		err = s.UpsertContact(body.Contact)
	case "delete":
		err = s.DeleteClient(body.ID)
	case "delete-contact":
		err = s.DeleteContact(body.ID)
	default:
		writeErr(w, http.StatusBadRequest, "unknown action: "+body.Action)
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// ── /api/findings ──  GET [?collector=&peer=&type=&text=&reveal=1]
func handleFindings(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	q := r.URL.Query()
	f := store.FindingFilter{
		Collector: q.Get("collector"),
		Peer:      q.Get("peer"),
		Type:      q.Get("type"),
		Text:      q.Get("text"),
		Limit:     200,
	}
	rows, err := s.Findings(f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Redact cleartext values unless explicitly revealed — mirrors the REPL
	// --show-value gate so the web panel never leaks secrets by default.
	reveal := q.Get("reveal") == "1" || q.Get("reveal") == "true"
	if !reveal {
		for i := range rows {
			if rows[i].Value != "" {
				rows[i].Value = ""
			}
		}
	}
	if rows == nil {
		rows = []store.Finding{}
	}
	writeJSON(w, map[string]interface{}{
		"findings":     rows,
		"persist_full": s.PersistFull(),
	})
}

// ── /api/finding/config ──  GET → {persist_full}   POST {full:bool}
func handleFindingConfig(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, map[string]bool{"persist_full": s.PersistFull()})
	case http.MethodPost:
		var body struct {
			Full bool `json:"full"`
		}
		if err := decodeBody(r, &body); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
		s.SetPersistFull(body.Full)
		writeJSON(w, map[string]bool{"persist_full": s.PersistFull()})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "GET or POST")
	}
}

// ── /api/finding/import ──  POST {format?, data} (data = raw scan text)
func handleFindingImport(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var body struct {
		Format string `json:"format"`
		Data   string `json:"data"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if strings.TrimSpace(body.Data) == "" {
		writeErr(w, http.StatusBadRequest, "empty scan data")
		return
	}
	rep, err := s.ImportScan([]byte(body.Data), body.Format)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, rep)
}

// ── /api/report-findings ──  GET → {findings:[...]}
func handleReportFindings(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	rfs, err := s.ReportFindings()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rfs == nil {
		rfs = []store.ReportFinding{}
	}
	writeJSON(w, map[string]interface{}{"findings": rfs})
}

// ── /api/report-finding ──  POST add/update {finding:{...}}, delete {id}
func handleReportFinding(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var body struct {
		Action  string              `json:"action"`
		ID      string              `json:"id"`
		Finding store.ReportFinding `json:"finding"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	switch body.Action {
	case "delete":
		id, _ := strconv.ParseInt(body.ID, 10, 64)
		if err := s.DeleteReportFinding(id); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	case "update":
		if err := s.UpdateReportFinding(body.Finding); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	default: // add
		id, err := s.AddReportFinding(body.Finding)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, map[string]interface{}{"ok": true, "id": id})
	}
}

// ── /api/threat-actors ──  GET → {actors:[...], group:{...}}
//
// The whole threat profile in one read: every persona plus the overarching
// group. Portraits are returned inline (data-URLs live only in the encrypted
// DB); the payload can be large, which is fine for a loopback console.
func handleThreatActors(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	actors, err := s.ThreatActors()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if actors == nil {
		actors = []store.ThreatActor{}
	}
	group, _ := s.GetThreatGroup()
	writeJSON(w, map[string]interface{}{"actors": actors, "group": group, "active": getActiveEngagement()})
}

// ── /api/threat-actor ──  POST upsert {actor:{...}} / delete {id}
func handleThreatActor(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var body struct {
		Action string            `json:"action"`
		ID     string            `json:"id"`
		Actor  store.ThreatActor `json:"actor"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	switch body.Action {
	case "delete":
		if err := s.DeleteThreatActor(body.ID); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	default: // upsert
		if strings.TrimSpace(body.Actor.ID) == "" || strings.TrimSpace(body.Actor.Name) == "" {
			writeErr(w, http.StatusBadRequest, "actor id and name required")
			return
		}
		if err := s.UpsertThreatActor(body.Actor); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	}
}

// ── /api/threat-group ──  GET → {group:{...}}   POST {group:{...}} → set
func handleThreatGroup(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		group, err := s.GetThreatGroup()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, map[string]interface{}{"group": group})
	case http.MethodPost:
		var body struct {
			Group store.ThreatGroup `json:"group"`
		}
		if err := decodeBody(r, &body); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
		if err := s.SetThreatGroup(body.Group); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "GET or POST")
	}
}

// ── /api/attack-flow ──  GET → {doc}   POST {doc} → set
//
// The whole attack-flow graph is one opaque JSON document owned by the web
// Attack Flow Designer; the controller just stores and returns the string.
func handleAttackFlow(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		doc, err := s.GetAttackFlow()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, map[string]interface{}{"doc": doc, "active": getActiveEngagement()})
	case http.MethodPost:
		var body struct {
			Doc string `json:"doc"`
		}
		if err := decodeBody(r, &body); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
		if err := s.SetAttackFlow(body.Doc); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "GET or POST")
	}
}
