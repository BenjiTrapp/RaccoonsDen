package main

// HTTP API for the Recon card (Engagement Planner): passive attack-surface
// scanning (pkg/osint), native username hunting (pkg/osint, clean-room — no
// external binary), and the Maltego-style OSINT graph persisted in the
// engagement store (recon_graph).
//
// The graph endpoints mirror /api/attack-flow exactly (opaque JSON doc, single
// row, storeOr409-gated). The scan/hunt endpoints do NOT persist — they return
// results the browser merges into the graph doc and POSTs back, so the store
// stays the single source of truth (same pattern as the flow autosave).
//
// OPSEC: /scan and /hunt are the only endpoints here that reach the internet,
// and they egress directly from this host (see pkg/osint + hunt.go). The UI
// surfaces that plainly and both are opt-in per action.

import (
	"context"
	"net/http"
	"os"
	"strings"
	"time"

	"internal/sync-mesh/pkg/osint"
	"internal/sync-mesh/pkg/store"
)

// reconKey names a persisted credential: the store column, its $RD_* env
// override (which always wins), and the human label shown in Settings.
type reconKey struct {
	Name string // store column, e.g. "shodan_key"
	Env  string // env override, e.g. "RD_SHODAN_KEY"
	Desc string // UI label
}

// reconKeys is the closed set of credentials the Recon module consumes. The
// order is the display order in Settings.
var reconKeys = []reconKey{
	{Name: "shodan_key", Env: "RD_SHODAN_KEY", Desc: "Shodan API key"},
	{Name: "censys_id", Env: "RD_CENSYS_ID", Desc: "Censys API ID"},
	{Name: "censys_secret", Env: "RD_CENSYS_SECRET", Desc: "Censys API secret"},
	{Name: "breachdir_key", Env: "RD_BREACHDIR_KEY", Desc: "BreachDirectory key (RapidAPI)"},
	{Name: "securitytrails_key", Env: "RD_SECURITYTRAILS_KEY", Desc: "SecurityTrails API key (passive DNS)"},
	{Name: "github_token", Env: "RD_GITHUB_TOKEN", Desc: "GitHub PAT (commit-email harvest, code-search dorks)"},
	{Name: "hibp_key", Env: "RD_HIBP_KEY", Desc: "Have I Been Pwned API key"},
	{Name: "vt_key", Env: "RD_VT_KEY", Desc: "VirusTotal API key (domain intel / exposed files)"},
	{Name: "nvd_key", Env: "RD_NVD_KEY", Desc: "NVD API key (higher CVE-search rate limit)"},
	{Name: "adzuna_app_id", Env: "RD_ADZUNA_APP_ID", Desc: "Adzuna app id (job-portal enrichment)"},
	{Name: "adzuna_app_key", Env: "RD_ADZUNA_APP_KEY", Desc: "Adzuna app key (job-portal enrichment)"},
	{Name: "urlscan_key", Env: "RD_URLSCAN_KEY", Desc: "urlscan.io API key (submit new scans; search is keyless)"},
	{Name: "whatsapp_key", Env: "RD_WHATSAPP_KEY", Desc: "WhatsApp OSINT key (RapidAPI) — phone-number lookups"},
}

// reconKeyByName resolves a credential by its store column, so callers do not
// depend on the slice order.
func reconKeyByName(name string) reconKey {
	for _, k := range reconKeys {
		if k.Name == name {
			return k
		}
	}
	return reconKey{Name: name}
}

// resolveReconKey returns the credential value and its source, applying the
// mandatory precedence: the $RD_* environment (ephemeral P4, always primary)
// first, then the persisted store (the opt-in second source). An unset key
// yields ("","none").
func resolveReconKey(s *store.Store, k reconKey) (val, source string) {
	if v := strings.TrimSpace(os.Getenv(k.Env)); v != "" {
		return v, "env"
	}
	if s != nil {
		if v, err := s.GetAPIKey(k.Name); err == nil {
			if v = strings.TrimSpace(v); v != "" {
				return v, "store"
			}
		}
	}
	return "", "none"
}

// reconOptions builds osint.Options, resolving each key env-first then from the
// engagement store. Keys are used only to build the request options here — they
// are never persisted by this function and never returned to the client.
func reconOptions(s *store.Store) osint.Options {
	shodan, _ := resolveReconKey(s, reconKeyByName("shodan_key"))
	censysID, _ := resolveReconKey(s, reconKeyByName("censys_id"))
	censysSecret, _ := resolveReconKey(s, reconKeyByName("censys_secret"))
	stKey, _ := resolveReconKey(s, reconKeyByName("securitytrails_key"))
	ghToken, _ := resolveReconKey(s, reconKeyByName("github_token"))
	vtKey, _ := resolveReconKey(s, reconKeyByName("vt_key"))
	hibpKey, _ := resolveReconKey(s, reconKeyByName("hibp_key"))
	client, _ := reconHTTPClient(12 * time.Second) // routes via mesh SOCKS5 when active
	return osint.Options{
		Timeout:     12 * time.Second,
		MaxHosts:    256,
		ShodanKey:   shodan,
		CensysID:    censysID,
		CensysKey:   censysSecret,
		STKey:       stKey,
		GitHubToken: ghToken,
		VTKey:       vtKey,
		HIBPKey:     hibpKey,
		HTTPClient:  client,
	}
}

// GET /api/recon/graph → {doc, active}   POST {doc} → save
func handleReconGraph(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		doc, err := s.GetReconGraph()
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
		if err := s.SetReconGraph(body.Doc); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "GET or POST")
	}
}

// GET /api/recon/providers → scan-provider + hunt-source availability (no
// secrets). Hunting is now fully native (pkg/osint) — no external binary — so we
// report each hunt source's state (keyless ones always on, BreachDirectory keyed).
func handleReconProviders(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	_, breachSrc := resolveReconKey(s, reconKeyByName("breachdir_key"))
	_, waSrc := resolveReconKey(s, reconKeyByName("whatsapp_key"))
	clientRegion, clientRegionSource := phoneClientRegion(s)
	_, adzunaIDSrc := resolveReconKey(s, reconKeyByName("adzuna_app_id"))
	_, adzunaKeySrc := resolveReconKey(s, reconKeyByName("adzuna_app_key"))
	writeJSON(w, map[string]interface{}{
		"providers": osint.Available(reconOptions(s)),
		"hunt": map[string]interface{}{
			"sources":      osint.HuntSources(breachSrc != "none"),
			"breachSource": breachSrc, // "env" | "store" | "none" (no value)
			"native":       true,
		},
		// Phone tab: the sources, the region picker's list, and the region
		// the client's own phone number implies (no key value, ever).
		"phone": map[string]interface{}{
			"sources":            osint.PhoneSources(waSrc != "none"),
			"keySource":          waSrc, // "env" | "store" | "none" (no value)
			"regions":            osint.PhoneRegions(),
			"clientRegion":       clientRegion,
			"clientRegionSource": clientRegionSource,
		},
		// Job-portal enrichment sources for the Assets tab. Remotive + Arbeitnow
		// are keyless (always on); Adzuna needs both app id and key.
		"jobs": map[string]interface{}{
			"adzuna":       adzunaIDSrc != "none" && adzunaKeySrc != "none",
			"adzunaSource": adzunaKeySrc, // "env" | "store" | "none" (no value)
			"remotive":     true,
			"arbeitnow":    true,
		},
	})
}

// GET /api/recon/keys → per-credential {set, source, updatedAt} — NEVER values.
// POST /api/recon/keys {name, value} → persist (empty value clears).
//
// Storing a key here is the opt-in "second source": the $RD_* environment still
// takes precedence at scan time (resolveReconKey). We never echo a stored value
// back; the UI only learns set/unset and whether it came from env or the store.
func handleReconKeys(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		type keyStatus struct {
			Name      string `json:"name"`
			Desc      string `json:"desc"`
			Env       string `json:"env"`
			Set       bool   `json:"set"`
			Source    string `json:"source"` // "env" | "store" | "none"
			UpdatedAt string `json:"updatedAt,omitempty"`
		}
		names := make([]string, len(reconKeys))
		for i, k := range reconKeys {
			names[i] = k.Name
		}
		metas, _ := s.APIKeyMetas(names)
		metaByName := map[string]store.APIKeyMeta{}
		for _, m := range metas {
			metaByName[m.Name] = m
		}
		out := make([]keyStatus, 0, len(reconKeys))
		for _, k := range reconKeys {
			_, src := resolveReconKey(s, k)
			m := metaByName[k.Name]
			out = append(out, keyStatus{
				Name: k.Name, Desc: k.Desc, Env: k.Env,
				Set: src != "none", Source: src, UpdatedAt: m.UpdatedAt,
			})
		}
		writeJSON(w, map[string]interface{}{"keys": out, "active": getActiveEngagement()})
	case http.MethodPost:
		var body struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		}
		if err := decodeBody(r, &body); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
		var known bool
		for _, k := range reconKeys {
			if k.Name == body.Name {
				known = true
				break
			}
		}
		if !known {
			writeErr(w, http.StatusBadRequest, "unknown key name")
			return
		}
		if err := s.SetAPIKey(body.Name, body.Value); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "GET or POST")
	}
}

// POST /api/recon/scan {target} → osint.Surface (not persisted).
func handleReconScan(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
		return
	}
	var body struct {
		Target string `json:"target"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	target := strings.TrimSpace(body.Target)
	if target == "" {
		writeErr(w, http.StatusBadRequest, "target required (domain, IP, or CIDR)")
		return
	}
	// Overall budget across all providers/hosts; individual requests have their
	// own per-provider timeout inside pkg/osint.
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	surface, err := osint.Scan(ctx, target, reconOptions(s))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, surface)
}

// POST /api/recon/hunt {username, noFalsePositives?} → native hunt result (not persisted).
func handleReconHunt(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
		return
	}
	var body struct {
		Username         string `json:"username"`
		NoFalsePositives bool   `json:"noFalsePositives"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	username := strings.TrimSpace(body.Username)
	if username == "" {
		writeErr(w, http.StatusBadRequest, "username required")
		return
	}
	// Resolve the BreachDirectory key env-first, then the store (second source).
	breachKey, _ := resolveReconKey(s, reconKeyByName("breachdir_key"))
	writeJSON(w, runHunt(username, body.NoFalsePositives, breachKey))
}

// POST /api/recon/dns {domain, probe?} → osint.DNSPosture (not persisted).
//
// Quiet by default: DNS/mail-posture triage over DoH (routes through the same
// mesh-SOCKS5-or-direct client as the rest of Recon). The optional `probe`
// flag enables the louder tier that issues direct HTTPS to fingerprinted
// on-prem/SaaS endpoints — the UI gates it behind an explicit toggle.
func handleReconDNS(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
		return
	}
	var body struct {
		Domain string `json:"domain"`
		Probe  bool   `json:"probe"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	domain := strings.TrimSpace(body.Domain)
	if domain == "" {
		writeErr(w, http.StatusBadRequest, "domain required")
		return
	}
	if kind, err := osint.DetectKind(domain); err != nil || kind != osint.KindDomain {
		writeErr(w, http.StatusBadRequest, "DNS triage requires a domain (not an IP or CIDR)")
		return
	}
	opts := reconOptions(s)
	opts.DNSProbe = body.Probe
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	writeJSON(w, osint.DNSTriage(ctx, domain, opts))
}

// POST /api/recon/baddns {domain, deep?, names?} → osint.BadDNSResult (not persisted).
//
// Subdomain-takeover / dangling-DNS sweep (baddns-style). Quiet by default:
// DoH-only CNAME/NS/MX/SPF dangle detection. `names` reuses a prior attack-surface
// scan's subdomain list; when empty the apex is enumerated via crt.sh. `deep`
// turns on the louder HTTP body-fingerprint confirmation (direct from this host).
func handleReconBadDNS(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
		return
	}
	var body struct {
		Domain string   `json:"domain"`
		Deep   bool     `json:"deep"`
		Names  []string `json:"names"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	domain := strings.TrimSpace(body.Domain)
	if domain == "" {
		writeErr(w, http.StatusBadRequest, "domain required")
		return
	}
	if kind, err := osint.DetectKind(domain); err != nil || kind != osint.KindDomain {
		writeErr(w, http.StatusBadRequest, "baddns requires a domain (not an IP or CIDR)")
		return
	}
	opts := reconOptions(s)
	opts.DNSProbe = body.Deep
	// Passive crt.sh enumeration (when names is empty) can be slow; give it room.
	ctx, cancel := context.WithTimeout(r.Context(), 150*time.Second)
	defer cancel()
	writeJSON(w, osint.BadDNS(ctx, domain, body.Names, opts))
}

// POST /api/recon/github → clean-room ghintel GitHub intel (not persisted).
//
// Two modes, driven by the body:
//   - {username}          → commit-email harvest (works unauthenticated,
//     rate-limited; a stored/env token widens the limit).
//   - {domain, dorks:true} → code-search dorks for leaked secrets/references.
//     Code search REQUIRES a token — without one the result carries an honest
//     error rather than a silent empty list.
//
// The token (RD_GITHUB_TOKEN / stored) rides the Authorization header inside
// pkg/osint — it never reaches argv, audit, or the browser.
func handleReconGitHub(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
		return
	}
	var body struct {
		Username string   `json:"username"`
		Domain   string   `json:"domain"`
		Dorks    bool     `json:"dorks"`
		Queries  []string `json:"queries"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	username := strings.TrimSpace(body.Username)
	domain := strings.TrimSpace(body.Domain)
	if username == "" && domain == "" {
		writeErr(w, http.StatusBadRequest, "username (commit-email harvest) or domain (code dorks) required")
		return
	}
	opts := reconOptions(s)
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	switch {
	case body.Dorks && domain != "":
		writeJSON(w, osint.GitHubDorks(ctx, opts.HTTPClient, domain, opts.GitHubToken, body.Queries, 10))
	case username != "":
		writeJSON(w, osint.GitHubHarvest(ctx, opts.HTTPClient, username, opts.GitHubToken, 20))
	default:
		writeErr(w, http.StatusBadRequest, "dorks require a domain; harvest requires a username")
	}
}

// POST /api/recon/vt {domain} → osint.VTDomainIntel (not persisted).
//
// VirusTotal as a company-intel source: passive DNS (subdomains + historical
// resolutions) plus the "leaks & co" angle — files that communicate with or
// reference the domain. Keyed (RD_VT_KEY / stored); without a key the result
// carries an honest error. The key rides the x-apikey header only.
func handleReconVT(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
		return
	}
	var body struct {
		Domain string `json:"domain"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	domain := strings.TrimSpace(body.Domain)
	if domain == "" {
		writeErr(w, http.StatusBadRequest, "domain required")
		return
	}
	if kind, err := osint.DetectKind(domain); err != nil || kind != osint.KindDomain {
		writeErr(w, http.StatusBadRequest, "VirusTotal domain intel requires a domain (not an IP or CIDR)")
		return
	}
	opts := reconOptions(s)
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	writeJSON(w, osint.VTDomain(ctx, opts.HTTPClient, domain, opts.VTKey))
}

// POST /api/recon/hibp {target} → osint.HIBPResult (not persisted).
//
// Have I Been Pwned breach intelligence. An email address uses the KEYED account
// endpoints (breaches + pastes; needs RD_HIBP_KEY / stored — honest error
// otherwise); a company domain uses the KEYLESS domain-breach list (works with no
// key at all). The key rides the hibp-api-key header only — never argv, logged,
// or returned to the browser. Direct egress from this host.
func handleReconHIBP(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
		return
	}
	var body struct {
		Target string `json:"target"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	target := strings.TrimSpace(body.Target)
	if target == "" {
		writeErr(w, http.StatusBadRequest, "target required (an email address or a domain)")
		return
	}
	opts := reconOptions(s)
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	writeJSON(w, osint.HIBP(ctx, opts.HTTPClient, target, opts.HIBPKey))
}

// POST /api/recon/dorks {domain} → generated Google/Bing/DuckDuckGo dork set.
//
// A GENERATOR, not a scanner: this endpoint sends NO search requests. Google &
// co. have no free, ToS-clean search API, and scraping their result pages is
// bot-walled — so we return the dork query strings + ready-to-click engine URLs
// and the operator runs them in a browser (their attribution, no phone-home
// from this host). Keyless. Domains only (site:/@domain scoping needs one).
func handleReconDorks(w http.ResponseWriter, r *http.Request) {
	if _, ok := storeOr409(w); !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
		return
	}
	var body struct {
		Domain string `json:"domain"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	domain := strings.TrimSpace(body.Domain)
	if domain == "" {
		writeErr(w, http.StatusBadRequest, "domain required")
		return
	}
	if kind, err := osint.DetectKind(domain); err != nil || kind != osint.KindDomain {
		writeErr(w, http.StatusBadRequest, "web dorks require a company domain (not an IP or CIDR)")
		return
	}
	writeJSON(w, osint.BuildWebDorks(domain))
}

// POST /api/recon/geomap {hosts:[{ip,country,org,asn}], precise?, cloud?} →
// osint.MapResult (not persisted).
//
// The browser passes the hosts it already discovered (from a scan) and we place
// them on the world map. DEFAULT is zero-egress: country-centroid placement +
// org/ASN cloud heuristic. The two opt-in tiers EGRESS directly from this host —
// `precise` batch-geolocates each IP via ip-api.com, `cloud` fetches the
// providers' published CIDR lists for precise attribution — so the UI gates each
// behind its own toggle and shows the direct-egress warning.
func handleReconGeomap(w http.ResponseWriter, r *http.Request) {
	if _, ok := storeOr409(w); !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
		return
	}
	var body struct {
		Hosts   []osint.MapHostInput `json:"hosts"`
		Precise bool                 `json:"precise"`
		Cloud   bool                 `json:"cloud"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if len(body.Hosts) == 0 {
		writeErr(w, http.StatusBadRequest, "no hosts to map — run an Attack Surface scan first")
		return
	}
	opts := osint.MapOptions{Precise: body.Precise, Cloud: body.Cloud}
	opts.HTTPClient, _ = reconHTTPClient(20 * time.Second)
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	writeJSON(w, osint.BuildMap(ctx, body.Hosts, opts))
}

// POST /api/recon/urlscan {target, submit?} → osint.URLScanResult (not persisted).
//
// Two modes. SEARCH (default, keyless) reads urlscan.io's public index for scans
// that ALREADY exist for the domain/IP — passive, does not visit the target.
// SUBMIT (submit=true, keyed via RD_URLSCAN_KEY / stored) asks urlscan to run a
// FRESH scan, which makes urlscan's own browser actively fetch the target and
// retains the result on urlscan — louder, opt-in, and surfaced with a caveat in
// the UI. Either way egress is direct from this host to urlscan.io.
func handleReconURLScan(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
		return
	}
	var body struct {
		Target string `json:"target"`
		Submit bool   `json:"submit"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	target := strings.TrimSpace(body.Target)
	if target == "" {
		writeErr(w, http.StatusBadRequest, "target required")
		return
	}
	if kind, err := osint.DetectKind(target); err != nil || (kind != osint.KindDomain && kind != osint.KindIP) {
		writeErr(w, http.StatusBadRequest, "urlscan.io takes a domain or IP (not a CIDR)")
		return
	}
	key, _ := resolveReconKey(s, reconKeyByName("urlscan_key"))
	timeout := 30 * time.Second
	if body.Submit {
		timeout = 45 * time.Second // submission + bounded result poll
	}
	client, _ := reconHTTPClient(timeout)
	ctx, cancel := context.WithTimeout(r.Context(), timeout+5*time.Second)
	defer cancel()
	writeJSON(w, osint.URLScan(ctx, client, target, body.Submit, key))
}

// handleReconBGP analyses an AS number / IP / prefix against public routing
// databases (bgpview.io + RIPEstat RIS looking glass). Keyless and passive —
// egresses directly from this host, same posture as the other recon calls.
func handleReconBGP(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	_ = s // no key needed; the store gate keeps recon egress engagement-scoped
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
		return
	}
	var body struct {
		Target string `json:"target"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	target := strings.TrimSpace(body.Target)
	if target == "" {
		writeErr(w, http.StatusBadRequest, "target required (an AS number, IP, or prefix)")
		return
	}
	client, _ := reconHTTPClient(25 * time.Second)
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	writeJSON(w, osint.BGP(ctx, client, target))
}

// jobOptions builds osint.JobOptions, resolving the Adzuna credentials env-first
// then from the engagement store. Keys are used only to build the request — never
// persisted here, never returned to the client, never on argv.
func jobOptions(s *store.Store) osint.JobOptions {
	appID, _ := resolveReconKey(s, reconKeyByName("adzuna_app_id"))
	appKey, _ := resolveReconKey(s, reconKeyByName("adzuna_app_key"))
	client, _ := reconHTTPClient(15 * time.Second) // routes via mesh SOCKS5 when active
	return osint.JobOptions{
		AdzunaAppID:  appID,
		AdzunaAppKey: appKey,
		MaxPerSource: 25,
		HTTPClient:   client,
	}
}

// POST /api/recon/jobs {company} → osint.JobResult (not persisted).
//
// Asset-Inventory enrichment: pulls public job postings for a company from
// ToS-clean APIs (Adzuna keyed; Remotive + Arbeitnow keyless) and mines them for
// the tech stack the company hires for. EGRESS: hits those job APIs directly from
// this host — opt-in per action, surfaced in the UI. The bot-walled majors
// (LinkedIn/Indeed/StepStone/Xing) are covered by /jobdorks instead.
func handleReconJobs(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
		return
	}
	var body struct {
		Company string `json:"company"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	company := strings.TrimSpace(body.Company)
	if company == "" {
		writeErr(w, http.StatusBadRequest, "company name required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	writeJSON(w, osint.SearchJobs(ctx, company, jobOptions(s)))
}

// POST /api/recon/jobdorks {company} → generated job-portal dork set.
//
// A GENERATOR, not a scanner: sends NO requests. The bot-walled majors have no
// ToS-clean API, so we return ready-to-click portal search URLs + search-engine
// site: dorks and the operator opens them in a browser (their attribution).
// Keyless.
func handleReconJobDorks(w http.ResponseWriter, r *http.Request) {
	if _, ok := storeOr409(w); !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
		return
	}
	var body struct {
		Company string `json:"company"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	company := strings.TrimSpace(body.Company)
	if company == "" {
		writeErr(w, http.StatusBadRequest, "company name required")
		return
	}
	writeJSON(w, osint.BuildJobDorks(company))
}

// POST /api/recon/fingerprint {target} → osint.FingerprintResult (not persisted).
//
// ACTIVE fingerprint: unlike the passive scan sources, this sends a real GET TO
// the target host and matches its headers/HTML against our own clean-room
// signature set. Attributed to this host's egress IP — opt-in per host, the UI
// gates it behind an explicit toggle and shows the direct-egress warning.
func handleReconFingerprint(w http.ResponseWriter, r *http.Request) {
	if _, ok := storeOr409(w); !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
		return
	}
	var body struct {
		Target string `json:"target"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	target := strings.TrimSpace(body.Target)
	if target == "" {
		writeErr(w, http.StatusBadRequest, "target host or URL required")
		return
	}
	client, _ := reconHTTPClient(20 * time.Second)
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	writeJSON(w, osint.Fingerprint(ctx, client, target))
}
