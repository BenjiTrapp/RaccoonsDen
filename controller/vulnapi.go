package main

// HTTP API for the VersionChecker card (Tools ▾): end-of-life triage against
// endoflife.date (API v1) plus a multi-source public exploit / PoC search
// (exploit-db, sploitus, NVD, GitHub). This is a web-UI feature over HTTP
// endpoints — NOT a peer command — so the command tripwire / repl / helpLine /
// peerCommands surfaces do not apply (same posture as the Recon card).
//
// Unlike the Recon graph endpoints these are STATELESS: no engagement store is
// required and nothing is persisted. Keys (NVD / GitHub) resolve env-first then
// from the store when one happens to be open (resolveReconKey is nil-safe) and
// ride HTTP headers only — never argv, audit, or the browser.
//
// OPSEC: every lookup egresses directly from this host (the operator console).
// endoflife.date and NVD are neutral; exploit-db and sploitus sit behind
// Cloudflare and often reject datacenter IPs — those failures are reported
// honestly per source, never swallowed. The shared client routes through the
// mesh SOCKS5 proxy when one is active (reconHTTPClient), else direct.

import (
	"context"
	"net/http"
	"strings"
	"time"

	"internal/sync-mesh/pkg/vulnintel"
)

// GET /api/vuln/eol/products?q=<substr> → {products:[{name,label,category}]}
//
// The endoflife.date product-slug picker. Keyless; used to disambiguate the
// exact slug the API expects (e.g. "microsoft-sql-server", not "mssql").
func handleVulnEOLProducts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "GET")
		return
	}
	client, _ := reconHTTPClient(12 * time.Second)
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	prods, err := vulnintel.EOLProducts(ctx, client, r.URL.Query().Get("q"), 80)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "endoflife.date: "+err.Error())
		return
	}
	writeJSON(w, map[string]interface{}{"products": prods})
}

// POST /api/vuln/eol {product, version?} → vulnintel.EOLResult
//
// With a version the result carries an explicit support verdict (eol /
// maintained / scheduled) plus whether a newer patch exists and a suggested
// exploit-search query (the browser pivots to the Exploit tab with it).
func handleVulnEOL(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
		return
	}
	var body struct {
		Product string `json:"product"`
		Version string `json:"version"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if strings.TrimSpace(body.Product) == "" {
		writeErr(w, http.StatusBadRequest, "product required (endoflife.date slug, e.g. nginx, ubuntu, python)")
		return
	}
	client, _ := reconHTTPClient(12 * time.Second)
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	writeJSON(w, vulnintel.EOLCheck(ctx, client, body.Product, body.Version))
}

// POST /api/vuln/exploits {query, sources[]?, type?, platform?, verifiedOnly?,
// sort?, limit?} → vulnintel.ExploitSearch
//
// Fans out to the selected sources (default exploit-db+sploitus). NVD/GitHub
// keys resolve env-first then store; both work keyless (rate-limited).
func handleVulnExploits(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
		return
	}
	var body struct {
		Query        string   `json:"query"`
		Sources      []string `json:"sources"`
		Type         string   `json:"type"`
		Platform     string   `json:"platform"`
		VerifiedOnly bool     `json:"verifiedOnly"`
		Sort         string   `json:"sort"`
		Limit        int      `json:"limit"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if strings.TrimSpace(body.Query) == "" {
		writeErr(w, http.StatusBadRequest, "query required (product name, keyword, or CVE id)")
		return
	}
	// Keys: env-first, then the store when one is open (nil-safe — this endpoint
	// is not engagement-gated). Header-only; never logged or echoed.
	s := getStore()
	ghToken, _ := resolveReconKey(s, reconKeyByName("github_token"))
	nvdKey, _ := resolveReconKey(s, reconKeyByName("nvd_key"))
	client, _ := reconHTTPClient(15 * time.Second)
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	writeJSON(w, vulnintel.SearchExploits(ctx, vulnintel.ExploitOptions{
		Query:        body.Query,
		Sources:      body.Sources,
		Type:         body.Type,
		Platform:     body.Platform,
		VerifiedOnly: body.VerifiedOnly,
		Sort:         body.Sort,
		Limit:        body.Limit,
		GitHubToken:  ghToken,
		NVDKey:       nvdKey,
		HTTPClient:   client,
	}))
}
