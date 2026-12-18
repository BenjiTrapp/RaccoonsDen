package main

// HTTP API for the Login Page Cloner — scrapes, clones and screenshots
// enterprise login pages (primarily Microsoft Entra / Azure AD).
//
// Controller-only, NEVER imported by rascal/. Uses pkg/loginclone which wraps
// pkg/tunnel's headless Chrome infrastructure (the same FindChrome / LaunchHeadless
// / CDPClient path that the spider and IWA deployer use).
//
// Two endpoints:
//
//   - GET  /api/recon/loginclone/info  → availability, Chrome path, caveats
//   - POST /api/recon/loginclone       → clone a login page
//
// The clone endpoint is engagement-gated (storeOr409) and audited.

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/loginclone"
	"internal/sync-mesh/pkg/tunnel"
)

func registerLoginCloneAPI(mux *http.ServeMux) {
	mux.HandleFunc("/api/recon/loginclone/info", handleLoginCloneInfo)
	mux.HandleFunc("/api/recon/loginclone", handleLoginClone)
	mux.HandleFunc("/api/loginclone/loot", handleLoginCloneLoot)
}

// GET /api/recon/loginclone/info → tool availability and honest caveats.
func handleLoginCloneInfo(w http.ResponseWriter, r *http.Request) {
	chromePath, err := tunnel.FindChrome()
	available := err == nil

	_, via := witnessProxyURL()
	writeJSON(w, map[string]interface{}{
		"available":  available,
		"chrome":     chromePath,
		"egress":     via,
		"techniques": loginclone.Techniques(),
		"restGaps":   loginclone.RestGaps(),
	})
}

// POST /api/recon/loginclone
//
//	{company?, url?, tenant?, fullPage?, injectAction?, injectScript?, branded?}
//	→ {target_url, final_url, page_title, clone_b64, screenshot_b64, form_fields, ...}
func handleLoginClone(w http.ResponseWriter, r *http.Request) {
	// NOT engagement-gated: like witness/info, loginclone is a controller-local
	// tool that drives headless Chrome on the operator host. It egresses directly
	// and does not touch the engagement store.
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
		return
	}

	var body struct {
		Company      string `json:"company"`
		Domain       string `json:"domain"`
		URL          string `json:"url"`
		TenantID     string `json:"tenant"`
		FullPage     bool   `json:"fullPage"`
		InjectAction string `json:"injectAction"`
		InjectScript string `json:"injectScript"`
		Branded      bool   `json:"branded"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}

	if body.Company == "" && body.Domain == "" && body.URL == "" && body.TenantID == "" {
		writeErr(w, http.StatusBadRequest, "one of company, domain, url or tenant is required")
		return
	}

	// Build the SOCKS proxy from the active mesh exit (same as witness).
	proxyURL, via := witnessProxyURL()
	socksAddr := ""
	if proxyURL != "" {
		// Strip the socks5:// prefix for pkg/loginclone.
		socksAddr = proxyURL[len("socks5://"):]
	}

	opts := loginclone.Options{
		Company:      body.Company,
		Domain:       body.Domain,
		TargetURL:    body.URL,
		TenantID:     body.TenantID,
		FullPage:     body.FullPage,
		InjectAction: body.InjectAction,
		InjectScript: body.InjectScript,
		SocksAddr:    socksAddr,
		ChromeBin:    witnessChrome(),
		Timeout:      90 * time.Second,
		SettleTime:   4 * time.Second,
	}

	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()

	// Audit: engagement-gated action with company/URL only (no secrets).
	target := body.Company
	if target == "" {
		target = body.Domain
	}
	if target == "" {
		target = body.URL
	}
	if target == "" {
		target = body.TenantID
	}

	if body.Branded {
		res, err := loginclone.CloneBranded(ctx, loginclone.BrandedCloneOptions{
			Options: opts,
		})
		if err != nil {
			writeErr(w, http.StatusBadGateway, err.Error())
			return
		}
		logCloneAudit(target, via)
		writeJSON(w, res)
	} else {
		res, err := loginclone.Clone(ctx, opts)
		if err != nil {
			writeErr(w, http.StatusBadGateway, err.Error())
			return
		}
		logCloneAudit(target, via)
		writeJSON(w, res)
	}
}

func logCloneAudit(target, via string) {
	if auditLog != nil {
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()
		auditLog.Log(audit.EventExternalTool, peer,
			"loginclone ("+strconv.Itoa(len(target))+" chars target)", "via="+via)
	}
}
