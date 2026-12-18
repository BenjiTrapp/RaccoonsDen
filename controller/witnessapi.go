package main

// HTTP API for the Recon card's "Screenshots" tab — a controller-side wrapper
// around the external gowitness headless-Chrome web-screenshotter (pkg/witness).
//
// Two uses, one endpoint:
//   - Recon: render target URLs/hosts (typically dragged from the OSINT graph)
//     to PNGs + HTTP fingerprints for the engagement.
//   - Self-doc: screenshot THIS operator console for the wiki/report. The UI
//     passes its own origin and flags selfDoc so we force DIRECT egress (a mesh
//     SOCKS exit cannot reach the operator's own loopback).
//
// OPSEC: like the rest of Recon this egresses from the operator host (or the
// mesh SOCKS5 exit when one is active) and is opt-in per action. The run is
// audited as an external-tool action with the target COUNT only — never the URLs
// or any secret. Individual screenshots are saved into the engagement (for the
// report) by reusing the existing /api/notes/screenshot endpoint from the UI, so
// there is no new persistence path here.

import (
	"context"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/witness"
)

// Operator-side env hooks (controller-only; pkg/witness is NEVER imported by
// rascal, so the RD_ prefix ban — which targets the implant — does not apply):
//
//	RD_WITNESS_BIN     explicit gowitness path (else resolved on PATH)
//	RD_WITNESS_CHROME  explicit Chrome/Chromium binary — e.g. a --no-sandbox
//	                   wrapper when the controller runs as root in a container
//
// They let the multi-operator demo image point the console at a container-local
// gowitness + Chromium without any UI/flag change.
func witnessBin() string    { return strings.TrimSpace(os.Getenv("RD_WITNESS_BIN")) }
func witnessChrome() string { return strings.TrimSpace(os.Getenv("RD_WITNESS_CHROME")) }

// witnessProxyURL returns the Chrome proxy URL for gowitness when a mesh SOCKS5
// proxy is active, plus a human "via" label. Empty URL ⇒ direct egress.
func witnessProxyURL() (proxyURL, via string) {
	mu.RLock()
	port := socksActivePort
	mu.RUnlock()
	if port == "" {
		return "", "direct"
	}
	return "socks5://127.0.0.1:" + port, "socks5 :" + port
}

// GET /api/recon/witness/info → availability + egress + honest caveats.
// Not engagement-gated (it reports only tool state, touches nothing).
func handleReconWitnessInfo(w http.ResponseWriter, r *http.Request) {
	path, ok := witness.Available(witnessBin())
	_, via := witnessProxyURL()
	writeJSON(w, map[string]interface{}{
		"available":  ok,
		"path":       path,
		"binary":     witness.Binary,
		"chrome":     witnessChrome(), // "" ⇒ gowitness auto-detects
		"egress":     via,
		"maxTargets": witness.MaxTargets,
		"install":    "go install github.com/sensepost/gowitness@latest  (needs Go + Chrome/Chromium)",
		"restGaps":   witness.RestGaps(),
	})
}

// POST /api/recon/witness {targets:[], selfDoc?:bool, fullPage?:bool}
//
//	→ {shots:[...], errors:[...], via}
func handleReconWitness(w http.ResponseWriter, r *http.Request) {
	if _, ok := storeOr409(w); !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
		return
	}
	var body struct {
		Targets  []string `json:"targets"`
		SelfDoc  bool     `json:"selfDoc"`
		FullPage bool     `json:"fullPage"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}

	targets := make([]string, 0, len(body.Targets))
	for _, t := range body.Targets {
		if t = strings.TrimSpace(t); t != "" {
			targets = append(targets, t)
		}
	}
	if len(targets) == 0 {
		writeErr(w, http.StatusBadRequest, "no targets — enter one or more URLs/hosts (one per line)")
		return
	}

	// Egress: self-doc must go direct (loopback is unreachable via a SOCKS exit);
	// otherwise follow the mesh proxy when one is active.
	proxyURL, via := witnessProxyURL()
	if body.SelfDoc {
		proxyURL, via = "", "direct (self-doc / loopback)"
	}

	ctx, cancel := context.WithTimeout(r.Context(), 7*time.Minute)
	defer cancel()

	res, err := witness.Run(ctx, targets, witness.Options{
		Proxy:      proxyURL,
		FullPage:   body.FullPage,
		Binary:     witnessBin(),
		ChromePath: witnessChrome(),
	})
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	res.Via = via

	// Audit: external-tool action, target COUNT only (no URLs, no secrets).
	if auditLog != nil {
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()
		auditLog.Log(audit.EventExternalTool, peer,
			"gowitness scan ("+strconv.Itoa(len(targets))+" targets)", "via="+via)
	}

	writeJSON(w, res)
}
