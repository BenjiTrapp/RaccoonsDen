package main

// Native username hunting for the Recon card. This replaces the former shell-out
// to an operator-installed `gosearch` (GPL-3.0) binary with an in-process,
// pure-Go implementation in pkg/osint (clean-room — no gosearch code or data is
// used). The keyless sources (site enumeration, HudsonRock, ProxyNova) work with
// zero setup; BreachDirectory lights up when a key is configured (env or the
// engagement store).
//
// OPSEC: a hunt fans out HTTP to dozens of sites plus a few leak APIs and
// egresses DIRECTLY from this host — unless a mesh SOCKS5 proxy is active, in
// which case reconHTTPClient routes every request through it. The BreachDirectory
// key is passed only as a request header, never logged or echoed.

import (
	"context"
	"net/http"
	"strings"
	"time"

	"golang.org/x/net/proxy"

	"internal/sync-mesh/pkg/osint"
)

// reconHTTPClient returns an HTTP client for recon egress and a human "via"
// label. When a mesh SOCKS5 proxy is active it dials through it; otherwise it
// egresses directly. timeout bounds each individual request.
func reconHTTPClient(timeout time.Duration) (*http.Client, string) {
	mu.RLock()
	port := socksActivePort
	mu.RUnlock()
	if port == "" {
		return &http.Client{Timeout: timeout}, "direct"
	}
	d, err := proxy.SOCKS5("tcp", "127.0.0.1:"+port, nil, proxy.Direct)
	if err != nil {
		return &http.Client{Timeout: timeout}, "direct"
	}
	tr := &http.Transport{}
	if cd, ok := d.(proxy.ContextDialer); ok {
		tr.DialContext = cd.DialContext
	} else {
		tr.Dial = d.Dial //nolint:staticcheck // fallback for older dialers
	}
	return &http.Client{Timeout: timeout, Transport: tr}, "socks5 :" + port
}

// runHunt performs a native username hunt. breachKey is the caller-resolved
// BreachDirectory credential (env-first, else the engagement store); empty ⇒
// BreachDirectory is skipped (the other sources still run).
func runHunt(username string, noFalsePositives bool, breachKey string) osint.HuntResult {
	username = strings.TrimSpace(username)
	if !osint.ValidUsername(username) {
		return osint.HuntResult{
			Username: username, Accounts: []osint.HuntAccount{},
			Note: "invalid username (allowed: letters, digits, . _ -)",
		}
	}
	client, via := reconHTTPClient(8 * time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	res := osint.HuntUsername(ctx, username, osint.HuntOptions{
		Timeout:          8 * time.Second,
		Concurrency:      24,
		HTTPClient:       client,
		BreachDirKey:     breachKey,
		NoFalsePositives: noFalsePositives,
	})
	res.Via = via
	if res.Note == "" {
		res.Note = "verified detection — a hit needs a 404-on-missing, a content signature, or a soft-404 marker; bot-walled/JS-challenge sites are reported as indeterminate rather than guessed. Still best-effort (sites may rate-limit or cloak → false negatives possible); leak data comes from public sources"
	}
	return res
}
