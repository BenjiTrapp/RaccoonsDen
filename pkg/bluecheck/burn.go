package bluecheck

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/transport"
)

// ─────────────────────────────────────────────────────────────────────────────
// On-burn automation (BlueCheck "response loop").
//
// When a tracked hash transitions clean→burned, BlueCheck already logs an audit
// event and fires webhooks (see Monitor.alert). This file adds an OPTIONAL,
// operator-selected reaction on top of that notification: rebuild a fresh implant
// variant, and/or morph-push it to affected peers.
//
// Honesty contract: pkg/bluecheck deliberately owns NONE of the heavy lifting.
// It only exposes the hook (SetBurnHandler) + the config knob (Config.OnBurn) and
// fires the handler on a genuine burn transition. The actual rebuild/sign/push is
// implemented by the controller (controller/bluecheck.go), which has the operator
// signing key, the kitgen binary and the mesh client in scope. If no handler is
// registered, or OnBurn is "notify" (the default), nothing beyond the existing
// notification happens — the safe, no-new-OpSec default.
// ─────────────────────────────────────────────────────────────────────────────

// OnBurnAction selects what BlueCheck does when a tracked implant is detected as
// burned (present on VirusTotal). The zero value / empty string means Notify.
type OnBurnAction string

const (
	// OnBurnNotify is the default: audit log + webhooks only (no new OpSec).
	OnBurnNotify OnBurnAction = "notify"
	// OnBurnRebuild rebuilds a permutated, operator-signed variant locally and
	// tracks its new hash. It does NOT touch any peer.
	OnBurnRebuild OnBurnAction = "rebuild"
	// OnBurnMorph is the full auto-repair loop: rebuild + sign, then morph-push the
	// fresh variant to every peer known to run the burned hash. Requires a baked
	// operator pubkey on the target (fail-closed otherwise) and a populated
	// peer→hash inventory; falls back to notify when preconditions are unmet.
	OnBurnMorph OnBurnAction = "morph"
)

// NormalizeAction maps an arbitrary config string to a valid OnBurnAction,
// defaulting to OnBurnNotify.
func NormalizeAction(s string) OnBurnAction {
	switch OnBurnAction(strings.ToLower(strings.TrimSpace(s))) {
	case OnBurnRebuild:
		return OnBurnRebuild
	case OnBurnMorph:
		return OnBurnMorph
	default:
		return OnBurnNotify
	}
}

// BurnEvent is handed to a BurnHandler on a clean→burned transition. It carries a
// snapshot of the burned artifact plus the current config so the handler can read
// OnBurn / RebuildConfig without reaching back into the Monitor.
type BurnEvent struct {
	Hash       string
	Label      string
	Source     string
	Malicious  int
	Suspicious int
	FirstSeen  string
	Action     OnBurnAction
	Config     Config
}

// BurnHandler reacts to a burn transition. It should return quickly (kick off any
// slow rebuild/push work in its own goroutine) and report a short human-readable
// note describing what it started; the returned note/err is recorded to the audit
// log by the Monitor. A nil handler (the default) means notify-only.
type BurnHandler func(ctx context.Context, ev BurnEvent) (note string, err error)

// SetBurnHandler registers the on-burn automation handler. Safe to call at any
// time; passing nil disables automation (reverting to notify-only).
func (m *Monitor) SetBurnHandler(h BurnHandler) {
	m.mu.Lock()
	m.onBurn = h
	m.mu.Unlock()
}

// fireBurn invokes the registered handler for a burn transition, unless the
// configured action is notify (already handled by alert). It is called from
// runCycle with no locks held. The handler is expected to be fast; its outcome is
// audit-logged.
func (m *Monitor) fireBurn(ctx context.Context, res Result, cfg Config) {
	action := NormalizeAction(cfg.OnBurn)
	if action == OnBurnNotify {
		return
	}
	m.mu.Lock()
	h := m.onBurn
	m.mu.Unlock()
	if h == nil {
		return
	}
	ev := BurnEvent{
		Hash:       res.Hash,
		Label:      res.Label,
		Source:     res.Source,
		Malicious:  res.Malicious,
		Suspicious: res.Suspicious,
		FirstSeen:  res.FirstSeen,
		Action:     action,
		Config:     cfg,
	}
	note, err := h(ctx, ev)
	if m.audit == nil {
		return
	}
	switch {
	case err != nil:
		m.audit.Log(audit.EventBlueCheck, "", "bluecheck", "on-burn "+string(action)+" FAILED: "+err.Error())
	case note != "":
		m.audit.Log(audit.EventBlueCheck, "", "bluecheck", "on-burn "+string(action)+": "+note)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Stateless single-hash lookup (used by `kitgen preflight`).
// ─────────────────────────────────────────────────────────────────────────────

// LookupResult is the outcome of a single stateless VirusTotal presence check.
type LookupResult struct {
	Present    bool   // true => the hash is on VT (BURNED)
	Malicious  int    // VT last_analysis_stats.malicious (0 when not present)
	Suspicious int    // VT last_analysis_stats.suspicious
	FirstSeen  string // VT first_submission_date, RFC3339 (empty when not present)
}

// LookupHash performs a single stateless VirusTotal presence check for one SHA-256
// digest. It is GET-only (never uploads — same OpSec contract as the Monitor) and
// is safe to call without a running Monitor. apiKey must be non-empty (read it from
// the EnvAPIKey / VT_API_KEY environment variable at the call site).
//
// A 404 → LookupResult{Present:false}, nil. A 200 → Present:true with counts.
// Rate-limit (429) and unauthorized (401/403) are returned as errors so a caller
// (e.g. a CI pre-flight) can distinguish "clean" from "could not determine".
func LookupHash(ctx context.Context, apiKey, sha256hex string) (LookupResult, error) {
	apiKey = strings.TrimSpace(apiKey)
	if apiKey == "" {
		return LookupResult{}, fmt.Errorf("bluecheck: no VirusTotal API key (set %s)", EnvAPIKey)
	}
	h := strings.ToLower(strings.TrimSpace(sha256hex))
	if !hexHash64.MatchString(h) {
		return LookupResult{}, fmt.Errorf("bluecheck: %q is not a SHA-256 hex digest (64 hex chars)", sha256hex)
	}

	client := &http.Client{Timeout: httpTimout, Transport: transport.NewHybridRoundTripper("")}
	vt, err := lookup(ctx, client, VTBaseURL, apiKey, h)
	if err != nil {
		return LookupResult{}, err
	}
	switch vt.status {
	case vtNotFound:
		return LookupResult{Present: false}, nil
	case vtPresent:
		return LookupResult{
			Present:    true,
			Malicious:  vt.malicious,
			Suspicious: vt.suspicious,
			FirstSeen:  vt.firstSeen,
		}, nil
	case vtRateLimited:
		return LookupResult{}, fmt.Errorf("virustotal: rate limited (429) — try again later")
	case vtUnauthorized:
		return LookupResult{}, fmt.Errorf("virustotal: unauthorized (401/403) — check %s", EnvAPIKey)
	default:
		return LookupResult{}, fmt.Errorf("virustotal: indeterminate result")
	}
}
