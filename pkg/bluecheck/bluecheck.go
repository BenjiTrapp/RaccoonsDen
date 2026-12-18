// Package bluecheck monitors the SHA-256 hashes of rascal (implant) binaries and
// periodically looks each hash up on VirusTotal to detect when an implant has been
// BURNED — i.e. its sample has ended up on VT, meaning AV vendors now have it.
//
// OpSec contract (enforced by design, not merely documented):
//
//   - LOOKUP ONLY, NEVER UPLOAD. This package only ever issues GET /files/{sha256}
//     against VirusTotal (see vt.go). There is deliberately no code path that uploads
//     a sample — uploading a red-team implant to VT burns it instantly by sharing it
//     with AV vendors.
//   - A hash lookup is itself a minor OpSec signal (it tells VT that someone is
//     interested in that hash). VT checking is therefore gated on the VT_API_KEY
//     environment variable being present; with no key, BlueCheck still tracks and
//     hashes local binaries but performs no network calls. A "manual only" cadence
//     (IntervalMinutes <= 0) restricts VT calls to explicit CheckNow requests.
//   - "Present in VT" is treated as BURNED regardless of the detection count (someone
//     uploaded it). A 404 means only "not currently in VT" — NOT "undetected in the
//     wild"; callers must not overstate a clean result.
//   - VT_API_KEY is read from the environment only. It is never persisted to disk and
//     never returned by any accessor (Status only reports a vt_configured boolean).
//     Webhook URLs (which embed tokens) are persisted 0o600 but masked on read-back.
package bluecheck

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/transport"
)

const (
	// ConfigFileName is the on-disk state file under the raccoon config dir.
	ConfigFileName = "bluecheck.json"

	// EnvAPIKey is the environment variable holding the VirusTotal API key.
	// It is read from the environment ONLY and never persisted.
	EnvAPIKey = "VT_API_KEY"

	TierFree = "free"
	TierPro  = "pro"

	// DefaultIntervalMinutes is the sane free-tier default recheck cadence.
	DefaultIntervalMinutes = 60

	// Free public API: ~4 requests/min, 500/day. These are the free-tier caps.
	FreeRatePerMin = 4
	FreeDailyCap   = 500
	// ProRatePerMin is a conservative default for a paid key; the operator can raise it.
	ProRatePerMin = 60

	// maxHashFileSize skips absurdly large files during a directory scan so a
	// mis-pointed watch dir can't stall the monitor hashing multi-GB blobs.
	maxHashFileSize = 256 << 20 // 256 MiB

	baseTick   = 60 * time.Second
	scanEvery  = 2 * time.Minute
	httpTimout = 20 * time.Second
)

// Status values for a tracked artifact.
const (
	StatusClean   = "clean"   // VT returned 404 — not present in VT
	StatusBurned  = "burned"  // present in VT — treat as burned
	StatusUnknown = "unknown" // not yet checked / VT disabled / rate-deferred
	StatusError   = "error"   // lookup failed (bad key, network, ...)
)

var hexHash64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Webhook is a user-supplied notification target.
type Webhook struct {
	Type string `json:"type"` // slack | discord | teams
	URL  string `json:"url"`
}

// Artifact is a manually-registered hash + label.
type Artifact struct {
	Hash  string `json:"hash"`
	Label string `json:"label,omitempty"`
}

// Config is the persisted BlueCheck configuration. It never contains VT_API_KEY.
type Config struct {
	Enabled         bool       `json:"enabled"`
	WatchedDirs     []string   `json:"watched_dirs,omitempty"`
	ManualHashes    []Artifact `json:"manual_hashes,omitempty"`
	IntervalMinutes int        `json:"interval_minutes"` // <=0 => manual only
	Tier            string     `json:"tier"`             // free | pro
	RatePerMin      int        `json:"rate_per_min"`
	DailyCap        int        `json:"daily_cap"` // 0 => unlimited (pro)
	Webhooks        []Webhook  `json:"webhooks,omitempty"`

	// OnBurn selects the reaction to a clean→burned transition: notify (default),
	// rebuild, or morph (full auto-repair). See OnBurnAction in burn.go.
	OnBurn string `json:"on_burn,omitempty"`
	// RebuildConfig points the auto-rebuild path at a build spec (a controller-side
	// kitgen build-spec JSON file, or an engagement name). Consumed only by the
	// controller's burn handler; empty => rebuild/morph fall back to notify.
	RebuildConfig string `json:"rebuild_config,omitempty"`
}

// Result is the per-hash monitoring state.
type Result struct {
	Hash        string    `json:"hash"`
	Label       string    `json:"label,omitempty"`
	Source      string    `json:"source"` // "manual" or "dir:/path"
	PresentInVT bool      `json:"present_in_vt"`
	Malicious   int       `json:"malicious"`
	Suspicious  int       `json:"suspicious"`
	FirstSeen   string    `json:"first_seen,omitempty"` // VT first_submission_date (RFC3339)
	Status      string    `json:"status"`
	Err         string    `json:"error,omitempty"`
	LastChecked time.Time `json:"last_checked,omitempty"`
	Alerted     bool      `json:"alerted,omitempty"` // burn already announced (no repeat spam)
}

// persistState is the on-disk shape.
type persistState struct {
	Config  Config            `json:"config"`
	Results map[string]Result `json:"results"`
}

// Summary is the pill roll-up.
type Summary struct {
	Total   int `json:"total"`
	Clean   int `json:"clean"`
	Burned  int `json:"burned"`
	Unknown int `json:"unknown"`
	Errors  int `json:"errors"`
}

// WebhookView is a masked webhook for API read-back (never leaks the token).
type WebhookView struct {
	Type string `json:"type"`
	URL  string `json:"url"` // masked
}

// StatusView is the JSON returned to the web UI.
type StatusView struct {
	Enabled         bool          `json:"enabled"`
	VTConfigured    bool          `json:"vt_configured"`
	IntervalMinutes int           `json:"interval_minutes"`
	Tier            string        `json:"tier"`
	RatePerMin      int           `json:"rate_per_min"`
	DailyCap        int           `json:"daily_cap"`
	OnBurn          string        `json:"on_burn"`
	RebuildConfig   string        `json:"rebuild_config,omitempty"`
	LastScan        string        `json:"last_scan,omitempty"`
	Summary         Summary       `json:"summary"`
	WatchedDirs     []string      `json:"watched_dirs"`
	ManualHashes    []Artifact    `json:"manual_hashes"`
	Webhooks        []WebhookView `json:"webhooks"`
	Artifacts       []Result      `json:"artifacts"`
}

// Monitor owns the config, the tracked results and the background loop.
type Monitor struct {
	dir  string
	path string

	mu       sync.Mutex
	cfg      Config
	results  map[string]Result
	lastScan time.Time

	cycleMu sync.Mutex // serializes runCycle (loop vs CheckNow)

	audit   *audit.Logger
	limiter *rateLimiter

	// onBurn, when set, reacts to a clean→burned transition (see burn.go). nil =
	// notify-only. Guarded by mu.
	onBurn BurnHandler

	// Injection points for tests.
	vtBaseURL string
	client    *http.Client
	apiKey    func() string
	notifier  func(ctx context.Context, wh Webhook, msg string) error

	stop    chan struct{}
	doneWG  sync.WaitGroup
	running bool
}

// New builds a Monitor rooted at configDir (e.g. ~/.raccoons) and loads any
// persisted state. Call Start to begin the background loop.
func New(configDir string, auditLog *audit.Logger) *Monitor {
	m := &Monitor{
		dir:       configDir,
		path:      filepath.Join(configDir, ConfigFileName),
		results:   map[string]Result{},
		audit:     auditLog,
		vtBaseURL: VTBaseURL,
		client:    &http.Client{Timeout: httpTimout, Transport: transport.NewHybridRoundTripper("")},
		apiKey:    func() string { return strings.TrimSpace(os.Getenv(EnvAPIKey)) },
		notifier:  postWebhook,
	}
	m.load()
	m.limiter = newRateLimiter(m.cfg.RatePerMin, m.cfg.DailyCap)
	return m
}

// Relocate re-points the monitor at a different config directory. It is used when
// the operator switches the active engagement at runtime so each engagement keeps
// its own bluecheck.json (config + burn verdicts): the current state is flushed to
// the OUTGOING directory first, then the new directory's state is loaded (or fresh
// defaults if it has none). The background loop keeps running against the new
// config; a rescan is forced on the next cycle. Safe to call while Start() is live.
func (m *Monitor) Relocate(dir string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	_ = m.save() // best-effort flush of the outgoing engagement's state to its dir
	m.dir = dir
	m.path = filepath.Join(dir, ConfigFileName)
	m.results = map[string]Result{} // drop the previous engagement's verdicts before load
	m.load()                        // load the new engagement's config+results (or defaults)
	m.limiter = newRateLimiter(m.cfg.RatePerMin, m.cfg.DailyCap)
	m.lastScan = time.Time{} // force a rescan against the new watch dirs next cycle
	return nil
}

// ---- persistence -----------------------------------------------------------

func (m *Monitor) load() {
	data, err := os.ReadFile(m.path)
	if err != nil {
		m.cfg = Config{
			Enabled:         false,
			IntervalMinutes: DefaultIntervalMinutes,
			Tier:            TierFree,
			RatePerMin:      FreeRatePerMin,
			DailyCap:        FreeDailyCap,
		}
		return
	}
	var st persistState
	if json.Unmarshal(data, &st) != nil {
		m.cfg = Config{Enabled: false, IntervalMinutes: DefaultIntervalMinutes, Tier: TierFree, RatePerMin: FreeRatePerMin, DailyCap: FreeDailyCap}
		return
	}
	m.cfg = st.Config
	if st.Results != nil {
		m.results = st.Results
	}
	m.normalize()
}

// save writes state to disk. The caller must hold m.mu.
func (m *Monitor) save() error {
	st := persistState{Config: m.cfg, Results: m.results}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(m.dir, 0o700); err != nil {
		return fmt.Errorf("bluecheck: create config dir: %w", err)
	}
	return os.WriteFile(m.path, data, 0o600)
}

// normalize fills in sane values for missing/invalid rate fields. Caller holds m.mu
// (or is single-threaded, e.g. load()).
func (m *Monitor) normalize() {
	if m.cfg.Tier != TierPro {
		m.cfg.Tier = TierFree
	}
	if m.cfg.RatePerMin <= 0 {
		if m.cfg.Tier == TierPro {
			m.cfg.RatePerMin = ProRatePerMin
		} else {
			m.cfg.RatePerMin = FreeRatePerMin
		}
	}
	if m.cfg.DailyCap < 0 {
		m.cfg.DailyCap = 0
	}
	// Sanitize manual hashes: lowercase, keep only valid 64-hex entries.
	cleaned := m.cfg.ManualHashes[:0]
	seen := map[string]bool{}
	for _, a := range m.cfg.ManualHashes {
		h := strings.ToLower(strings.TrimSpace(a.Hash))
		if !hexHash64.MatchString(h) || seen[h] {
			continue
		}
		seen[h] = true
		cleaned = append(cleaned, Artifact{Hash: h, Label: strings.TrimSpace(a.Label)})
	}
	m.cfg.ManualHashes = cleaned
	m.cfg.OnBurn = string(NormalizeAction(m.cfg.OnBurn))
	m.cfg.RebuildConfig = strings.TrimSpace(m.cfg.RebuildConfig)
}

// ---- lifecycle -------------------------------------------------------------

// Start launches the background loop (idempotent). The loop no-ops while the
// config is disabled, so Enabled can be toggled at runtime without a restart.
func (m *Monitor) Start() {
	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return
	}
	m.running = true
	m.stop = make(chan struct{})
	m.mu.Unlock()

	m.doneWG.Add(1)
	go m.loop()
}

// Stop halts the background loop and waits for it to exit.
func (m *Monitor) Stop() {
	m.mu.Lock()
	if !m.running {
		m.mu.Unlock()
		return
	}
	m.running = false
	close(m.stop)
	m.mu.Unlock()
	m.doneWG.Wait()
}

func (m *Monitor) loop() {
	defer m.doneWG.Done()
	t := time.NewTicker(baseTick)
	defer t.Stop()
	m.runCycle(context.Background(), false)
	for {
		select {
		case <-m.stop:
			return
		case <-t.C:
			m.runCycle(context.Background(), false)
		}
	}
}

// ---- config API ------------------------------------------------------------

// Config returns a copy of the current config (secrets never included).
func (m *Monitor) Config() Config {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cfg
}

// UpdateConfig replaces the mutable configuration, persists it and forces a rescan
// on the next cycle. VT_API_KEY is never accepted here (env only).
func (m *Monitor) UpdateConfig(c Config) error {
	m.mu.Lock()
	m.cfg.Enabled = c.Enabled
	m.cfg.WatchedDirs = dedupeStrings(c.WatchedDirs)
	m.cfg.ManualHashes = c.ManualHashes
	m.cfg.IntervalMinutes = c.IntervalMinutes
	m.cfg.Tier = c.Tier
	m.cfg.RatePerMin = c.RatePerMin
	m.cfg.DailyCap = c.DailyCap
	m.cfg.OnBurn = string(NormalizeAction(c.OnBurn))
	m.cfg.RebuildConfig = strings.TrimSpace(c.RebuildConfig)
	// The API returns webhook URLs masked; if the operator re-submits a masked
	// URL unchanged, restore the stored secret instead of persisting the mask.
	m.cfg.Webhooks = sanitizeWebhooks(mergeMaskedWebhooks(c.Webhooks, m.cfg.Webhooks))
	m.normalize()
	m.limiter = newRateLimiter(m.cfg.RatePerMin, m.cfg.DailyCap)
	m.lastScan = time.Time{} // force rescan next cycle
	err := m.save()
	m.mu.Unlock()
	return err
}

// CheckNow forces an immediate scan + VT recheck, ignoring the configured cadence
// (but still respecting the rate limiter). Works even while disabled.
func (m *Monitor) CheckNow(ctx context.Context) StatusView {
	m.runCycle(ctx, true)
	return m.Status()
}

// ---- the scan/check cycle --------------------------------------------------

func (m *Monitor) runCycle(ctx context.Context, forced bool) {
	m.cycleMu.Lock()
	defer m.cycleMu.Unlock()

	m.mu.Lock()
	cfg := m.cfg
	needScan := forced || m.lastScan.IsZero() || time.Since(m.lastScan) >= scanEvery
	m.mu.Unlock()

	if !cfg.Enabled && !forced {
		return
	}

	if needScan {
		dirArts := scanDirs(cfg.WatchedDirs)
		m.reconcile(dirArts, cfg.ManualHashes)
	}

	key := m.apiKey()
	vtOn := key != "" && (cfg.IntervalMinutes > 0 || forced)
	if !vtOn {
		m.persist()
		return
	}

	interval := time.Duration(cfg.IntervalMinutes) * time.Minute

	// Snapshot the hashes to consider under lock.
	m.mu.Lock()
	var order []string
	for h := range m.results {
		order = append(order, h)
	}
	sort.Strings(order)
	m.mu.Unlock()

	now := time.Now()
	for _, h := range order {
		m.mu.Lock()
		res, ok := m.results[h]
		m.mu.Unlock()
		if !ok {
			continue
		}
		isDue := forced || res.LastChecked.IsZero() || (interval > 0 && now.Sub(res.LastChecked) >= interval)
		if !isDue {
			continue
		}
		if !m.limiter.allow(time.Now()) {
			// Out of budget this window — leave remaining as-is (unknown) and stop.
			break
		}
		vt, err := lookup(ctx, m.client, m.vtBaseURL, key, h)
		alertMsg, doAlert, updated := applyLookup(res, vt, err, time.Now())
		m.mu.Lock()
		m.results[updated.Hash] = updated
		m.mu.Unlock()
		if doAlert {
			m.alert(updated, alertMsg)
			m.fireBurn(ctx, updated, cfg)
		}
	}
	m.persist()
}

// reconcile rebuilds the tracked result set to exactly match the desired
// artifacts (dir-derived + manual), preserving prior VT verdicts for surviving hashes.
func (m *Monitor) reconcile(dirArts []Result, manual []Artifact) {
	desired := map[string]Result{}
	for _, a := range dirArts {
		desired[a.Hash] = a
	}
	for _, a := range manual {
		h := strings.ToLower(strings.TrimSpace(a.Hash))
		if !hexHash64.MatchString(h) {
			continue
		}
		if existing, ok := desired[h]; ok {
			if a.Label != "" {
				existing.Label = a.Label
			}
			desired[h] = existing
			continue
		}
		desired[h] = Result{Hash: h, Label: a.Label, Source: "manual", Status: StatusUnknown}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	next := map[string]Result{}
	for h, want := range desired {
		if prev, ok := m.results[h]; ok {
			// keep VT verdict; refresh label/source from the current scan
			prev.Label = want.Label
			prev.Source = want.Source
			next[h] = prev
		} else {
			next[h] = want
		}
	}
	m.results = next
	m.lastScan = time.Now()
}

// persist saves state, acquiring the lock itself.
func (m *Monitor) persist() {
	m.mu.Lock()
	defer m.mu.Unlock()
	_ = m.save()
}

// alert records the burn in the audit log and dispatches webhook notifications.
func (m *Monitor) alert(res Result, msg string) {
	short := res.Hash
	if len(short) > 12 {
		short = short[:12]
	}
	detail := fmt.Sprintf("%s %s present on VirusTotal (malicious=%d suspicious=%d)", res.Label, short, res.Malicious, res.Suspicious)
	if m.audit != nil {
		m.audit.Log(audit.EventBlueCheck, "", "bluecheck", strings.TrimSpace(detail))
	}
	for _, wh := range m.webhooks() {
		wctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		_ = m.notifier(wctx, wh, msg)
		cancel()
	}
}

// Notify dispatches an ad-hoc alert message to the SAME webhook targets BlueCheck
// uses for burn alerts (config + env), without recording a bluecheck audit event
// or touching the tracked-hash state. It exists so a related tripwire surface (the
// canary alarm plane) can reuse the operator's already-configured Slack/Discord/
// Teams destinations. The caller owns its own audit logging. Best-effort: webhook
// failures are swallowed (the primary alarm path is the audit log / Operator Log).
func (m *Monitor) Notify(msg string) {
	for _, wh := range m.webhooks() {
		wctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		_ = m.notifier(wctx, wh, msg)
		cancel()
	}
}

// webhooks returns the configured webhooks merged with any env-supplied ones.
func (m *Monitor) webhooks() []Webhook {
	m.mu.Lock()
	out := append([]Webhook{}, m.cfg.Webhooks...)
	m.mu.Unlock()
	for _, e := range []struct{ kind, env string }{
		{"slack", "BLUECHECK_SLACK_WEBHOOK"},
		{"discord", "BLUECHECK_DISCORD_WEBHOOK"},
		{"teams", "BLUECHECK_TEAMS_WEBHOOK"},
	} {
		if v := strings.TrimSpace(os.Getenv(e.env)); v != "" {
			out = append(out, Webhook{Type: e.kind, URL: v})
		}
	}
	return out
}

// ---- status ----------------------------------------------------------------

// Status returns a UI-facing snapshot with secrets masked.
func (m *Monitor) Status() StatusView {
	m.mu.Lock()
	defer m.mu.Unlock()

	var arts []Result
	var sum Summary
	for _, r := range m.results {
		arts = append(arts, r)
		sum.Total++
		switch r.Status {
		case StatusClean:
			sum.Clean++
		case StatusBurned:
			sum.Burned++
		case StatusError:
			sum.Errors++
		default:
			sum.Unknown++
		}
	}
	sort.Slice(arts, func(i, j int) bool {
		// burned first, then by label/hash for stability
		if (arts[i].Status == StatusBurned) != (arts[j].Status == StatusBurned) {
			return arts[i].Status == StatusBurned
		}
		if arts[i].Label != arts[j].Label {
			return arts[i].Label < arts[j].Label
		}
		return arts[i].Hash < arts[j].Hash
	})

	whs := make([]WebhookView, 0, len(m.cfg.Webhooks))
	for _, w := range m.cfg.Webhooks {
		whs = append(whs, WebhookView{Type: w.Type, URL: maskURL(w.URL)})
	}

	last := ""
	if !m.lastScan.IsZero() {
		last = m.lastScan.UTC().Format(time.RFC3339)
	}

	return StatusView{
		Enabled:         m.cfg.Enabled,
		VTConfigured:    m.apiKey() != "",
		IntervalMinutes: m.cfg.IntervalMinutes,
		Tier:            m.cfg.Tier,
		RatePerMin:      m.cfg.RatePerMin,
		DailyCap:        m.cfg.DailyCap,
		OnBurn:          string(NormalizeAction(m.cfg.OnBurn)),
		RebuildConfig:   m.cfg.RebuildConfig,
		LastScan:        last,
		Summary:         sum,
		WatchedDirs:     append([]string{}, m.cfg.WatchedDirs...),
		ManualHashes:    append([]Artifact{}, m.cfg.ManualHashes...),
		Webhooks:        whs,
		Artifacts:       arts,
	}
}

// TestWebhooks sends a probe message to every configured/env webhook and returns
// per-target results (URL masked).
func (m *Monitor) TestWebhooks(ctx context.Context) []string {
	whs := m.webhooks()
	out := make([]string, 0, len(whs))
	for _, wh := range whs {
		err := m.notifier(ctx, wh, "🛡️ BlueCheck test notification — if you can read this, alerting works.")
		if err != nil {
			out = append(out, fmt.Sprintf("%s %s: ERROR %v", wh.Type, maskURL(wh.URL), err))
		} else {
			out = append(out, fmt.Sprintf("%s %s: ok", wh.Type, maskURL(wh.URL)))
		}
	}
	return out
}

// ---- helpers ---------------------------------------------------------------

// applyLookup folds a VT lookup outcome into a Result, returning the updated copy,
// an alert message and whether a NEW burn transition occurred (fires once).
func applyLookup(res Result, vt *vtResult, err error, now time.Time) (msg string, alert bool, out Result) {
	res.LastChecked = now
	res.Err = ""
	switch {
	case err != nil:
		res.Status = StatusError
		res.Err = err.Error()
	case vt == nil:
		res.Status = StatusUnknown
	case vt.status == vtNotFound:
		res.PresentInVT = false
		res.Malicious, res.Suspicious = 0, 0
		res.Status = StatusClean
	case vt.status == vtRateLimited:
		res.Status = StatusUnknown
		res.Err = "rate limited"
	case vt.status == vtUnauthorized:
		res.Status = StatusError
		res.Err = "unauthorized (check VT_API_KEY)"
	case vt.status == vtPresent:
		res.PresentInVT = true
		res.Malicious = vt.malicious
		res.Suspicious = vt.suspicious
		res.FirstSeen = vt.firstSeen
		res.Status = StatusBurned
	}

	if res.Status == StatusBurned {
		if !res.Alerted {
			res.Alerted = true
			m := fmt.Sprintf("🛡️ BlueCheck: rascal likely BURNED — %q (sha256 %s) is present on VirusTotal (malicious=%d, suspicious=%d).",
				res.Label, res.Hash, res.Malicious, res.Suspicious)
			return m, true, res
		}
	} else {
		// Reset so a later re-burn re-alerts.
		res.Alerted = false
	}
	return "", false, res
}

// scanDirs walks each watched directory ONE level deep and SHA-256s each regular
// file (skipping files larger than maxHashFileSize).
func scanDirs(dirs []string) []Result {
	var out []Result
	for _, d := range dirs {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		entries, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			info, err := e.Info()
			if err != nil || !info.Mode().IsRegular() || info.Size() > maxHashFileSize {
				continue
			}
			full := filepath.Join(d, e.Name())
			h, err := hashFile(full)
			if err != nil {
				continue
			}
			out = append(out, Result{
				Hash:   h,
				Label:  e.Name(),
				Source: "dir:" + d,
				Status: StatusUnknown,
			})
		}
	}
	return out
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func sanitizeWebhooks(in []Webhook) []Webhook {
	var out []Webhook
	for _, w := range in {
		t := strings.ToLower(strings.TrimSpace(w.Type))
		u := strings.TrimSpace(w.URL)
		if u == "" {
			continue
		}
		switch t {
		case "slack", "discord", "teams":
			out = append(out, Webhook{Type: t, URL: u})
		}
	}
	return out
}

// mergeMaskedWebhooks resolves masked webhook URLs (as returned by Status) back
// to their stored secrets. An incoming URL containing the mask marker "…" is
// matched against the previous webhooks by type + masked form; if a match is
// found the real URL is substituted, otherwise the masked entry is dropped so a
// broken URL is never persisted. Unmasked (freshly typed) URLs pass through.
func mergeMaskedWebhooks(incoming, prev []Webhook) []Webhook {
	out := make([]Webhook, 0, len(incoming))
	for _, w := range incoming {
		if !strings.Contains(w.URL, "…") {
			out = append(out, w)
			continue
		}
		t := strings.ToLower(strings.TrimSpace(w.Type))
		matched := false
		for _, p := range prev {
			if strings.ToLower(strings.TrimSpace(p.Type)) == t && maskURL(p.URL) == strings.TrimSpace(w.URL) {
				out = append(out, Webhook{Type: p.Type, URL: p.URL})
				matched = true
				break
			}
		}
		_ = matched // unmatched masked URLs are intentionally dropped
	}
	return out
}

// maskURL keeps the scheme and host so the operator can tell which channel a
// webhook targets, but redacts the secret path/token.
func maskURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "***"
	}
	return u.Scheme + "://" + u.Host + "/…"
}
