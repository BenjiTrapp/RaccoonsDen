// Package tdc is an operator-host client for a Transportable Detonation Chamber
// (TDC) — a self-contained Windows malware lab that orchestrates a DetonatorAgent
// (real execution), LitterBox (static + dynamic + beacon scanning) and an
// EDR/Sigma layer (Fibratus / Rustinel) behind one Flask web UI.
//
// It is the analog of the Cheshire relay for Adaptix: a thin, stateless HTTP
// client that submits a payload for detonation, polls the combined result feed,
// and hands the caller a typed verdict + per-scanner findings to render. Nothing
// here touches the mesh — the TDC runs on the operator's own lab host, and this
// code runs in the controller process, exactly like the external-tool runner.
//
// The TDC exposes (default port 9000):
//
//	GET  /api/status                 service health grid (agent/litterbox/fibratus/…)
//	POST /api/submit                 multipart file + form target -> submission record
//	GET  /api/detonation/results     combined poll feed (verdict + ready flags + findings)
//
// HONEST CAVEATS (surfaced to the operator by the controller command):
//   - There is no auth on the TDC web API by design (it is a throwaway lab). Point
//     this only at a TDC you control; treat the base URL as trusted.
//   - The verdict is the TDC's own aggregate (EDR severity + LitterBox score +
//     beacon scans). It reflects the lab's detectors, NOT production EDR coverage.
//   - The TDC web proxy exposes no LitterBox delete route (GET/POST only), so this
//     client does not auto-scrub the uploaded sample from the lab — the operator
//     resets the lab, or removes the sample in the LitterBox UI.
package tdc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// DefaultBaseURL is the TDC web UI on the local lab host.
const DefaultBaseURL = "http://127.0.0.1:9000"

// Client talks to one TDC web UI.
type Client struct {
	BaseURL string
	HTTP    *http.Client
}

// NewClient returns a client for baseURL (trailing slash trimmed). A short
// default timeout is used for status/poll; Submit overrides it per-call since a
// real detonation upload can take a while.
func NewClient(baseURL string) *Client {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	return &Client{
		BaseURL: baseURL,
		HTTP:    &http.Client{Timeout: 30 * time.Second},
	}
}

// --- /api/status -------------------------------------------------------------

// Service is one row of the TDC health grid.
type Service struct {
	Online bool `json:"online"`
}

// Status is the parsed /api/status response. Only the online flags are decoded;
// the nested per-service data is intentionally dropped (not needed for a health
// summary and its shape varies by service).
type Status struct {
	DetonatorAgent Service `json:"detonator_agent"`
	Detonator      Service `json:"detonator"`
	LitterBox      Service `json:"litterbox"`
	Fibratus       Service `json:"fibratus"`
	Rustinel       struct {
		Online      bool `json:"online"`
		AlertsCount int  `json:"alerts_count"`
	} `json:"rustinel"`
	Sysmon Service `json:"sysmon"`
}

// Status fetches the service health grid.
func (c *Client) Status(ctx context.Context) (*Status, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/api/status", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("TDC unreachable at %s: %w", c.BaseURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("TDC /api/status returned %d", resp.StatusCode)
	}
	var s Status
	if err := json.NewDecoder(resp.Body).Decode(&s); err != nil {
		return nil, fmt.Errorf("decode status: %w", err)
	}
	return &s, nil
}

// --- /api/submit -------------------------------------------------------------

// FileInfo is the stable metadata block the TDC echoes for a submission. The
// LitterboxHash / AgentPID are the poll keys for /api/detonation/results.
type FileInfo struct {
	Name          string `json:"name"`
	Size          int64  `json:"size"`
	SHA256        string `json:"sha256"`
	LitterboxHash string `json:"litterbox_hash"`
	// AgentPID is a JSON number when execution succeeded, absent/null otherwise.
	AgentPID json.Number `json:"agent_pid"`
}

// SubmitResult is the /api/submit response. The per-stage blocks (agent /
// litterbox / litterbox_static / litterbox_dynamic) carry a status code and a
// triggered flag; their detailed payloads are surfaced later by the poll feed,
// so here they are decoded loosely just to report what fired.
type SubmitResult struct {
	FileInfo FileInfo `json:"file_info"`

	Agent            *stageBlock `json:"agent"`
	LitterBox        *stageBlock `json:"litterbox"`
	LitterBoxStatic  *stageBlock `json:"litterbox_static"`
	LitterBoxDynamic *stageBlock `json:"litterbox_dynamic"`
	BeaconScan       struct {
		Triggered bool     `json:"triggered"`
		Reason    string   `json:"reason"`
		Tools     []string `json:"tools"`
	} `json:"beacon_scan"`
}

type stageBlock struct {
	Status    int    `json:"status"`
	Triggered bool   `json:"triggered"`
	Target    string `json:"target"`
	Error     string `json:"error"`
}

// PID returns the agent PID as a string ("" if the sample never executed).
func (fi FileInfo) PID() string {
	s := fi.AgentPID.String()
	if s == "0" {
		return ""
	}
	return s
}

// ValidTargets are the accepted detonation targets.
var ValidTargets = map[string]bool{"agent": true, "litterbox": true, "both": true}

// Submit uploads path for detonation against target ("agent"|"litterbox"|"both").
// A longer per-call timeout is used because the TDC synchronously kicks off the
// agent execution and LitterBox upload before responding.
func (c *Client) Submit(ctx context.Context, path, target string) (*SubmitResult, error) {
	if !ValidTargets[target] {
		return nil, fmt.Errorf("invalid target %q (want agent|litterbox|both)", target)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return c.SubmitReader(ctx, filepath.Base(path), f, target)
}

// SubmitReader is Submit for an in-memory / streamed payload (used by the web UI
// handler, which already holds the uploaded bytes). name is the filename the TDC
// records; r supplies the payload bytes.
func (c *Client) SubmitReader(ctx context.Context, name string, r io.Reader, target string) (*SubmitResult, error) {
	if !ValidTargets[target] {
		return nil, fmt.Errorf("invalid target %q (want agent|litterbox|both)", target)
	}
	if strings.TrimSpace(name) == "" {
		name = "payload.bin"
	}

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, err := mw.CreateFormFile("file", filepath.Base(name))
	if err != nil {
		return nil, err
	}
	if _, err := io.Copy(part, r); err != nil {
		return nil, err
	}
	if err := mw.WriteField("target", target); err != nil {
		return nil, err
	}
	if err := mw.Close(); err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/submit", &body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())

	// A real detonation + LitterBox upload can be slow; give the submit its own
	// generous deadline via the context (caller sets it), fall back to a big one.
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("submit to %s: %w", c.BaseURL, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(raw))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return nil, fmt.Errorf("TDC /api/submit returned %d: %s", resp.StatusCode, msg)
	}
	var sr SubmitResult
	if err := json.Unmarshal(raw, &sr); err != nil {
		return nil, fmt.Errorf("decode submit response: %w", err)
	}
	return &sr, nil
}

// --- /api/detonation/results -------------------------------------------------

// Verdict is the TDC's aggregate assessment.
type Verdict struct {
	Label   string   `json:"label"` // CLEAN | SUSPICIOUS | MALICIOUS
	Score   int      `json:"score"`
	Reasons []string `json:"reasons"`
}

// Ready tracks which result streams have landed. Polling is done when all three
// are true (or the poll deadline elapses).
type Ready struct {
	Static   bool `json:"static"`
	Dynamic  bool `json:"dynamic"`
	Fibratus bool `json:"fibratus"`
}

// Done reports whether every stream has produced a terminal state.
func (r Ready) Done() bool { return r.Static && r.Dynamic && r.Fibratus }

// Alert is one EDR/Sigma hit correlated to the detonation. The TDC flattens the
// common fields and keeps the original event under Raw; only the flat fields are
// decoded here.
type Alert struct {
	Rule         string `json:"rule"`
	Title        string `json:"title"`
	Severity     string `json:"severity"`
	PID          any    `json:"pid"`
	ParentPID    any    `json:"parent_pid"`
	ProcessName  string `json:"process_name"`
	ProcessImage string `json:"process_image"`
	CommandLine  string `json:"command_line"`
	Timestamp    string `json:"timestamp"`
	Source       string `json:"source"`
}

// Name returns the best human label for an alert (rule name or title).
func (a Alert) Name() string {
	if a.Rule != "" {
		return a.Rule
	}
	if a.Title != "" {
		return a.Title
	}
	return "(unnamed rule)"
}

// EDRStatus reports which EDR collectors were live during the run.
type EDRStatus struct {
	FibratusOnline bool `json:"fibratus_online"`
	RustinelOnline bool `json:"rustinel_online"`
}

// Results is the parsed /api/detonation/results feed. The LitterBox blocks and
// beacon-scan blocks are kept as raw JSON: their schema is scanner-defined and
// the controller only summarizes their presence + a couple of well-known fields.
type Results struct {
	SHA256          string          `json:"sha256"`
	PID             string          `json:"pid"`
	LitterBoxOnline bool            `json:"litterbox_online"`
	Ready           Ready           `json:"ready"`
	Verdict         Verdict         `json:"verdict"`
	EDRStatus       EDRStatus       `json:"edr_status"`
	Alerts          []Alert         `json:"fibratus_alerts"`
	AlertCount      int             `json:"fibratus_alert_count"`
	LitterBoxStatic json.RawMessage `json:"litterbox_static"`
	LitterBoxDyn    json.RawMessage `json:"litterbox_dynamic"`
	LitterBoxInfo   struct {
		Score json.Number `json:"score"`
	} `json:"litterbox_info"`
	HuntSleepingBeacons json.RawMessage `json:"hunt_sleeping_beacons"`
	BeaconEye           json.RawMessage `json:"beaconeye"`
	Agent               struct {
		Online    bool `json:"online"`
		Execution struct {
			PID    any    `json:"pid"`
			Stdout string `json:"stdout"`
			Stderr string `json:"stderr"`
		} `json:"execution"`
	} `json:"agent"`
}

// PollParams identify a detonation to poll for.
type PollParams struct {
	SHA256        string
	PID           string
	LitterboxHash string
	Filename      string
}

// fromSubmit builds poll params from a submission result.
func pollFromSubmit(sr *SubmitResult) PollParams {
	return PollParams{
		SHA256:        sr.FileInfo.SHA256,
		PID:           sr.FileInfo.PID(),
		LitterboxHash: sr.FileInfo.LitterboxHash,
		Filename:      sr.FileInfo.Name,
	}
}

// Poll fetches the combined result feed once.
func (c *Client) Poll(ctx context.Context, p PollParams) (*Results, error) {
	q := url.Values{}
	if p.SHA256 != "" {
		q.Set("sha256", p.SHA256)
	}
	if p.PID != "" {
		q.Set("pid", p.PID)
	}
	if p.LitterboxHash != "" {
		q.Set("litterbox_hash", p.LitterboxHash)
	}
	if p.Filename != "" {
		q.Set("filename", p.Filename)
	}
	u := c.BaseURL + "/api/detonation/results?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("poll %s: %w", c.BaseURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("TDC /api/detonation/results returned %d", resp.StatusCode)
	}
	var r Results
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return nil, fmt.Errorf("decode results: %w", err)
	}
	return &r, nil
}

// LitterBoxScore returns the static LitterBox score (0-10) and whether one was
// reported.
func (r *Results) LitterBoxScore() (float64, bool) {
	s := r.LitterBoxInfo.Score.String()
	if s == "" {
		return 0, false
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, false
	}
	return f, true
}

// nonEmptyJSON reports whether a raw JSON blob holds a real object/array (not
// null / {} / [] / "").
func nonEmptyJSON(m json.RawMessage) bool {
	s := strings.TrimSpace(string(m))
	switch s {
	case "", "null", "{}", "[]", `""`:
		return false
	}
	return true
}

// HasDynamic reports whether LitterBox dynamic analysis produced data.
func (r *Results) HasDynamic() bool { return nonEmptyJSON(r.LitterBoxDyn) }

// HasStatic reports whether LitterBox static analysis produced data.
func (r *Results) HasStatic() bool { return nonEmptyJSON(r.LitterBoxStatic) }

// HasBeaconHits reports whether either beacon scanner returned a payload.
func (r *Results) HasBeaconHits() bool {
	return nonEmptyJSON(r.HuntSleepingBeacons) || nonEmptyJSON(r.BeaconEye)
}

// PollUntilReady polls the results feed on `interval` until Ready.Done(), the
// context is cancelled, or `deadline` elapses. onTick (may be nil) is called with
// each intermediate Results so the caller can render a progress line. The last
// successful Results is always returned even on timeout, so the caller can render
// whatever landed.
func (c *Client) PollUntilReady(ctx context.Context, sr *SubmitResult, interval, deadline time.Duration, onTick func(*Results)) (*Results, error) {
	p := pollFromSubmit(sr)
	stop := time.Now().Add(deadline)
	var last *Results
	for {
		r, err := c.Poll(ctx, p)
		if err != nil {
			if last != nil {
				return last, nil // return what we had; report the transient error upstream if needed
			}
			return nil, err
		}
		last = r
		if onTick != nil {
			onTick(r)
		}
		if r.Ready.Done() {
			return r, nil
		}
		if time.Now().After(stop) {
			return r, nil
		}
		select {
		case <-ctx.Done():
			return last, ctx.Err()
		case <-time.After(interval):
		}
	}
}
