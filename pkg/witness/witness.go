// Package witness is a controller-side wrapper around the external gowitness
// tool (SensePost, https://github.com/sensepost/gowitness) — a headless-Chrome
// web-screenshotter + HTTP fingerprinter. It renders target URLs to PNGs on the
// OPERATOR host (or through the mesh SOCKS5 exit) so recon findings and the
// operator console itself can be captured for the engagement report.
//
// OPSEC / boundaries:
//   - gowitness is GPL-3.0, so it is NOT vendored: we shell out to an
//     operator-installed binary (same posture the Recon username-hunt once had
//     with gosearch). No gowitness code or data lives in this tree.
//   - This package is CONTROLLER-ONLY and must NEVER be imported by rascal —
//     screenshotting happens on the operator side, not on targets.
//   - Rendering a page executes its JavaScript from the operator host / SOCKS
//     exit; this is ACTIVE probing, not passive OSINT. RestGaps() states that
//     and the rest of the honest caveats plainly.
//
// We drive `gowitness scan file` with a JSONL sink and inline base64 screenshots
// (--write-screenshots + --screenshot-skip-save), then parse the JSONL — so no
// image files are written to the operator's working directory.
package witness

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"encoding/json"
)

// Binary is the external tool this package shells out to.
const Binary = "gowitness"

// MaxTargets bounds a single run so a fat paste can't spawn an unbounded Chrome
// batch; extra targets are dropped (the caller is told via Result.Errors).
const MaxTargets = 100

// Available resolves the gowitness path and reports whether it is on PATH. An
// empty bin defaults to Binary.
func Available(bin string) (string, bool) {
	if strings.TrimSpace(bin) == "" {
		bin = Binary
	}
	p, err := exec.LookPath(bin)
	if err != nil {
		return "", false
	}
	return p, true
}

// Options configures a screenshot run. Zero values pick safe defaults.
type Options struct {
	Binary     string        // gowitness path; default Binary
	Proxy      string        // Chrome proxy, e.g. "socks5://127.0.0.1:1080"; empty ⇒ direct
	PerPage    time.Duration // per-page navigation timeout; default 45s
	Overall    time.Duration // hard wall-clock cap on the whole run; default 6m
	FullPage   bool          // full-page instead of just the viewport
	Threads    int           // concurrent Chrome tabs; default 4
	UserAgent  string        // optional UA override (else gowitness default)
	ChromePath string        // optional explicit Chrome/Chromium binary
}

// Shot is one rendered target — a compact projection of a gowitness result.
type Shot struct {
	URL        string   `json:"url"`
	FinalURL   string   `json:"finalUrl,omitempty"`
	Title      string   `json:"title,omitempty"`
	Status     int      `json:"status"`
	Server     string   `json:"server,omitempty"`
	Tech       []string `json:"tech,omitempty"`
	Failed     bool     `json:"failed"`
	FailReason string   `json:"failReason,omitempty"`
	PNGB64     string   `json:"png,omitempty"` // base64 PNG; empty on failure
}

// Result is the outcome of a Run.
type Result struct {
	Shots  []Shot   `json:"shots"`
	Errors []string `json:"errors,omitempty"`
	Via    string   `json:"via"` // "direct" | "socks5 :<port>" (set by the caller)
}

// gwRow is the subset of gowitness's pkg/models.Result (JSONL) we consume.
type gwRow struct {
	URL          string `json:"url"`
	FinalURL     string `json:"final_url"`
	ResponseCode int    `json:"response_code"`
	Title        string `json:"title"`
	Screenshot   string `json:"screenshot"` // base64 PNG (set by --write-screenshots)
	Failed       bool   `json:"failed"`
	FailedReason string `json:"failed_reason"`
	Technologies []struct {
		Value string `json:"value"`
	} `json:"technologies"`
	Headers []struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	} `json:"headers"`
}

// Run screenshots each target and returns the parsed results. It creates a
// private temp workdir (targets list + JSONL sink), runs gowitness with inline
// base64 screenshots, parses the JSONL, and removes the workdir. A non-zero exit
// (gowitness fails per-target, not fatally) still returns whatever rows parsed.
func Run(ctx context.Context, targets []string, o Options) (*Result, error) {
	bin := o.Binary
	if strings.TrimSpace(bin) == "" {
		bin = Binary
	}
	if _, ok := Available(bin); !ok {
		return nil, fmt.Errorf("%s not found in PATH — install it (go install github.com/sensepost/gowitness@latest) and ensure Chrome/Chromium is available", bin)
	}

	clean, dropped := normalizeTargets(targets)
	if len(clean) == 0 {
		return nil, fmt.Errorf("no valid targets (want URLs or hostnames)")
	}

	work, err := os.MkdirTemp("", "rd-witness-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)

	listPath := filepath.Join(work, "targets.txt")
	if err := os.WriteFile(listPath, []byte(strings.Join(clean, "\n")+"\n"), 0o600); err != nil {
		return nil, err
	}
	jsonlPath := filepath.Join(work, "out.jsonl")
	shotDir := filepath.Join(work, "shots") // exists only so a stray save has a home

	perPage := o.PerPage
	if perPage <= 0 {
		perPage = 45 * time.Second
	}
	overall := o.Overall
	if overall <= 0 {
		overall = 6 * time.Minute
	}
	threads := o.Threads
	if threads <= 0 {
		threads = 4
	}

	rctx, cancel := context.WithTimeout(ctx, overall)
	defer cancel()

	args := []string{
		"scan", "file", "-f", listPath,
		"--screenshot-path", shotDir,
		"--screenshot-format", "png",
		"--screenshot-skip-save", // don't litter the FS; base64 goes into the JSONL
		"--write-jsonl", "--write-jsonl-file", jsonlPath, "--write-screenshots",
		"--timeout", strconv.Itoa(int(perPage.Seconds())),
		"--delay", "1",
		"--threads", strconv.Itoa(threads),
	}
	if o.FullPage {
		args = append(args, "--screenshot-fullpage")
	}
	if strings.TrimSpace(o.Proxy) != "" {
		args = append(args, "--chrome-proxy", o.Proxy)
	}
	if strings.TrimSpace(o.UserAgent) != "" {
		args = append(args, "--chrome-user-agent", o.UserAgent)
	}
	if strings.TrimSpace(o.ChromePath) != "" {
		args = append(args, "--chrome-path", o.ChromePath)
	}

	cmd := exec.CommandContext(rctx, bin, args...)
	cmd.Dir = work // keep any stray artifact inside the temp dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	res := &Result{}
	if data, rerr := os.ReadFile(jsonlPath); rerr == nil {
		res.Shots = parseJSONL(data)
	}
	if len(dropped) > 0 {
		res.Errors = append(res.Errors, fmt.Sprintf("%d target(s) over the %d cap were dropped", len(dropped), MaxTargets))
	}
	if runErr != nil {
		switch {
		case rctx.Err() == context.DeadlineExceeded:
			res.Errors = append(res.Errors, fmt.Sprintf("gowitness timed out after %s (any results above are partial)", overall))
		case strings.TrimSpace(stderr.String()) != "":
			res.Errors = append(res.Errors, lastLines(stderr.String(), 3))
		default:
			res.Errors = append(res.Errors, runErr.Error())
		}
	}
	if len(res.Shots) == 0 && len(res.Errors) == 0 {
		res.Errors = append(res.Errors, "gowitness produced no results")
	}
	return res, nil
}

// parseJSONL turns gowitness JSON-lines output into Shots. Malformed lines are
// skipped rather than failing the whole batch. Pure + testable.
func parseJSONL(data []byte) []Shot {
	var shots []Shot
	sc := bufio.NewScanner(bytes.NewReader(data))
	// Rows carry a base64 PNG, so lines are large — raise the scanner limit well
	// past the default 64 KiB (up to 48 MiB per line).
	sc.Buffer(make([]byte, 0, 1<<20), 48<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var row gwRow
		if err := json.Unmarshal(line, &row); err != nil {
			continue
		}
		s := Shot{
			URL:        row.URL,
			FinalURL:   row.FinalURL,
			Title:      row.Title,
			Status:     row.ResponseCode,
			Failed:     row.Failed,
			FailReason: row.FailedReason,
			PNGB64:     row.Screenshot,
		}
		for _, t := range row.Technologies {
			if v := strings.TrimSpace(t.Value); v != "" {
				s.Tech = append(s.Tech, v)
			}
		}
		for _, h := range row.Headers {
			if strings.EqualFold(strings.TrimSpace(h.Key), "server") {
				s.Server = h.Value
				break
			}
		}
		shots = append(shots, s)
	}
	return shots
}

// normalizeTargets trims, drops blanks/comments, de-duplicates, prefixes a
// scheme where missing, and caps the count. Returns the kept list and the
// dropped-over-cap remainder.
func normalizeTargets(in []string) (kept, dropped []string) {
	seen := make(map[string]bool)
	for _, raw := range in {
		t := strings.TrimSpace(raw)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if !strings.Contains(t, "://") {
			t = "https://" + t
		}
		if seen[t] {
			continue
		}
		seen[t] = true
		if len(kept) >= MaxTargets {
			dropped = append(dropped, t)
			continue
		}
		kept = append(kept, t)
	}
	return kept, dropped
}

// lastLines returns the last n non-empty lines of s, joined — used to surface a
// concise tail of gowitness stderr without dumping the whole (noisy) log.
func lastLines(s string, n int) string {
	fields := strings.Split(strings.TrimSpace(s), "\n")
	out := make([]string, 0, n)
	for i := len(fields) - 1; i >= 0 && len(out) < n; i-- {
		if l := strings.TrimSpace(fields[i]); l != "" {
			out = append([]string{l}, out...)
		}
	}
	return strings.Join(out, " | ")
}

// RestGaps states, honestly, what this integration does NOT do.
func RestGaps() []string {
	return []string{
		"Requires the external gowitness binary (SensePost, GPL-3.0) on PATH plus a working Chrome/Chromium — nothing is vendored, and it is not installed by default.",
		"Headless Chrome renders and runs the target page's JavaScript from the OPERATOR host (or the mesh SOCKS exit). This is ACTIVE probing, not passive OSINT — it appears in the target's web/access logs.",
		"SOCKS routing uses Chrome's own --chrome-proxy; DNS resolves through Chrome and gowitness ignores TLS/cert errors, so treat 'reachable' loosely.",
		"Runs are bounded (per-page timeout + overall wall-clock cap) and the target count is capped at 100; larger batches are truncated, not run unbounded.",
		"Bot-walls, JS challenges and login gates get screenshotted as the challenge/denied page, not the real content.",
		"Self-doc capture of the operator console must egress DIRECTLY (a mesh SOCKS exit cannot reach the operator's own loopback).",
	}
}
