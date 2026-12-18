package bluecheck

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// VTBaseURL is the VirusTotal API v3 root. Overridable per-Monitor for tests.
const VTBaseURL = "https://www.virustotal.com/api/v3"

type vtLookupStatus int

const (
	vtPresent      vtLookupStatus = iota // 200 — sample is in VT (treat as burned)
	vtNotFound                           // 404 — not in VT
	vtRateLimited                        // 429 — quota exceeded, transient
	vtUnauthorized                       // 401/403 — bad/blocked key
)

type vtResult struct {
	status     vtLookupStatus
	malicious  int
	suspicious int
	firstSeen  string // RFC3339, from first_submission_date
}

// lookup performs a hash LOOKUP against VirusTotal — GET /files/{sha256}. It never
// uploads: there is intentionally no POST/PUT of file bytes anywhere in this package,
// because submitting a red-team implant to VT would burn it by sharing it with AV
// vendors. The only thing that ever leaves the host is the 64-hex hash string.
func lookup(ctx context.Context, client *http.Client, baseURL, apiKey, sha256hex string) (*vtResult, error) {
	url := baseURL + "/files/" + sha256hex
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("x-apikey", apiKey)
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusNotFound:
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return &vtResult{status: vtNotFound}, nil
	case http.StatusTooManyRequests:
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return &vtResult{status: vtRateLimited}, nil
	case http.StatusUnauthorized, http.StatusForbidden:
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return &vtResult{status: vtUnauthorized}, nil
	case http.StatusOK:
		// fall through to parse
	default:
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return nil, fmt.Errorf("virustotal: unexpected status %d", resp.StatusCode)
	}

	var body struct {
		Data struct {
			Attributes struct {
				LastAnalysisStats struct {
					Malicious  int `json:"malicious"`
					Suspicious int `json:"suspicious"`
				} `json:"last_analysis_stats"`
				FirstSubmissionDate int64 `json:"first_submission_date"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&body); err != nil {
		return nil, fmt.Errorf("virustotal: decode: %w", err)
	}

	r := &vtResult{
		status:     vtPresent,
		malicious:  body.Data.Attributes.LastAnalysisStats.Malicious,
		suspicious: body.Data.Attributes.LastAnalysisStats.Suspicious,
	}
	if ts := body.Data.Attributes.FirstSubmissionDate; ts > 0 {
		r.firstSeen = time.Unix(ts, 0).UTC().Format(time.RFC3339)
	}
	return r, nil
}

// rateLimiter is a coarse per-minute + per-UTC-day token counter that keeps the
// monitor within the VirusTotal free-tier caps (default 4/min, 500/day).
type rateLimiter struct {
	mu       sync.Mutex
	perMin   int
	dailyCap int

	minWin time.Time
	minN   int
	dayWin time.Time
	dayN   int
}

func newRateLimiter(perMin, dailyCap int) *rateLimiter {
	return &rateLimiter{perMin: perMin, dailyCap: dailyCap}
}

// allow reports whether a request may proceed now, consuming a token if so.
func (r *rateLimiter) allow(now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	if now.Sub(r.minWin) >= time.Minute {
		r.minWin = now
		r.minN = 0
	}
	day := now.UTC().Truncate(24 * time.Hour)
	if !r.dayWin.Equal(day) {
		r.dayWin = day
		r.dayN = 0
	}

	if r.perMin > 0 && r.minN >= r.perMin {
		return false
	}
	if r.dailyCap > 0 && r.dayN >= r.dailyCap {
		return false
	}
	r.minN++
	r.dayN++
	return true
}
