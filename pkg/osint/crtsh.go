package osint

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// crtshBaseURL is the crt.sh endpoint; a package var so tests can point it at a
// local server. Production value is the real host.
var crtshBaseURL = "https://crt.sh/"

// crtshRetryBase is the first back-off delay; doubled per retry. A package var
// so tests can shrink it. crt.sh returns HTTP 502 under load fairly often, so a
// couple of bounded retries usually gets through.
var crtshRetryBase = 500 * time.Millisecond

// crtshAttempts is the total number of crt.sh fetches (1 initial + retries).
const crtshAttempts = 3

// crtshEntry is one row of crt.sh's JSON output. name_value holds one or more
// newline-separated subject-alternative names.
type crtshEntry struct {
	NameValue  string `json:"name_value"`
	CommonName string `json:"common_name"`
}

// crtshSubdomains enumerates subdomains of a domain from Certificate
// Transparency logs via crt.sh (keyless, passive). Wildcards are stripped and
// names are lower-cased, deduped, and constrained to the queried domain. A
// bounded retry with exponential back-off rides out crt.sh's frequent transient
// 5xx/overload responses; 4xx and context cancellation are not retried.
func crtshSubdomains(ctx context.Context, c *http.Client, domain string) ([]string, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	q := url.Values{}
	q.Set("q", "%."+domain)
	q.Set("output", "json")
	reqURL := crtshBaseURL + "?" + q.Encode()

	var (
		entries []crtshEntry
		lastErr error
	)
	for attempt := 0; attempt < crtshAttempts; attempt++ {
		if attempt > 0 {
			if err := sleepBackoff(ctx, crtshRetryBase<<(attempt-1)); err != nil {
				return nil, err // ctx cancelled/expired
			}
		}
		entries = nil
		err := getJSON(ctx, c, reqURL, &entries, "", "")
		if err == nil {
			return zoneNames(collectZoneNames(entriesToNames(entries), domain)), nil
		}
		lastErr = err
		if !retryable(ctx, err) {
			break
		}
	}
	return nil, lastErr
}

// entriesToNames flattens crt.sh rows into raw candidate names (SANs + CN).
func entriesToNames(entries []crtshEntry) []string {
	out := make([]string, 0, len(entries)*2)
	for _, e := range entries {
		out = append(out, strings.Split(e.NameValue, "\n")...)
		out = append(out, e.CommonName)
	}
	return out
}

// ctSubdomains enumerates subdomains from Certificate Transparency logs,
// preferring crt.sh (with retry) and falling back to the keyless Cert Spotter
// API only when crt.sh stays unavailable (its characteristic HTTP 502 under
// load). It returns the source that actually produced the names. When both CT
// sources fail, the error names the SecurityTrails key as the reliable path.
func ctSubdomains(ctx context.Context, c *http.Client, domain string) (names []string, source string, err error) {
	subs, crtErr := crtshSubdomains(ctx, c, domain)
	if crtErr == nil {
		return subs, "crt.sh", nil
	}
	// crt.sh failed — try the keyless fallback before giving up.
	if fb, fbErr := certspotterSubdomains(ctx, c, domain); fbErr == nil {
		return fb, "certspotter", nil
	} else if !errors.Is(fbErr, context.Canceled) && !errors.Is(fbErr, context.DeadlineExceeded) {
		return nil, "", fmt.Errorf("crt.sh: %v; certspotter fallback: %v — set $RD_SECURITYTRAILS_KEY for reliable passive DNS", crtErr, fbErr)
	}
	return nil, "", fmt.Errorf("crt.sh: %v", crtErr)
}

// collectZoneNames lower-cases/dedupes raw names, drops wildcards and junk, and
// keeps only names within the queried zone. Shared by crt.sh and Cert Spotter.
func collectZoneNames(raw []string, domain string) map[string]bool {
	seen := make(map[string]bool, len(raw))
	suffix := "." + domain
	for _, r := range raw {
		n := strings.ToLower(strings.TrimSpace(r))
		n = strings.TrimPrefix(n, "*.")
		if n == "" || strings.ContainsAny(n, " @") {
			continue
		}
		if n != domain && !strings.HasSuffix(n, suffix) {
			continue // keep only names within the queried domain
		}
		seen[n] = true
	}
	return seen
}

// zoneNames returns the sorted key set of a collectZoneNames map.
func zoneNames(seen map[string]bool) []string {
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// retryable reports whether an error from a CT fetch is worth retrying: 5xx and
// transport/timeout errors are; 4xx/"no data" and context cancellation are not.
func retryable(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	s := err.Error()
	if strings.HasPrefix(s, "HTTP 4") || strings.Contains(s, "no data (404)") {
		return false // client error — a retry won't fix it
	}
	return true
}

// sleepBackoff waits d, or returns the context error if it is cancelled first.
func sleepBackoff(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
