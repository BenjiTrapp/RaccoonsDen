// Package vulnintel does version end-of-life triage and public exploit search
// for the VersionChecker tool card. It is pure Go over the standard-library
// net/http — no third-party SDKs — and is imported ONLY by the controller
// (never the rascal).
//
// HONESTY / OPSEC: every query here egresses DIRECTLY from the host it runs on
// (the operator's console), attributing the lookup to that host's IP. The EOL
// source (endoflife.date) and NVD are neutral; exploit-db and sploitus sit
// behind Cloudflare and frequently reject datacenter IPs — those failures are
// reported honestly (per-source errors), never swallowed. Callers may route the
// shared *http.Client through the mesh SOCKS5 proxy for consistent egress.
package vulnintel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
)

// httpUA is a neutral, common User-Agent for these passive public-API lookups.
const httpUA = "Mozilla/5.0 (compatible; recon/1.0)"

// cveRE matches a CVE identifier anywhere in a string (case-insensitive).
var cveRE = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,7}`)

// doJSON runs an HTTP request and decodes a JSON response into v. Non-2xx is a
// (typed) error carrying the status so callers can render an honest note. The
// body is size-limited to guard against a hostile/huge response.
func doJSON(ctx context.Context, c *http.Client, method, url string, body io.Reader, hdr map[string]string, v interface{}) error {
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", httpUA)
	req.Header.Set("Accept", "application/json")
	for k, val := range hdr {
		req.Header.Set(k, val)
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if v == nil {
		return nil
	}
	return json.Unmarshal(data, v)
}

// findCVEs returns the unique upper-cased CVE ids found in s.
func findCVEs(s string) []string {
	m := cveRE.FindAllString(s, -1)
	if len(m) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, c := range m {
		u := strings.ToUpper(c)
		if !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	return out
}

// isCVE reports whether the whole (trimmed) string is a single CVE id.
func isCVE(s string) bool {
	s = strings.TrimSpace(s)
	return cveRE.MatchString(s) && len(cveRE.FindString(s)) == len(s)
}
