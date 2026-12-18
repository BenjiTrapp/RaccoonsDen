package osint

// urlscan.io as an on-demand recon source for a single domain or IP. Two modes,
// mirroring the honesty/OPSEC posture of the rest of the module:
//
//   SEARCH (keyless, default) — query urlscan's PUBLIC index for scans that
//   already exist for the target (a domain:/ip: search). This is PASSIVE: it
//   reads scans other people already ran; it does NOT cause the target to be
//   visited. Only urlscan sees the query.
//
//   SUBMIT (keyed, RD_URLSCAN_KEY, opt-in per action) — submit a NEW scan. This
//   makes urlscan's own browser ACTIVELY FETCH the target from urlscan's infra,
//   and urlscan RETAINS the result (visibility per your account tier — we ask
//   for "unlisted"). That is louder and leaves a third-party record, so it is
//   gated behind an explicit flag + key and the caveat is surfaced to the UI.
//
// Pure stdlib net/http. The API key rides the API-Key header only — never argv,
// never logged. Screenshot / result URLs are urlscan-hosted links returned for
// the operator to open in their OWN browser (their attribution); we never fetch
// the screenshot images server-side.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const urlscanAPI = "https://urlscan.io/api/v1"

// URLScanHit is one urlscan scan (an existing indexed scan, or a freshly
// submitted one). All fields are best-effort — urlscan omits what it could not
// determine.
type URLScanHit struct {
	UUID       string `json:"uuid"`
	URL        string `json:"url,omitempty"`
	Domain     string `json:"domain,omitempty"`
	IP         string `json:"ip,omitempty"`
	ASN        string `json:"asn,omitempty"`
	ASNName    string `json:"asnName,omitempty"`
	Server     string `json:"server,omitempty"`
	Country    string `json:"country,omitempty"`
	Time       string `json:"time,omitempty"`
	ResultURL  string `json:"resultUrl,omitempty"`  // public result page (open in browser)
	Screenshot string `json:"screenshot,omitempty"` // urlscan-hosted screenshot PNG
}

// URLScanResult is the aggregated view returned to the UI.
type URLScanResult struct {
	Target    string       `json:"target"`
	Kind      string       `json:"kind"`                // "domain" | "ip"
	Total     int          `json:"total"`               // total matches urlscan reports (may exceed len(Hits))
	Hits      []URLScanHit `json:"hits"`                // existing scans (search)
	Submitted *URLScanHit  `json:"submitted,omitempty"` // fresh scan (submit=true, keyed, ready in time)
	Pending   string       `json:"pending,omitempty"`   // result page when a submitted scan wasn't ready in time
	Keyed     bool         `json:"keyed"`               // a submission key was available
	Errors    []string     `json:"errors,omitempty"`
	Note      string       `json:"note,omitempty"`
}

// URLScan runs a keyless search for existing scans of target and, when submit is
// set and a key is present, also submits a fresh scan and polls (bounded) for
// its result. kind must be "domain" or "ip" (the caller validates).
func URLScan(ctx context.Context, c *http.Client, target string, submit bool, key string) *URLScanResult {
	target = strings.TrimSpace(target)
	kind := "domain"
	if k, err := DetectKind(target); err == nil && k == KindIP {
		kind = "ip"
	}
	res := &URLScanResult{Target: target, Kind: kind, Keyed: key != ""}

	// SEARCH — existing public scans (passive, keyless).
	field := "domain"
	if kind == "ip" {
		field = "ip"
	}
	q := url.Values{}
	q.Set("q", field+":"+target)
	q.Set("size", "50")
	var sr struct {
		Results []struct {
			ID   string `json:"_id"`
			Task struct {
				URL  string `json:"url"`
				Time string `json:"time"`
			} `json:"task"`
			Page struct {
				Domain    string `json:"domain"`
				IP        string `json:"ip"`
				ASN       string `json:"asn"`
				ASNName   string `json:"asnname"`
				Server    string `json:"server"`
				Country   string `json:"country"`
				TLSIssuer string `json:"tlsIssuer"`
			} `json:"page"`
			Screenshot string `json:"screenshot"`
		} `json:"results"`
		Total int `json:"total"`
	}
	if err := getJSON(ctx, c, urlscanAPI+"/search/?"+q.Encode(), &sr, "", ""); err != nil {
		res.Errors = append(res.Errors, "search: "+err.Error())
	} else {
		res.Total = sr.Total
		for _, r := range sr.Results {
			if r.ID == "" {
				continue
			}
			res.Hits = append(res.Hits, URLScanHit{
				UUID:       r.ID,
				URL:        r.Task.URL,
				Domain:     r.Page.Domain,
				IP:         r.Page.IP,
				ASN:        r.Page.ASN,
				ASNName:    r.Page.ASNName,
				Server:     r.Page.Server,
				Country:    r.Page.Country,
				Time:       r.Task.Time,
				ResultURL:  "https://urlscan.io/result/" + r.ID + "/",
				Screenshot: r.Screenshot,
			})
		}
	}

	// SUBMIT — a fresh scan (active, keyed, opt-in).
	if submit {
		if key == "" {
			res.Errors = append(res.Errors, "submit: needs an API key (set $RD_URLSCAN_KEY or store it) — search still ran")
		} else if hit, pending, err := urlscanSubmit(ctx, c, target, kind, key); err != nil {
			res.Errors = append(res.Errors, "submit: "+err.Error())
		} else if hit != nil {
			res.Submitted = hit
		} else if pending != "" {
			res.Pending = pending
			res.Note = "fresh scan submitted but not finished within the poll window — open the result page in a moment"
		}
	}
	return res
}

// urlscanSubmit submits a new scan and polls the result endpoint until it is
// ready or the (bounded) window elapses. Returns the finished hit, or a pending
// result-page URL if the scan was accepted but not ready in time.
func urlscanSubmit(ctx context.Context, c *http.Client, target, kind, key string) (hit *URLScanHit, pending string, err error) {
	scanURL := "https://" + target
	if kind == "ip" {
		scanURL = "http://" + target + "/"
	}
	buf, _ := json.Marshal(map[string]string{"url": scanURL, "visibility": "unlisted"})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, urlscanAPI+"/scan/", bytes.NewReader(buf))
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", httpUA)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("API-Key", key) // header only — never logged / argv

	var sub struct {
		UUID    string `json:"uuid"`
		API     string `json:"api"`
		Result  string `json:"result"`
		Message string `json:"message"`
	}
	if err := doJSONReq(ctx, c, req, &sub); err != nil {
		return nil, "", err
	}
	if sub.UUID == "" {
		msg := strings.TrimSpace(sub.Message)
		if msg == "" {
			msg = "submission rejected"
		}
		return nil, "", fmt.Errorf("%s", msg)
	}
	resultPage := sub.Result
	if resultPage == "" {
		resultPage = "https://urlscan.io/result/" + sub.UUID + "/"
	}
	apiURL := sub.API
	if apiURL == "" {
		apiURL = urlscanAPI + "/result/" + sub.UUID + "/"
	}

	// Poll the result endpoint (404s until the scan finishes). Bounded so the
	// request can't hang; if it never resolves we return the pending page.
	for i := 0; i < 8; i++ {
		select {
		case <-ctx.Done():
			return nil, resultPage, nil
		case <-time.After(3 * time.Second):
		}
		var rr struct {
			Task struct {
				UUID string `json:"uuid"`
				URL  string `json:"url"`
				Time string `json:"time"`
			} `json:"task"`
			Page struct {
				Domain  string `json:"domain"`
				IP      string `json:"ip"`
				ASN     string `json:"asn"`
				ASNName string `json:"asnname"`
				Server  string `json:"server"`
				Country string `json:"country"`
			} `json:"page"`
		}
		if e := getJSON(ctx, c, apiURL, &rr, "", ""); e != nil {
			continue // "no data (404)" ⇒ not ready yet
		}
		return &URLScanHit{
			UUID:       sub.UUID,
			URL:        rr.Task.URL,
			Domain:     rr.Page.Domain,
			IP:         rr.Page.IP,
			ASN:        rr.Page.ASN,
			ASNName:    rr.Page.ASNName,
			Server:     rr.Page.Server,
			Country:    rr.Page.Country,
			Time:       rr.Task.Time,
			ResultURL:  resultPage,
			Screenshot: "https://urlscan.io/screenshots/" + sub.UUID + ".png",
		}, "", nil
	}
	return nil, resultPage, nil
}
