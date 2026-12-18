package osint

// Leak / infostealer sources for a username hunt. These call the same public
// APIs any HTTP client may call — no scraping of GPL data, no vendored code:
//   - HudsonRock "Cavalier" OSINT endpoint (keyless): infostealer infections.
//   - ProxyNova COMB (keyless): combolist (email:password) search.
//   - BreachDirectory via RapidAPI (keyed): breach index; needs an API key.
// Each is best-effort and non-fatal — a failure is appended to res.Errors.

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

const (
	hudsonRockURL = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-username?username=%s"
	proxyNovaURL  = "https://api.proxynova.com/comb?query=%s&start=0&limit=20"
	breachDirURL  = "https://breachdirectory.p.rapidapi.com/?func=auto&term=%s"
	maxLeakLines  = 40 // cap credential rows so a huge hit cannot flood the graph
)

// huntBreachSources runs the leak/stealer lookups and folds hits into res.
func huntBreachSources(ctx context.Context, res *HuntResult, username string, opts HuntOptions) {
	huntHudsonRock(ctx, res, username, opts)
	huntProxyNova(ctx, res, username, opts)
	if strings.TrimSpace(opts.BreachDirKey) != "" {
		huntBreachDirectory(ctx, res, username, opts)
	}
}

// ── HudsonRock Cavalier (keyless) ──
func huntHudsonRock(ctx context.Context, res *HuntResult, username string, opts HuntOptions) {
	var out struct {
		Message  string `json:"message"`
		Stealers []struct {
			Family       string   `json:"stealer_family"`
			Date         string   `json:"date_compromised"`
			Computer     string   `json:"computer_name"`
			OS           string   `json:"operating_system"`
			IP           string   `json:"ip"`
			Antiviruses  []string `json:"antiviruses"`
			TopPasswords []string `json:"top_passwords"`
			TopLogins    []string `json:"top_logins"`
		} `json:"stealers"`
	}
	u := fmt.Sprintf(hudsonRockURL, url.QueryEscape(username))
	if err := getJSON(ctx, opts.HTTPClient, u, &out, "", ""); err != nil {
		res.Errors = append(res.Errors, "hudsonrock: "+err.Error())
		return
	}
	if len(out.Stealers) == 0 {
		return
	}
	for _, s := range out.Stealers {
		res.Stealers = append(res.Stealers, HuntStealer{
			Family: s.Family, Date: s.Date, Computer: s.Computer, OS: s.OS, IP: s.IP,
			Antiviruses: s.Antiviruses, TopPasswords: s.TopPasswords, TopLogins: s.TopLogins,
		})
	}
	res.Sources = appendUniq(res.Sources, "hudsonrock")
}

// ── ProxyNova COMB (keyless) ──
func huntProxyNova(ctx context.Context, res *HuntResult, username string, opts HuntOptions) {
	var out struct {
		Count int      `json:"count"`
		Lines []string `json:"lines"`
	}
	u := fmt.Sprintf(proxyNovaURL, url.QueryEscape(username))
	if err := getJSON(ctx, opts.HTTPClient, u, &out, "", ""); err != nil {
		res.Errors = append(res.Errors, "proxynova: "+err.Error())
		return
	}
	added := false
	for _, line := range out.Lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if len(res.Creds) >= maxLeakLines {
			break
		}
		login, pass := splitCombLine(line)
		res.Creds = append(res.Creds, HuntCred{Source: "proxynova", Login: login, Password: pass})
		added = true
	}
	if added {
		res.Sources = appendUniq(res.Sources, "proxynova")
	}
}

// splitCombLine splits an "email:password" combolist line on the LAST colon so
// passwords containing ':' survive; a line with no colon is treated as login-only.
func splitCombLine(line string) (login, pass string) {
	i := strings.LastIndex(line, ":")
	if i < 0 {
		return line, ""
	}
	return line[:i], line[i+1:]
}

// ── BreachDirectory via RapidAPI (keyed) ──
func huntBreachDirectory(ctx context.Context, res *HuntResult, username string, opts HuntOptions) {
	u := fmt.Sprintf(breachDirURL, url.QueryEscape(username))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		res.Errors = append(res.Errors, "breachdirectory: "+err.Error())
		return
	}
	req.Header.Set("User-Agent", httpUA)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-RapidAPI-Key", opts.BreachDirKey) // never logged
	req.Header.Set("X-RapidAPI-Host", "breachdirectory.p.rapidapi.com")

	var out struct {
		Success bool `json:"success"`
		Found   int  `json:"found"`
		Result  []struct {
			HasPassword bool     `json:"has_password"`
			Password    string   `json:"password"`
			SHA1        string   `json:"sha1"`
			Hash        string   `json:"hash"`
			Sources     []string `json:"sources"`
		} `json:"result"`
	}
	if err := doJSONReq(ctx, opts.HTTPClient, req, &out); err != nil {
		res.Errors = append(res.Errors, "breachdirectory: "+err.Error())
		return
	}
	added := false
	for _, r := range out.Result {
		if len(res.Creds) >= maxLeakLines {
			break
		}
		ref := ""
		if len(r.Sources) > 0 {
			ref = strings.Join(r.Sources, ", ")
		}
		hash := r.Hash
		if hash == "" {
			hash = r.SHA1
		}
		res.Creds = append(res.Creds, HuntCred{
			Source: "breachdirectory", Login: username, Password: r.Password, Hash: hash, Ref: ref,
		})
		added = true
	}
	if added {
		res.Sources = appendUniq(res.Sources, "breachdirectory")
	}
}
