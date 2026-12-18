package osint

// Have I Been Pwned (API v3) as a breach-intelligence source. Two angles, split
// by loudness and key requirement:
//
//   - account (an email address)  — /breachedaccount + /pasteaccount. KEYED
//     (the hibp-api-key header, RD_HIBP_KEY / stored). Given an email harvested
//     during recon (GitHub commit-email harvest, the username hunt), this yields
//     the breaches and pastes that email appears in — the leaked-credential
//     angle for a specific person.
//   - domain (a company domain)   — /breaches?Domain=. KEYLESS. Lists the public
//     breaches OF that company's site (e.g. the Adobe breach for adobe.com), the
//     org-level breach history. No key needed, so HIBP delivers value even
//     without a subscription.
//
// Pure stdlib net/http; the API key rides the hibp-api-key header only — never
// argv, never logged. HIBP requires a User-Agent (403 without one) and normalises
// "no breaches" to 404, which we treat as a clean (empty) result, not an error.

import (
	"context"
	"net/http"
	"net/url"
	"strings"
)

const hibpAPI = "https://haveibeenpwned.com/api/v3"

// HIBPBreach is one breach an account or a domain appears in.
type HIBPBreach struct {
	Name        string   `json:"name"`
	Title       string   `json:"title,omitempty"`
	Domain      string   `json:"domain,omitempty"`
	BreachDate  string   `json:"breachDate,omitempty"`
	AddedDate   string   `json:"addedDate,omitempty"`
	PwnCount    int      `json:"pwnCount,omitempty"`
	DataClasses []string `json:"dataClasses,omitempty"`
	Verified    bool     `json:"verified"`
	Sensitive   bool     `json:"sensitive,omitempty"`
	Fabricated  bool     `json:"fabricated,omitempty"`
	Retired     bool     `json:"retired,omitempty"`
}

// HIBPPaste is one paste an account appears in.
type HIBPPaste struct {
	Source     string `json:"source,omitempty"`
	ID         string `json:"id,omitempty"`
	Title      string `json:"title,omitempty"`
	Date       string `json:"date,omitempty"`
	EmailCount int    `json:"emailCount,omitempty"`
}

// HIBPResult is the aggregated HIBP view for an account (email) or a domain.
type HIBPResult struct {
	Query    string       `json:"query"`
	Kind     string       `json:"kind"` // "account" | "domain"
	Breaches []HIBPBreach `json:"breaches,omitempty"`
	Pastes   []HIBPPaste  `json:"pastes,omitempty"` // account only
	Keyless  bool         `json:"keyless"`          // domain path needs no key
	Sources  []string     `json:"sources,omitempty"`
	Errors   []string     `json:"errors,omitempty"`
	Note     string       `json:"note,omitempty"`
}

// hibpBreachJSON mirrors HIBP's PascalCase v3 breach object.
type hibpBreachJSON struct {
	Name         string   `json:"Name"`
	Title        string   `json:"Title"`
	Domain       string   `json:"Domain"`
	BreachDate   string   `json:"BreachDate"`
	AddedDate    string   `json:"AddedDate"`
	PwnCount     int      `json:"PwnCount"`
	DataClasses  []string `json:"DataClasses"`
	IsVerified   bool     `json:"IsVerified"`
	IsSensitive  bool     `json:"IsSensitive"`
	IsFabricated bool     `json:"IsFabricated"`
	IsRetired    bool     `json:"IsRetired"`
}

func (b hibpBreachJSON) to() HIBPBreach {
	return HIBPBreach{
		Name: b.Name, Title: b.Title, Domain: b.Domain,
		BreachDate: b.BreachDate, AddedDate: b.AddedDate,
		PwnCount: b.PwnCount, DataClasses: b.DataClasses,
		Verified: b.IsVerified, Sensitive: b.IsSensitive,
		Fabricated: b.IsFabricated, Retired: b.IsRetired,
	}
}

// hibpPasteJSON mirrors HIBP's PascalCase v3 paste object.
type hibpPasteJSON struct {
	Source     string `json:"Source"`
	ID         string `json:"Id"`
	Title      string `json:"Title"`
	Date       string `json:"Date"`
	EmailCount int    `json:"EmailCount"`
}

func hibpReq(ctx context.Context, u, key string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", httpUA) // HIBP 403s without a UA
	req.Header.Set("Accept", "application/json")
	if key != "" {
		req.Header.Set("hibp-api-key", key) // header only — never logged / argv
	}
	return req, nil
}

// HIBP resolves target (an email address or a company domain) into its breach
// history. An email uses the KEYED account endpoints; a domain uses the KEYLESS
// domain-breach list. Each source failure is captured in Errors (non-fatal).
func HIBP(ctx context.Context, c *http.Client, target, key string) *HIBPResult {
	target = strings.TrimSpace(target)
	res := &HIBPResult{Query: target}
	if target == "" {
		res.Errors = append(res.Errors, "empty target — supply an email address or a domain")
		return res
	}
	if strings.Contains(target, "@") {
		res.Kind = "account"
		if strings.TrimSpace(key) == "" {
			res.Errors = append(res.Errors, "HIBP account breach/paste lookup needs an API key — set $RD_HIBP_KEY (or Settings ▸ Recon API keys). The domain breach list works keyless.")
			return res
		}
		hibpAccount(ctx, c, target, key, res)
		if len(res.Breaches) == 0 && len(res.Pastes) == 0 && len(res.Errors) == 0 {
			res.Note = "clean — this address appears in no known breach or paste"
		}
		return res
	}
	res.Kind = "domain"
	res.Keyless = true
	hibpDomainBreaches(ctx, c, target, key, res)
	if len(res.Breaches) == 0 && len(res.Errors) == 0 {
		res.Note = "no known breach of this domain in HIBP's index"
	}
	return res
}

// hibpAccount fetches breaches + pastes for an email address (keyed).
func hibpAccount(ctx context.Context, c *http.Client, email, key string, res *HIBPResult) {
	bu := hibpAPI + "/breachedaccount/" + url.PathEscape(email) + "?truncateResponse=false"
	if req, err := hibpReq(ctx, bu, key); err == nil {
		var out []hibpBreachJSON
		if e := doJSONReq(ctx, c, req, &out); e != nil {
			if e.Error() != "no data (404)" { // 404 = clean, not an error
				res.Errors = append(res.Errors, "hibp breaches: "+e.Error())
			}
		} else {
			for _, b := range out {
				res.Breaches = append(res.Breaches, b.to())
			}
			res.Sources = append(res.Sources, "hibp:breachedaccount")
		}
	}
	pu := hibpAPI + "/pasteaccount/" + url.PathEscape(email)
	if req, err := hibpReq(ctx, pu, key); err == nil {
		var out []hibpPasteJSON
		if e := doJSONReq(ctx, c, req, &out); e != nil {
			if e.Error() != "no data (404)" {
				res.Errors = append(res.Errors, "hibp pastes: "+e.Error())
			}
		} else {
			for _, p := range out {
				res.Pastes = append(res.Pastes, HIBPPaste{
					Source: p.Source, ID: p.ID, Title: p.Title,
					Date: p.Date, EmailCount: p.EmailCount,
				})
			}
			res.Sources = append(res.Sources, "hibp:pasteaccount")
		}
	}
}

// hibpDomainBreaches lists the public breaches OF a company domain (keyless).
func hibpDomainBreaches(ctx context.Context, c *http.Client, domain, key string, res *HIBPResult) {
	u := hibpAPI + "/breaches?Domain=" + url.QueryEscape(domain)
	req, err := hibpReq(ctx, u, key) // key optional here; sent if present, harmless
	if err != nil {
		res.Errors = append(res.Errors, "hibp domain: "+err.Error())
		return
	}
	var out []hibpBreachJSON
	if e := doJSONReq(ctx, c, req, &out); e != nil {
		if e.Error() != "no data (404)" {
			res.Errors = append(res.Errors, "hibp domain: "+e.Error())
		}
		return
	}
	for _, b := range out {
		res.Breaches = append(res.Breaches, b.to())
	}
	res.Sources = append(res.Sources, "hibp:breaches")
}
