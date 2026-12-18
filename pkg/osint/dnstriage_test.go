package osint

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func TestDequote(t *testing.T) {
	cases := map[string]string{
		`"v=spf1 -all"`:               "v=spf1 -all",
		`"v=DKIM1; k=rsa; " "p=MIGf"`: "v=DKIM1; k=rsa; p=MIGf", // multi-string join
		`plain`:                       "plain",
		`""`:                          "",
	}
	for in, want := range cases {
		if got := dequote(in); got != want {
			t.Errorf("dequote(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSpfPolicy(t *testing.T) {
	cases := map[string]string{
		"v=spf1 include:_spf.google.com -all": "-all",
		"v=spf1 mx ~all":                      "~all",
		"v=spf1 ?all":                         "?all",
		"v=spf1 +all":                         "+all",
		"v=spf1 mx":                           "",
	}
	for in, want := range cases {
		if got := spfPolicy(in); got != want {
			t.Errorf("spfPolicy(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDmarcPolicy(t *testing.T) {
	pol, pct := dmarcPolicy("v=DMARC1; p=reject; pct=100; rua=mailto:x@y.com")
	if pol != "reject" || pct != 100 {
		t.Errorf("got (%q,%d), want (reject,100)", pol, pct)
	}
	pol, pct = dmarcPolicy("v=DMARC1; p=none")
	if pol != "none" || pct != 100 {
		t.Errorf("missing pct must default to 100, got (%q,%d)", pol, pct)
	}
	pol, pct = dmarcPolicy("v=DMARC1; p=quarantine; pct=50")
	if pol != "quarantine" || pct != 50 {
		t.Errorf("got (%q,%d), want (quarantine,50)", pol, pct)
	}
}

func TestFingerprintMX(t *testing.T) {
	p := fingerprintMX([]string{"10 example-com.mail.protection.outlook.com."})
	if len(p) != 1 || p[0] != "microsoft-365" {
		t.Errorf("O365 MX not fingerprinted: %v", p)
	}
	p = fingerprintMX([]string{"1 aspmx.l.google.com.", "5 alt1.aspmx.l.google.com."})
	if len(p) != 1 || p[0] != "google-workspace" {
		t.Errorf("Google MX not fingerprinted: %v", p)
	}
	p = fingerprintMX([]string{"10 mx.example.com."})
	if len(p) != 0 {
		t.Errorf("unknown MX should fingerprint nothing: %v", p)
	}
}

// dohMux serves canned DoH-JSON keyed by (name,type). Missing entries return
// an empty NOERROR answer (the record does not exist).
type dohRec struct {
	answers []dohAnswer
	ad      bool
}

func dohTestServer(recs map[string]dohRec) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		qt := r.URL.Query().Get("type")
		key := name + "/" + qt
		rec := recs[key]
		ans := rec.answers
		// Stamp the type onto each answer so dohQuery's type filter passes.
		ti, _ := strconv.Atoi(qt)
		for i := range ans {
			ans[i].Type = ti
		}
		resp := dohResp{Status: 0, AD: rec.ad, Answer: ans}
		w.Header().Set("Content-Type", "application/dns-json")
		json.NewEncoder(w).Encode(resp)
	}))
}

func TestDNSTriageSpoofable(t *testing.T) {
	// A domain with SPF -all but NO DMARC ⇒ still spoofable (header From).
	recs := map[string]dohRec{
		"corp.example/16": {answers: []dohAnswer{{Data: "v=spf1 -all"}}}, // TXT apex
		"corp.example/15": {answers: []dohAnswer{{Data: "10 corp-example.mail.protection.outlook.com."}}},
		"corp.example/2":  {answers: []dohAnswer{{Data: "ns1.example."}}, ad: false},
	}
	srv := dohTestServer(recs)
	defer srv.Close()
	opts := Options{HTTPClient: &http.Client{Timeout: 5 * time.Second}, Resolver: srv.URL}
	p := DNSTriage(context.Background(), "corp.example", opts)
	if p.Mail == nil || !p.Mail.Spoofable {
		t.Fatalf("no-DMARC domain must be spoofable: %+v", p.Mail)
	}
	if p.Mail.SPFPolicy != "-all" {
		t.Errorf("SPF policy not parsed: %q", p.Mail.SPFPolicy)
	}
	if len(p.Providers) != 1 || p.Providers[0] != "microsoft-365" {
		t.Errorf("MX vendor not fingerprinted: %v", p.Providers)
	}
	// Findings must include a high-severity spoofable line.
	hasHigh := false
	for _, f := range p.Findings {
		if f.Severity == "high" && f.Title == "Domain is spoofable" {
			hasHigh = true
		}
	}
	if !hasHigh {
		t.Errorf("expected a high-severity spoofable finding, got %+v", p.Findings)
	}
}

func TestDNSTriageProtected(t *testing.T) {
	// SPF -all AND DMARC p=reject pct=100 ⇒ not spoofable.
	recs := map[string]dohRec{
		"safe.example/16":        {answers: []dohAnswer{{Data: "v=spf1 -all"}}},
		"_dmarc.safe.example/16": {answers: []dohAnswer{{Data: "v=DMARC1; p=reject; pct=100"}}},
	}
	srv := dohTestServer(recs)
	defer srv.Close()
	opts := Options{HTTPClient: &http.Client{Timeout: 5 * time.Second}, Resolver: srv.URL}
	p := DNSTriage(context.Background(), "safe.example", opts)
	if p.Mail.Spoofable {
		t.Errorf("p=reject pct=100 must not be spoofable: %+v", p.Mail)
	}
	if p.Mail.DMARCPolicy != "reject" {
		t.Errorf("DMARC policy not parsed: %q", p.Mail.DMARCPolicy)
	}
}

func TestDNSTriagePctGap(t *testing.T) {
	// p=reject but pct=50 ⇒ spoofable (half of failing mail slips through).
	recs := map[string]dohRec{
		"_dmarc.partial.example/16": {answers: []dohAnswer{{Data: "v=DMARC1; p=reject; pct=50"}}},
	}
	srv := dohTestServer(recs)
	defer srv.Close()
	opts := Options{HTTPClient: &http.Client{Timeout: 5 * time.Second}, Resolver: srv.URL}
	p := DNSTriage(context.Background(), "partial.example", opts)
	if !p.Mail.Spoofable || p.Mail.DMARCPct != 50 {
		t.Errorf("pct<100 must be spoofable: %+v", p.Mail)
	}
}
