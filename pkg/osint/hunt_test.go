package osint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestValidUsername(t *testing.T) {
	ok := []string{"alice", "bob.smith", "a_b-c", "User123"}
	bad := []string{"", "a b", "drop;table", "../etc", "a/b", "x@y"}
	for _, u := range ok {
		if !ValidUsername(u) {
			t.Errorf("expected %q valid", u)
		}
	}
	for _, u := range bad {
		if ValidUsername(u) {
			t.Errorf("expected %q invalid", u)
		}
	}
}

func TestSplitCombLine(t *testing.T) {
	cases := map[string][2]string{
		"a@b.com:secret":  {"a@b.com", "secret"},
		"user:pa:ss:word": {"user:pa:ss", "word"}, // split on LAST colon
		"nocolon":         {"nocolon", ""},
	}
	for line, want := range cases {
		l, p := splitCombLine(line)
		if l != want[0] || p != want[1] {
			t.Errorf("splitCombLine(%q) = (%q,%q), want (%q,%q)", line, l, p, want[0], want[1])
		}
	}
}

func TestProbeSiteDetection(t *testing.T) {
	// The server encodes the desired outcome in the path: /found/<u> → 200 with
	// a signature body; /missing/<u> → 200 with a soft-404 body; /404/<u> → 404.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/404/ghost":
			w.WriteHeader(http.StatusNotFound)
		case r.URL.Path == "/sig/ghost":
			w.Write([]byte("<html>PROFILE_MARKER here</html>"))
		default:
			w.Write([]byte("<html>User not found soft404</html>"))
		}
	}))
	defer srv.Close()
	c := &http.Client{Timeout: 3 * time.Second}
	ctx := context.Background()

	// status-only, real 404 ⇒ not found
	if found, _, _ := probeSite(ctx, c, site{URL: srv.URL + "/404/%s"}, "ghost"); found {
		t.Error("expected 404 ⇒ not found")
	}
	// ExistsText present in body ⇒ found
	if found, _, _ := probeSite(ctx, c, site{URL: srv.URL + "/sig/%s", ExistsText: "PROFILE_MARKER"}, "ghost"); !found {
		t.Error("expected signature match ⇒ found")
	}
	// ExistsText absent ⇒ not found (soft-404 page)
	if found, _, _ := probeSite(ctx, c, site{URL: srv.URL + "/soft/%s", ExistsText: "PROFILE_MARKER"}, "ghost"); found {
		t.Error("expected missing signature ⇒ not found")
	}
	// MissingText present ⇒ not found
	if found, _, _ := probeSite(ctx, c, site{URL: srv.URL + "/soft/%s", MissingText: "User not found"}, "ghost"); found {
		t.Error("expected soft-404 marker ⇒ not found")
	}
}

func TestProbeSiteChallengeGuard(t *testing.T) {
	// A bot-wall returns 200 with a JS-challenge body for EVERY username — the
	// classic false-positive source (PyPI's "Client Challenge", Cloudflare's
	// "Just a moment..."). It must be reported indeterminate, never a hit.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><head><title>Client Challenge</title></head><body>Just a moment...</body></html>"))
	}))
	defer srv.Close()
	c := &http.Client{Timeout: 3 * time.Second}
	ctx := context.Background()

	// status-only site behind a challenge ⇒ NOT found, errIndeterminate
	found, _, err := probeSite(ctx, c, site{URL: srv.URL + "/%s"}, "ghost")
	if found {
		t.Error("challenge interstitial must not count as a hit (status-only)")
	}
	if err != errIndeterminate {
		t.Errorf("status-only challenge should be errIndeterminate, got %v", err)
	}
	// MissingText site behind a challenge ⇒ still guarded (marker absent would
	// otherwise wrongly pass as found)
	found, _, err = probeSite(ctx, c, site{URL: srv.URL + "/%s", MissingText: "User not found"}, "ghost")
	if found {
		t.Error("challenge interstitial must not count as a hit (MissingText site)")
	}
	if err != errIndeterminate {
		t.Errorf("MissingText challenge should be errIndeterminate, got %v", err)
	}
}

func TestHuntSourcesReflectsBreachKey(t *testing.T) {
	off := HuntSources(false)
	on := HuntSources(true)
	find := func(s []HuntSourceInfo, id string) HuntSourceInfo {
		for _, x := range s {
			if x.ID == id {
				return x
			}
		}
		t.Fatalf("source %q missing", id)
		return HuntSourceInfo{}
	}
	if bd := find(off, "breachdirectory"); bd.Enabled || bd.Hint == "" {
		t.Error("breachdirectory should be disabled with a hint when unkeyed")
	}
	if bd := find(on, "breachdirectory"); !bd.Enabled || bd.Hint != "" {
		t.Error("breachdirectory should be enabled with no hint when keyed")
	}
	// Keyless sources are always enabled.
	for _, id := range []string{"sites", "hudsonrock", "proxynova"} {
		if !find(off, id).Enabled {
			t.Errorf("keyless source %q should always be enabled", id)
		}
	}
	if find(off, "sites").Count != len(huntSites) {
		t.Error("sites count should reflect the curated list length")
	}
}

func TestHuntBreachParsing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/json/v2/osint-tools/search-by-username":
			w.Write([]byte(`{"stealers":[{"stealer_family":"RedLine","date_compromised":"2024-01-02","operating_system":"Windows 10","top_passwords":["hunter2"],"top_logins":["victim@corp.com"]}]}`))
		case "/comb":
			w.Write([]byte(`{"count":2,"lines":["victim@corp.com:hunter2","other@x.com:pw:with:colons"]}`))
		default: // BreachDirectory (path "/")
			w.Write([]byte(`{"success":true,"found":1,"result":[{"has_password":true,"password":"hunter2","sha1":"abc123","sources":["LinkedIn"]}]}`))
		}
	}))
	defer srv.Close()
	opts := HuntOptions{HTTPClient: &http.Client{Transport: rewriteHost(srv.URL), Timeout: 5 * time.Second}, BreachDirKey: "testkey"}
	res := &HuntResult{Username: "victim"}
	huntBreachSources(context.Background(), res, "victim", opts)

	if len(res.Stealers) != 1 || res.Stealers[0].Family != "RedLine" || res.Stealers[0].OS != "Windows 10" {
		t.Errorf("hudsonrock parse: %+v", res.Stealers)
	}
	// 2 ProxyNova + 1 BreachDirectory
	var pn, bd int
	for _, c := range res.Creds {
		switch c.Source {
		case "proxynova":
			pn++
		case "breachdirectory":
			bd++
		}
	}
	if pn != 2 || bd != 1 {
		t.Errorf("expected 2 proxynova + 1 breachdirectory creds, got pn=%d bd=%d (%+v)", pn, bd, res.Creds)
	}
	// last-colon split preserved
	for _, c := range res.Creds {
		if c.Login == "other@x.com" && c.Password != "pw:with:colons" {
			t.Errorf("comb split lost colons: %q", c.Password)
		}
	}
	if bdKeyLeaked := res.Note; bdKeyLeaked == "testkey" {
		t.Error("breach key must never appear in output")
	}
}
