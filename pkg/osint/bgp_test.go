package osint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseASN(t *testing.T) {
	cases := []struct {
		in   string
		want int
		ok   bool
	}{
		{"AS15169", 15169, true},
		{"as15169", 15169, true},
		{"asn15169", 15169, true},
		{"  15169 ", 15169, true},
		{"8.8.8.0/24", 0, false},
		{"example.com", 0, false},
		{"", 0, false},
		{"AS0", 0, false},
	}
	for _, c := range cases {
		got, ok := ParseASN(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("ParseASN(%q) = (%d,%v), want (%d,%v)", c.in, got, ok, c.want, c.ok)
		}
	}
}

// bgpMux builds a test server that answers both the bgpview.io and RIPEstat
// path spaces for AS15169 / 8.8.8.0/24.
func bgpMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/asn/15169", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"ok","data":{"name":"GOOGLE","description_short":"Google LLC","country_code":"US","website":"https://about.google","abuse_contacts":["network-abuse@google.com"],"email_contacts":["arin-contact@google.com"],"owner_address":["Mountain View, CA"],"rir_allocation":{"rir_name":"ARIN","country_code":"US","date_allocated":"2000-03-30"}}}`))
	})
	mux.HandleFunc("/asn/15169/prefixes", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"ok","data":{"ipv4_prefixes":[{"prefix":"8.8.8.0/24","name":"GOOGLE","description":"Google LLC","country_code":"US","parent":{"prefix":"8.8.8.0/22"}},{"prefix":"142.250.0.0/15","country_code":"US","parent":{"prefix":"142.250.0.0/15"}}],"ipv6_prefixes":[{"prefix":"2001:4860::/32","country_code":"US"}]}}`))
	})
	mux.HandleFunc("/asn/15169/upstreams", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"ok","data":{"ipv4_upstreams":[{"asn":3356,"name":"LEVEL3","country_code":"US"}],"ipv6_upstreams":[]}}`))
	})
	mux.HandleFunc("/asn/15169/downstreams", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"ok","data":{"ipv4_downstreams":[],"ipv6_downstreams":[]}}`))
	})
	mux.HandleFunc("/asn/15169/peers", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"ok","data":{"ipv4_peers":[{"asn":6939,"name":"HURRICANE","country_code":"US"},{"asn":3356,"name":"LEVEL3","country_code":"US"}],"ipv6_peers":[{"asn":6939,"name":"HURRICANE","country_code":"US"}]}}`))
	})
	mux.HandleFunc("/asn/15169/ixs", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"ok","data":[{"name":"DE-CIX","name_full":"DE-CIX Frankfurt","country_code":"DE","city":"Frankfurt","ipv4_address":"80.81.0.1","speed":10000}]}`))
	})
	mux.HandleFunc("/data/as-overview/data.json", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":{"holder":"GOOGLE, US","announced":true}}`))
	})
	mux.HandleFunc("/data/looking-glass/data.json", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":{"rrcs":[{"rrc":"RRC00","location":"Amsterdam","peers":[{"asn_origin":"15169","as_path":"3333 3356 15169","community":"3356:3 3356:100","peer":"2.56.11.1","next_hop":"2.56.11.1","origin":"IGP","last_updated":"2026-01-01T00:00:00"}]}]}}`))
	})
	return mux
}

func TestBGPByASN(t *testing.T) {
	srv := httptest.NewServer(bgpMux())
	defer srv.Close()
	c := &http.Client{Transport: rewriteHost(srv.URL), Timeout: 5 * time.Second}

	res := BGP(context.Background(), c, "AS15169")
	if res.Kind != "asn" || res.ASN != 15169 {
		t.Fatalf("kind/asn wrong: %s %d", res.Kind, res.ASN)
	}
	if res.ASName != "GOOGLE" || res.Country != "US" || res.RIR != "ARIN" {
		t.Errorf("overview not parsed: %+v", res)
	}
	if res.Holder != "GOOGLE, US" {
		t.Errorf("RIPEstat holder cross-check missing: %q", res.Holder)
	}
	if len(res.Prefixes4) != 2 || len(res.Prefixes6) != 1 {
		t.Errorf("prefix counts wrong: v4=%d v6=%d", len(res.Prefixes4), len(res.Prefixes6))
	}
	if len(res.Upstreams) != 1 || res.Upstreams[0].ASN != 3356 || res.Upstreams[0].Rel != "upstream" {
		t.Errorf("upstreams wrong: %+v", res.Upstreams)
	}
	// Peers folds v4+v6 and dedups by ASN (6939 appears in both families).
	if len(res.Peers) != 2 {
		t.Errorf("peers should dedup to 2, got %d: %+v", len(res.Peers), res.Peers)
	}
	if len(res.IXs) != 1 || res.IXs[0].Name != "DE-CIX" || res.IXs[0].SpeedMbs != 10000 {
		t.Errorf("ixs wrong: %+v", res.IXs)
	}
	// LG runs against the least-specific v4 prefix (/15 beats /24).
	if res.LGPrefix != "142.250.0.0/15" {
		t.Errorf("LG prefix should be least-specific v4, got %q", res.LGPrefix)
	}
	if len(res.LGRoutes) != 1 || res.LGRoutes[0].Collector != "RRC00" || res.LGRoutes[0].ASPath != "3333 3356 15169" {
		t.Errorf("looking-glass route not parsed: %+v", res.LGRoutes)
	}
	if len(res.LGRoutes[0].Communities) != 2 {
		t.Errorf("communities should split to 2: %+v", res.LGRoutes[0].Communities)
	}
	// External links must include the tools the operator named.
	var haveHE, haveTools, haveBelwue bool
	for _, l := range res.Links {
		switch {
		case l.URL == "https://bgp.he.net/lg/15169":
			haveHE = true
		case l.URL == "https://bgp.tools/as/15169":
			haveTools = true
		case l.URL == "https://www.belwue.de/tools/looking-glass.html#prefix=142.250.0.0%2F15&router=":
			haveBelwue = true
		}
	}
	if !haveHE || !haveTools || !haveBelwue {
		t.Errorf("missing looking-glass links: he=%v tools=%v belwue=%v", haveHE, haveTools, haveBelwue)
	}
}

// TestBGPRIPEFallback verifies that when bgpview.io fails (its endpoints 404 /
// error), prefixes and neighbours are filled from RIPEstat instead, and the
// bgpview errors collapse into a single honest note.
func TestBGPRIPEFallback(t *testing.T) {
	mux := http.NewServeMux()
	// bgpview endpoints all fail (simulate the outage) — return 500.
	for _, p := range []string{"/asn/15169", "/asn/15169/prefixes", "/asn/15169/upstreams", "/asn/15169/downstreams", "/asn/15169/peers", "/asn/15169/ixs"} {
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
	}
	mux.HandleFunc("/data/as-overview/data.json", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":{"holder":"GOOGLE - Google LLC, US","announced":true}}`))
	})
	mux.HandleFunc("/data/announced-prefixes/data.json", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":{"prefixes":[{"prefix":"8.8.4.0/24"},{"prefix":"2001:4860:4860::/48"}]}}`))
	})
	mux.HandleFunc("/data/asn-neighbours/data.json", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":{"neighbours":[{"asn":3320,"type":"left"},{"asn":5511,"type":"left"},{"asn":201234,"type":"right"},{"asn":6939,"type":"uncertain"}]}}`))
	})
	mux.HandleFunc("/data/looking-glass/data.json", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":{"rrcs":[]}}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := &http.Client{Transport: rewriteHost(srv.URL), Timeout: 5 * time.Second}

	res := BGP(context.Background(), c, "AS15169")
	if res.ASName != "GOOGLE - Google LLC, US" {
		t.Errorf("name should fall back to RIPEstat holder, got %q", res.ASName)
	}
	if len(res.Prefixes4) != 1 || len(res.Prefixes6) != 1 {
		t.Errorf("prefixes should come from RIPEstat: v4=%d v6=%d", len(res.Prefixes4), len(res.Prefixes6))
	}
	if res.Prefixes6[0].Prefix != "2001:4860:4860::/48" || !res.Prefixes6[0].IsV6 {
		t.Errorf("v6 prefix family detection wrong: %+v", res.Prefixes6)
	}
	if len(res.Upstreams) != 2 || len(res.Downstreams) != 1 || len(res.Peers) != 1 {
		t.Errorf("neighbour typing wrong: up=%d down=%d peer=%d", len(res.Upstreams), len(res.Downstreams), len(res.Peers))
	}
	// The many bgpview failures collapse into exactly one honest note.
	bgpviewNotes := 0
	for _, e := range res.Errors {
		if strings.Contains(e, "bgpview.io") {
			bgpviewNotes++
		}
	}
	if bgpviewNotes != 1 {
		t.Errorf("bgpview errors should collapse to 1 note, got %d: %v", bgpviewNotes, res.Errors)
	}
}

func TestBGPByIP(t *testing.T) {
	mux := bgpMux()
	mux.HandleFunc("/ip/8.8.8.8", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"ok","data":{"prefixes":[{"prefix":"8.8.8.0/22","asn":{"asn":15169,"name":"GOOGLE"}},{"prefix":"8.8.8.0/24","asn":{"asn":15169,"name":"GOOGLE"}}]}}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := &http.Client{Transport: rewriteHost(srv.URL), Timeout: 5 * time.Second}

	res := BGP(context.Background(), c, "8.8.8.8")
	if res.Kind != "ip" || res.ASN != 15169 {
		t.Fatalf("ip→asn mapping failed: kind=%s asn=%d", res.Kind, res.ASN)
	}
	if res.MatchedIP != "8.8.8.8" || res.MatchedPrefix != "8.8.8.0/24" {
		t.Errorf("matched ip/prefix wrong: ip=%q prefix=%q", res.MatchedIP, res.MatchedPrefix)
	}
	// LG runs against the matched prefix for an IP query.
	if res.LGPrefix != "8.8.8.0/24" {
		t.Errorf("LG prefix should be the matched prefix, got %q", res.LGPrefix)
	}
}

// TestBGPByPrefix drives the prefix→origin-AS path (bgpASNForPrefix) via
// bgpview /prefix, then the full AS analysis. The /prefix/ handler is a subtree
// match because the request path carries the URL-escaped CIDR.
func TestBGPByPrefix(t *testing.T) {
	mux := bgpMux()
	mux.HandleFunc("/prefix/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"ok","data":{"prefix":"8.8.8.0/24","asns":[{"asn":15169,"name":"GOOGLE"}]}}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := &http.Client{Transport: rewriteHost(srv.URL), Timeout: 5 * time.Second}

	res := BGP(context.Background(), c, "8.8.8.0/24")
	if res.Kind != "prefix" || res.ASN != 15169 {
		t.Fatalf("prefix→asn mapping failed: kind=%s asn=%d", res.Kind, res.ASN)
	}
	if res.MatchedPrefix != "8.8.8.0/24" {
		t.Errorf("matched prefix wrong: %q", res.MatchedPrefix)
	}
	if res.ASName != "GOOGLE" {
		t.Errorf("overview should still resolve after prefix lookup: %q", res.ASName)
	}
}

// TestBGPByPrefixRIPEFallback: bgpview /prefix is down (500) so the origin AS is
// resolved from RIPEstat's prefix-overview instead.
func TestBGPByPrefixRIPEFallback(t *testing.T) {
	mux := bgpMux()
	mux.HandleFunc("/prefix/", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
	mux.HandleFunc("/data/prefix-overview/data.json", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":{"resource":"8.8.8.0/24","asns":[{"asn":15169}]}}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := &http.Client{Transport: rewriteHost(srv.URL), Timeout: 5 * time.Second}

	res := BGP(context.Background(), c, "8.8.8.0/24")
	if res.Kind != "prefix" || res.ASN != 15169 {
		t.Fatalf("prefix→asn RIPE fallback failed: kind=%s asn=%d errs=%v", res.Kind, res.ASN, res.Errors)
	}
	if res.MatchedPrefix != "8.8.8.0/24" {
		t.Errorf("matched prefix from RIPEstat wrong: %q", res.MatchedPrefix)
	}
}

// TestBGPRejectsDomain covers the switch default: a domain is not routable input
// and must be rejected with an honest error rather than a lookup.
func TestBGPRejectsDomain(t *testing.T) {
	c := &http.Client{Transport: rewriteHost("http://127.0.0.1:0"), Timeout: time.Second}
	res := BGP(context.Background(), c, "example.com")
	if res.ASN != 0 {
		t.Fatalf("a domain must not resolve to an AS, got %d", res.ASN)
	}
	found := false
	for _, e := range res.Errors {
		if strings.Contains(e, "not a domain") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected an honest 'not a domain' error, got %v", res.Errors)
	}
}

// TestBGPUnknownASNInput covers the ParseASN-fails-then-DetectKind-fails branch:
// input is neither AS number, IP, CIDR, nor a plausible domain.
func TestBGPBadInput(t *testing.T) {
	c := &http.Client{Transport: rewriteHost("http://127.0.0.1:0"), Timeout: time.Second}
	res := BGP(context.Background(), c, "not a target")
	if res.ASN != 0 || len(res.Errors) == 0 {
		t.Fatalf("garbage input should error out, got asn=%d errs=%v", res.ASN, res.Errors)
	}
}
