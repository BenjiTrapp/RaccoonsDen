package osint

import (
	"context"
	"net"
	"testing"
)

func TestCountryCentroid(t *testing.T) {
	cases := []struct{ in string }{{"Germany"}, {"germany"}, {"DE"}, {"de"}, {"United States"}, {"USA"}, {"us"}, {"Korea, Republic of"}}
	for _, c := range cases {
		if _, ok := CountryCentroid(c.in); !ok {
			t.Errorf("CountryCentroid(%q) = not found, want a coordinate", c.in)
		}
	}
	if _, ok := CountryCentroid(""); ok {
		t.Error("empty country should not resolve")
	}
	if _, ok := CountryCentroid("Neverland"); ok {
		t.Error("bogus country should not resolve")
	}
	// Germany centroid must be in a sane box (roughly 47–55N, 6–15E).
	g, _ := CountryCentroid("Germany")
	if g.Lat < 47 || g.Lat > 55 || g.Lon < 5 || g.Lon > 16 {
		t.Errorf("Germany centroid off: %+v", g)
	}
}

func TestClassifyCloudByOrg(t *testing.T) {
	cases := []struct {
		org, asn, want string
	}{
		{"Amazon.com, Inc.", "AS16509", "aws"},
		{"", "AS16509 Amazon", "aws"},
		{"Google LLC", "AS15169", "gcp"},
		{"Microsoft Corporation", "AS8075", "azure"},
		{"Cloudflare, Inc.", "", "cloudflare"},
		{"DigitalOcean, LLC", "", "digitalocean"},
		{"Hetzner Online GmbH", "AS24940", "hetzner"},
		{"Some Random ISP", "AS64500", ""},
		{"", "", ""},
	}
	for _, c := range cases {
		if got := ClassifyCloudByOrg(c.org, c.asn); got != c.want {
			t.Errorf("ClassifyCloudByOrg(%q,%q) = %q, want %q", c.org, c.asn, got, c.want)
		}
	}
}

func TestCloudRangesLookup(t *testing.T) {
	// Hand-built ranges — no network. Verifies most-specific-wins.
	_, n1, _ := net.ParseCIDR("52.0.0.0/8")
	_, n2, _ := net.ParseCIDR("52.94.0.0/16")
	cr := &CloudRanges{nets: []cloudNet{
		{net: n1, provider: "aws", region: "global"},
		{net: n2, provider: "aws", region: "us-east-1"},
	}}
	prov, region, ok := cr.Lookup("52.94.1.1")
	if !ok || prov != "aws" || region != "us-east-1" {
		t.Errorf("Lookup(52.94.1.1) = %q/%q/%v, want aws/us-east-1/true", prov, region, ok)
	}
	if _, _, ok := cr.Lookup("8.8.8.8"); ok {
		t.Error("8.8.8.8 should not match the AWS ranges")
	}
	if _, _, ok := cr.Lookup("not-an-ip"); ok {
		t.Error("garbage IP should not match")
	}
}

// TestBuildMapOffline verifies the DEFAULT (zero-egress) path: country centroid
// placement + org/ASN cloud heuristic, with NO network access (nil client, both
// opt-in tiers off — so no request is ever attempted).
func TestBuildMapOffline(t *testing.T) {
	inputs := []MapHostInput{
		{IP: "1.2.3.4", Country: "Germany", Org: "Hetzner Online GmbH", ASN: "AS24940"},
		{IP: "5.6.7.8", Country: "United States", Org: "Amazon.com, Inc.", ASN: "AS16509"},
		{IP: "9.9.9.9", Country: "", Org: "", ASN: ""}, // no country ⇒ unplaced offline
	}
	res := BuildMap(context.Background(), inputs, MapOptions{}) // Precise/Cloud false
	if len(res.Points) != 3 {
		t.Fatalf("want 3 points, got %d", len(res.Points))
	}
	if res.Located != 2 {
		t.Errorf("want 2 located (DE, US), got %d", res.Located)
	}
	var de, us, unk *MapPoint
	for i := range res.Points {
		switch res.Points[i].IP {
		case "1.2.3.4":
			de = &res.Points[i]
		case "5.6.7.8":
			us = &res.Points[i]
		case "9.9.9.9":
			unk = &res.Points[i]
		}
	}
	if de == nil || de.Cloud != "hetzner" || de.CloudFrom != "org" || !de.Located {
		t.Errorf("DE host wrong: %+v", de)
	}
	if us == nil || us.Cloud != "aws" || !us.Located {
		t.Errorf("US host wrong: %+v", us)
	}
	if unk == nil || unk.Located {
		t.Errorf("unknown host should be unplaced offline: %+v", unk)
	}
	if res.Precise || res.Cloud {
		t.Error("offline build should not report precise/cloud tiers")
	}
}
