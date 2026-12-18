package main

import (
	"errors"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/signing"
)

func TestSplitCSV(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"a,b,c", []string{"a", "b", "c"}},
		{" a , b ,c ", []string{"a", "b", "c"}}, // trims whitespace
		{"a,,b,  ,c", []string{"a", "b", "c"}},  // drops empty/blank items
		{"solo", []string{"solo"}},
		{"", nil},
		{"  ,  ", nil},
	}
	for _, c := range cases {
		got := splitCSV(c.in)
		if len(got) != len(c.want) {
			t.Errorf("splitCSV(%q) = %v, want %v", c.in, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("splitCSV(%q)[%d] = %q, want %q", c.in, i, got[i], c.want[i])
			}
		}
	}
}

func TestEnvOrDefault(t *testing.T) {
	const key = "RD_TEST_ENV_OR_DEFAULT"

	// Unset -> fallback.
	t.Setenv(key, "")
	if got := envOrDefault(key, "fb"); got != "fb" {
		t.Errorf("empty env: got %q, want fallback", got)
	}
	// Set -> value.
	t.Setenv(key, "value")
	if got := envOrDefault(key, "fb"); got != "value" {
		t.Errorf("set env: got %q, want value", got)
	}
}

func TestExtractIPFromMultiaddr(t *testing.T) {
	cases := map[string]string{
		"/ip4/127.0.0.1/tcp/12345":         "127.0.0.1",
		"/ip4/10.2.3.4/udp/9999/quic":      "10.2.3.4",
		"/ovl/" + strings.Repeat("ab", 32): "", // overlay address: a key, no IP
		"/ip6/::1/tcp/9":                   "::1",
		"/dns4/example.com/tcp/443":        "", // no ip4/ip6 component
		"/ip4":                             "", // trailing ip4 with no value
		"":                                 "",
		"garbage-without-slashes":          "",
	}
	for in, want := range cases {
		if got := extractIPFromMultiaddr(in); got != want {
			t.Errorf("extractIPFromMultiaddr(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCalculateCIDRRange(t *testing.T) {
	cases := map[string]string{
		"192.168.1.100": "192.168.1.0/24",
		"10.0.5.7":      "10.0.5.0/24",
		"2001:db8::1":   "2001:db8::/64",
		"":              "",
		"not-an-ip":     "",
	}
	for in, want := range cases {
		if got := calculateCIDRRange(in); got != want {
			t.Errorf("calculateCIDRRange(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHasInternetAccessFromIP(t *testing.T) {
	cases := map[string]bool{
		"8.8.8.8":     true,  // public
		"1.1.1.1":     true,  // public
		"192.168.1.1": false, // RFC1918
		"10.0.0.1":    false, // RFC1918
		"172.16.0.1":  false, // RFC1918
		"127.0.0.1":   false, // loopback
		"169.254.1.1": false, // link-local
		"0.0.0.0":     false, // unspecified
		"":            false, // unparseable
		"not-an-ip":   false,
	}
	for in, want := range cases {
		if got := hasInternetAccessFromIP(in); got != want {
			t.Errorf("hasInternetAccessFromIP(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestParseCIDRRange(t *testing.T) {
	if net, err := parseCIDRRange("192.168.1.0/24"); err != nil || net == nil {
		t.Errorf("valid CIDR: net=%v err=%v", net, err)
	}
	if _, err := parseCIDRRange("not-a-cidr"); err == nil {
		t.Error("invalid CIDR should error")
	}
}

func TestGroupNodesByCIDR(t *testing.T) {
	nodes := []TopoNode{
		{ID: "a", CIDRRange: "192.168.1.0/24"},
		{ID: "b", CIDRRange: "192.168.1.0/24"},
		{ID: "c", CIDRRange: "10.0.0.0/24"},
		{ID: "d", CIDRRange: ""},         // no CIDR -> excluded
		{ID: "e", CIDRRange: "bad-cidr"}, // invalid -> excluded
	}
	clusters := groupNodesByCIDR(nodes)

	// Two distinct valid CIDRs -> two clusters.
	if len(clusters) != 2 {
		t.Fatalf("got %d clusters, want 2: %+v", len(clusters), clusters)
	}
	seen := map[string]bool{}
	for _, c := range clusters {
		seen[c.CIDRRange] = true
		if c.Name != c.CIDRRange {
			t.Errorf("cluster Name %q != CIDRRange %q", c.Name, c.CIDRRange)
		}
		if c.Color == "" {
			t.Errorf("cluster %q got no color", c.CIDRRange)
		}
	}
	if !seen["192.168.1.0/24"] || !seen["10.0.0.0/24"] {
		t.Errorf("missing expected CIDR clusters: %v", seen)
	}
}

func TestRedactErr(t *testing.T) {
	// The internal module path is stripped (container-audit O-4) ...
	cases := map[string]string{
		"internal/sync-mesh/pkg/protocol/proto.go:12: boom": "error: pkg/protocol/proto.go:12: boom",
		"open internal/sync-mesh/rascal/main.go: denied":    "error: open rascal/main.go: denied",
		"plain failure": "error: plain failure",
	}
	for in, want := range cases {
		if got := redactErr(errors.New(in)); got != want {
			t.Errorf("redactErr(%q) = %q, want %q", in, got, want)
		}
	}
	// ... and the module IOC never survives, wherever it appears.
	if got := redactErr(errors.New("dial internal/sync-mesh failed")); strings.Contains(got, "internal/sync-mesh") {
		t.Errorf("module IOC leaked: %q", got)
	}
	// nil is handled without a panic.
	if got := redactErr(nil); got != "error: unknown" {
		t.Errorf("redactErr(nil) = %q, want %q", got, "error: unknown")
	}
}

func TestValidateOperatorKey_KeylessBuildAllows(t *testing.T) {
	// This test binary has no baked operator public key (signing.Configured()
	// is false), so validateOperatorKey cannot verify anything and returns ""
	// (fail-open here; the rascal still runs fail-closed for command dispatch).
	// It documents the keyless branch only — the match path needs a baked key.
	if signing.Configured() {
		t.Skip("test binary has a baked operator key; keyless branch not exercised")
	}
	if msg := validateOperatorKey("anything"); msg != "" {
		t.Errorf("keyless build should return empty, got %q", msg)
	}
}
