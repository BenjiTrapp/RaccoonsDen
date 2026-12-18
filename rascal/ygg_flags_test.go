package main

import (
	"flag"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/node"
)

// parseFlags builds a fresh transport flag set with the given baked defaults
// and parses args against it, so a test never touches flag.CommandLine.
//
// The configure calls below pass a nil flag-set map, which reads as "nothing
// was given explicitly". That is the right answer for every test in this
// file: none of them bakes or passes an -rly-* flag, and the map exists only
// so that the five relay flags — four of which have a meaningful default —
// can be told apart from the ones nobody asked for. rly_flags_test.go passes
// a real one.
func parseFlags(t *testing.T, baked bakedTransport, args ...string) (*flag.FlagSet, transportFlags) {
	t.Helper()
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	tf := defineTransportFlags(fs, baked)
	if err := fs.Parse(args); err != nil {
		t.Fatalf("parse %v: %v", args, err)
	}
	return fs, tf
}

func TestTransportParse_AcceptsTheFiveNames(t *testing.T) {
	cases := map[string]node.TransportMode{
		"tcp":     node.TransportTCP,
		"ws":      node.TransportWS,
		"both":    node.TransportBoth,
		"ovl":     node.TransportYgg,
		"ovl+tcp": node.TransportYggTCP,
		"OVL+TCP": node.TransportYggTCP, // the old parse was case-insensitive
		" ws ":    node.TransportWS,
	}
	for in, want := range cases {
		got, err := parseTransport(in)
		if err != nil {
			t.Errorf("parseTransport(%q): %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("parseTransport(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestTransportParse_RejectsAnUnknownName(t *testing.T) {
	for _, in := range []string{"tpc", "udp", "ovl+ws", "tcp+ws", "quic", ""} {
		_, err := parseTransport(in)
		if err == nil {
			t.Errorf("parseTransport(%q) succeeded; an unknown name must not fall back to TCP", in)
			continue
		}
		for _, name := range []string{"tcp", "ws", "both", "ovl", "ovl+tcp"} {
			if !strings.Contains(err.Error(), name) {
				t.Errorf("parseTransport(%q) error %q does not list %q", in, err, name)
			}
		}
	}
}

func TestYggFlags_ReachNodeConfig(t *testing.T) {
	_, tf := parseFlags(t, bakedTransport{},
		"-transport", "ovl+tcp",
		"-ovl-peer", "tls://a:1?key=aa, tls://b:2?key=bb",
		"-ovl-listen", "tls://0.0.0.0:443",
		"-ovl-allow", "cc,dd,",
		"-ovl-idle", "90s",
	)
	var cfg node.NodeConfig
	if err := tf.configure(nil, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Transport != node.TransportYggTCP {
		t.Errorf("Transport = %d, want TransportYggTCP", cfg.Transport)
	}
	if want := []string{"tls://a:1?key=aa", "tls://b:2?key=bb"}; !reflect.DeepEqual(cfg.YggPeers, want) {
		t.Errorf("YggPeers = %q, want %q", cfg.YggPeers, want)
	}
	if want := []string{"tls://0.0.0.0:443"}; !reflect.DeepEqual(cfg.YggListen, want) {
		t.Errorf("YggListen = %q, want %q", cfg.YggListen, want)
	}
	if want := []string{"cc", "dd"}; !reflect.DeepEqual(cfg.YggAllow, want) {
		t.Errorf("YggAllow = %q, want %q", cfg.YggAllow, want)
	}
	if cfg.YggSessionIdle != 90*time.Second {
		t.Errorf("YggSessionIdle = %v, want 90s", cfg.YggSessionIdle)
	}
}

func TestYggFlags_Defaults(t *testing.T) {
	_, tf := parseFlags(t, bakedTransport{})
	var cfg node.NodeConfig
	if err := tf.configure(nil, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Transport != node.TransportTCP {
		t.Errorf("default Transport = %d, want TCP", cfg.Transport)
	}
	if len(cfg.YggPeers)+len(cfg.YggListen)+len(cfg.YggAllow) != 0 {
		t.Errorf("default overlay lists not empty: %+v", cfg)
	}
	if cfg.YggSessionIdle != 10*time.Minute {
		t.Errorf("default YggSessionIdle = %v, want 10m", cfg.YggSessionIdle)
	}
}

// A peering, listener or allow-list under a non-overlay transport would be
// ignored without a word, the same quiet fallback as a mistyped -transport.
func TestYggFlags_OverlayFlagsNeedAnOverlayTransport(t *testing.T) {
	for _, flagName := range []string{"-ovl-peer", "-ovl-listen", "-ovl-allow"} {
		for _, mode := range []string{"tcp", "ws", "both"} {
			_, tf := parseFlags(t, bakedTransport{}, "-transport", mode, flagName, "x")
			var cfg node.NodeConfig
			if err := tf.configure(nil, &cfg); err == nil {
				t.Errorf("%s with -transport %s was accepted", flagName, mode)
			}
		}
	}
}

func TestTransportFlags_UnknownTransportFailsConfigure(t *testing.T) {
	_, tf := parseFlags(t, bakedTransport{}, "-transport", "tpc")
	var cfg node.NodeConfig
	if err := tf.configure(nil, &cfg); err == nil {
		t.Fatal("configure accepted -transport tpc")
	}
}

func TestBakedDefaults_AreOverriddenByExplicitFlags(t *testing.T) {
	baked := bakedTransport{
		mode:   "ovl",
		peers:  "tls://baked:1?key=aa",
		listen: "tls://0.0.0.0:1",
		allow:  "ee",
	}

	// No flags: the baked values apply.
	_, tf := parseFlags(t, baked)
	var cfg node.NodeConfig
	if err := tf.configure(nil, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Transport != node.TransportYgg ||
		!reflect.DeepEqual(cfg.YggPeers, []string{"tls://baked:1?key=aa"}) ||
		!reflect.DeepEqual(cfg.YggListen, []string{"tls://0.0.0.0:1"}) ||
		!reflect.DeepEqual(cfg.YggAllow, []string{"ee"}) {
		t.Fatalf("baked defaults not applied: %+v", cfg)
	}

	// Explicit flags win, including an explicit empty value.
	_, tf = parseFlags(t, baked,
		"-transport", "ovl+tcp",
		"-ovl-peer", "tls://flag:2?key=bb",
		"-ovl-listen", "",
		"-ovl-allow", "ff",
	)
	cfg = node.NodeConfig{}
	if err := tf.configure(nil, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Transport != node.TransportYggTCP ||
		!reflect.DeepEqual(cfg.YggPeers, []string{"tls://flag:2?key=bb"}) ||
		len(cfg.YggListen) != 0 ||
		!reflect.DeepEqual(cfg.YggAllow, []string{"ff"}) {
		t.Fatalf("explicit flags did not override the baked defaults: %+v", cfg)
	}

	// A baked transport that is not a valid name is an error, not TCP.
	_, tf = parseFlags(t, bakedTransport{mode: "tpc"})
	if err := tf.configure(nil, &node.NodeConfig{}); err == nil {
		t.Error("a bad baked transport name was accepted")
	}
}

// The binary's string table carries every flag name and doc string, so none of
// them may name the technology.
func TestTransportFlags_NamesAndDocsDoNotNameTheTechnology(t *testing.T) {
	fs, _ := parseFlags(t, bakedTransport{})
	for _, n := range []string{"ovl-peer", "ovl-listen", "ovl-allow", "ovl-idle"} {
		if fs.Lookup(n) == nil {
			t.Errorf("flag -%s is not defined", n)
		}
	}
	fs.VisitAll(func(f *flag.Flag) {
		for _, s := range []string{f.Name, f.Usage, f.DefValue} {
			if l := strings.ToLower(s); strings.Contains(l, "ygg") || strings.Contains(l, "yggdrasil") {
				t.Errorf("flag -%s names the technology: %q", f.Name, s)
			}
		}
	})
}

// An overlay-only node that multicasts on the LAN is an exposure, so mDNS must
// never start for ovl or ovl+tcp whatever -discovery says, and must keep
// starting for everything else.
func TestMDNSGuard(t *testing.T) {
	cases := []struct {
		mode node.TransportMode
		disc node.DiscoveryMode
		want bool
	}{
		{node.TransportTCP, node.DiscoveryMDNS, true},
		{node.TransportTCP, node.DiscoveryBoth, true},
		{node.TransportTCP, node.DiscoveryDHT, false},
		{node.TransportWS, node.DiscoveryMDNS, true},
		{node.TransportBoth, node.DiscoveryBoth, true},
		{node.TransportYgg, node.DiscoveryMDNS, false}, // the zero value: -discovery left unset
		{node.TransportYgg, node.DiscoveryBoth, false},
		{node.TransportYgg, node.DiscoveryDHT, false},
		{node.TransportYggTCP, node.DiscoveryMDNS, false},
		{node.TransportYggTCP, node.DiscoveryBoth, false},
		{node.TransportYggTCP, node.DiscoveryDHT, false},
	}
	for _, c := range cases {
		if got := startsMDNS(c.mode, c.disc); got != c.want {
			t.Errorf("startsMDNS(mode %d, discovery %d) = %v, want %v", c.mode, c.disc, got, c.want)
		}
	}
}

func TestExtractIP_HandlesAYggMultiaddr(t *testing.T) {
	key := strings.Repeat("ab", 32)
	cases := map[string]string{
		// An overlay address has no IP component: nothing to place in a CIDR cluster.
		"/ovl/" + key: "",
		"/3f9a1c0b2d4e/" + key + "/p2p/12D3KooWExample": "",
		// A bridge node still reports its TCP address.
		"/ip4/10.1.2.3/tcp/4001": "10.1.2.3",
	}
	for in, want := range cases {
		if got := extractIPFromMultiaddr(in); got != want {
			t.Errorf("extractIPFromMultiaddr(%q) = %q, want %q", in, got, want)
		}
	}
}
