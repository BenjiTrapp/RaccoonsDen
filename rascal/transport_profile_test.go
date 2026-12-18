package main

import (
	"flag"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/evasion"
	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/rlymesh"
)

// visited is the set of flags given on the command line, as main builds it.
func visited(fs *flag.FlagSet) map[string]bool {
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	return set
}

// profileFromYAML round-trips n through the profile file format, so a test
// exercises what -profile actually reads and not a struct literal.
func profileFromYAML(t *testing.T, n evasion.NetworkConfig) *evasion.NetworkConfig {
	t.Helper()
	raw, err := (&evasion.Profile{Name: "t", Network: n}).EncodeYAML()
	if err != nil {
		t.Fatal(err)
	}
	p, err := evasion.DecodeProfileYAML(raw)
	if err != nil {
		t.Fatal(err)
	}
	return &p.Network
}

func TestTransportProfile_FillsTheUnsetTransportFlags(t *testing.T) {
	prof := profileFromYAML(t, evasion.NetworkConfig{
		Transport: "ovl",
		OvlListen: []string{"quic://0.0.0.0:0"},
		OvlAllow:  []string{"aa"},
		OvlPeers:  []string{"tls://h:443?key=aa"},
		OvlIdleMs: 30000,
	})
	fs, tf := parseFlags(t, bakedTransport{})
	cfg, err := tf.resolve(visited(fs), prof)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if cfg.Transport != node.TransportYgg {
		t.Errorf("transport = %v, want the profile's ovl", cfg.Transport)
	}
	if got := strings.Join(cfg.YggListen, ","); got != "quic://0.0.0.0:0" {
		t.Errorf("listen = %q", got)
	}
	if got := strings.Join(cfg.YggAllow, ","); got != "aa" {
		t.Errorf("allow = %q", got)
	}
	if got := strings.Join(cfg.YggPeers, ","); got != "tls://h:443?key=aa" {
		t.Errorf("peers = %q", got)
	}
	if cfg.YggSessionIdle != 30*time.Second {
		t.Errorf("idle = %v, want 30s", cfg.YggSessionIdle)
	}
}

func TestTransportProfile_AnExplicitFlagWins(t *testing.T) {
	prof := profileFromYAML(t, evasion.NetworkConfig{
		Transport: "ovl",
		OvlListen: []string{"quic://0.0.0.0:0"},
		OvlIdleMs: 30000,
	})

	// -transport tcp beats the profile's ovl, and the profile's overlay lists
	// go with its transport rather than turning into a startup error.
	fs, tf := parseFlags(t, bakedTransport{}, "-transport", "tcp")
	cfg, err := tf.resolve(visited(fs), prof)
	if err != nil {
		t.Fatalf("explicit -transport tcp over an ovl profile: %v", err)
	}
	if cfg.Transport != node.TransportTCP || len(cfg.YggListen) != 0 {
		t.Errorf("explicit -transport tcp lost to the profile: %+v", cfg)
	}

	// An explicit list and idle beat the profile's under its transport.
	fs, tf = parseFlags(t, bakedTransport{}, "-ovl-listen", "tls://0.0.0.0:443", "-ovl-idle", "1m")
	cfg, err = tf.resolve(visited(fs), prof)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if cfg.Transport != node.TransportYgg {
		t.Errorf("transport = %v, want the profile's ovl", cfg.Transport)
	}
	if got := strings.Join(cfg.YggListen, ","); got != "tls://0.0.0.0:443" {
		t.Errorf("explicit -ovl-listen lost to the profile: %q", got)
	}
	if cfg.YggSessionIdle != time.Minute {
		t.Errorf("explicit -ovl-idle lost to the profile: %v", cfg.YggSessionIdle)
	}
}

func TestTransportProfile_ABadProfileTransportIsFatalAndNamesTheProfile(t *testing.T) {
	fs, tf := parseFlags(t, bakedTransport{})
	_, err := tf.resolve(visited(fs), &evasion.NetworkConfig{Transport: "tpc"})
	if err == nil {
		t.Fatal("an unknown transport in a profile must be fatal, as on the command line")
	}
	if !strings.Contains(err.Error(), "profile") || !strings.Contains(err.Error(), "tpc") {
		t.Errorf("error must name the profile as its source and the bad value: %v", err)
	}
	if strings.Contains(err.Error(), "-transport") {
		t.Errorf("the operator did not type -transport; the error must not say so: %v", err)
	}
}

func TestTransportProfile_NoProfileIsTheCommandLineAlone(t *testing.T) {
	fs, tf := parseFlags(t, bakedTransport{}, "-transport", "ws", "-ovl-listen", "quic://0.0.0.0:0")
	if _, err := tf.resolve(visited(fs), nil); err == nil {
		t.Error("an -ovl-* flag under -transport ws must still be refused")
	}
	fs, tf = parseFlags(t, bakedTransport{}, "-transport", "tpc")
	if _, err := tf.resolve(visited(fs), nil); err == nil || !strings.Contains(err.Error(), "-transport") {
		t.Errorf("a command-line typo must still be refused and name the flag: %v", err)
	}
}

func TestTransportEarly_ChecksOnlyWhatTheProfileCannotChange(t *testing.T) {
	// A typo dies before the profile is read.
	fs, tf := parseFlags(t, bakedTransport{}, "-transport", "tpc")
	if err := tf.early(visited(fs)); err == nil {
		t.Error("an unknown -transport must fail the early check")
	}
	// An explicit transport and explicit lists are final, so a clash dies early.
	fs, tf = parseFlags(t, bakedTransport{}, "-transport", "tcp", "-ovl-listen", "quic://0.0.0.0:0")
	if err := tf.early(visited(fs)); err == nil {
		t.Error("explicit -transport tcp with -ovl-listen must fail the early check")
	}
	// An explicit list with no -transport may still get its transport from the
	// profile: the early check must not refuse it.
	fs, tf = parseFlags(t, bakedTransport{}, "-ovl-listen", "quic://0.0.0.0:0")
	if err := tf.early(visited(fs)); err != nil {
		t.Errorf("an -ovl-listen awaiting the profile's transport was refused early: %v", err)
	}
}

// An explicit -transport overrides the profile's transport and nothing else:
// the profile's ovl_* settings still apply when the resulting transport is an
// overlay mode.
func TestTransportProfile_AnExplicitOverlayTransportKeepsTheProfileLists(t *testing.T) {
	prof := profileFromYAML(t, evasion.NetworkConfig{
		Transport: "ovl+tcp",
		OvlListen: []string{"tls://0.0.0.0:443"},
	})
	fs, tf := parseFlags(t, bakedTransport{}, "-transport", "ovl")
	cfg, err := tf.resolve(visited(fs), prof)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if cfg.Transport != node.TransportYgg {
		t.Errorf("transport = %v, want the explicit ovl", cfg.Transport)
	}
	if got := strings.Join(cfg.YggListen, ","); got != "tls://0.0.0.0:443" {
		t.Errorf("the profile's listen list must survive an explicit overlay -transport; got %q", got)
	}
}

// A profile is validated on its own terms: a malformed file does not become
// valid because an unrelated flag overrides the part that is wrong.
func TestTransportProfile_AMalformedProfileIsFatalWhateverTheCommandLineSays(t *testing.T) {
	for name, prof := range map[string]evasion.NetworkConfig{
		"unknown transport":            {Transport: "tpc"},
		"classic transport with lists": {Transport: "tcp", OvlListen: []string{"quic://0.0.0.0:0"}},
	} {
		for _, explicit := range []string{"ovl", "ovl+tcp", "tcp"} {
			fs, tf := parseFlags(t, bakedTransport{}, "-transport", explicit)
			_, err := tf.resolve(visited(fs), &prof)
			if err == nil {
				t.Errorf("%s: accepted under an explicit -transport %s", name, explicit)
				continue
			}
			if !strings.HasPrefix(err.Error(), "profile: ") {
				t.Errorf("%s under -transport %s: error must name the profile as its source: %v", name, explicit, err)
			}
		}
	}
}

// The builder's transport list and the rascal's parser must be the same set,
// in the same order the error lists them.
func TestTransportNames_MatchTheProfileFramework(t *testing.T) {
	known := evasion.KnownTransports()
	if got := strings.Join(known, ", "); got != validTransportNames {
		t.Errorf("evasion.KnownTransports() = %q, rascal lists %q", got, validTransportNames)
	}
	if len(known) != len(transportNamesByFlag) {
		t.Errorf("evasion knows %d transports, the rascal parses %d", len(known), len(transportNamesByFlag))
	}
	for _, n := range known {
		if _, ok := transportNamesByFlag[n]; !ok {
			t.Errorf("evasion knows transport %q, the rascal does not parse it", n)
		}
	}
}

// A profile that says transport: tcp must run on tcp, even on a binary whose
// kitgen bake chose an overlay transport. Its rendered launch line is what
// carries that choice, so the line must name tcp rather than leave it out.
func TestTransportFlags_AnExplicitTCPProfileBeatsABakedOverlay(t *testing.T) {
	baked := bakedTransport{mode: "ovl"}
	for tr, want := range map[string]node.TransportMode{
		"tcp": node.TransportTCP,
		"":    node.TransportYgg, // unspecified: the bake stands
	} {
		args := (&evasion.NetworkConfig{Transport: tr}).RascalFlags()
		fs, tf := parseFlags(t, baked, args...)
		if err := tf.early(visited(fs)); err != nil {
			t.Fatalf("transport %q: early check refuses %v: %v", tr, args, err)
		}
		cfg, err := tf.resolve(visited(fs), nil)
		if err != nil {
			t.Fatalf("transport %q: resolve %v: %v", tr, args, err)
		}
		if cfg.Transport != want {
			t.Errorf("profile transport %q rendered as %v on a binary baked with ovl: runs %v, want %v", tr, args, cfg.Transport, want)
		}
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// The five relay settings, both ways: as a rendered launch line and as a
// loaded profile. They have to agree, because they are the same five settings
// arriving by two routes, and pkg/evasion's
// TestEveryProfileNetworkKnobIsReadByTheImplant is the reason the second route
// exists at all — a profile field the implant never reads would look wired in
// the console and change nothing on the target.

// What pkg/evasion renders must be what this parser takes. Only this side can
// assert that: the evasion package can check the tokens it emits, not that
// they are the tokens the rascal accepts.
func TestTransportProfile_TheRenderedRelayLaunchLineParsesBackToThePosture(t *testing.T) {
	net := evasion.NetworkConfig{
		Transport:   "rly",
		RlyHost:     "lab.example",
		RlyLifetime: "burst",
		RlyIdleMs:   90000,
		RlySignal:   "site",
		RlyAnytime:  true,
	}
	args := net.RascalFlags()
	fs, tf := parseFlags(t, bakedTransport{}, args...)
	set := visited(fs)
	if err := tf.early(set); err != nil {
		t.Fatalf("early refuses the rendered line %v: %v", args, err)
	}
	mode, err := parseTransport(*tf.mode)
	if err != nil {
		t.Fatalf("parseTransport: %v", err)
	}
	o, err := tf.rly(set, mode)
	if err != nil {
		t.Fatalf("the rendered line %v is refused: %v", args, err)
	}
	if o.host != "lab.example" || o.lifetime != rlymesh.Burst || o.idle != 90*time.Second ||
		o.signal != rlySignalSite || !o.anytime {
		t.Errorf("the rendered line parsed back to %+v, which is not the posture the profile asked for", o)
	}
}

// And the same settings arriving as a PROFILE must reach the same posture, so
// the two delivery routes cannot drift.
//
// EVERY VALUE HERE IS A NON-DEFAULT ONE, which is the whole of why this test
// discriminates. The flag defaults are burst / 2m / mesh / false, so a profile
// asking for any of those would be indistinguishable from the fill never
// happening — found by falsification: with the rly-signal fill deleted, an
// earlier version of this test asking for `mesh` still passed.
func TestTransportProfile_FillsTheUnsetRelayFlags(t *testing.T) {
	prof := profileFromYAML(t, evasion.NetworkConfig{
		Transport:   "rly+tcp",
		RlyHost:     "lab.example",
		RlyLifetime: "persistent",
		RlySignal:   "site",
		RlyAnytime:  true,
	})
	fs, tf := parseFlags(t, bakedTransport{})
	cfg, err := tf.resolve(visited(fs), prof)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if cfg.Transport != node.TransportRlyTCP {
		t.Fatalf("transport = %v, want the profile's rly+tcp", cfg.Transport)
	}
	// resolve fills the flags; rly is what reads them, and main calls it for
	// the value after resolve has settled the transport.
	o, err := tf.rly(visited(fs), cfg.Transport)
	if err != nil {
		t.Fatalf("rly after resolve: %v", err)
	}
	if o.host != "lab.example" || o.lifetime != rlymesh.Persistent ||
		o.signal != rlySignalSite || !o.anytime {
		t.Errorf("the profile reached %+v, which is not what it asked for", o)
	}
	// A persistent posture zeroes the idle window rather than carrying the
	// flag's own default into a mesh that refuses one.
	if o.idle != 0 {
		t.Errorf("idle = %v, want 0 under a persistent lifetime", o.idle)
	}
	// The burst half of the same fill, where the idle window IS observable:
	// 45s is neither 0 nor the flag's 2m default.
	burst := profileFromYAML(t, evasion.NetworkConfig{
		Transport:   "rly",
		RlyLifetime: "burst",
		RlyIdleMs:   45000,
	})
	fs, tf = parseFlags(t, bakedTransport{})
	cfg, err = tf.resolve(visited(fs), burst)
	if err != nil {
		t.Fatalf("resolve burst: %v", err)
	}
	o, err = tf.rly(visited(fs), cfg.Transport)
	if err != nil {
		t.Fatalf("rly after resolve burst: %v", err)
	}
	if o.lifetime != rlymesh.Burst || o.idle != 45*time.Second {
		t.Errorf("the burst profile reached %+v, want burst / 45s", o)
	}
}

// An explicit flag overrides that flag and nothing else, which is the contract
// the overlay half states and the one the console promises.
func TestTransportProfile_AnExplicitRelayFlagBeatsTheProfilesOwn(t *testing.T) {
	prof := profileFromYAML(t, evasion.NetworkConfig{
		Transport:   "rly",
		RlyLifetime: "burst",
		RlyIdleMs:   45000,
		RlySignal:   "mesh",
	})
	fs, tf := parseFlags(t, bakedTransport{}, "-rly-idle", "10s")
	cfg, err := tf.resolve(visited(fs), prof)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	o, err := tf.rly(visited(fs), cfg.Transport)
	if err != nil {
		t.Fatalf("rly after resolve: %v", err)
	}
	if o.idle != 10*time.Second {
		t.Errorf("idle = %v, want the explicit 10s", o.idle)
	}
	if o.signal != rlySignalMesh {
		t.Errorf("an explicit -rly-idle must not disturb the profile's signal; got %q", o.signal)
	}
}

// A PROFILE-SUPPLIED SETTING COUNTS AS THE OPERATOR HAVING ASKED. rly tells
// "asked for" from "the flag's default" through the flag-set map, so a profile
// that fills a flag has to be marked in it — otherwise rly_idle_ms beside
// rly_lifetime: persistent would be silently zeroed rather than refused, which
// is the quiet fallback this transport may not have.
func TestTransportProfile_AnIdleWindowFromTheProfileIsRefusedUnderPersistent(t *testing.T) {
	prof := profileFromYAML(t, evasion.NetworkConfig{
		Transport:   "rly",
		RlyLifetime: "persistent",
		RlyIdleMs:   60000,
	})
	fs, tf := parseFlags(t, bakedTransport{})
	cfg, err := tf.resolve(visited(fs), prof)
	if err == nil {
		t.Fatalf("a profile carrying rly_idle_ms beside a persistent lifetime was accepted (transport %v)", cfg.Transport)
	}
	if !strings.Contains(err.Error(), "-rly-idle") || !strings.Contains(err.Error(), "burst") {
		t.Errorf("the refusal must name the flag and say it is a burst knob: %v", err)
	}
	// The same profile without the window is the normal persistent posture.
	ok := profileFromYAML(t, evasion.NetworkConfig{Transport: "rly", RlyLifetime: "persistent"})
	fs, tf = parseFlags(t, bakedTransport{})
	if _, err := tf.resolve(visited(fs), ok); err != nil {
		t.Errorf("a persistent profile with no idle window was refused: %v", err)
	}
}

// Relay settings beside a non-relay transport in the SAME profile is a
// malformed file, refused on the profile's own terms with the field names an
// operator would have to edit — not with flag names they never typed.
func TestTransportProfile_RelaySettingsBesideANonRelayTransportAreFatal(t *testing.T) {
	for _, tr := range []string{"tcp", "ws", "both", "ovl", "ovl+tcp"} {
		prof := profileFromYAML(t, evasion.NetworkConfig{Transport: tr, RlySignal: "poll"})
		fs, tf := parseFlags(t, bakedTransport{})
		_, err := tf.resolve(visited(fs), prof)
		if err == nil {
			t.Errorf("transport %q with rly_signal was accepted", tr)
			continue
		}
		if !strings.HasPrefix(err.Error(), "profile: ") || !strings.Contains(err.Error(), "rly_signal") {
			t.Errorf("transport %q: the error must name the profile as its source and the field: %v", tr, err)
		}
	}
	// And with no transport at all, where the settings would land on the
	// classic default.
	prof := profileFromYAML(t, evasion.NetworkConfig{RlyLifetime: "persistent"})
	fs, tf := parseFlags(t, bakedTransport{})
	if _, err := tf.resolve(visited(fs), prof); err == nil || !strings.Contains(err.Error(), "rly_lifetime") {
		t.Errorf("rly_lifetime with no transport must be refused and name the field: %v", err)
	}
}

// The shipped presets must survive the trip they are shipped for: through the
// profile file format, into the flags, and out as the posture their names
// promise. A preset that lints clean and then runs on the wrong lifetime would
// be the worst kind of wrong, because nothing would say so.
func TestTransportProfile_TheRelayPresetsReachTheirPosture(t *testing.T) {
	for name, want := range map[string]struct {
		mode     node.TransportMode
		lifetime rlymesh.Lifetime
		signal   string
		anytime  bool
	}{
		"gjallarhorn-burst": {node.TransportRly, rlymesh.Burst, rlySignalSite, false},
		"gjallarhorn-hub":   {node.TransportRlyTCP, rlymesh.Persistent, rlySignalMesh, true},
	} {
		p, err := evasion.Get(name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		prof := profileFromYAML(t, p.Network)
		fs, tf := parseFlags(t, bakedTransport{})
		cfg, err := tf.resolve(visited(fs), prof)
		if err != nil {
			t.Fatalf("%s: resolve: %v", name, err)
		}
		if cfg.Transport != want.mode {
			t.Errorf("%s transport = %v, want %v", name, cfg.Transport, want.mode)
		}
		o, err := tf.rly(visited(fs), cfg.Transport)
		if err != nil {
			t.Fatalf("%s: rly: %v", name, err)
		}
		if o.lifetime != want.lifetime || o.signal != want.signal || o.anytime != want.anytime {
			t.Errorf("%s reached %+v, want lifetime %v signal %q anytime %v",
				name, o, want.lifetime, want.signal, want.anytime)
		}
		// Neither preset may name a relay host: that string is the reason the
		// capability sits behind a build tag, and a profile is baked into the
		// artefact.
		if o.host != "" {
			t.Errorf("%s names the relay host %q", name, o.host)
		}
	}
}
