package main

// THE FIVE RELAY FLAGS, FROM THE TEST SIDE.
//
// Everything here is untagged, and it can be: the flag table, the five flag
// definitions and the parse of their values are all untagged code, because
// transport_flags.go is where the -transport string becomes a mode and that
// file may not grow a build tag (an unknown -transport has to be fatal in
// every build, not only in the one that could honour it). What IS behind the
// tag is the mesh these values configure, and rly_wiring_alt_test.go holds
// that half.
//
// One consequence worth stating rather than leaving to be found: untagged,
// rlymesh.Lifetime's String renders the numeric form for every value
// (mesh_off.go says why), so nothing here may assert on a lifetime's name. The
// assertions below compare the VALUES, and the operator-facing text they check
// is the flag token the rascal parsed, which is this package's own string
// either way.

import (
	"flag"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/rlymesh"
)

// rlyFlagNames is the whole set, in the order the operator meets them in -h.
// It is written out rather than derived so that a flag silently renamed fails
// here: the names are string-table literals in the shipped binary and the
// `rly-` prefix is the reason they read as nothing in particular.
var rlyFlagNames = []string{"rly-host", "rly-lifetime", "rly-idle", "rly-signal", "rly-anytime"}

// rlyFlags parses args and returns both the set map and the flag set, because
// every assertion about these five needs to know which were GIVEN and not only
// what they hold: four of the five have a meaningful default, so a value-based
// "was this asked for" test would pass against a guard that checks nothing.
//
// The transportFlags it returns knows NOTHING about the other channels (its
// rlyChannels is the zero value, whose nil pointers mean "not in a position to
// judge" — see rlyChannels). Tests that want the prerequisite check say so
// with withChannels.
func rlyFlags(t *testing.T, baked bakedTransport, args ...string) (map[string]bool, transportFlags) {
	t.Helper()
	fs, tf := parseFlags(t, baked, args...)
	return visited(fs), tf
}

// rlyChannelsRunning is a kit that has both of the other channels a signaling
// backend can ride: an HTTPS polling URL and a local message-log poll
// interval.
func rlyChannelsRunning() rlyChannels {
	url := "https://example.test/u"
	d := 5 * time.Second
	return rlyChannels{pollURL: &url, logPoll: &d}
}

// A SIGNALING CHANNEL THAT CANNOT EXIST IS REFUSED AT PARSE TIME, before the
// allocation rather than after it.
//
// `-rly-signal poll` with no -poll-url and `-rly-signal log` with no
// -teams-poll are both decidable from the flags alone. Diagnosed at install
// time instead, the kit parses, builds a mesh, TAKES A REAL ALLOCATION on
// public infrastructure, starts the node and only then dies — an allocation
// taken and abandoned over a typo. So they belong with the other
// flag-combination refusals in rly.
func TestASignalingChannelThatCannotExistIsRefusedBeforeTheAllocation(t *testing.T) {
	none := rlyChannels{}
	off := func() rlyChannels {
		url := ""
		var d time.Duration
		return rlyChannels{pollURL: &url, logPoll: &d}
	}

	for _, c := range []struct{ token, wants string }{
		{rlySignalPoll, "-poll-url"},
		{rlySignalLog, "-teams-poll"},
	} {
		set, tf := rlyFlags(t, bakedTransport{}, "-transport", "rly", "-rly-signal", c.token)
		_, err := tf.withChannels(off()).rly(set, node.TransportRly)
		if err == nil {
			t.Errorf("-rly-signal %s was accepted with no %s; the kit would take an allocation and then die", c.token, c.wants)
			continue
		}
		// The message has to name the flag that turns the channel on, or the
		// operator is told what is wrong and not what to do about it.
		for _, want := range []string{"-rly-signal", c.token, c.wants} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("-rly-signal %s: the refusal %q does not name %q", c.token, err, want)
			}
		}
	}

	// Its falsifier: the same two tokens with their channels running are
	// accepted, so the refusals cannot be satisfied by a check that refuses
	// both tokens outright.
	for _, token := range []string{rlySignalPoll, rlySignalLog} {
		set, tf := rlyFlags(t, bakedTransport{}, "-transport", "rly", "-rly-signal", token)
		if _, err := tf.withChannels(rlyChannelsRunning()).rly(set, node.TransportRly); err != nil {
			t.Errorf("-rly-signal %s with its channel configured: %v", token, err)
		}
	}

	// THE MESH AND SITE TOKENS ARE NOT CHECKED HERE and must not be. The mesh
	// channel needs a running node, which no flag decides; the trusted-site
	// channel is chosen by a combination of -lots-* flags and a PSK, and
	// rlyBackendFor is where that selection lives. Both are refused at install
	// with the channel named.
	for _, token := range []string{rlySignalMesh, rlySignalSite} {
		set, tf := rlyFlags(t, bakedTransport{}, "-transport", "rly", "-rly-signal", token)
		if _, err := tf.withChannels(off()).rly(set, node.TransportRly); err != nil {
			t.Errorf("-rly-signal %s was refused by the flag parser: %v", token, err)
		}
	}

	// AND NOT IN THE EARLY PHASE, which is the one way this check could break
	// a configuration that works today: -poll-url and -teams-poll can both
	// arrive from the profile, which has not been read when early runs. So
	// early must accept what resolve may still refuse.
	for _, token := range []string{rlySignalPoll, rlySignalLog} {
		set, tf := rlyFlags(t, bakedTransport{}, "-transport", "rly", "-rly-signal", token)
		if err := tf.withChannels(off()).early(set); err != nil {
			t.Errorf("early refused -rly-signal %s; the profile may still supply the channel: %v", token, err)
		}
	}

	// A kit that cannot judge — the zero rlyChannels, which is what a caller
	// with no flag set of its own holds — checks nothing rather than guessing.
	for _, token := range []string{rlySignalPoll, rlySignalLog} {
		set, tf := rlyFlags(t, bakedTransport{}, "-transport", "rly", "-rly-signal", token)
		if _, err := tf.withChannels(none).rly(set, node.TransportRly); err != nil {
			t.Errorf("-rly-signal %s was refused by a parser that holds no channel flags: %v", token, err)
		}
	}
}

func TestRlyNamesParseToModes(t *testing.T) {
	for in, want := range map[string]node.TransportMode{
		"rly":     node.TransportRly,
		"rly+tcp": node.TransportRlyTCP,
		"RLY+TCP": node.TransportRlyTCP, // the parse is case-insensitive
		" rly ":   node.TransportRly,
	} {
		got, err := parseTransport(in)
		if err != nil {
			t.Errorf("parseTransport(%q): %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("parseTransport(%q) = %d, want %d", in, got, want)
		}
	}

	// The table is the one place the string becomes a mode, so it has to hold
	// all seven and the error has to list all seven: an operator who mistypes
	// reads that list and nothing else.
	const wantNames = "tcp, ws, both, ovl, ovl+tcp, rly, rly+tcp"
	if validTransportNames != wantNames {
		t.Errorf("validTransportNames = %q, want %q", validTransportNames, wantNames)
	}
	if len(transportNamesByFlag) != 7 {
		t.Errorf("transportNamesByFlag has %d entries, want 7", len(transportNamesByFlag))
	}
	for _, name := range strings.Split(wantNames, ", ") {
		if _, ok := transportNamesByFlag[name]; !ok {
			t.Errorf("validTransportNames lists %q and the table does not parse it", name)
		}
	}
	// And the reverse direction, which is what `info` reports: a mode the
	// table cannot name reads as "no transport" on the console.
	for mode, want := range map[node.TransportMode]string{
		node.TransportRly:    "rly",
		node.TransportRlyTCP: "rly+tcp",
	} {
		if got := transportNameOf(mode); got != want {
			t.Errorf("transportNameOf(%d) = %q, want %q", mode, got, want)
		}
	}
}

// The guarantee the relay modes must not weaken: a misspelled -transport is an
// error, never a fallback. A kit that quietly ran on TCP because its operator
// typed "rely" would be an OpSec failure and not an inconvenience.
func TestUnknownTransportStaysFatal(t *testing.T) {
	for _, in := range []string{"rely", "rly+ws", "rly-tcp", "rly+both", "relay", "tpc", ""} {
		_, err := parseTransport(in)
		if err == nil {
			t.Errorf("parseTransport(%q) succeeded; an unknown name must not fall back to TCP", in)
			continue
		}
		for _, name := range strings.Split(validTransportNames, ", ") {
			if !strings.Contains(err.Error(), name) {
				t.Errorf("parseTransport(%q) error %q does not list %q", in, err, name)
			}
		}
	}
	// Through configure too, which is the path a baked or profile-supplied
	// value takes, and through early, which is the one that runs before the
	// profile load has any side effect.
	set, tf := rlyFlags(t, bakedTransport{}, "-transport", "rely")
	if err := tf.configure(set, &node.NodeConfig{}); err == nil {
		t.Error("configure accepted -transport rely")
	}
	if err := tf.early(set); err == nil {
		t.Error("early accepted -transport rely")
	}
}

// A knob that is silently ignored is the class of bug this codebase keeps
// catching, so an rly-* flag under a transport that cannot use it is an error.
// Both halves are asserted: refused where it does nothing, accepted where it
// does, since a guard that refused the five everywhere would pass the first
// half on its own.
func TestRlyFlagsAreRefusedOutsideRlyTransport(t *testing.T) {
	each := [][]string{
		{"-rly-host", "relay.example"},
		{"-rly-lifetime", "persistent"},
		{"-rly-idle", "30s"},
		{"-rly-signal", "site"},
		{"-rly-anytime"},
	}
	for _, args := range each {
		for _, mode := range []string{"tcp", "ws", "both", "ovl", "ovl+tcp"} {
			set, tf := rlyFlags(t, bakedTransport{}, append([]string{"-transport", mode}, args...)...)
			err := tf.configure(set, &node.NodeConfig{})
			if err == nil {
				t.Errorf("%v with -transport %s was accepted", args, mode)
				continue
			}
			if !strings.Contains(err.Error(), args[0]) {
				t.Errorf("%v with -transport %s: error %q does not name the flag", args, mode, err)
			}
		}
		for _, mode := range []string{"rly", "rly+tcp"} {
			set, tf := rlyFlags(t, bakedTransport{}, append([]string{"-transport", mode}, args...)...)
			if err := tf.configure(set, &node.NodeConfig{}); err != nil {
				t.Errorf("%v with -transport %s was refused: %v", args, mode, err)
			}
		}
	}

	// A BAKED relay value under a non-relay transport is the same mistake one
	// layer earlier, and kitgen is the only thing that can make it. It cannot
	// be caught by looking at the value — the bake IS the flag's default — so
	// the guard has to know what was baked.
	set, tf := rlyFlags(t, bakedTransport{mode: "tcp", rlyHost: "relay.example"})
	if err := tf.configure(set, &node.NodeConfig{}); err == nil {
		t.Error("a baked -rly-host under a baked -transport tcp was accepted")
	}
}

func TestLifetimeValuesAreValidated(t *testing.T) {
	for in, want := range map[string]rlymesh.Lifetime{
		"burst":      rlymesh.Burst,
		"persistent": rlymesh.Persistent,
		"PERSISTENT": rlymesh.Persistent,
		" burst ":    rlymesh.Burst,
	} {
		set, tf := rlyFlags(t, bakedTransport{}, "-transport", "rly", "-rly-lifetime", in)
		o, err := tf.rly(set, node.TransportRly)
		if err != nil {
			t.Errorf("-rly-lifetime %q: %v", in, err)
			continue
		}
		if o.lifetime != want {
			t.Errorf("-rly-lifetime %q = %d, want %d", in, o.lifetime, want)
		}
	}

	for _, in := range []string{"", "transient", "forever", "0", "burst+persistent"} {
		set, tf := rlyFlags(t, bakedTransport{}, "-transport", "rly", "-rly-lifetime", in)
		_, err := tf.rly(set, node.TransportRly)
		if err == nil {
			t.Errorf("-rly-lifetime %q was accepted; only burst and persistent exist", in)
			continue
		}
		for _, name := range []string{"burst", "persistent"} {
			if !strings.Contains(err.Error(), name) {
				t.Errorf("-rly-lifetime %q: error %q does not list %q", in, err, name)
			}
		}
	}

	// The default is the quieter posture, and it keeps its idle window: a
	// burst with no idle window would never release its allocation, which is
	// the one thing a burst is for.
	set, tf := rlyFlags(t, bakedTransport{}, "-transport", "rly")
	o, err := tf.rly(set, node.TransportRly)
	if err != nil {
		t.Fatal(err)
	}
	if o.lifetime != rlymesh.Burst {
		t.Errorf("default lifetime = %d, want Burst", o.lifetime)
	}
	if o.idle <= 0 {
		t.Errorf("default burst idle = %v, want a positive window", o.idle)
	}

	// Persistent REFUSES an idle window rather than ignoring one, which is
	// rlymesh.Config's own rule (a persistent mesh that silently dropped its
	// allocation after an idle window would look like a relay that stopped
	// answering). The flag's own default must not trip that, so an unasked-for
	// idle window is zeroed and an asked-for one is an error.
	set, tf = rlyFlags(t, bakedTransport{}, "-transport", "rly", "-rly-lifetime", "persistent")
	o, err = tf.rly(set, node.TransportRly)
	if err != nil {
		t.Fatalf("persistent with the default -rly-idle: %v", err)
	}
	if o.idle != 0 {
		t.Errorf("persistent idle = %v, want 0: rlymesh.Config refuses a persistent mesh with one", o.idle)
	}
	set, tf = rlyFlags(t, bakedTransport{}, "-transport", "rly", "-rly-lifetime", "persistent", "-rly-idle", "30s")
	if _, err := tf.rly(set, node.TransportRly); err == nil {
		t.Error("an explicit -rly-idle under -rly-lifetime persistent was accepted, so the knob is silently ignored")
	}

	// The signaling channel is the same shape of check, and the mesh backend
	// is the default because it is the only one that puts nothing of this
	// deployment into a third party's storage.
	for _, in := range []string{"", "teams", "lots", "smtp"} {
		set, tf := rlyFlags(t, bakedTransport{}, "-transport", "rly", "-rly-signal", in)
		if _, err := tf.rly(set, node.TransportRly); err == nil {
			t.Errorf("-rly-signal %q was accepted", in)
		}
	}
	for _, in := range []string{"mesh", "site", "poll", "log", "MESH", " log "} {
		set, tf := rlyFlags(t, bakedTransport{}, "-transport", "rly", "-rly-signal", in)
		// With the channels those tokens need, so that what is asserted here
		// is the token parse and not the prerequisite check — that one is
		// TestASignalingChannelThatCannotExistIsRefusedBeforeTheAllocation's.
		if _, err := tf.withChannels(rlyChannelsRunning()).rly(set, node.TransportRly); err != nil {
			t.Errorf("-rly-signal %q was refused: %v", in, err)
		}
	}
}

// D4, the trap this whole flag pair exists for. -work-hours DEFAULTS to 8-20,
// so a gate driven by the flag's VALUE would gate every kit, and a persistent
// kit deployed at 03:00 would come up with no transport and no reason given.
// rlymesh.Config.WorkWindow is a pointer for exactly this, and the only thing
// that knows whether the operator asked for a window is the flag-set map.
func TestWorkWindowIsNilUnlessSet(t *testing.T) {
	// The default value, NOT set: no gate. This is the assertion that fails
	// against a wiring that passes the window unconditionally.
	if w, err := rlyWorkWindow(false, "8-20"); err != nil || w != nil {
		t.Errorf("rlyWorkWindow(unset, %q) = (%v, %v), want (nil, nil): the flag default must not produce a gate", "8-20", w, err)
	}
	// Its own falsifier: the same value, actually set, MUST produce the gate.
	// Without this half the first would pass against a wiring with no gate at
	// all.
	w, err := rlyWorkWindow(true, "8-20")
	if err != nil {
		t.Fatalf("rlyWorkWindow(set, 8-20): %v", err)
	}
	if w == nil || *w != (rlymesh.WorkWindow{Start: 8, End: 20}) {
		t.Fatalf("rlyWorkWindow(set, 8-20) = %v, want &{8 20}", w)
	}
	// A night shift wraps, and the window type handles it; the wiring must
	// not reorder the two hours on its way through.
	if w, err := rlyWorkWindow(true, "22-6"); err != nil || w == nil || *w != (rlymesh.WorkWindow{Start: 22, End: 6}) {
		t.Errorf("rlyWorkWindow(set, 22-6) = (%v, %v), want &{22 6}", w, err)
	}
	// An explicitly empty value is "no gate", which is what the flag's own
	// doc means by disabling it.
	if w, err := rlyWorkWindow(true, ""); err != nil || w != nil {
		t.Errorf("rlyWorkWindow(set, %q) = (%v, %v), want (nil, nil)", "", w, err)
	}
	// A TYPO IS FATAL HERE, and that is a deliberate divergence from the
	// beacon's treatment of the same flag (applyHourWindows warns and
	// disables). A disabled relay gate is a kit holding a relay allocation
	// around the clock, which is the anomaly the window exists to avoid, so a
	// window that does not parse must not read as "no window".
	for _, in := range []string{"9:00-17:00", "9 to 17", "8-20-22", "8-8", "25-30"} {
		if w, err := rlyWorkWindow(true, in); err == nil {
			t.Errorf("rlyWorkWindow(set, %q) = (%v, nil); a window that does not parse must not read as no window", in, w)
		} else if !strings.Contains(err.Error(), "-work-hours") {
			t.Errorf("rlyWorkWindow(set, %q): error %q does not name the flag", in, err)
		}
	}
}

func TestBakedDefaultsAreOverriddenByExplicitFlags(t *testing.T) {
	baked := bakedTransport{
		mode:        "rly",
		rlyHost:     "baked.example",
		rlyLifetime: "persistent",
		rlySignal:   "site",
		rlyAnytime:  "true",
	}

	// No flags: the bake applies, whole.
	set, tf := rlyFlags(t, baked)
	cfg := node.NodeConfig{}
	if err := tf.configure(set, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Transport != node.TransportRly {
		t.Fatalf("baked Transport = %d, want TransportRly", cfg.Transport)
	}
	o, err := tf.rly(set, cfg.Transport)
	if err != nil {
		t.Fatal(err)
	}
	if o.host != "baked.example" || o.lifetime != rlymesh.Persistent || o.signal != "site" || !o.anytime {
		t.Fatalf("baked relay options not applied: %+v", o)
	}

	// Explicit flags win, each on its own, including an explicit empty -rly-host
	// (which means "the mesh's own default host") and an explicit -rly-anytime=false.
	set, tf = rlyFlags(t, baked,
		"-transport", "rly+tcp",
		"-rly-host", "",
		"-rly-lifetime", "burst",
		"-rly-idle", "45s",
		"-rly-signal", "log",
		"-rly-anytime=false",
	)
	cfg = node.NodeConfig{}
	if err := tf.configure(set, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Transport != node.TransportRlyTCP {
		t.Fatalf("Transport = %d, want TransportRlyTCP", cfg.Transport)
	}
	o, err = tf.rly(set, cfg.Transport)
	if err != nil {
		t.Fatal(err)
	}
	if o.host != "" || o.lifetime != rlymesh.Burst || o.idle != 45*time.Second || o.signal != "log" || o.anytime {
		t.Fatalf("explicit flags did not override the bake: %+v", o)
	}

	// A baked value that is not a valid name is an error, not a fallback —
	// the same rule the baked -transport already follows.
	for _, bad := range []bakedTransport{
		{mode: "rly", rlyLifetime: "forever"},
		{mode: "rly", rlySignal: "teams"},
		{mode: "rly", rlyIdle: "half an hour"},
		{mode: "rly", rlyAnytime: "yes please"},
	} {
		set, tf := rlyFlags(t, bad)
		if err := tf.configure(set, &node.NodeConfig{}); err == nil {
			t.Errorf("a bad bake %+v was accepted", bad)
		}
	}
}

// Every flag name and doc string is a literal in the shipped binary's string
// table. None of the five may name a secret, and none may name the technology
// the transport rides: the `rly-` prefix is the whole point of calling them
// that and not `teams-`.
func TestNoSecretBecomesAFlag(t *testing.T) {
	fs, _ := parseFlags(t, bakedTransport{})

	for _, n := range rlyFlagNames {
		if fs.Lookup(n) == nil {
			t.Errorf("flag -%s is not defined", n)
		}
	}

	// No flag in the whole set may be named for a secret. -psk is the one
	// exception and it is named here so the list cannot quietly grow a
	// second: it carries the PSK, it is already shipped, and it reads from
	// $MESH_PSK precisely so the value need not ride on argv.
	sensitiveFlags := []string{"psk", "token", "password", "passwd", "secret", "credential", "creds", "key", "cert", "privkey"}
	fs.VisitAll(func(f *flag.Flag) {
		if f.Name == "psk" {
			return
		}
		for _, s := range sensitiveFlags {
			if strings.Contains(strings.ToLower(f.Name), s) {
				t.Errorf("flag -%s is named for a secret (%q): a credential, token or PSK may not become a flag", f.Name, s)
			}
		}
	})

	// And the five relay flags name nothing about the relay: not the vendor,
	// not the protocol, not the credential path.
	forbidden := []string{"teams", "microsoft", "skype", "turn", "stun", "worldaz", "token", "psk", "credential"}
	for _, n := range rlyFlagNames {
		f := fs.Lookup(n)
		if f == nil {
			continue
		}
		for _, s := range []string{f.Name, f.Usage, f.DefValue} {
			low := strings.ToLower(s)
			for _, bad := range forbidden {
				if strings.Contains(low, bad) {
					t.Errorf("flag -%s names %q in %q", n, bad, s)
				}
			}
		}
	}

	// -rly-host DEFAULTS TO THE EMPTY STRING, which is what keeps the relay's
	// hostname out of the untagged binary altogether: the mesh reads empty as
	// its own default, so the name lives behind the build tag where the rest
	// of the relay API strings live.
	//
	// Guarded on Lookup rather than dereferencing it, because a renamed flag
	// is already reported above and a panic here would hide that report.
	if f := fs.Lookup("rly-host"); f != nil && f.DefValue != "" {
		t.Errorf("-rly-host default = %q, want the empty string: a hostname here is a string-table literal in every build", f.DefValue)
	}
}

// An rly-only node that multicasts on the LAN announces itself to every host
// on the segment, which is exactly the exposure a relay transport is chosen to
// avoid. The guard lives here rather than in pkg/node for the reason its own
// comment gives, and it must cover the relay modes the same way it covers the
// overlay's.
func TestMDNSNeverStartsForARelayMode(t *testing.T) {
	for _, mode := range []node.TransportMode{node.TransportRly, node.TransportRlyTCP} {
		for _, d := range []node.DiscoveryMode{node.DiscoveryMDNS, node.DiscoveryBoth, node.DiscoveryDHT} {
			if startsMDNS(mode, d) {
				t.Errorf("startsMDNS(mode %d, discovery %d) = true", mode, d)
			}
		}
	}
	// The falsifier: a classic transport still starts it, so the guard cannot
	// be satisfied by never starting mDNS at all.
	if !startsMDNS(node.TransportTCP, node.DiscoveryMDNS) {
		t.Error("startsMDNS(tcp, mdns) = false")
	}
}
