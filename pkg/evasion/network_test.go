package evasion

import (
	"strings"
	"testing"
)

// findingFor returns the first finding for a field, or a zero value.
func findingFor(fs []LintFinding, field string) (LintFinding, bool) {
	for _, f := range fs {
		if f.Field == field {
			return f, true
		}
	}
	return LintFinding{}, false
}

func hasField(fs []LintFinding, field string) bool {
	_, ok := findingFor(fs, field)
	return ok
}

func TestNetworkLint_TimingChecks(t *testing.T) {
	// min > max is a hard error finding.
	fs := (&NetworkConfig{PollMinMs: 30000, PollMaxMs: 5000}).Lint()
	f, ok := findingFor(fs, "poll_min_ms")
	if !ok || f.Severity != LintError {
		t.Errorf("min>max should be a LintError on poll_min_ms; got %+v", fs)
	}
	// min == max warns (no jitter).
	if fs := (&NetworkConfig{PollMinMs: 10000, PollMaxMs: 10000}).Lint(); !hasField(fs, "poll_max_ms") {
		t.Errorf("min==max should warn about no jitter; got %+v", fs)
	}
	// sub-second max warns.
	if fs := (&NetworkConfig{PollMinMs: 100, PollMaxMs: 500}).Lint(); !hasField(fs, "poll_max_ms") {
		t.Errorf("sub-second poll should warn; got %+v", fs)
	}
}

func TestNetworkLint_PlaintextCallback(t *testing.T) {
	fs := (&NetworkConfig{PollURL: "http://evil.example/c2"}).Lint()
	if !hasField(fs, "poll_url") {
		t.Errorf("plaintext http:// callback should warn; got %+v", fs)
	}
	// https must NOT warn on poll_url.
	fs = (&NetworkConfig{PollURL: "https://good.example/c2"}).Lint()
	if hasField(fs, "poll_url") {
		t.Errorf("https callback should not warn; got %+v", fs)
	}
}

func TestNetworkLint_FingerprintCoherence(t *testing.T) {
	// Firefox UA with a Chrome hello is incoherent.
	fs := (&NetworkConfig{
		UserAgent: "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
		TLSHello:  "chrome",
	}).Lint()
	if !hasField(fs, "tls_hello") {
		t.Errorf("Firefox UA + Chrome hello should warn incoherence; got %+v", fs)
	}
	// A coherent Chrome UA + Chrome hello should not raise the coherence warn.
	fs = (&NetworkConfig{UserAgent: ChromeUA, TLSHello: "chrome"}).Lint()
	for _, f := range fs {
		if f.Field == "tls_hello" && strings.Contains(f.Message, "incoherence") {
			t.Errorf("coherent chrome/chrome should not warn incoherence; got %+v", f)
		}
	}
}

func TestNetworkLint_BotUserAgent(t *testing.T) {
	fs := (&NetworkConfig{UserAgent: "curl/8.4.0"}).Lint()
	if !hasField(fs, "user_agent") {
		t.Errorf("bot-like UA should warn; got %+v", fs)
	}
}

func TestNetworkLint_UnknownHello(t *testing.T) {
	fs := (&NetworkConfig{TLSHello: "netscape"}).Lint()
	f, ok := findingFor(fs, "tls_hello")
	if !ok || f.Severity != LintWarn {
		t.Errorf("unknown hello should warn; got %+v", fs)
	}
}

func TestNetworkLint_GatekeeperWithoutCoverSite(t *testing.T) {
	fs := (&NetworkConfig{Gatekeeper: true}).Lint()
	if !hasField(fs, "cover_site") {
		t.Errorf("gatekeeper without cover_site should warn; got %+v", fs)
	}
	// With a cover site, no such warning.
	fs = (&NetworkConfig{Gatekeeper: true, CoverSite: "static"}).Lint()
	if f, ok := findingFor(fs, "cover_site"); ok {
		t.Errorf("gatekeeper WITH cover_site should not warn cover_site; got %+v", f)
	}
}

func TestNetworkLint_HeaderConflicts(t *testing.T) {
	fs := (&NetworkConfig{
		UserAgent: ChromeUA,
		Headers:   map[string]string{"User-Agent": "x", "Host": "spoof.example"},
	}).Lint()
	// Both a duplicate-UA warn and a Host warn on the headers field.
	var uaDup, hostWarn bool
	for _, f := range fs {
		if f.Field == "headers" && strings.Contains(f.Message, "User-Agent") {
			uaDup = true
		}
		if f.Field == "headers" && strings.Contains(f.Message, "Host") {
			hostWarn = true
		}
	}
	if !uaDup || !hostWarn {
		t.Errorf("expected duplicate-UA and Host header warnings; got %+v", fs)
	}
}

func TestNetworkLint_CleanProfileIsInfoOnly(t *testing.T) {
	fs := (&NetworkConfig{
		UserAgent: ChromeUA,
		TLSHello:  "chrome",
		PollURL:   "https://cdn.example/collect",
		PollMinMs: 15000,
		PollMaxMs: 90000,
	}).Lint()
	for _, f := range fs {
		if f.Severity == LintError || f.Severity == LintWarn {
			t.Errorf("clean profile should have no error/warn findings; got %+v", f)
		}
	}
	if len(fs) != 1 || fs[0].Severity != LintInfo {
		t.Errorf("clean profile should yield a single info finding; got %+v", fs)
	}
}

func TestNetworkLint_OrderedBySeverity(t *testing.T) {
	fs := (&NetworkConfig{
		PollMinMs: 30000, PollMaxMs: 5000, // error
		Obfs:    true,         // info
		PollURL: "http://x/y", // warn
	}).Lint()
	last := -1
	for _, f := range fs {
		if r := sevRank(f.Severity); r < last {
			t.Errorf("findings not ordered error→warn→info: %+v", fs)
		} else {
			last = sevRank(f.Severity)
		}
	}
}

func TestNetworkRascalFlags_EmitsOnlyRealFlags(t *testing.T) {
	n := &NetworkConfig{
		UserAgent:     ChromeUA,                          // advisory — must NOT be emitted
		TLSHello:      "chrome",                          // advisory — must NOT be emitted
		Headers:       map[string]string{"X-Foo": "bar"}, // advisory — must NOT be emitted
		PollURL:       "https://cdn.example/collect",
		Endpoints:     []string{"/a", "/b"},
		TLSMimicSNI:   "cdn.example",
		PollMinMs:     15000,
		PollMaxMs:     90000,
		PollJitterPct: 25,
		LongPoll:      true,
		Gatekeeper:    true,
		CoverSite:     "static", // default — must NOT be emitted
		Obfs:          true,
		TeamsPollMs:   2000,
	}
	flags := n.RascalFlags()
	joined := strings.Join(flags, " ")

	for _, want := range []string{
		"-poll-url https://cdn.example/collect",
		"-poll-min 15s",
		"-poll-max 1m30s",
		"-poll-jitter 25",
		"-poll-endpoints /a,/b",
		"-poll-long",
		"-tls-mimic cdn.example",
		"-gatekeeper",
		"-obfs",
		"-teams-poll 2s",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("RascalFlags missing %q; got: %s", want, joined)
		}
	}
	// Advisory fields and the default cover-site must be absent.
	for _, bad := range []string{"user-agent", "Mozilla", "tls_hello", "X-Foo", "-cover-site"} {
		if strings.Contains(joined, bad) {
			t.Errorf("RascalFlags leaked advisory/default token %q; got: %s", bad, joined)
		}
	}
}

func TestNetworkRascalFlags_HumanJitter(t *testing.T) {
	n := &NetworkConfig{
		JitterSigma:    0.8,
		JitterMaxMul:   10,
		JitterBurst:    true,
		WorkHoursStart: 9, WorkHoursEnd: 17,
		SleepStart: 23, SleepEnd: 7,
	}
	joined := strings.Join(n.RascalFlags(), " ")
	for _, want := range []string{
		"-jitter-sigma 0.8",
		"-jitter-max 10",
		"-jitter-burst",
		"-work-hours 9-17",
		"-sleep-hours 23-7",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("RascalFlags missing %q; got: %s", want, joined)
		}
	}

	// Zero-width windows and zero shaping values must be absent.
	off := &NetworkConfig{WorkHoursStart: 5, WorkHoursEnd: 5}
	if j := strings.Join(off.RascalFlags(), " "); strings.Contains(j, "-work-hours") ||
		strings.Contains(j, "-jitter-sigma") || strings.Contains(j, "-jitter-burst") {
		t.Errorf("unset human-jitter fields leaked flags; got: %s", j)
	}
}

func TestProfileValidate_HumanJitterBounds(t *testing.T) {
	bad := []NetworkConfig{
		{JitterSigma: -0.1}, {JitterSigma: 3.1},
		{JitterMaxMul: 0.5}, {JitterMaxMul: 101},
		{WorkHoursStart: 24}, {SleepEnd: -1},
	}
	for i, nc := range bad {
		p := &Profile{Name: "x", Network: nc}
		if err := p.Validate(); err == nil {
			t.Errorf("case %d: expected validate error for %+v", i, nc)
		}
	}
	ok := []NetworkConfig{
		{JitterSigma: 0.6, JitterMaxMul: 15},
		{JitterSigma: 0, JitterMaxMul: 0}, // 0 => rascal defaults
		{WorkHoursStart: 8, WorkHoursEnd: 20, SleepStart: 22, SleepEnd: 6},
	}
	for i, nc := range ok {
		p := &Profile{Name: "x", Network: nc}
		if err := p.Validate(); err != nil {
			t.Errorf("case %d: %+v should validate, got %v", i, nc, err)
		}
	}
}

func TestNetworkRascalFlags_NonDefaultCoverSiteEmitted(t *testing.T) {
	flags := (&NetworkConfig{CoverSite: "nginx"}).RascalFlags()
	if strings.Join(flags, " ") != "-cover-site nginx" {
		t.Errorf("non-default cover-site should emit -cover-site nginx; got %v", flags)
	}
}

func TestProfileValidate_NetworkPollOrder(t *testing.T) {
	p := &Profile{Name: "x", Network: NetworkConfig{PollMinMs: 100, PollMaxMs: 50}}
	if err := p.Validate(); err == nil {
		t.Error("expected validate error for poll_min > poll_max")
	}
	p2 := &Profile{Name: "x", Network: NetworkConfig{PollMinMs: -1}}
	if err := p2.Validate(); err == nil {
		t.Error("expected validate error for negative poll interval")
	}
}

func TestProfileValidate_JitterBounds(t *testing.T) {
	for _, pct := range []int{-1, 101, 500} {
		p := &Profile{Name: "x", Network: NetworkConfig{PollJitterPct: pct}}
		if err := p.Validate(); err == nil {
			t.Errorf("expected validate error for poll_jitter_pct=%d", pct)
		}
	}
	// In-range values are accepted.
	for _, pct := range []int{0, 25, 100} {
		p := &Profile{Name: "x", Network: NetworkConfig{PollJitterPct: pct}}
		if err := p.Validate(); err != nil {
			t.Errorf("poll_jitter_pct=%d should validate, got %v", pct, err)
		}
	}
}

func TestGet_NetworkDeepCopied(t *testing.T) {
	a, _ := Get("stealth")
	if len(a.Network.Endpoints) == 0 {
		t.Fatal("stealth preset should carry endpoints")
	}
	a.Network.Endpoints[0] = "MUTATED"
	a.Network.Headers = map[string]string{"x": "y"} // ensure map assignment is isolated too
	b, _ := Get("stealth")
	if b.Network.Endpoints[0] == "MUTATED" {
		t.Error("Get shares the Network.Endpoints slice with the builtin template")
	}
}

func TestRestGaps_NetworkProfileAndKitgen(t *testing.T) {
	p, _ := Get("stealth") // has UA, TLSHello, and flag-backed shaping
	joined := strings.Join(p.RestGaps("linux"), "\n")
	for _, want := range []string{"network.user_agent", "network.tls_hello"} {
		if !strings.Contains(joined, want) {
			t.Errorf("RestGaps missing network gap %q; got:\n%s", want, joined)
		}
	}
	// ADV-6: the HTTP-identity knobs are no longer advisory — RestGaps must name
	// the -profile delivery path and must NOT claim they are unwired.
	if !strings.Contains(joined, "-profile") {
		t.Errorf("RestGaps should name the -profile delivery path for the identity knobs; got:\n%s", joined)
	}
	if strings.Contains(joined, "no rascal flag yet") || strings.Contains(joined, "ADVISORY") {
		t.Errorf("RestGaps still describes the identity knobs as advisory/unwired; got:\n%s", joined)
	}
	// ADV-6 close-out: kitgen now bakes the profile — the old "does not yet bake"
	// gap must be GONE, and the bake path named instead.
	if strings.Contains(joined, "does not yet bake") {
		t.Errorf("RestGaps still claims kitgen cannot bake a profile (ADV-6 closed that); got:\n%s", joined)
	}
	if !strings.Contains(joined, "kitgen generate --profile") {
		t.Errorf("RestGaps should name the `kitgen generate --profile` bake path; got:\n%s", joined)
	}
}

func TestTeamsStealthProfile(t *testing.T) {
	p, err := Get("teams-stealth")
	if err != nil {
		t.Fatalf("teams-stealth profile missing: %v", err)
	}
	if p.Network.TeamsPollMs <= 0 {
		t.Fatal("teams-stealth must enable the Teams-log channel")
	}
	flags := strings.Join(p.Network.RascalFlags(), " ")
	if !strings.Contains(flags, "-teams-poll 2s") {
		t.Errorf("teams-stealth RascalFlags missing -teams-poll; got %s", flags)
	}

	// RestGaps must be honest per platform: active-with-provisioning on Windows,
	// N/A off-Windows (the reader finds no log).
	win := strings.Join(p.RestGaps("windows"), "\n")
	if !strings.Contains(win, "network.teams_poll") || !strings.Contains(win, "teams-setup") {
		t.Errorf("windows RestGaps should note provisioning; got:\n%s", win)
	}
	lin := strings.Join(p.RestGaps("linux"), "\n")
	if !strings.Contains(lin, "N/A on linux") {
		t.Errorf("linux RestGaps should mark teams_poll N/A; got:\n%s", lin)
	}
}

func TestProfileValidate_NegativeTeamsPoll(t *testing.T) {
	p := &Profile{Name: "x", Network: NetworkConfig{TeamsPollMs: -1}}
	if err := p.Validate(); err == nil {
		t.Error("expected validate error for negative teams poll interval")
	}
}

func TestNetworkRascalFlags_EmitsOvlFlags(t *testing.T) {
	n := &NetworkConfig{
		Transport:  "ovl+tcp",
		OvlPeers:   []string{"tls://hub-a:443?key=aa", "tls://hub-b:443?key=bb"},
		OvlListen:  []string{"wss://0.0.0.0:443", "quic://0.0.0.0:0"},
		OvlAllow:   []string{"aa", "bb"},
		OvlIdleMs:  90000,
		CoverSite:  "static",
		TLSHello:   "chrome",
		PollMinMs:  0,
		PollMaxMs:  0,
		Gatekeeper: false,
	}
	got := strings.Join(n.RascalFlags(), " ")
	for _, want := range []string{
		"-transport ovl+tcp",
		"-ovl-peer tls://hub-a:443?key=aa,tls://hub-b:443?key=bb",
		"-ovl-listen wss://0.0.0.0:443,quic://0.0.0.0:0",
		"-ovl-allow aa,bb",
		"-ovl-idle 1m30s",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("RascalFlags missing %q; got: %s", want, got)
		}
	}
}

// An unspecified transport emits nothing; an explicit one is the operator's
// choice and is emitted, tcp included. Omitting an explicit tcp would let a
// binary's baked transport run in its place (see the rascal's
// TestTransportFlags_AnExplicitTCPProfileBeatsABakedOverlay).
func TestNetworkRascalFlags_EmitsAnExplicitTransportAndNothingWhenUnspecified(t *testing.T) {
	for _, tr := range []string{"", "  "} {
		if got := (&NetworkConfig{Transport: tr}).RascalFlags(); len(got) != 0 {
			t.Errorf("Transport %q is unspecified and must not be emitted; got %v", tr, got)
		}
	}
	for tr, want := range map[string]string{
		"tcp":   "-transport tcp",
		" TCP ": "-transport tcp",
		"ws":    "-transport ws",
		"both":  "-transport both",
	} {
		if got := strings.Join((&NetworkConfig{Transport: tr}).RascalFlags(), " "); got != want {
			t.Errorf("explicit Transport %q must be emitted as %q; got %q", tr, want, got)
		}
	}
}

func lintFields(fs []LintFinding, sev LintSeverity) map[string]string {
	m := map[string]string{}
	for _, f := range fs {
		if f.Severity == sev {
			m[f.Field] = f.Message
		}
	}
	return m
}

func TestNetworkLint_RejectsOvlWithTLSMimic(t *testing.T) {
	for _, tr := range []string{"ovl", "ovl+tcp", " OVL "} {
		errs := lintFields((&NetworkConfig{Transport: tr, TLSMimicSNI: "cdn.example"}).Lint(), LintError)
		if _, ok := errs["tls_mimic_sni"]; !ok {
			t.Errorf("transport %q with tls_mimic_sni must lint as an error (the rascal refuses to start); got %v", tr, errs)
		}
	}
	// A classic transport with a mimic SNI is the normal case and stays clean.
	if errs := lintFields((&NetworkConfig{Transport: "both", TLSMimicSNI: "cdn.example"}).Lint(), LintError); len(errs) != 0 {
		t.Errorf("classic transport + tls_mimic_sni must not error; got %v", errs)
	}
}

func TestNetworkLint_RejectsAnUnknownTransport(t *testing.T) {
	for _, tr := range []string{"tpc", "udp", "ovl+ws", "quic"} {
		errs := lintFields((&NetworkConfig{Transport: tr}).Lint(), LintError)
		msg, ok := errs["transport"]
		if !ok {
			t.Errorf("unknown transport %q must lint as an error; got %v", tr, errs)
			continue
		}
		for _, name := range []string{"tcp", "ws", "both", "ovl", "ovl+tcp"} {
			if !strings.Contains(msg, name) {
				t.Errorf("error for %q does not list %q: %s", tr, name, msg)
			}
		}
	}
	for _, tr := range []string{"", "tcp", "ws", "both", "ovl", "ovl+tcp", "OVL+TCP"} {
		if errs := lintFields((&NetworkConfig{Transport: tr}).Lint(), LintError); len(errs) != 0 {
			t.Errorf("valid transport %q must not error; got %v", tr, errs)
		}
	}
}

func TestNetworkLint_RejectsOvlListsUnderAClassicTransport(t *testing.T) {
	// Only an explicitly classic transport: an empty one is unspecified (see
	// TestNetworkLint_EmptyTransportIsUnspecified).
	for _, tr := range []string{"tcp", "ws", "both", " TCP "} {
		for field, n := range map[string]NetworkConfig{
			"ovl_peers":  {Transport: tr, OvlPeers: []string{"tls://h:443?key=aa"}},
			"ovl_listen": {Transport: tr, OvlListen: []string{"wss://0.0.0.0:443"}},
			"ovl_allow":  {Transport: tr, OvlAllow: []string{"aa"}},
		} {
			if _, ok := lintFields(n.Lint(), LintError)[field]; !ok {
				t.Errorf("%s under transport %q must lint as an error (the rascal refuses it); got %+v", field, tr, n.Lint())
			}
		}
	}
}

func TestNetworkLint_WarnsOnABakedPeering(t *testing.T) {
	n := &NetworkConfig{Transport: "ovl", OvlPeers: []string{"tls://hub:443?key=aa"}}
	warn := lintFields(n.Lint(), LintWarn)
	if msg, ok := warn["ovl_peers"]; !ok || !strings.Contains(msg, "dead drop") {
		t.Errorf("a baked peering must warn and name the dead-drop alternative; got %v", warn)
	}
	if _, ok := lintFields((&NetworkConfig{Transport: "ovl"}).Lint(), LintWarn)["ovl_peers"]; ok {
		t.Error("an overlay profile with no peers must not carry the baked-peering warning")
	}
}

func TestNetworkLint_OvlNamesThePSKRequirement(t *testing.T) {
	infos := lintFields((&NetworkConfig{Transport: "ovl"}).Lint(), LintInfo)
	if msg, ok := infos["transport"]; !ok || !strings.Contains(msg, "PSK") {
		t.Errorf("an overlay transport must say it needs the mesh PSK; got %v", infos)
	}
}

func TestNetworkClone_DeepCopiesTheOvlLists(t *testing.T) {
	a := cloneNetwork(NetworkConfig{OvlPeers: []string{"p"}, OvlListen: []string{"l"}, OvlAllow: []string{"a"}})
	b := cloneNetwork(a)
	b.OvlPeers[0], b.OvlListen[0], b.OvlAllow[0] = "X", "X", "X"
	if a.OvlPeers[0] != "p" || a.OvlListen[0] != "l" || a.OvlAllow[0] != "a" {
		t.Errorf("cloneNetwork shares an ovl slice with its source: %+v", a)
	}
}

func TestRestGaps_OvlTransportIsHonestAboutWhereItBecomesLive(t *testing.T) {
	p := mustGet(t, "ratatoskr")
	joined := strings.Join(p.RestGaps("linux"), "\n")
	for _, want := range []string{"network.transport", "meshalt", "-psk", "-profile", "explicit"} {
		if !strings.Contains(joined, want) {
			t.Errorf("RestGaps for an overlay profile missing %q; got:\n%s", want, joined)
		}
	}
	// The profile file now carries the transport to the rascal; the gap must
	// not still claim it is ignored.
	if !strings.Contains(joined, "still apply when the resulting transport is an overlay mode") {
		t.Errorf("RestGaps must state that the profile's ovl_* settings survive an explicit overlay -transport; got:\n%s", joined)
	}
	for _, stale := range []string{"NOT applied", "ignored", "drops the profile's ovl_* lists along with"} {
		if strings.Contains(joined, stale) {
			t.Errorf("RestGaps still says the profile transport is %q; got:\n%s", stale, joined)
		}
	}
	plain := strings.Join((&Profile{Name: "x", Network: NetworkConfig{Transport: "tcp"}}).RestGaps("linux"), "\n")
	if strings.Contains(plain, "network.transport") {
		t.Errorf("a classic transport has no gap to report; got:\n%s", plain)
	}
}

func TestRatatoskrProfile_Exists(t *testing.T) {
	for _, name := range []string{"ratatoskr", "ratatoskr-hub"} {
		p, err := Get(name)
		if err != nil {
			t.Fatalf("%s profile missing: %v", name, err)
		}
		if err := p.Validate(); err != nil {
			t.Errorf("%s fails Validate: %v", name, err)
		}
		if p.Desc == "" {
			t.Errorf("%s has no description", name)
		}
		for _, f := range p.Network.Lint() {
			if f.Severity == LintError || f.Severity == LintWarn {
				t.Errorf("%s lints %s %s: %s", name, f.Severity, f.Field, f.Message)
			}
		}
	}
}

func TestRatatoskrProfile_SetsNoIdentity(t *testing.T) {
	p := mustGet(t, "ratatoskr")
	flags := p.Network.RascalFlags()
	for _, f := range flags {
		if strings.Contains(f, "identity") {
			t.Errorf("the agent preset must not persist a node key; RascalFlags has %q: %v", f, flags)
		}
	}
	want := "-transport ovl -ovl-listen quic://0.0.0.0:0"
	if got := strings.Join(flags, " "); got != want {
		t.Errorf("ratatoskr RascalFlags = %q, want %q", got, want)
	}
}

func TestRatatoskrProfile_BakesNoPeeringHost(t *testing.T) {
	for _, name := range []string{"ratatoskr", "ratatoskr-hub"} {
		p := mustGet(t, name)
		if len(p.Network.OvlPeers) != 0 {
			t.Errorf("%s bakes a peering %v: it would name the operator's host and pin its key inside a recoverable sample", name, p.Network.OvlPeers)
		}
		if strings.Contains(strings.Join(p.Network.RascalFlags(), " "), "-ovl-peer") {
			t.Errorf("%s emits -ovl-peer", name)
		}
	}
}

func TestRatatoskrHubProfile_ListensOnTLS443(t *testing.T) {
	p := mustGet(t, "ratatoskr-hub")
	want := "-transport ovl+tcp -ovl-listen tls://0.0.0.0:443"
	if got := strings.Join(p.Network.RascalFlags(), " "); got != want {
		t.Errorf("ratatoskr-hub RascalFlags = %q, want %q", got, want)
	}
	// -tls-mimic is refused in both overlay modes, so the listener IS the hub's
	// blending mechanism; the preset must not also ask for a mimic SNI.
	if p.Network.TLSMimicSNI != "" {
		t.Errorf("ratatoskr-hub sets tls_mimic_sni %q, which the rascal refuses under ovl+tcp", p.Network.TLSMimicSNI)
	}
}

// The overlay dials wss:// but its listener refuses it, so a wss:// listen URI
// is a rascal that dies at startup. Found by running the binary with it.
func TestNetworkLint_RejectsAWSSListener(t *testing.T) {
	for _, l := range []string{"wss://0.0.0.0:443", " WSS://0.0.0.0:443"} {
		errs := lintFields((&NetworkConfig{Transport: "ovl+tcp", OvlListen: []string{"quic://0.0.0.0:0", l}}).Lint(), LintError)
		if _, ok := errs["ovl_listen"]; !ok {
			t.Errorf("listen %q must lint as an error; got %v", l, errs)
		}
	}
	for _, l := range []string{"tls://0.0.0.0:443", "ws://127.0.0.1:8080", "quic://0.0.0.0:0"} {
		if errs := lintFields((&NetworkConfig{Transport: "ovl", OvlListen: []string{l}}).Lint(), LintError); len(errs) != 0 {
			t.Errorf("listen %q is startable and must not error; got %v", l, errs)
		}
	}
}

func TestRatatoskrProfiles_NameNoTechnologyInTheirStrings(t *testing.T) {
	for _, name := range []string{"ratatoskr", "ratatoskr-hub"} {
		p := mustGet(t, name)
		hay := strings.ToLower(p.Name + p.Desc + strings.Join(p.Network.RascalFlags(), " ") + strings.Join(p.RestGaps("linux"), " "))
		// Split so that this file adds no literal holding the banned substring.
		if banned := "y" + "gg"; strings.Contains(hay, banned) {
			t.Errorf("%s text contains %q", name, banned)
		}
	}
}

// mustGet fails the test rather than leaving a nil profile to panic on, so a
// missing preset reports in every test that needs it.
func mustGet(t *testing.T, name string) *Profile {
	t.Helper()
	p, err := Get(name)
	if err != nil {
		t.Fatalf("%s profile missing: %v", name, err)
	}
	return p
}

func TestProfileValidate_NegativeOvlIdle(t *testing.T) {
	p := &Profile{Name: "x", Network: NetworkConfig{Transport: "ovl", OvlIdleMs: -1}}
	if err := p.Validate(); err == nil {
		t.Error("expected validate error for a negative overlay idle timeout")
	}
}

func TestNetworkLint_TLSMimicUnderOvlPointsAtAWorkingListener(t *testing.T) {
	msg := lintFields((&NetworkConfig{Transport: "ovl", TLSMimicSNI: "cdn.example"}).Lint(), LintError)["tls_mimic_sni"]
	if !strings.Contains(msg, "tls://") || !strings.Contains(msg, "reverse proxy") {
		t.Errorf("the mimic error must point at tls:// or ws:// behind a reverse proxy; got %q", msg)
	}
	if strings.Contains(msg, "wss:// listener") {
		t.Errorf("the mimic error names a wss:// listener, which cannot start; got %q", msg)
	}
}

func TestKnownTransports_IsACopy(t *testing.T) {
	KnownTransports()[0] = "X"
	if KnownTransports()[0] != "tcp" {
		t.Error("KnownTransports hands out the package's own slice")
	}
}

// A profile that leaves transport empty and carries only ovl_* settings is a
// partial profile: the transport comes from a flag or a kitgen bake. The
// rascal accepts it under an overlay transport, so Lint must not fail it.
func TestNetworkLint_EmptyTransportIsUnspecified(t *testing.T) {
	for _, tr := range []string{"", "  "} {
		n := &NetworkConfig{
			Transport: tr,
			OvlListen: []string{"quic://0.0.0.0:0"},
			OvlAllow:  []string{"aa"},
		}
		fs := n.Lint()
		if errs := lintFields(fs, LintError); len(errs) != 0 {
			t.Errorf("transport %q + ovl_* lists is a valid partial profile; got errors %v", tr, errs)
		}
		if msg, ok := lintFields(fs, LintInfo)["transport"]; !ok || !strings.Contains(msg, "ovl or ovl+tcp") {
			t.Errorf("transport %q + ovl_* lists must say the lists need an overlay transport from elsewhere; got %v", tr, lintFields(fs, LintInfo))
		}
	}
	// The list-content checks still run on a partial profile.
	errs := lintFields((&NetworkConfig{OvlListen: []string{"wss://0.0.0.0:443"}}).Lint(), LintError)
	if _, ok := errs["ovl_listen"]; !ok {
		t.Errorf("a wss:// listener in a partial profile must still lint as an error; got %v", errs)
	}
	warn := lintFields((&NetworkConfig{OvlPeers: []string{"tls://h:443?key=aa"}}).Lint(), LintWarn)
	if _, ok := warn["ovl_peers"]; !ok {
		t.Errorf("a baked peering in a partial profile must still warn; got %v", warn)
	}
	// An empty transport with no ovl_* settings says nothing about transport.
	for _, f := range (&NetworkConfig{}).Lint() {
		if f.Field == "transport" {
			t.Errorf("an empty profile must not lint about transport: %+v", f)
		}
	}
}
