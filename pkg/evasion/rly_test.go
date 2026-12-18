package evasion

import (
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v2"
)

// The profile surface of the relay transport: the five rly_* fields, the lint
// block that catches the combinations the rascal refuses to start on, the two
// presets, and the two RestGaps entries that say what the feature does NOT do.
//
// The lint assertions all go through lintFields (network_test.go), which keys
// a finding by its field name, so each test names the field it expects as well
// as the severity. A finding whose field moved would fail these rather than
// quietly stop being asserted.

// ─────────────────────────────────────────────────────────────────────────────
// The transport names.

// Task 11 already added both names, because rascal/transport_profile_test.go
// holds KnownTransports() string-equal to the rascal's own list. This test is
// therefore green from the start, and it is here anyway: it is the only
// assertion in this package that the relay pair is in the table at all, and
// the ORDER matters because the rascal's error text is built by joining the
// same list.
func TestKnownTransportsIncludesRly(t *testing.T) {
	got := strings.Join(KnownTransports(), ", ")
	if want := "tcp, ws, both, ovl, ovl+tcp, rly, rly+tcp"; got != want {
		t.Errorf("KnownTransports() = %q, want %q", got, want)
	}
	for _, tr := range []string{"rly", "rly+tcp", " RLY ", "RLY+TCP"} {
		if errs := lintFields((&NetworkConfig{Transport: tr}).Lint(), LintError); len(errs) != 0 {
			t.Errorf("transport %q must be a known transport; got errors %v", tr, errs)
		}
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Lint.

// -tls-mimic calls libp2p.NoTransports, which wipes the relay transport along
// with everything else named before it, so the rascal refuses to start on the
// combination. An error, not a warning.
func TestLintErrorsOnRlyWithTLSMimic(t *testing.T) {
	for _, tr := range []string{"rly", "rly+tcp", " RLY "} {
		errs := lintFields((&NetworkConfig{Transport: tr, TLSMimicSNI: "cdn.example"}).Lint(), LintError)
		msg, ok := errs["tls_mimic_sni"]
		if !ok {
			t.Errorf("transport %q with tls_mimic_sni must lint as an error (the rascal refuses to start); got %v", tr, errs)
			continue
		}
		if !strings.Contains(msg, "443") {
			t.Errorf("the mimic error must say where the relay leg's own TLS already is; got %q", msg)
		}
	}
	// A classic transport with a mimic SNI is the normal case and stays clean.
	if errs := lintFields((&NetworkConfig{Transport: "both", TLSMimicSNI: "cdn.example"}).Lint(), LintError); len(errs) != 0 {
		t.Errorf("classic transport + tls_mimic_sni must not error; got %v", errs)
	}
}

// THE PSK CANNOT BE LINTED AS AN ERROR, and this test records why rather than
// leaving the gap looking like an omission.
//
// A profile never carries a secret, so Lint cannot know whether -psk was
// given; and an unconditional LintError on every relay profile would make both
// shipped presets unbuildable, because kitgen aborts a build on a LintError
// (TestBuiltins_ValidateAndLintClean guards exactly that). The hard refusal
// lives where it can actually be made — pkg/node/rly.go:136 returns
// errRelayNoPSK — and this layer's job is to say the requirement out loud, as
// the overlay block already does for -psk and -tags meshalt.
func TestLintNamesThePSKAndTheTagForRly(t *testing.T) {
	for _, tr := range []string{"rly", "rly+tcp"} {
		infos := lintFields((&NetworkConfig{Transport: tr}).Lint(), LintInfo)
		msg, ok := infos["transport"]
		if !ok {
			t.Errorf("transport %q must carry an info finding; got %v", tr, infos)
			continue
		}
		for _, want := range []string{"-psk", "relayalt"} {
			if !strings.Contains(msg, want) {
				t.Errorf("transport %q info does not name %q: %s", tr, want, msg)
			}
		}
	}
	// And it is not an error, so a relay preset can be built.
	if errs := lintFields((&NetworkConfig{Transport: "rly"}).Lint(), LintError); len(errs) != 0 {
		t.Errorf("a relay transport with nothing else wrong must not error; got %v", errs)
	}
}

// Each of the five tunes an allocation that will not exist, and the rascal
// refuses them rather than ignoring them: a kit that believed it was on a
// work-hours-gated burst while it ran on TCP is the quiet fallback a mistyped
// -transport used to be. The overlay lists are refused the same way, which is
// the block this one mirrors.
func TestLintErrorsOnRlyFieldsOutsideRly(t *testing.T) {
	fields := map[string]NetworkConfig{
		"rly_host":     {RlyHost: "lab.example"},
		"rly_lifetime": {RlyLifetime: "burst"},
		"rly_idle_ms":  {RlyIdleMs: 60000},
		"rly_signal":   {RlySignal: "mesh"},
		"rly_anytime":  {RlyAnytime: true},
	}
	// Every transport that is not a relay one, including the overlay pair:
	// the two families are mutually exclusive at the rascal.
	for _, tr := range []string{"tcp", "ws", "both", " TCP ", "ovl", "ovl+tcp"} {
		for field, n := range fields {
			n.Transport = tr
			errs := lintFields(n.Lint(), LintError)
			msg, ok := errs[field]
			if !ok {
				t.Errorf("%s under transport %q must lint as an error (the rascal refuses it); got %v", field, tr, errs)
				continue
			}
			if !strings.Contains(msg, "rly or rly+tcp") {
				t.Errorf("%s under transport %q must name the transports it needs; got %q", field, tr, msg)
			}
		}
	}
	// Under a relay transport the same settings are the point.
	for field, n := range fields {
		n.Transport = "rly+tcp"
		if errs := lintFields(n.Lint(), LintError); len(errs) != 0 {
			t.Errorf("%s under transport rly+tcp must not error; got %v", field, errs)
		}
	}
}

// A profile that names no transport is PARTIAL: the transport comes from a
// flag or a kitgen bake, so the relay settings may yet land on a relay
// transport. Info, not an error — the same answer the ovl_* lists get.
func TestLintInfoOnRlyFieldsWithNoTransport(t *testing.T) {
	for _, tr := range []string{"", "  "} {
		n := &NetworkConfig{Transport: tr, RlyLifetime: "persistent", RlySignal: "poll"}
		fs := n.Lint()
		if errs := lintFields(fs, LintError); len(errs) != 0 {
			t.Errorf("transport %q + rly_* settings is a valid partial profile; got errors %v", tr, errs)
		}
		msg, ok := lintFields(fs, LintInfo)["transport"]
		if !ok || !strings.Contains(msg, "rly or rly+tcp") {
			t.Errorf("transport %q + rly_* settings must say the settings need a relay transport from elsewhere; got %v", tr, lintFields(fs, LintInfo))
		}
	}
	// An empty profile still says nothing about transport.
	for _, f := range (&NetworkConfig{}).Lint() {
		if f.Field == "transport" {
			t.Errorf("an empty profile must not lint about transport: %+v", f)
		}
	}
}

// rly_idle_ms is a BURST knob. rlymesh.Config refuses an idle window on a
// persistent mesh rather than ignoring one — a persistent mesh that silently
// dropped its allocation after an idle window would look like a relay that had
// stopped answering — so the rascal will not start on the combination.
func TestLintErrorsOnARlyIdleWindowUnderPersistent(t *testing.T) {
	errs := lintFields((&NetworkConfig{Transport: "rly", RlyLifetime: "persistent", RlyIdleMs: 60000}).Lint(), LintError)
	msg, ok := errs["rly_idle_ms"]
	if !ok {
		t.Fatalf("rly_idle_ms under rly_lifetime persistent must lint as an error; got %v", errs)
	}
	if !strings.Contains(msg, "burst") {
		t.Errorf("the error must say rly_idle_ms is a burst knob; got %q", msg)
	}
	// A burst with an idle window is the normal case.
	if errs := lintFields((&NetworkConfig{Transport: "rly", RlyLifetime: "burst", RlyIdleMs: 60000}).Lint(), LintError); len(errs) != 0 {
		t.Errorf("a burst with an idle window must not error; got %v", errs)
	}
	// And so is a persistent lifetime with no window at all.
	if errs := lintFields((&NetworkConfig{Transport: "rly", RlyLifetime: "persistent"}).Lint(), LintError); len(errs) != 0 {
		t.Errorf("a persistent lifetime with no idle window must not error; got %v", errs)
	}
}

// A persistent allocation held around the clock is the anomaly this transport
// is most likely to be caught by, so the absence of a window is a smell worth
// surfacing. A warning and not a refusal: the rascal starts perfectly well
// without a window, and warnings-not-refusals is the house posture.
func TestLintWarnsOnPersistentWithoutWorkHours(t *testing.T) {
	warn := lintFields((&NetworkConfig{Transport: "rly", RlyLifetime: "persistent"}).Lint(), LintWarn)
	msg, ok := warn["rly_lifetime"]
	if !ok {
		t.Fatalf("a persistent lifetime with no work-hours window must warn; got %v", warn)
	}
	// The window's price must be in the message: it gates continuously, so the
	// node is unreachable over this transport outside it.
	for _, want := range []string{"work_hours", "UNREACHABLE"} {
		if !strings.Contains(msg, want) {
			t.Errorf("the warning must name %q; got %q", want, msg)
		}
	}
	// A window set (start != end is how a window is "set") clears it.
	if warn := lintFields((&NetworkConfig{Transport: "rly", RlyLifetime: "persistent", WorkHoursStart: 8, WorkHoursEnd: 20}).Lint(), LintWarn); warn["rly_lifetime"] != "" {
		t.Errorf("a persistent lifetime WITH a window must not warn; got %v", warn)
	}
	// So does the explicit override, which is the operator saying they meant it.
	if warn := lintFields((&NetworkConfig{Transport: "rly", RlyLifetime: "persistent", RlyAnytime: true}).Lint(), LintWarn); warn["rly_lifetime"] != "" {
		t.Errorf("rly_anytime is the operator accepting the round-the-clock allocation; got %v", warn)
	}
	// A burst needs no window: it releases its allocation by itself.
	if warn := lintFields((&NetworkConfig{Transport: "rly", RlyLifetime: "burst"}).Lint(), LintWarn); warn["rly_lifetime"] != "" {
		t.Errorf("a burst must not warn about a missing window; got %v", warn)
	}
}

// A profile is baked into the built artefact, so a relay host written here
// arrives in the string table of an UNTAGGED build — the one string the build
// tag exists to keep out of one.
func TestLintWarnsOnABakedRelayHost(t *testing.T) {
	warn := lintFields((&NetworkConfig{Transport: "rly", RlyHost: "lab.example"}).Lint(), LintWarn)
	msg, ok := warn["rly_host"]
	if !ok {
		t.Fatalf("a baked relay host must warn; got %v", warn)
	}
	if !strings.Contains(msg, "artefact") {
		t.Errorf("the warning must say the host lands in the built artefact; got %q", msg)
	}
	if _, ok := lintFields((&NetworkConfig{Transport: "rly"}).Lint(), LintWarn)["rly_host"]; ok {
		t.Error("a relay profile with no host override must not carry the baked-host warning")
	}
}

// An unknown value is fatal at the rascal, never a quiet fallback to the
// default, so it is an error here for the same reason an unknown transport is.
func TestLintErrorsOnAnUnknownRlyLifetimeOrSignal(t *testing.T) {
	for _, c := range []struct {
		field string
		n     NetworkConfig
		valid []string
	}{
		{"rly_lifetime", NetworkConfig{Transport: "rly", RlyLifetime: "forever"}, []string{"burst", "persistent"}},
		{"rly_signal", NetworkConfig{Transport: "rly", RlySignal: "lots"}, []string{"mesh", "site", "poll", "log"}},
	} {
		errs := lintFields(c.n.Lint(), LintError)
		msg, ok := errs[c.field]
		if !ok {
			t.Errorf("unknown %s must lint as an error; got %v", c.field, errs)
			continue
		}
		for _, v := range c.valid {
			if !strings.Contains(msg, v) {
				t.Errorf("the %s error does not list %q: %s", c.field, v, msg)
			}
		}
	}
	// Every accepted token, in either case, is clean.
	for _, lt := range []string{"", "burst", "persistent", " PERSISTENT "} {
		for _, sig := range []string{"", "mesh", "site", "poll", "log", " LOG "} {
			n := &NetworkConfig{Transport: "rly", RlyLifetime: lt, RlySignal: sig}
			if errs := lintFields(n.Lint(), LintError); len(errs) != 0 {
				t.Errorf("rly_lifetime %q + rly_signal %q must not error; got %v", lt, sig, errs)
			}
		}
	}
}

// The exposure appears for ANY relay transport, so the builder's lint pane
// shows it without the operator having to ask. The feature is a published
// technique and the honesty contract does not permit shipping it as a stealth
// win.
//
// It asserts THE DATE AND THE FRAMING, not the vendor's or the actor's name.
// The names were in this string and were moved to lintRly's doc comment: this
// text is linked into every rascal, untagged ones included, so a proper noun
// here is a proper noun in every recovered sample, while a comment is stripped.
// The requirement is that the surface name the dated publication and refuse to
// sell the transport as stealth, which is exactly what is asserted below. The
// second half of the test is the tripwire for the citation creeping back in.
func TestLintInfoNamesTheDatedPublication(t *testing.T) {
	for _, tr := range []string{"rly", "rly+tcp"} {
		msg := lintFields((&NetworkConfig{Transport: tr}).Lint(), LintInfo)["transport"]
		for _, want := range []string{
			"2026-06-16",            // the day the technique was published
			"PUBLISHED, SIGNATURED", // and that it is burned, in the operator's face
			"not a stealth win",     // the thing this feature may never be sold as
			"Signatures exist",      // stated, not hedged
			// And the paired rules are named as written WITHOUT being sold as
			// coverage. While they were absent this slot asserted "OWED AND
			// NOT YET WRITTEN"; they landed, and the claim that is still
			// earned is a rule with no number beside it.
			"FALSE-POSITIVE RATE IS UNMEASURED",
		} {
			if !strings.Contains(msg, want) {
				t.Errorf("transport %q info does not name %q: %s", tr, want, msg)
			}
		}
		// The citation belongs in the source, not in the string table.
		for _, banned := range []string{"DragonForce", "Symantec", "Backdoor.Turn", "Hidden in Teams"} {
			if strings.Contains(msg, banned) {
				t.Errorf("transport %q info carries the proper noun %q, which a stripped artefact would carry too; "+
					"the citation belongs in lintRly's doc comment: %s", tr, banned, msg)
			}
		}
	}
	// It is specific to this transport: the overlay says nothing about it.
	if msg := lintFields((&NetworkConfig{Transport: "ovl"}).Lint(), LintInfo)["transport"]; strings.Contains(msg, "2026-06-16") {
		t.Errorf("the overlay transport must not carry the relay exposure; got %s", msg)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// RascalFlags.

func TestRascalFlagsRendersRlySettings(t *testing.T) {
	n := &NetworkConfig{
		Transport:   "rly",
		RlyHost:     "lab.example",
		RlyLifetime: " BURST ",
		RlyIdleMs:   90000,
		RlySignal:   " Site ",
		RlyAnytime:  true,
	}
	want := "-transport rly -rly-host lab.example -rly-lifetime burst " +
		"-rly-idle 1m30s -rly-signal site -rly-anytime"
	if got := strings.Join(n.RascalFlags(), " "); got != want {
		t.Errorf("RascalFlags =\n  %q\nwant\n  %q", got, want)
	}
}

// -rly-host DEFAULTS TO THE EMPTY STRING at the rascal on purpose: the relay
// hostname is the strongest YARA material this feature produces, a flag
// default is a string-table literal in every build, and the mesh reads empty
// as the host the build was compiled with. A profile that does not set it must
// therefore render nothing at all.
func TestRascalFlagsRendersNoRelayHostWhenUnset(t *testing.T) {
	for _, h := range []string{"", "  "} {
		got := strings.Join((&NetworkConfig{Transport: "rly", RlyHost: h}).RascalFlags(), " ")
		if got != "-transport rly" {
			t.Errorf("rly_host %q must render nothing; got %q", h, got)
		}
	}
	// And a profile that names no relay setting at all renders only the
	// transport, which is what both presets rely on.
	if got := strings.Join((&NetworkConfig{Transport: "rly+tcp"}).RascalFlags(), " "); got != "-transport rly+tcp" {
		t.Errorf("a bare relay profile = %q, want \"-transport rly+tcp\"", got)
	}
}

func TestProfileValidateRejectsANegativeRlyIdle(t *testing.T) {
	p := &Profile{Name: "x", Network: NetworkConfig{Transport: "rly", RlyIdleMs: -1}}
	if err := p.Validate(); err == nil {
		t.Error("expected a validate error for a negative relay idle window")
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// The two presets.

func TestPresetsExistAndAreMinimal(t *testing.T) {
	// The exact field set each preset carries. Written out rather than
	// derived, so adding a field to a shipped relay preset is a deliberate
	// edit here and not something that slips in.
	want := map[string]NetworkConfig{
		"gjallarhorn-burst": {Transport: "rly", RlyLifetime: "burst", RlySignal: "site"},
		// The hub also carries rly_anytime, and that is NOT a work-hours
		// window: -work-hours is shared with the beacon's cadence schedule, so
		// without this the hub's allocation would be gated on hours chosen for
		// the beacon, and a hub unreachable overnight cannot be paired with by
		// a sibling that fires overnight. See the preset's own comment.
		"gjallarhorn-hub": {Transport: "rly+tcp", RlyLifetime: "persistent", RlyAnytime: true},
	}
	for name, w := range want {
		p := mustGet(t, name)
		if err := p.Validate(); err != nil {
			t.Errorf("%s fails Validate: %v", name, err)
		}
		if p.Desc == "" {
			t.Errorf("%s has no description", name)
		}
		// Everything else — every host-side section included — stays at its
		// zero value, so the preset composes with the posture it is layered on.
		if !reflect.DeepEqual(p.Network, w) {
			t.Errorf("%s network =\n  %+v\nwant\n  %+v", name, p.Network, w)
		}
		// And no lint smell at all, not merely no error: kitgen aborts on an
		// error and prints every warning, and TestEveryShippedProfileStillLintsClean
		// holds every shipped preset to silence on both.
		for _, f := range p.Network.Lint() {
			if f.Severity == LintError || f.Severity == LintWarn {
				t.Errorf("%s lints %s %s: %s", name, f.Severity, f.Field, f.Message)
			}
		}
	}
}

// Neither preset carries a relay-host override or a work-hours window, and the
// source must say that is a requirement rather than leave it reading as a
// to-do — otherwise the next person "completes" the preset and bakes the
// operator's timezone, or the relay hostname, into every artefact built from
// it.
func TestPresetsOmitTheHostAndTheWindowOnPurpose(t *testing.T) {
	for _, name := range []string{"gjallarhorn-burst", "gjallarhorn-hub"} {
		p := mustGet(t, name)
		if p.Network.RlyHost != "" {
			t.Errorf("%s bakes a relay host %q: a profile is baked into the artefact, so it would arrive in the string table of an untagged build too", name, p.Network.RlyHost)
		}
		if strings.Contains(strings.Join(p.Network.RascalFlags(), " "), "-rly-host") {
			t.Errorf("%s emits -rly-host", name)
		}
		if p.Network.WorkHoursStart != p.Network.WorkHoursEnd {
			t.Errorf("%s bakes a work-hours window %d-%d, which describes the operator's timezone and not the target's",
				name, p.Network.WorkHoursStart, p.Network.WorkHoursEnd)
		}
		if strings.Contains(strings.Join(p.Network.RascalFlags(), " "), "-work-hours") {
			t.Errorf("%s emits -work-hours", name)
		}
	}
	src := profilesSource(t)
	for _, name := range []string{"gjallarhorn-burst", "gjallarhorn-hub"} {
		i := strings.Index(src, `"`+name+`": {`)
		if i < 0 {
			t.Fatalf("%s is gone from the profile table", name)
		}
		block := src[i:]
		if j := strings.Index(block[len(name)+6:], "\n\t\""); j > 0 {
			block = block[:len(name)+6+j]
		}
		if !strings.Contains(block, "DELIBERATELY ABSENT") {
			t.Errorf("%s does not name what it leaves out. An unexplained absence reads as a to-do and invites a baked relay host or a baked timezone", name)
		}
		for _, want := range []string{"rly_host", "work_hours"} {
			if !strings.Contains(block, want) {
				t.Errorf("%s's absence note does not name %q", name, want)
			}
		}
	}
}

// Enabling this transport must always be something the operator did BY NAME. A
// stealth-named profile that silently turned on a technique with public
// signatures would make the whole preset ladder dishonest.
func TestNoExistingPresetGainsRly(t *testing.T) {
	ours := map[string]bool{"gjallarhorn-burst": true, "gjallarhorn-hub": true}
	for _, name := range Names() {
		if ours[name] {
			continue
		}
		p := mustGet(t, name)
		n := p.Network
		if isRelayTransport(n.Transport) {
			t.Errorf("preset %q has transport %q: this transport may only be enabled by a preset the operator names", name, n.Transport)
		}
		if n.RlyHost != "" || n.RlyLifetime != "" || n.RlyIdleMs != 0 || n.RlySignal != "" || n.RlyAnytime {
			t.Errorf("preset %q carries relay settings: %+v", name, n)
		}
		if strings.Contains(strings.Join(n.RascalFlags(), " "), "-rly") {
			t.Errorf("preset %q renders a relay flag: %v", name, n.RascalFlags())
		}
		if joined := strings.Join(p.RestGaps("windows"), "\n"); strings.Contains(joined, "network.transport: the relay") {
			t.Errorf("preset %q reports the relay rest-gaps without having the transport:\n%s", name, joined)
		}
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// RestGaps — the honesty surface.

// The first entry is the exposure and the measurement scope. Every clause
// below was a thing the spike did NOT establish, and the contract is that
// nothing may be reported as working if it is a documented gap.
//
// Like the lint info, this asserts THE DATE AND THAT THE EXPOSURE IS PUBLISHED
// rather than the vendor's or the actor's name: the names moved to the doc
// comment on the RestGaps relay block, because this text is linked into every
// rascal and a comment is not. See that comment for the citation and for why
// losing it costs nothing the contract asks for.
func TestRestGapsNamesTheSignatureAndTheCeiling(t *testing.T) {
	joined := strings.Join(mustGet(t, "gjallarhorn-hub").RestGaps("linux"), "\n")
	for _, want := range []string{
		"2026-06-16",            // the day the technique was published
		"PUBLISHED, SIGNATURED", // and that it is burned, said first
		"Signatures exist",      // stated, not hedged
		"UNMEASURED",            // the proxy bypass
		"emea",                  // the only region tested
		"egress IP",             // two distinct ones are untested
		"seven days",            // the credential ceiling
		"90 seconds",            // all it was actually measured to
		"server's",              // whose claim the seven days is
		"relayalt",              // the build tag
		"-psk",                  // the other prerequisite
		"bootstrap",             // it cannot resurrect a host with no live channel
		"UNREACHABLE",           // a persistent node outside its window
		"work-hours",            // which window
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("the relay rest-gap does not name %q; got:\n%s", want, joined)
		}
	}
	// It must not claim the thing the spike could not measure.
	for _, forbidden := range []string{"bypasses TLS inspection", "indistinguishable"} {
		if strings.Contains(joined, forbidden) {
			t.Errorf("the relay rest-gap claims %q, which no measurement supports; got:\n%s", forbidden, joined)
		}
	}
	// And it must not carry the citation's proper nouns, for the reason in the
	// doc comment on the RestGaps relay block.
	for _, banned := range []string{"DragonForce", "Symantec", "Backdoor.Turn", "Hidden in Teams"} {
		if strings.Contains(joined, banned) {
			t.Errorf("the relay rest-gap carries the proper noun %q, which a stripped artefact would carry too; "+
				"the citation belongs in the source comment: got:\n%s", banned, joined)
		}
	}
	// A classic transport has no relay gap to report.
	plain := strings.Join((&Profile{Name: "x", Network: NetworkConfig{Transport: "tcp"}}).RestGaps("linux"), "\n")
	if strings.Contains(plain, "2026-06-16") {
		t.Errorf("a classic transport must report no relay gap; got:\n%s", plain)
	}
}

// relayPairedSigmaRules are the two Sigma rules this transport owes. They
// LANDED in task 18, which is what flipped the guard below from its negative
// form to its positive one.
var relayPairedSigmaRules = []string{
	"../../detection/sigma/teams_relay_credential_fetch.yml",
	"../../detection/sigma/teams_relay_sibling_process.yml",
}

// relayPairedRules is every paired-detection file the honesty surfaces NAME,
// and the YARA rule is in it because nothing else in the tree notices if it
// goes. An earlier version of this list held only the two Sigma paths and
// justified the omission by saying rly_artefact.yar was "asserted by the YARA
// leg of ci-local" — it is not. scripts/ci-local.sh:155 loops
// `for f in /d/yara/*.yar` and compiles what it FINDS, so deleting the file
// shrinks the glob and the leg stays green, while pkg/evasion/profiles.go,
// static/graph.gohtml, detection/README.md and pkg/rlysibling/sibling.go all
// go on naming it. A glob is not an assertion about a particular file.
var relayPairedRules = append(append([]string{}, relayPairedSigmaRules...),
	"../../detection/yara/rly_artefact.yar")

// Neither honesty surface may describe a detection this repository does not
// contain — AND neither may round the detection it does contain up into
// coverage. That is not a softened gap either way: the entry's whole argument
// is that the detection and the artefact are the same facts, and both a rule
// nobody has written and a rule nobody has measured fail that claim, in
// opposite directions.
//
// THE GUARD IS TWO-SIDED ON PURPOSE, AND IT HAS NOW BEEN TURNED OVER ONCE.
// While the three files were absent it required every surface to say the
// paired detection was owed, and it FAILED LOUDLY the moment one of them
// landed, so that the text got corrected instead of understating the tree
// forever — a permanently pessimistic claim is also a wrong claim, and nobody
// would otherwise have come back to these strings. They landed, that failure
// happened, and this is the assertion it was replaced by:
//
//   - every file the surfaces name must still be there (delete one and the
//     surfaces OVERSTATE, which is the understatement's mirror image and is
//     caught below);
//   - no surface may still say the rules are unwritten;
//   - every surface must say the one thing that is still missing — that THE
//     FALSE-POSITIVE RATE WAS NEVER MEASURED. There is no proxy or endpoint
//     telemetry from an estate with real Teams users in this tree, and the
//     credential rule's strongest clause rests on a process field many proxies
//     do not log, so "a rule exists" is the whole of the claim that is earned.
//
// FALSIFICATION: delete ANY ONE of the three rule files and the first half
// fails naming that path; strike "FALSE-POSITIVE RATE IS UNMEASURED" out of
// any one of the three sentences and the third half fails naming that surface.
// All were run.
func TestTheHonestySurfaceStatesTheRulesExistAndAreUnmeasured(t *testing.T) {
	var missing []string
	for _, p := range relayPairedRules {
		if _, err := os.Stat(p); err != nil {
			missing = append(missing, p)
		}
	}

	hub := mustGet(t, "gjallarhorn-hub")
	// PER ENTRY, not per joined blob: joining the two gaps would let either
	// one carry the claim for both, and the sibling entry makes the
	// paired-detection claim on its own account. Found that way — the first
	// version of this test joined them and stayed green when the sibling
	// half's clause was deleted.
	surfaces := map[string]string{
		"Lint info": lintFields(hub.Network.Lint(), LintInfo)["transport"],
	}
	for _, goos := range []string{"linux", "windows"} {
		for _, g := range hub.RestGaps(goos) {
			switch {
			case strings.HasPrefix(g, "network.transport.sibling:"):
				surfaces["RestGaps("+goos+") sibling entry"] = g
			case strings.HasPrefix(g, "network.transport: the relay"):
				surfaces["RestGaps("+goos+") exposure entry"] = g
			}
		}
	}
	if len(surfaces) != 5 {
		t.Fatalf("expected the lint info plus two relay rest-gap entries on each of linux and windows, got %d: %v",
			len(surfaces), slices.Sorted(maps.Keys(surfaces)))
	}

	if len(missing) > 0 {
		t.Fatalf("the paired rule(s) %v are GONE from the tree, so every honesty surface below now "+
			"overstates it: either restore them, or put the \"paired detection is OWED AND NOT YET "+
			"WRITTEN\" clauses back in pkg/evasion/profiles.go and lintRly and invert this guard again", missing)
	}

	for name, got := range surfaces {
		// The understatement side. Kept as literals because these are the
		// exact words the surfaces carried while the files were absent, and a
		// revert that restored them without restoring the absence would be
		// the inversion of the defect this guard was built for.
		for _, stale := range []string{"NOT WRITTEN", "NOT YET WRITTEN"} {
			if strings.Contains(got, stale) {
				t.Errorf("%s still says the paired detection is %q, while %v are all in the tree; got:\n%s",
					name, stale, relayPairedRules, got)
			}
		}
		// The overstatement side, and the brief's hard requirement: a rule
		// with no number beside it is an assertion and must say so.
		if !strings.Contains(got, "FALSE-POSITIVE RATE IS UNMEASURED") {
			t.Errorf("%s names the paired rules without saying their false-positive rate was never "+
				"measured, which reads them as coverage; got:\n%s", name, got)
		}
		// The surfaces are linked into every rascal, untagged ones included,
		// so the filenames stay in the doc comments beside each entry and out
		// of the strings. These three literals are also the exact shape of an
		// older overclaim and are kept banned for that reason too.
		for _, claim := range []string{"in this repo", "in this repository:", "rule is in this"} {
			if strings.Contains(got, claim) {
				t.Errorf("%s points at the repository with %q; the rule filenames belong in the source "+
					"comment and not in a string every stripped artefact carries; got:\n%s", name, claim, got)
			}
		}
	}
}

// THE BRIEF'S HARD REQUIREMENT, PINNED IN-TREE RATHER THAN REVIEWED.
//
// Both paired Sigma files must state, in EVERY `falsepositives` block, that
// the false-positive rate was not measured: there is no proxy-log or
// process-telemetry corpus from an estate with real Teams users in this
// repository, and the credential rule's strongest clause rests on a process
// field many proxies do not log. A rule with no number beside it is an
// assertion and has to say so where an analyst meets it.
//
// NOTHING ELSE IN THE TREE CHECKED THAT. kitgen/sigma_corpus_test.go checks
// YAML validity, the four required keys and the two unconvertible-syntax
// traps; scripts/ci-local.sh compiles YARA. Neither looks at a word of the
// prose, so until this test the requirement held because a reviewer had read
// the files — which is the state the next edit silently ends. The house
// pattern for pinning a paired rule's CONTENT is pkg/texpdf/sigma_pairing_test.go
// and pkg/webweapon/clickfix_sigma_test.go; this is the same move for the
// clause that is this feature's whole honesty claim.
//
// WHY THE DOCUMENT COUNT IS ASSERTED TOO, and what that buys: the loop below
// would pass vacuously on a file whose blocks had all been removed, because
// there would be nothing left to check. Requiring every parsed document to
// carry a `falsepositives` list AND requiring the total to be exactly
// relayFalsePositiveBlocks means this guard IS RED ON DELETION as well as on
// softening — delete one block and the per-document check names the document;
// delete a whole rule document and the count no longer matches. Both were
// falsified, separately.
//
// It deliberately does NOT assert the wording of the rest of each block. The
// blocks say different things because the rules fail differently (the
// credential rule is noisy where the process field is missing; the Linux
// document's auditd field mapping is reasoned, not measured), and pinning
// that prose would make the honest thing harder to write than the dishonest
// one.
const relayFalsePositiveBlocks = 7

func TestEveryPairedRuleBlockSaysTheRateWasNotMeasured(t *testing.T) {
	// The leading statement, split so the test names which half is missing: a
	// block that was softened usually keeps the subject and drops the verb.
	const subject, verb = "THE FALSE-POSITIVE RATE", "NOT MEASURED"

	blocks := 0
	for _, p := range relayPairedSigmaRules {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("the paired detection rule is missing: %v", err)
		}
		dec := yaml.NewDecoder(strings.NewReader(string(raw)))
		docs := 0
		for {
			var doc map[string]any
			if err := dec.Decode(&doc); err != nil {
				if err.Error() == "EOF" {
					break
				}
				t.Fatalf("%s: document %d does not parse as YAML: %v", filepath.Base(p), docs+1, err)
			}
			if doc == nil {
				continue
			}
			docs++
			title, _ := doc["title"].(string)
			where := filepath.Base(p) + " document " + strconv.Itoa(docs) + " (" + title + ")"

			items, ok := doc["falsepositives"].([]any)
			if !ok || len(items) == 0 {
				// The deletion case, and the reason the count below exists.
				t.Errorf("%s has NO falsepositives block, so it ships as coverage: "+
					"every document in these two files must state that its false-positive rate "+
					"was never measured", where)
				continue
			}
			blocks++
			first, _ := items[0].(string)
			// yaml folds a multi-line plain scalar onto one line, so this is
			// the whole leading item with its newlines turned into spaces.
			for _, want := range []string{subject, verb} {
				if !strings.Contains(first, want) {
					t.Errorf("%s: the FIRST falsepositives item does not contain %q, so the "+
						"block no longer opens by saying the rate is unmeasured — a rule with no "+
						"number beside it is an assertion and must say so first, not in passing; got:\n  %s",
						where, want, first)
				}
			}
			if !strings.HasPrefix(strings.TrimSpace(first), subject) {
				t.Errorf("%s: the first falsepositives item must OPEN with %q — an analyst who "+
					"reads one line reads the first one; got:\n  %s", where, subject, first)
			}
		}
		if docs == 0 {
			t.Errorf("%s: no rule documents parsed", filepath.Base(p))
		}
	}
	if blocks != relayFalsePositiveBlocks {
		t.Errorf("checked %d falsepositives blocks across %v, expected %d — a rule document was "+
			"added, removed, or lost its block, and in each case somebody has to decide what the "+
			"honesty claim is rather than letting the count drift",
			blocks, relayPairedSigmaRules, relayFalsePositiveBlocks)
	}
}

// The sibling entry's P5 claim must be scoped to what the launcher actually
// enforces. An earlier version said dropping `lateral` means "a sibling cannot
// deliver a sibling, so there is no propagation chain" — presented as a
// STRUCTURAL ABSENCE, which it is not: rlysibling.CheckImage validates magic
// bytes and nothing else, so a `full`-capset kit handed to `rly deliver --kit`
// comes up with `rly deliver` and the inherited PSK and can deliver again. The
// property holds by BUILD DISCIPLINE plus the mandatory default-deny --scope
// allowlist on every hop, and that is the claim this guard pins — a guarantee
// strengthened past what ships is the same class of defect as a softened cost,
// pointing the other way.
//
// FALSIFICATION: put the old sentence back and both halves below go red.
func TestRestGapsScopesThePropagationClaimToWhatIsEnforced(t *testing.T) {
	p := mustGet(t, "gjallarhorn-burst")
	for _, goos := range []string{"linux", "windows", "darwin"} {
		var sibling string
		for _, g := range p.RestGaps(goos) {
			if strings.HasPrefix(g, "network.transport.sibling:") {
				sibling = g
			}
		}
		if sibling == "" {
			t.Fatalf("RestGaps(%q) has no sibling entry", goos)
		}
		// The overstatement, kept as literals so a copy-paste cannot bring it
		// back.
		for _, overclaim := range []string{
			"SIBLING CANNOT DELIVER A SIBLING",
			"no propagation chain",
			"no chain for one to start",
		} {
			if strings.Contains(sibling, overclaim) {
				t.Errorf("RestGaps(%q) claims %q as a structural absence; the launcher cannot "+
					"read the capset of an image it is handed, so that is build discipline and "+
					"not a check; got:\n%s", goos, overclaim, sibling)
			}
		}
		// And what IS enforced has to be named in its place, or the entry just
		// drops the subject instead of correcting it.
		for _, want := range []string{"BUILD DISCIPLINE, NOT A CHECK", "--scope allowlist", "magic bytes"} {
			if !strings.Contains(sibling, want) {
				t.Errorf("RestGaps(%q) does not name %q, so it does not say what actually bounds "+
					"propagation; got:\n%s", goos, want, sibling)
			}
		}
		// BOTH LOOPBACK MULTIADDR FAMILIES. This entry describes the argv a
		// paired rule keys on, and pkg/command/rly.go pickLoopbackAddr accepts
		// `/ip4/127.0.0.1/tcp/` OR `/ip6/::1/tcp/` and hands over whichever the
		// parent is listening on. The entry named only the v4 form once and the
		// clause written from it was silent on a v6-only loopback listen set —
		// an honesty surface that under-describes the artefact by one address
		// family produces a rule that misses it by one address family.
		//
		// FALSIFICATION: drop either literal from the sibling entry and this
		// goes red naming the one that went.
		for _, want := range []string{"/ip4/127.0.0.1/tcp/", "/ip6/::1/tcp/"} {
			if !strings.Contains(sibling, want) {
				t.Errorf("RestGaps(%q) does not name the %q loopback form the launcher accepts, so "+
					"a rule written from this entry would be silent on it; got:\n%s", goos, want, sibling)
			}
		}
	}
}

// The second entry is about the delivered sibling, and it differs by target
// OS: fileless launch is memfd-only on Linux, so on Windows and macOS the
// sibling touches disk unless the operator stages it through an existing
// loader. Both halves must also name the parent/child process signature as the
// loudest artefact the feature produces — louder than anything on the network.
func TestRestGapsIsOSAsymmetric(t *testing.T) {
	p := mustGet(t, "gjallarhorn-burst")
	win := strings.Join(p.RestGaps("windows"), "\n")
	mac := strings.Join(p.RestGaps("darwin"), "\n")
	lin := strings.Join(p.RestGaps("linux"), "\n")

	if win == lin {
		t.Fatal("RestGaps(\"windows\") and RestGaps(\"linux\") are identical: the OS asymmetry was documented as prose and not as code")
	}
	for name, got := range map[string]string{"windows": win, "darwin": mac} {
		if !strings.Contains(got, "TOUCHES DISK") {
			t.Errorf("RestGaps(%q) does not name the sibling's disk touch; got:\n%s", name, got)
		}
	}
	if !strings.Contains(lin, "memfd") {
		t.Errorf("RestGaps(\"linux\") does not name memfd as what makes the launch fileless; got:\n%s", lin)
	}
	if strings.Contains(lin, "TOUCHES DISK") {
		t.Errorf("RestGaps(\"linux\") claims the disk touch it does not have; got:\n%s", lin)
	}
	// The loudest artefact is the process relationship, on every target.
	for name, got := range map[string]string{"windows": win, "darwin": mac, "linux": lin} {
		for _, want := range []string{"parent/child", "LOUDEST ARTEFACT"} {
			if !strings.Contains(got, want) {
				t.Errorf("RestGaps(%q) does not name %q; got:\n%s", name, want, got)
			}
		}
	}
}
