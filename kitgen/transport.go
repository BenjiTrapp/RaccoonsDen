package main

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"internal/sync-mesh/pkg/evasion"
)

// meshAltTag is the build tag that compiles the overlay transport into the
// rascal. Go records -tags in the binary's buildinfo and -s -w does not strip
// it, so the tag is named for nothing in particular.
const meshAltTag = "meshalt"

// relayAltTag is the build tag that compiles the relay transport in, named for
// the same nothing and for a sharper reason: the tag is what keeps the relay
// front end's hostname and the rest of the relay API strings out of an
// untagged artefact, so the tag's own name must not give back what the tag
// removed. It is recorded in buildinfo like meshAltTag.
const relayAltTag = "relayalt"

// bakedTransportSymbols are the rascal's main.* vars the transport -X stamps
// target (rascal/main.go). preflightSnapshot requires them, and
// TestTransportStampsAreDeclaredInTheRepoRascal holds them equal to what buildLdflags
// stamps.
var bakedTransportSymbols = []string{"transportDefault", "yggPeersDefault", "yggListenDefault", "yggAllowDefault"}

// bakedRlySymbols are the same thing for the five relay settings, kept as a
// separate list rather than appended to the four above because the two groups
// are required under different conditions: the overlay four are needed by any
// baked transport at all, these five only by a build that bakes a relay
// setting (see preflightSnapshot).
//
// ALL FIVE ARE STRING VARS IN THE RASCAL even though one is a duration and one
// a boolean, because a linker -X stamp can only write a string. The rascal
// parses each through the flag it belongs to so a bad stamp is refused with
// that flag's name; rascal/transport_flags.go's rlyBakedOr and checkBake say
// why that differs from the way teamsPollDefault is treated.
var bakedRlySymbols = []string{"rlyHostDefault", "rlyLifetimeDefault", "rlyIdleDefault", "rlySignalDefault", "rlyAnytimeDefault"}

// relayAltFiles are the files -tags relayalt switches on, and the reason
// preflightSnapshot looks for them by name.
//
// WHAT THIS CHECK IS AND IS NOT WORTH, measured rather than assumed. Both have
// an untagged sibling (pkg/transport/rly_off.go, pkg/rlymesh/mesh_off.go), so
// the theory is that an archive carrying only those compiles and ships a kit
// with no relay. In THIS tree that theory does not hold: pkg/rlymesh's other
// tagged files (alloc.go, session.go, creds.go) reference mesh.go's types, so
// an archive missing it fails the cross-compile. Removing it and building was
// tried, and the result was `[✗] compilation failed: exit status 1` — loud,
// but a wall of compiler errors three minutes into a build, with nothing in it
// that says "your archive is stale".
//
// So this half earns its place as a NAMED diagnosis ahead of the compile, not
// as a rescue from silence. The half that does rescue from silence is the -X
// symbol check below it: a stamp target that rascal/ has renamed is dropped by
// the linker without a word, and that one WAS reproduced — see the task
// report. The relay stack's other packages (rlysig, rlycreds) are not listed
// because the compiler's answer for them is the same as for these and the list
// would then be a list of every file in the feature.
var relayAltFiles = []string{"pkg/transport/rly.go", "pkg/rlymesh/mesh.go"}

// ratatoskrProfile is the evasion preset --ratatoskr bakes, and ratatoskrTransport
// the transport it carries.
const (
	ratatoskrProfile   = "ratatoskr"
	ratatoskrTransport = "ovl"
)

// transportBake is what the generate flags --transport, --ovl-peer,
// --ovl-listen, --ovl-allow, --ratatoskr and the five --rly-* ask to bake. The
// overlay lists are comma-separated, as the rascal's flags take them.
type transportBake struct {
	Transport, Peers, Listen, Allow string
	Ratatoskr                       bool

	// The relay half. Unlike the --ovl-* lists these are SCALARS and not
	// repeatable: each names one setting of one allocation, so a second
	// occurrence replaces rather than appends.
	//
	// RlyIdle is held as the operator's duration string (90s, 2m) and not as
	// milliseconds, because that string is what the rascal's own -rly-idle
	// parses; validate checks it here so a typo fails the build.
	//
	// RlyAnytime is a bool here and a string in the stamp. A false one is
	// never stamped: an empty stamp reads as "the flag's own default", where
	// "false" would read as the operator asking for no bypass — which the
	// rascal then refuses under a non-relay transport, over a flag nobody
	// passed.
	RlyHost, RlyLifetime, RlyIdle, RlySignal string
	RlyAnytime                               bool
}

func isOverlayTransport(t string) bool { return t == "ovl" || t == "ovl+tcp" }

// isRelayTransport is the relay pair's half of the same predicate. It is
// kitgen's own copy of pkg/evasion's unexported isRelayTransport, for the
// reason rascal/transport_flags.go gives for its copy: exporting one would
// widen that package's surface for a predicate over two string literals.
func isRelayTransport(t string) bool { return t == "rly" || t == "rly+tcp" }

func normTransport(t string) string { return strings.ToLower(strings.TrimSpace(t)) }

// takeTransportFlag consumes args[i] if it is a transport flag, and returns
// the index of the last argument it consumed. An unknown --transport value is
// an error here, at parse time: the rascal would refuse it at startup, and a
// build is too late to find out.
func takeTransportFlag(args []string, i int, b *transportBake) (int, bool, error) {
	name := args[i]
	switch name {
	case "--ratatoskr":
		b.Ratatoskr = true
		return i, true, nil
	case "--rly-anytime":
		// The one valueless relay flag, like --ratatoskr above. It must never
		// take the next argument: `--rly-anytime --rly-signal site` would
		// otherwise swallow the flag that follows it.
		b.RlyAnytime = true
		return i, true, nil
	}
	var list, scalar *string
	switch name {
	case "--transport":
	case "--ovl-peer":
		list = &b.Peers
	case "--ovl-listen":
		list = &b.Listen
	case "--ovl-allow":
		list = &b.Allow
	case "--rly-host":
		scalar = &b.RlyHost
	case "--rly-lifetime":
		scalar = &b.RlyLifetime
	case "--rly-idle":
		scalar = &b.RlyIdle
	case "--rly-signal":
		scalar = &b.RlySignal
	default:
		return i, false, nil
	}
	if i+1 >= len(args) {
		return i, true, fmt.Errorf("%s needs a value", name)
	}
	i++
	v := args[i]
	if scalar != nil {
		// Trimmed but NOT lowercased: a hostname is case-insensitive and the
		// two enums are normalised where they are read (the rascal lowercases
		// both, and the lint does too), so folding case here would only hide
		// what the operator typed from the error message that quotes it.
		*scalar = strings.TrimSpace(v)
		return i, true, nil
	}
	if list == nil {
		t := normTransport(v)
		if !slices.Contains(evasion.KnownTransports(), t) {
			return i, true, fmt.Errorf("unknown --transport %q (valid: %s)", v, strings.Join(evasion.KnownTransports(), ", "))
		}
		b.Transport = t
		return i, true, nil
	}
	// Repeatable: each occurrence adds to the comma-separated list.
	if *list != "" {
		v = *list + "," + v
	}
	*list = v
	return i, true, nil
}

// applyRatatoskr expands --ratatoskr into --transport ovl --profile ratatoskr.
// Restating either is fine; asking for something else alongside it is an
// error, because one of the two would otherwise be dropped silently.
func (b *transportBake) applyRatatoskr(profile *string) error {
	if !b.Ratatoskr {
		return nil
	}
	if b.Transport != "" && b.Transport != ratatoskrTransport {
		return fmt.Errorf("--ratatoskr sets --transport %s; it conflicts with --transport %s", ratatoskrTransport, b.Transport)
	}
	if *profile != "" && *profile != ratatoskrProfile {
		return fmt.Errorf("--ratatoskr sets --profile %s; it conflicts with --profile %s (for another posture over the overlay, use --transport %s --ovl-listen <uri> --profile <name>)", ratatoskrProfile, *profile, ratatoskrTransport)
	}
	b.Transport = ratatoskrTransport
	*profile = ratatoskrProfile
	return nil
}

// validate rejects a bake that would produce a kit the rascal refuses to start,
// or that the linker's -X parse would corrupt.
func (b transportBake) validate() error {
	for _, v := range []struct{ flag, val string }{
		{"--ovl-peer", b.Peers},
		{"--ovl-listen", b.Listen},
		{"--ovl-allow", b.Allow},
		{"--rly-host", b.RlyHost},
		{"--rly-lifetime", b.RlyLifetime},
		{"--rly-idle", b.RlyIdle},
		{"--rly-signal", b.RlySignal},
	} {
		// Baked via -ldflags -X: a single quote would corrupt the linker's
		// -X parse (same tokenizer caveat as the other baked values).
		if strings.ContainsAny(v.val, "'") {
			return fmt.Errorf("%s must not contain a single quote", v.flag)
		}
	}
	// The rascal refuses -ovl-* under a classic transport at startup, and the
	// baked lists count as given. Baking them without baking an overlay
	// transport would ship a kit that never starts.
	if (b.Peers != "" || b.Listen != "" || b.Allow != "") && !isOverlayTransport(b.Transport) {
		got := b.Transport
		if got == "" {
			got = "none (the rascal defaults to tcp)"
		}
		return fmt.Errorf("--ovl-peer, --ovl-listen and --ovl-allow need --transport ovl or ovl+tcp baked with them, not %s: the rascal refuses the overlay lists under a classic transport", got)
	}
	// The same rule for the relay half, and it needs stating because four of
	// the five rascal flags have a meaningful DEFAULT, so "was this asked for"
	// cannot be read off the value on target the way it can for the overlay
	// lists. The rascal therefore treats a bake as having asked
	// (rascal/transport_flags.go's rlyGiven) and refuses the lot under a
	// non-relay transport — a kit that believed it was on a work-hours-gated
	// burst while it ran on TCP is the quiet fallback this transport may not
	// have.
	if given := b.rlyGiven(); len(given) > 0 && !isRelayTransport(b.Transport) {
		got := b.Transport
		if got == "" {
			got = "none (the rascal defaults to tcp)"
		}
		return fmt.Errorf("%s need --transport rly or rly+tcp baked with them, not %s: the rascal refuses the relay settings under any other transport rather than ignoring them",
			strings.Join(given, ", "), got)
	}
	// --rly-idle is baked as the operator's own duration string, so a typo
	// here is a kit that refuses to start. ZERO IS REFUSED SEPARATELY from
	// unparseable, because zero parses and would then be stamped as a value
	// the rascal reads as "nothing baked" — the silent drop every other check
	// in this file exists to prevent.
	if b.RlyIdle != "" {
		d, err := time.ParseDuration(b.RlyIdle)
		if err != nil {
			return fmt.Errorf("--rly-idle %q is not a valid duration (e.g. 90s, 2m)", b.RlyIdle)
		}
		if d <= 0 {
			return fmt.Errorf("--rly-idle %q must be positive: a burst with no idle window never releases its allocation, which is the one thing a burst is for", b.RlyIdle)
		}
	}
	return nil
}

// rlyGiven names the relay flags this bake actually asks for, using the FLAG
// names because the audience is whoever typed the kitgen command line. It is
// the build-side twin of rascal/transport_flags.go's rlyGiven and of
// pkg/evasion's rlySettingsSet, and like them it is a third copy on purpose:
// the three answer the same question for three different audiences and none of
// their strings is the same by accident.
func (b transportBake) rlyGiven() []string {
	var out []string
	for _, r := range []struct {
		flag string
		set  bool
	}{
		{"--rly-host", b.RlyHost != ""},
		{"--rly-lifetime", b.RlyLifetime != ""},
		{"--rly-idle", b.RlyIdle != ""},
		{"--rly-signal", b.RlySignal != ""},
		{"--rly-anytime", b.RlyAnytime},
	} {
		if r.set {
			out = append(out, r.flag)
		}
	}
	return out
}

// rlyIdleMs is the baked --rly-idle as the milliseconds a profile field holds,
// for the lint merge. It answers 0 for anything it cannot parse because
// validate has already refused that case with the flag's name in the message,
// and this is the only caller.
func (b transportBake) rlyIdleMs() int {
	d, err := time.ParseDuration(b.RlyIdle)
	if err != nil || d <= 0 {
		return 0
	}
	return int(d.Milliseconds())
}

// reconcile rejects a baked transport that the baked profile overrides. At
// startup a profile's own transport wins over the baked default, so the two
// disagreeing means the bake is never what runs.
func (b transportBake) reconcile(profileTransport string) error {
	pt := normTransport(profileTransport)
	if b.Transport == "" || pt == "" || normTransport(b.Transport) == pt {
		return nil
	}
	return fmt.Errorf("--transport %s conflicts with the baked profile's transport %s, which the rascal would run instead", b.Transport, pt)
}

// reconcileRly is reconcile for the five relay settings, and rests on the same
// fact: a kitgen bake becomes the rascal flag's DEFAULT, not a given flag, so
// the rascal's fillRly overwrites it from the profile for every flag the
// on-target command line did not pass. A profile that carries its own value
// therefore runs instead of the bake, and the two disagreeing means the bake
// is never what runs.
//
// It is a separate method from reconcile rather than a widened signature
// because reconcile answers for one field with one rule and this answers for
// five, and because the profile's own name for each field is what the error
// has to quote — an operator fixing this edits the profile or drops the flag,
// and needs to be told which is which.
//
// rly_anytime has NO conflict case: it is a boolean whose false is "not
// mentioned", so a profile cannot contradict a baked true, and a profile's
// true beside no bake is not a disagreement either.
func (b transportBake) reconcileRly(prof evasion.NetworkConfig) error {
	for _, c := range []struct {
		field      string
		flag       string
		bake, prof string
	}{
		{"rly_host", "--rly-host", b.RlyHost, prof.RlyHost},
		{"rly_lifetime", "--rly-lifetime", normTransport(b.RlyLifetime), normTransport(prof.RlyLifetime)},
		{"rly_signal", "--rly-signal", normTransport(b.RlySignal), normTransport(prof.RlySignal)},
	} {
		if c.bake == "" || c.prof == "" || c.bake == c.prof {
			continue
		}
		return fmt.Errorf("%s %s conflicts with the baked profile's %s %s, which the rascal would run instead",
			c.flag, c.bake, c.field, c.prof)
	}
	if ms := b.rlyIdleMs(); ms > 0 && prof.RlyIdleMs > 0 && ms != prof.RlyIdleMs {
		return fmt.Errorf("--rly-idle %s conflicts with the baked profile's rly_idle_ms %d, which the rascal would run instead",
			b.RlyIdle, prof.RlyIdleMs)
	}
	return nil
}

// meshTags returns tags plus the build tag the kit's transport needs: meshAltTag
// for an overlay mode, relayAltTag for a relay one, whether the transport comes
// from --transport or from the baked profile. An untagged rascal cannot start
// either. A new slice is returned, since tags is shared by every variant's
// BuildConfig.
func meshTags(tags []string, b transportBake, profileTransport string) []string {
	out := slices.Clone(tags)
	for _, t := range []struct {
		tag string
		is  func(string) bool
	}{
		{meshAltTag, isOverlayTransport},
		{relayAltTag, isRelayTransport},
	} {
		if (t.is(normTransport(b.Transport)) || t.is(normTransport(profileTransport))) &&
			!slices.Contains(out, t.tag) {
			out = append(out, t.tag)
		}
	}
	return out
}

// effectiveNetwork is the profile's network as the rascal will run it with
// this bake: the baked transport where the profile names none, and the baked
// settings where the profile carries none (the rascal fills them the same way).
// Linting it, instead of the profile alone, catches a profile that is fine on
// its own but refused under the baked transport (e.g. tls_mimic_sni under ovl).
//
// THE RELAY HALF IS WHERE THE THREE NON-OBVIOUS RELAY RULES ARE ENFORCED, and
// deliberately not by a second copy of them in kitgen: merging the bake in and
// linting the result gets an unknown --rly-lifetime or --rly-signal as a lint
// error, a --rly-idle under a persistent posture as a lint error (it is a
// burst knob and the rascal refuses it rather than eating it), and a baked
// --rly-host as a lint WARNING — the host travels inside the artefact and
// would put the relay front end's name into its string table, which is the one
// thing relayAltTag exists to prevent, but an operator pointing a lab run at
// another partition is allowed to do it.
func (b transportBake) effectiveNetwork(n evasion.NetworkConfig) evasion.NetworkConfig {
	if b.Transport == "" {
		return n
	}
	if n.Transport == "" {
		n.Transport = b.Transport
	}
	if isOverlayTransport(normTransport(n.Transport)) {
		fill := func(dst *[]string, v string) {
			if len(*dst) == 0 {
				*dst = splitCSV(v)
			}
		}
		fill(&n.OvlPeers, b.Peers)
		fill(&n.OvlListen, b.Listen)
		fill(&n.OvlAllow, b.Allow)
	}
	if isRelayTransport(normTransport(n.Transport)) {
		fill := func(dst *string, v string) {
			if *dst == "" {
				*dst = v
			}
		}
		fill(&n.RlyHost, b.RlyHost)
		fill(&n.RlyLifetime, b.RlyLifetime)
		fill(&n.RlySignal, b.RlySignal)
		if n.RlyIdleMs == 0 {
			n.RlyIdleMs = b.rlyIdleMs()
		}
		// OR, not fill: the profile's false is "not mentioned", so a baked
		// --rly-anytime is not overridden by its absence.
		n.RlyAnytime = n.RlyAnytime || b.RlyAnytime
	}
	return n
}
