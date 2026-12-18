package main

import (
	"errors"
	"flag"
	"fmt"
	"strconv"
	"strings"
	"time"

	"internal/sync-mesh/pkg/evasion"
	"internal/sync-mesh/pkg/logger"
	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/rlymesh"
)

// transportNamesByFlag maps the -transport string to the mode. pkg/node takes
// the typed enum; this is the one place the string is parsed.
var transportNamesByFlag = map[string]node.TransportMode{
	"tcp":     node.TransportTCP,
	"ws":      node.TransportWS,
	"both":    node.TransportBoth,
	"ovl":     node.TransportYgg,
	"ovl+tcp": node.TransportYggTCP,
	"rly":     node.TransportRly,
	"rly+tcp": node.TransportRlyTCP,
}

const validTransportNames = "tcp, ws, both, ovl, ovl+tcp, rly, rly+tcp"

// parseTransport maps a -transport value to its mode. An unknown value is an
// error and never a fallback: a kit built with a misspelled transport that
// quietly ran on TCP would be an OpSec failure, not an inconvenience.
func parseTransport(s string) (node.TransportMode, error) {
	if m, ok := transportNamesByFlag[strings.ToLower(strings.TrimSpace(s))]; ok {
		return m, nil
	}
	return 0, fmt.Errorf("unknown -transport %q (valid: %s)", s, validTransportNames)
}

// transportNameOf is the reverse of transportNamesByFlag: the token `info`
// reports is exactly the one an operator could pass to -transport.
//
// Derived from the same table rather than written out a second time. A second
// list would drift, and the symptom would be `info` naming a transport that
// -transport then rejects — a report that reads authoritative and is wrong.
// The table is one name per mode (asserted in the tests), so the map's
// iteration order cannot make this answer vary.
func transportNameOf(m node.TransportMode) string {
	for name, mode := range transportNamesByFlag {
		if mode == m {
			return name
		}
	}
	return ""
}

func isOverlayTransport(m node.TransportMode) bool {
	return m == node.TransportYgg || m == node.TransportYggTCP
}

// isRelayTransport reports whether m carries libp2p over a relay allocation.
// It is the rascal's own copy of pkg/node's isRelayMode, which is unexported
// there; the pair is small enough that exporting one for the other would widen
// pkg/node's surface for a predicate over its own enum.
func isRelayTransport(m node.TransportMode) bool {
	return m == node.TransportRly || m == node.TransportRlyTCP
}

// startsMDNS reports whether the rascal should run mDNS discovery.
//
// pkg/node cannot reject DiscoveryMDNS in an overlay mode: it is the zero value
// and there is no "none", so rejecting it would force every `-transport ovl`
// user to pass -discovery explicitly. The guard is here instead. An overlay
// node that multicasts on the LAN announces itself to every host on the
// segment, which is exactly the exposure the overlay is chosen to avoid, so
// mDNS never starts for ovl or ovl+tcp whatever -discovery says.
//
// THE RELAY MODES GET THE SAME TREATMENT, for the same reason and one more. A
// relay node is reached through a rendezvous a third party stores and cannot
// read; announcing itself on the local segment hands the same fact away for
// free to every host on it, including the one running the EDR. pkg/node
// refuses DHT discovery under -transport rly and deliberately does NOT refuse
// mDNS, for the zero-value reason above, so this is the only place it is
// stopped — and it is stopped for the bridge mode too, which keeps its TCP leg
// and so would otherwise multicast a reachable address.
func startsMDNS(mode node.TransportMode, d node.DiscoveryMode) bool {
	if isOverlayTransport(mode) || isRelayTransport(mode) {
		return false
	}
	return d == node.DiscoveryMDNS || d == node.DiscoveryBoth
}

// The four relay signaling channels, as the operator names them. The tokens
// are deliberately not the backends' own names: `site`, `poll` and `log` say
// what kind of channel carries the rendezvous and nothing about whose, where
// the backend packages' own names would put a vendor in the string table of
// every build, tagged or not. rly_wiring.go maps these four onto
// rlyback.NewMeshSignaler and its three siblings and is the only place that
// knows which is which.
const (
	// rlySignalMesh pushes the rendezvous over the libp2p mesh the two peers
	// are already on. It is the default because it is the only one of the four
	// that puts nothing of this deployment into anyone else's storage: there
	// is no dead drop to find later and no third-party account to burn.
	//
	// Its limit is the obvious one and it is not hidden: it needs a mesh path
	// to the partner already, so it is the channel for moving a working
	// pairing onto the relay before the thing that forced the move, and for a
	// bridge node. A relay-only kit with no path in yet needs one of the other
	// three, which is a choice the operator should make rather than inherit.
	rlySignalMesh = "mesh"
	rlySignalSite = "site" // the trusted-site channel
	rlySignalPoll = "poll" // the HTTPS polling channel
	rlySignalLog  = "log"  // the local message-log channel, inbound only
)

const validRlySignalNames = rlySignalMesh + ", " + rlySignalSite + ", " + rlySignalPoll + ", " + rlySignalLog

var rlySignalByFlag = map[string]bool{
	rlySignalMesh: true,
	rlySignalSite: true,
	rlySignalPoll: true,
	rlySignalLog:  true,
}

// The two allocation postures, as the operator names them. The tokens match
// rlymesh.Lifetime's own String on the tagged side; they are parsed here
// rather than there because rlymesh is a dependency leaf with no flags in it,
// and because the untagged rlymesh.Lifetime renders every value numerically
// (mesh_off.go says why), so a parse built on String would answer differently
// in the two builds.
const (
	rlyLifetimeBurst      = "burst"
	rlyLifetimePersistent = "persistent"
)

const validRlyLifetimeNames = rlyLifetimeBurst + ", " + rlyLifetimePersistent

var rlyLifetimeByFlag = map[string]rlymesh.Lifetime{
	rlyLifetimeBurst:      rlymesh.Burst,
	rlyLifetimePersistent: rlymesh.Persistent,
}

// rlyIdleDefaultWindow is how long a burst holds an allocation with no traffic
// on it. Two minutes rather than seconds or an hour: a burst's whole purpose
// is that the allocation is gone shortly after the pairing it was for, and the
// cost of being wrong in the short direction is one more signaling exchange
// where the cost of being wrong in the long direction is an idle TURN
// allocation to public infrastructure, which is the observable this transport
// spends deliberately.
const rlyIdleDefaultWindow = 2 * time.Minute

// rlyChannels is what the kit's OTHER flags say about the channels a signaling
// backend could ride.
//
// WHY THE FLAG LAYER NEEDS TO KNOW. `-rly-signal poll` with no -poll-url and
// `-rly-signal log` with no -teams-poll are both decidable from the flags
// alone, and diagnosed any later they are diagnosed AFTER the allocation: the
// kit parses, builds a mesh, takes a real TURN allocation on public
// infrastructure, starts the node, and only then finds out the channel it was
// told to signal over does not exist. That is an allocation taken and
// abandoned over a typo, which is the one failure mode this transport cannot
// make quiet.
//
// THE POINTERS ARE THE FLAGS THEMSELVES, not copies, because the profile fills
// both of them after the command line is parsed and before the transport is
// resolved (main.go reads the profile into *pollURL and *teamsPoll). A nil
// pointer means the holder is NOT IN A POSITION TO JUDGE and the check is
// skipped — which is what early relies on, since it runs before the profile
// has been read at all.
//
// Only these two: the mesh channel needs a running node, which no flag
// decides, and the trusted-site channel is chosen by a combination of -lots-*
// flags and a PSK whose selection logic lives in buildLoTSBackend. Both are
// refused at install, with the channel named.
type rlyChannels struct {
	pollURL *string        // -poll-url, the HTTPS polling channel
	logPoll *time.Duration // -teams-poll, the local message-log channel
}

// rlyOptions is the five relay flags, parsed and checked. It is this package's
// own value type rather than an rlymesh.Config because two of that struct's
// fields — the signaling backend and the credential fetch — come from packages
// behind the relayalt tag, and this file may not have one: an unknown
// -transport has to be fatal in every build. rly_wiring.go turns these into a
// Config, behind the tag, with the identity pkg/node hands it.
type rlyOptions struct {
	host     string // empty means rlymesh's own default host
	lifetime rlymesh.Lifetime
	idle     time.Duration // the burst window; zero for persistent
	signal   string        // one of the four tokens above
	anytime  bool
}

// bakedTransport carries the kitgen-stamped defaults for the transport flags
// (see transportDefault and friends in main.go). An empty field means "no baked
// value"; an explicit flag on the command line always wins.
//
// It is RETAINED on transportFlags, which the overlay half never needed,
// because four of the five relay flags have a meaningful default of their own
// and so "was this asked for" cannot be read off the value the way it can for
// the three overlay lists. A baked value is as much an instruction as a flag,
// and a baked relay setting under a non-relay transport is the same mistake
// one layer earlier — so the guard has to see the bake, not just the flag set.
type bakedTransport struct {
	mode, peers, listen, allow string

	// The relay half. All five are strings even where the flag is a duration
	// or a bool, because a kitgen -X stamp can only write a string; each is
	// parsed through the same flag the operator would have used, so a bad bake
	// is refused with the same message a bad flag gets.
	rlyHost, rlyLifetime, rlyIdle, rlySignal, rlyAnytime string
}

// transportFlags holds the flags that choose and tune the transport.
type transportFlags struct {
	mode   *string
	peer   *string
	listen *string
	allow  *string
	idle   *time.Duration

	// The five relay flags.
	rlyHost     *string
	rlyLifetime *string
	rlyIdle     *time.Duration
	rlySignal   *string
	rlyAnytime  *bool

	// The other channels, for the one check that is about a relay flag and a
	// non-relay one together. See rlyChannels.
	channels rlyChannels

	baked bakedTransport
}

// withChannels returns a copy of t that knows which other channels this kit
// has. It is a copy rather than a setter because transportFlags is passed by
// value everywhere else in this file, and because early deliberately drops the
// knowledge again — see rlyChannels for why a holder that cannot judge must
// not guess.
func (t transportFlags) withChannels(ch rlyChannels) transportFlags {
	t.channels = ch
	return t
}

// The ovl-* and rly-* flag names are string literals in the binary's string
// table, hence the neutral prefixes. `rly-` in particular is never `teams-`:
// the flag names are the most greppable thing this transport contributes to an
// untagged build, and a kit that has the relay compiled out still carries all
// five of them.
//
// The group password is derived from -psk and is never a flag, and a ?password=
// in a peering URI is overwritten with the derived value, so no secret ever
// rides on argv. The relay's own credential is fetched at runtime and is not a
// flag either, for the same reason and one more: it expires, so a baked one
// would be a dead string in a recoverable sample.
func defineTransportFlags(fs *flag.FlagSet, b bakedTransport) transportFlags {
	mode := b.mode
	if mode == "" {
		mode = "tcp"
	}
	return transportFlags{
		mode:   fs.String("transport", mode, "Transport mode: "+validTransportNames+". ovl and ovl+tcp need -psk and no -tls-mimic; ovl is exclusive (no TCP/WS), ovl+tcp bridges both. rly and rly+tcp are the same pair over a relay allocation and need -psk, no -tls-mimic and a build that carries them."),
		peer:   fs.String("ovl-peer", b.peers, "Comma-separated overlay peering URIs, each pinning its remote with ?key=<hex>. For lab use and hub-to-hub links: a target kit gets its peering from a PSK-sealed dead drop, not from here, since a baked peering names the operator's host and pins its key inside a recoverable sample."),
		listen: fs.String("ovl-listen", b.listen, "Comma-separated overlay link listen URIs (e.g. tls://0.0.0.0:443)"),
		allow:  fs.String("ovl-allow", b.allow, "Comma-separated hex keys admitted to an inbound peering (empty = any holder of the PSK)"),
		idle:   fs.Duration("ovl-idle", 10*time.Minute, "Overlay session idle timeout"),

		// -rly-host DEFAULTS TO THE EMPTY STRING, and that is the one thing
		// about these five that is worth reading twice. The front end's
		// hostname is a build-tagged constant for a reason — it is the
		// strongest YARA material this transport produces — and a flag
		// default is a string-table literal in EVERY build, tagged or not. So
		// the flag carries no host, the mesh reads empty as its own default,
		// and the name stays behind the tag with the rest of the relay API
		// strings.
		rlyHost:     fs.String("rly-host", b.rlyHost, "Relay front-end host for -transport rly/rly+tcp (empty = the host the build was compiled with)"),
		rlyLifetime: fs.String("rly-lifetime", rlyBakedOr(b.rlyLifetime, rlyLifetimeBurst), "Relay allocation posture: "+validRlyLifetimeNames+". burst holds one allocation per pairing and releases it after -rly-idle; persistent holds one and retakes it when it lapses."),
		rlyIdle:     fs.Duration("rly-idle", rlyBakedDurOr(b.rlyIdle, rlyIdleDefaultWindow), "Release a burst relay allocation after this long with no traffic on it (burst only; refused under -rly-lifetime persistent)"),
		rlySignal:   fs.String("rly-signal", rlyBakedOr(b.rlySignal, rlySignalMesh), "How two peers exchange relay addresses: "+validRlySignalNames+". mesh pushes over an existing mesh stream; site, poll and log ride the trusted-site, polling and local-log channels this kit already has."),
		rlyAnytime:  fs.Bool("rly-anytime", rlyBakedBool(b.rlyAnytime), "Ignore -work-hours for the relay transport only. The override is announced in the log: overriding an explicit instruction without leaving a trace would be the worst of both."),

		baked: b,
	}
}

// rlyBakedOr, rlyBakedDurOr and rlyBakedBool turn a kitgen -X stamp into a
// flag default.
//
// THEY NEVER REJECT, deliberately, and the rejection happens one layer up
// instead: a bad bake has to be refused with the flag's own name in the
// message, and a flag default computed here has no way to say which flag it
// belongs to. So an unparseable bake becomes the flag's ordinary default here
// and rly below compares the resolved value against the bake and reports it.
// The alternative — the parseDurOr shape, where a bad baked value silently
// becomes the default — is right for -teams-poll, whose worst case is a
// channel that does not start, and wrong here, where it is a relay allocation
// held on a posture nobody chose.
func rlyBakedOr(baked, def string) string {
	if strings.TrimSpace(baked) == "" {
		return def
	}
	return baked
}

func rlyBakedDurOr(baked string, def time.Duration) time.Duration {
	d, err := time.ParseDuration(strings.TrimSpace(baked))
	if err != nil {
		return def
	}
	return d
}

func rlyBakedBool(baked string) bool {
	b, err := strconv.ParseBool(strings.TrimSpace(baked))
	if err != nil {
		return false
	}
	return b
}

// rlyGiven names the relay flags the operator or the bake actually asked for.
//
// A bake counts as asked for. kitgen stamps a default into the flag itself, so
// after parsing there is no way to tell a baked -rly-lifetime from the
// built-in one by looking at the value — and a kit baked with relay settings
// and a non-relay transport is a generator bug that has to be caught, not a
// posture nobody notices is missing.
func (t transportFlags) rlyGiven(set map[string]bool) []string {
	var out []string
	for _, f := range []struct {
		name  string
		baked string
	}{
		{"-rly-host", t.baked.rlyHost},
		{"-rly-lifetime", t.baked.rlyLifetime},
		{"-rly-idle", t.baked.rlyIdle},
		{"-rly-signal", t.baked.rlySignal},
		{"-rly-anytime", t.baked.rlyAnytime},
	} {
		if set[strings.TrimPrefix(f.name, "-")] || strings.TrimSpace(f.baked) != "" {
			out = append(out, f.name)
		}
	}
	return out
}

// rly parses and checks the five relay flags against the chosen transport.
//
// It is THE parser, called twice for two different reasons: configure calls it
// for the refusals and throws the value away, so that a bad relay flag is
// fatal on the same path a bad -transport is and at the same moment; main
// calls it for the value, once the transport is settled. Parsing twice is free
// — it reads flag values and a map — and the alternative, threading the value
// out through resolve, would change a signature twelve call sites hold for a
// struct that cannot live in node.NodeConfig anyway.
func (t transportFlags) rly(set map[string]bool, mode node.TransportMode) (rlyOptions, error) {
	var o rlyOptions
	if !isRelayTransport(mode) {
		// Refused, not ignored. Each of these tunes an allocation that will
		// not exist, and a kit that believes it is on a work-hours-gated
		// burst relay while it runs on TCP is the same quiet fallback a
		// mistyped -transport used to be.
		if given := t.rlyGiven(set); len(given) > 0 {
			return o, fmt.Errorf("%s need -transport rly or rly+tcp, not %q",
				strings.Join(given, ", "), strings.ToLower(strings.TrimSpace(*t.mode)))
		}
		return o, nil
	}

	o.host = strings.TrimSpace(*t.rlyHost)

	name := strings.ToLower(strings.TrimSpace(*t.rlyLifetime))
	lt, ok := rlyLifetimeByFlag[name]
	if !ok {
		return o, fmt.Errorf("unknown -rly-lifetime %q (valid: %s)", *t.rlyLifetime, validRlyLifetimeNames)
	}
	o.lifetime = lt

	sig := strings.ToLower(strings.TrimSpace(*t.rlySignal))
	if !rlySignalByFlag[sig] {
		return o, fmt.Errorf("unknown -rly-signal %q (valid: %s)", *t.rlySignal, validRlySignalNames)
	}
	if err := t.rlySignalHasItsChannel(sig); err != nil {
		return o, err
	}
	o.signal = sig

	// rlymesh.Config REFUSES an idle window on a persistent mesh rather than
	// ignoring one, and it is right to: a persistent mesh that silently
	// dropped its allocation after an idle window would look like a relay
	// that stopped answering. The flag has a default, so passing it through
	// unconditionally would make every persistent kit fail that check — but
	// zeroing it unconditionally would eat an explicit -rly-idle. So: an
	// unasked-for window is zeroed, and an asked-for one is the operator
	// setting a burst knob on a persistent mesh and is reported.
	switch o.lifetime {
	case rlymesh.Persistent:
		if set["rly-idle"] || strings.TrimSpace(t.baked.rlyIdle) != "" {
			return o, fmt.Errorf("-rly-idle is a burst knob and is refused under -rly-lifetime %s: "+
				"a persistent allocation is held until the credential expires, not until the traffic stops", rlyLifetimePersistent)
		}
	default:
		if *t.rlyIdle <= 0 {
			return o, fmt.Errorf("-rly-idle must be positive under -rly-lifetime %s: "+
				"a burst with no idle window never releases its allocation, which is the one thing a burst is for", rlyLifetimeBurst)
		}
		o.idle = *t.rlyIdle
	}

	o.anytime = *t.rlyAnytime

	// A bake that did not parse reaches here as the flag's own default, which
	// is a posture nobody chose. Caught by comparing what was baked against
	// what the flag would have taken, which is the one check rlyBakedOr and
	// friends cannot make for themselves.
	if err := t.checkBake(); err != nil {
		return o, err
	}
	return o, nil
}

// rlySignalHasItsChannel refuses a signaling channel this kit's other flags
// say cannot exist, while that refusal still costs nothing.
//
// Two of the four are decidable here, and both are the same mistake: choosing
// a channel and not turning it on. Left to install they are diagnosed after a
// real allocation has been taken on public infrastructure and then abandoned —
// see rlyChannels, which also says why the other two cannot be checked here
// and where they are checked instead.
//
// A nil pointer is "not in a position to judge" and checks nothing: the
// profile fills both of these flags between early and resolve.
func (t transportFlags) rlySignalHasItsChannel(sig string) error {
	switch sig {
	case rlySignalPoll:
		if t.channels.pollURL != nil && strings.TrimSpace(*t.channels.pollURL) == "" {
			return fmt.Errorf("-rly-signal %s needs the HTTPS polling channel, which this kit does not have: "+
				"enable it with -poll-url, or choose another channel (valid: %s)", rlySignalPoll, validRlySignalNames)
		}
	case rlySignalLog:
		if t.channels.logPoll != nil && *t.channels.logPoll <= 0 {
			return fmt.Errorf("-rly-signal %s needs the local message-log channel, which this kit does not have: "+
				"enable it with -teams-poll, or choose another channel (valid: %s)", rlySignalLog, validRlySignalNames)
		}
	}
	return nil
}

// checkBake reports a kitgen -X stamp the flag could not take. The three
// parsers above fall back to the flag's default rather than failing, so that a
// bad bake is reported with the flag's name here instead of as a flag-package
// panic at init; this is where that report happens.
func (t transportFlags) checkBake() error {
	if s := strings.TrimSpace(t.baked.rlyLifetime); s != "" {
		if _, ok := rlyLifetimeByFlag[strings.ToLower(s)]; !ok {
			return fmt.Errorf("baked -rly-lifetime %q is not a lifetime (valid: %s)", t.baked.rlyLifetime, validRlyLifetimeNames)
		}
	}
	if s := strings.TrimSpace(t.baked.rlySignal); s != "" {
		if !rlySignalByFlag[strings.ToLower(s)] {
			return fmt.Errorf("baked -rly-signal %q is not a signaling channel (valid: %s)", t.baked.rlySignal, validRlySignalNames)
		}
	}
	if s := strings.TrimSpace(t.baked.rlyIdle); s != "" {
		if _, err := time.ParseDuration(s); err != nil {
			return fmt.Errorf("baked -rly-idle %q is not a duration", t.baked.rlyIdle)
		}
	}
	if s := strings.TrimSpace(t.baked.rlyAnytime); s != "" {
		if _, err := strconv.ParseBool(s); err != nil {
			return fmt.Errorf("baked -rly-anytime %q is not a boolean", t.baked.rlyAnytime)
		}
	}
	return nil
}

// rlyWorkWindow turns the -work-hours flag into the relay transport's gate.
//
// NIL UNLESS THE OPERATOR ACTUALLY SET THE FLAG, and that is the whole of this
// function. -work-hours defaults to 8-20, so a gate driven by the flag's VALUE
// would gate every kit that never asked for one, and a persistent kit deployed
// at 03:00 would come up with no transport and no reason given.
// rlymesh.Config.WorkWindow is a pointer for exactly this and says so; `set`
// is the flag.Visit map, which is the only thing in the process that knows the
// difference.
//
// A WINDOW THAT DOES NOT PARSE IS FATAL, and that is a deliberate divergence
// from applyHourWindows, which warns and disables the same flag for the
// beacon. The two failures are not the same size: a disabled beacon window
// means polling at the drawn rate around the clock, which is loud; a disabled
// relay window means a host holding a TURN allocation to public infrastructure
// around the clock while sitting in no meeting, which is the exact shape the
// window exists to avoid. So `9:00-17:00` — what a copy-paste from a ticket
// produces — stops the kit rather than quietly becoming no window at all.
//
// An explicitly EMPTY value is no window, because that is what the flag's own
// doc means by disabling it, and a zero-width one is refused for the reason
// rlymesh.WorkWindow.check gives in its own words: a window nobody set is a
// nil *WorkWindow, not a window of no hours.
func rlyWorkWindow(set bool, value string) (*rlymesh.WorkWindow, error) {
	if !set {
		return nil, nil
	}
	start, end, err := parseHourWindow(value)
	switch {
	case err == nil:
		return &rlymesh.WorkWindow{Start: start, End: end}, nil
	case errors.Is(err, errHourWindowUnset):
		return nil, nil
	default:
		return nil, fmt.Errorf("-work-hours %q: %w — the relay transport will not start on a window it cannot read, "+
			"because the alternative is holding a relay allocation around the clock", value, err)
	}
}

// rlyWorkWindowFor is rlyWorkWindow with the same Fatal/Warn split install
// applies to a signaling channel it cannot build, and for the same reason: the
// difference between the two relay modes is the TCP leg.
//
// Under -transport rly a window that does not parse is fatal, for the reason
// rlyWorkWindow gives: there is no other transport, and the alternative — no
// window — is a host holding a TURN allocation to public infrastructure around
// the clock, which is the exact shape the window exists to avoid. Under
// -transport rly+tcp the TCP leg still works, so the same typo would kill a
// kit that would have kept running, over a flag the beacon in the same binary
// merely warns about (applyHourWindows). So the bridge warns and runs
// ungated, which is also what install does one step later for a channel it
// cannot build.
//
// The warning is loud on purpose. An ungated relay leg on a bridge kit is
// still an allocation held outside the hours somebody asked for, and the only
// thing worse than that is it happening silently.
func rlyWorkWindowFor(mode node.TransportMode, set bool, value string) (*rlymesh.WorkWindow, error) {
	w, err := rlyWorkWindow(set, value)
	if err == nil {
		return w, nil
	}
	if mode == node.TransportRly {
		return nil, err
	}
	logger.Warn("%v — the bridge keeps its TCP leg and the relay transport runs UNGATED, so it may hold an allocation outside the hours you meant", err)
	return nil, nil
}

// configure parses -transport and copies the transport settings into cfg.
//
// The overlay lists are refused under a non-overlay transport: they would be
// ignored, and a kit that believes it is peering while it runs on TCP is the
// same quiet fallback a mistyped -transport used to be. The five relay flags
// are refused the same way and for the same reason, through rly.
//
// IT TAKES THE FLAG-SET MAP, which the overlay half did not need. The three
// overlay lists default to empty, so "was this asked for" is readable off the
// value; four of the five relay flags have a meaningful default and it is not.
// The map is flag.Visit's, and a nil one reads as "nothing was given
// explicitly", which is the right answer for a caller that only wants the
// value parse.
func (t transportFlags) configure(set map[string]bool, cfg *node.NodeConfig) error {
	mode, err := parseTransport(*t.mode)
	if err != nil {
		return err
	}
	peers, listen, allow := splitCSV(*t.peer), splitCSV(*t.listen), splitCSV(*t.allow)
	if !isOverlayTransport(mode) && len(peers)+len(listen)+len(allow) > 0 {
		return fmt.Errorf("-ovl-peer, -ovl-listen and -ovl-allow need -transport ovl or ovl+tcp, not %q", strings.ToLower(strings.TrimSpace(*t.mode)))
	}
	// The value is discarded here on purpose: this call is for the refusal,
	// so that a bad relay flag dies on the same path and at the same moment a
	// bad -transport does. main calls rly again for the value.
	if _, err := t.rly(set, mode); err != nil {
		return err
	}
	cfg.Transport = mode
	cfg.YggPeers = peers
	cfg.YggListen = listen
	cfg.YggAllow = allow
	cfg.YggSessionIdle = *t.idle
	return nil
}

// early is the half of the transport check that runs before the profile is
// read, so a typo dies before the profile load, DoH and cover DNS. It checks
// only what the profile cannot change: the -transport value as it stands (a
// typo, or a bad baked default), and, when -transport was given explicitly,
// its clash with explicit -ovl-* lists or -rly-* settings. An -ovl-* list or
// an -rly-* setting with no -transport is left alone here: the profile may
// still supply its transport.
//
// IT DROPS THE CHANNEL KNOWLEDGE, which is the one thing rly checks that the
// profile CAN change: -poll-url and -teams-poll are both filled from the
// profile after this runs, so a kit whose profile supplies the channel its
// -rly-signal names must not die here. resolve checks them, which is after the
// profile and still a long way before the allocation.
func (t transportFlags) early(set map[string]bool) error {
	if !set["transport"] {
		_, err := parseTransport(*t.mode)
		return err
	}
	return t.withChannels(rlyChannels{}).configure(set, &node.NodeConfig{})
}

// resolve fills each transport flag not given on the command line (set, from
// flag.Visit) from the profile, then parses the result with configure, so
// there is one parser for both sources. prof is nil when no profile is loaded.
//
// An explicit flag overrides that flag and nothing else. An explicit
// -transport overrides the profile's transport; the profile's ovl_* settings
// still apply when the resulting transport is an overlay mode, and are dropped
// when it is classic. The profile's rly_* settings follow the same rule
// against the relay pair, which is what makes those five profile fields real
// rather than decoration (pkg/evasion's
// TestEveryProfileNetworkKnobIsReadByTheImplant is the guard that says so).
//
// A PROFILE-SUPPLIED RELAY SETTING IS MARKED IN THE FLAG-SET MAP, in a copy,
// and that is the one subtlety here. The map is how rly tells "the operator
// asked for this" from "this is the flag's own default", because four of the
// five relay flags have a meaningful default (rlyGiven says so in its own
// words) — and a profile is as much an instruction as a flag. Without the
// mark, a profile carrying rly_idle_ms beside rly_lifetime: persistent would
// have its window silently zeroed instead of refused, which is exactly the
// quiet fallback this transport may not have. The copy is so the caller's own
// map, which records what the COMMAND LINE gave, is not rewritten underneath
// it.
//
// The profile is first validated on its own terms, whatever the command line
// says: an unknown transport, or ovl_* lists or rly_* settings beside a
// transport of the other family, is a malformed file, and an unrelated flag
// does not make it valid. Those errors, like every error that comes from the
// profile, start with "profile: ".
func (t transportFlags) resolve(set map[string]bool, prof *evasion.NetworkConfig) (node.NodeConfig, error) {
	var cfg node.NodeConfig
	if prof == nil {
		return cfg, t.configure(set, &cfg)
	}
	lists := len(prof.OvlPeers)+len(prof.OvlListen)+len(prof.OvlAllow) > 0
	relay := profileRlyFields(prof)
	if own := strings.TrimSpace(prof.Transport); own != "" {
		pm, err := parseTransport(own)
		if err != nil {
			return cfg, fmt.Errorf("profile: unknown transport %q (valid: %s)", prof.Transport, validTransportNames)
		}
		if lists && !isOverlayTransport(pm) {
			return cfg, fmt.Errorf("profile: ovl_peers, ovl_listen and ovl_allow need transport ovl or ovl+tcp, but the profile's transport is %q", strings.ToLower(own))
		}
		if len(relay) > 0 && !isRelayTransport(pm) {
			return cfg, fmt.Errorf("profile: %s need transport rly or rly+tcp, but the profile's transport is %q",
				strings.Join(relay, ", "), strings.ToLower(own))
		}
		if !set["transport"] {
			*t.mode = own
		}
	}
	mode, err := parseTransport(*t.mode)
	if err != nil {
		return cfg, err
	}
	switch {
	case isOverlayTransport(mode):
		fill := func(name string, dst *string, v []string) {
			if !set[name] && len(v) > 0 {
				*dst = strings.Join(v, ",")
			}
		}
		fill("ovl-peer", t.peer, prof.OvlPeers)
		fill("ovl-listen", t.listen, prof.OvlListen)
		fill("ovl-allow", t.allow, prof.OvlAllow)
		if !set["ovl-idle"] && prof.OvlIdleMs > 0 {
			*t.idle = time.Duration(prof.OvlIdleMs) * time.Millisecond
		}
	case isRelayTransport(mode):
		set = t.fillRly(set, prof)
	case lists && !set["transport"]:
		// The profile names no transport, and nothing on the command line
		// chose one: its lists would land on the classic default.
		return cfg, fmt.Errorf("profile: ovl_peers, ovl_listen and ovl_allow need transport ovl or ovl+tcp; the profile sets none and the default is %q", strings.ToLower(strings.TrimSpace(*t.mode)))
	case len(relay) > 0 && !set["transport"]:
		// The same mistake for the relay half: settings that would tune an
		// allocation the resulting transport never takes.
		return cfg, fmt.Errorf("profile: %s need transport rly or rly+tcp; the profile sets none and the default is %q",
			strings.Join(relay, ", "), strings.ToLower(strings.TrimSpace(*t.mode)))
	}
	return cfg, t.configure(set, &cfg)
}

// profileRlyFields names the relay settings a profile carries, in the order the
// rascal defines their flags, and using the PROFILE's field names rather than
// the flags': an error about a malformed profile has to name what the operator
// would have to edit.
//
// It is the mirror of pkg/evasion's own rlySettingsSet, and deliberately a
// second copy rather than an exported helper: the two answer the same question
// for two different audiences — the linter reports fields to a builder, this
// reports fields in a refusal — and the strings differ in neither case by
// accident. A profile field has no default, so its zero value IS unset and the
// question needs no flag-set map on this side.
func profileRlyFields(prof *evasion.NetworkConfig) []string {
	var out []string
	for _, r := range []struct {
		field string
		set   bool
	}{
		{"rly_host", strings.TrimSpace(prof.RlyHost) != ""},
		{"rly_lifetime", strings.TrimSpace(prof.RlyLifetime) != ""},
		{"rly_idle_ms", prof.RlyIdleMs > 0},
		{"rly_signal", strings.TrimSpace(prof.RlySignal) != ""},
		{"rly_anytime", prof.RlyAnytime},
	} {
		if r.set {
			out = append(out, r.field)
		}
	}
	return out
}

// fillRly copies the profile's relay settings into the flags the operator did
// not give, and returns the flag-set map with each filled flag marked.
//
// THE RETURN VALUE IS THE POINT, not a convenience. See resolve: the mark is
// what makes a profile count as having asked, so that rly refuses an idle
// window on a persistent posture instead of zeroing it, and so that a bad
// combination arriving by profile dies on the same path as the same
// combination arriving by flag. The map is copied rather than mutated because
// the caller's map is the record of what the COMMAND LINE gave and other
// checks still read it as that.
func (t transportFlags) fillRly(set map[string]bool, prof *evasion.NetworkConfig) map[string]bool {
	out := make(map[string]bool, len(set)+5)
	for k, v := range set {
		out[k] = v
	}
	mark := func(name string) { out[name] = true }

	if !set["rly-host"] {
		if v := strings.TrimSpace(prof.RlyHost); v != "" {
			*t.rlyHost = v
			mark("rly-host")
		}
	}
	if !set["rly-lifetime"] {
		if v := strings.TrimSpace(prof.RlyLifetime); v != "" {
			*t.rlyLifetime = v
			mark("rly-lifetime")
		}
	}
	if !set["rly-idle"] && prof.RlyIdleMs > 0 {
		*t.rlyIdle = time.Duration(prof.RlyIdleMs) * time.Millisecond
		mark("rly-idle")
	}
	if !set["rly-signal"] {
		if v := strings.TrimSpace(prof.RlySignal); v != "" {
			*t.rlySignal = v
			mark("rly-signal")
		}
	}
	// A false rly_anytime is not a setting: the flag's own default is false,
	// and marking it would turn "the profile does not mention it" into "the
	// operator asked for no bypass", which under a non-relay transport would
	// be a refusal over a field nobody wrote.
	if !set["rly-anytime"] && prof.RlyAnytime {
		*t.rlyAnytime = true
		mark("rly-anytime")
	}
	return out
}
