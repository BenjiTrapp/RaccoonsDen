package evasion

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// NetworkConfig is the malleable-C2 / network-shaping surface of a Profile.
//
// Where the host-side sections (Launch/Disguise/Telemetry/Runtime) describe how
// the implant hides ON the host, NetworkConfig describes how its beacon looks ON
// THE WIRE: the HTTP identity it presents, the URIs it polls, its timing/jitter,
// and its channel hardening.
//
// Honesty contract (mirrors the rest of Profile): a NetworkConfig is a
// declarative, operator-side artifact consumed two ways.
//
//  1. The /evasion builder turns the flag-backed knobs (poll URL/intervals/
//     endpoints/long-poll, TLS-mimic SNI, gatekeeper, cover-site, obfs) into a
//     concrete rascal launch line via RascalFlags().
//  2. The HTTP-identity + timing knobs — UserAgent, TLSHello and Headers — are
//     carried in the profile FILE and applied when the beacon is launched with
//     `rascal -profile <file.yaml>` (ADV-6): the polling client threads them into
//     pkg/transport/uroundtrip.go (ClientHello + User-Agent) and
//     pkg/polling/mimicry.go (request headers). They are NO LONGER advisory when
//     a profile file is loaded — see RestGaps() for the precise, per-launch-path
//     wording.
//
// Reloading a running agent, two ways: (1) on Unix a SIGHUP re-reads the profile
// file and live-swaps the HTTP identity (UA / uTLS hello / headers) AND the
// beacon cadence (poll fence, ±jitter, log-normal σ/cap, burst, activity
// schedule) via pkg/polling UpdateIdentity/UpdateTiming; (2) the signed `retime`
// peer command pushes a cadence change over the mesh to a running agent with no
// local profile file / no SIGHUP (e.g. Windows) — no restart in either case.
// Residual: `retime` reshapes the *cadence* only, not the HTTP identity (that
// path stays SIGHUP / kit-bake), and needs a live polling beacon (-poll-url).
type NetworkConfig struct {
	// ── HTTP identity ──
	// UserAgent is the beacon's User-Agent. Empty => the built-in Chrome UA.
	// Applied via `rascal -profile <file>` (ADV-6); see the type doc / RestGaps.
	UserAgent string `json:"user_agent,omitempty" yaml:"user_agent,omitempty"`
	// TLSHello selects the uTLS ClientHello to mimic: chrome|firefox|safari|edge|
	// ios|randomized. Empty => HelloChrome.
	TLSHello string `json:"tls_hello,omitempty" yaml:"tls_hello,omitempty"`
	// Headers are extra/override request headers blended with the cover profile.
	Headers map[string]string `json:"headers,omitempty" yaml:"headers,omitempty"`

	// ── Callback URIs ── (all flag-backed)
	// PollURL is the base callback endpoint (rascal -poll-url).
	PollURL string `json:"poll_url,omitempty" yaml:"poll_url,omitempty"`
	// Endpoints are additional URI paths rotated across polls (rascal
	// -poll-endpoints) — cover URIs that blend with the pretext host.
	Endpoints []string `json:"endpoints,omitempty" yaml:"endpoints,omitempty"`
	// TLSMimicSNI is the SNI to present on the beacon TLS leg (rascal -tls-mimic).
	TLSMimicSNI string `json:"tls_mimic_sni,omitempty" yaml:"tls_mimic_sni,omitempty"`

	// ── Timing / jitter ── (flag-backed)
	// PollMinMs / PollMaxMs bound the randomized inter-poll sleep, milliseconds
	// (rascal -poll-min / -poll-max). Zero => rascal default (5s / 30s).
	PollMinMs int `json:"poll_min_ms,omitempty" yaml:"poll_min_ms,omitempty"`
	PollMaxMs int `json:"poll_max_ms,omitempty" yaml:"poll_max_ms,omitempty"`
	// PollJitterPct is an EXTRA randomness band applied on top of the
	// [PollMinMs, PollMaxMs] fence (rascal -poll-jitter): after a delay is drawn
	// uniformly inside the fence, it is nudged by ±PollJitterPct percent, so the
	// effective delay can fall OUTSIDE the fence. This smears the two hard fence
	// edges — which would otherwise be a detectable min/max clamp in inter-beacon
	// timing — into a soft distribution. 0 => disabled (fence edges are hard).
	// Range 0..100; the jittered delay is floored at 100ms.
	PollJitterPct int `json:"poll_jitter_pct,omitempty" yaml:"poll_jitter_pct,omitempty"`

	// ── Human-jitter shaping (blueprint Sprint 2.x) ──
	// After the fence draw + ±PollJitterPct smear, the inter-poll delay is shaped
	// by a LOG-NORMAL human-browsing model (the empirically observed shape of real
	// browser HTTP timing) instead of a flat/uniform gap — defeating the KS-test /
	// entropy / heavy-tail statistical beacon detection uniform & bi-modal jitter
	// fail.
	//
	// JitterSigma is the log-normal σ (rascal -jitter-sigma): the spread/tail width.
	// 0 => rascal default 0.6. Lower (~0.3) is tighter/faster-reacting, higher
	// (~0.9) is broader/stealthier-but-slower. Range 0..3.
	JitterSigma float64 `json:"jitter_sigma,omitempty" yaml:"jitter_sigma,omitempty"`
	// JitterMaxMul hard-caps the multiplier so a tail draw can't blow the delay out
	// (rascal -jitter-max). 0 => rascal default 15×. Range 1..100.
	JitterMaxMul float64 `json:"jitter_max_mul,omitempty" yaml:"jitter_max_mul,omitempty"`
	// JitterBurst enables the burst simulator (rascal -jitter-burst): occasional
	// runs of 3–8 rapid polls (200ms–3s) modelling "user opens five tabs then
	// reads", so the traffic has the bursts real browsing shows. These bursts run
	// BELOW the poll_min floor by design.
	JitterBurst bool `json:"jitter_burst,omitempty" yaml:"jitter_burst,omitempty"`

	// ── Activity schedule (local hour-of-day cadence scaling) ──
	// The beacon runs at the drawn rate during WORK/office hours, ×1.5 in the
	// shoulder hours, and ×2 during the SLEEP window (browsers go quiet overnight).
	// Windows are [start,end) on a local 0–23 clock and MAY wrap midnight (sleep
	// 22→6). A window whose start == end is UNSET; leaving all four zero uses the
	// rascal default schedule (work 08–20, sleep 22–06). rascal -work-hours /
	// -sleep-hours ("start-end").
	WorkHoursStart int `json:"work_hours_start,omitempty" yaml:"work_hours_start,omitempty"`
	WorkHoursEnd   int `json:"work_hours_end,omitempty" yaml:"work_hours_end,omitempty"`
	SleepStart     int `json:"sleep_start,omitempty" yaml:"sleep_start,omitempty"`
	SleepEnd       int `json:"sleep_end,omitempty" yaml:"sleep_end,omitempty"`

	// LongPoll holds requests open server-side when supported (rascal -poll-long).
	LongPoll bool `json:"long_poll,omitempty" yaml:"long_poll,omitempty"`

	// ── Channel hardening ── (flag-backed)
	// Gatekeeper enables active-probing resistance (rascal -gatekeeper).
	Gatekeeper bool `json:"gatekeeper,omitempty" yaml:"gatekeeper,omitempty"`
	// CoverSite is the benign site served to unauthenticated probes
	// (rascal -cover-site; default "static").
	CoverSite string `json:"cover_site,omitempty" yaml:"cover_site,omitempty"`
	// Obfs enables AES-CTR wire obfuscation of the transport payload
	// (rascal -obfs); requires the mesh PSK on both ends.
	Obfs bool `json:"obfs,omitempty" yaml:"obfs,omitempty"`

	// TeamsPollMs enables the covert Teams-log command channel (pkg/teamsc2):
	// the rascal tail-follows Teams' LOCAL message log for PSK-sealed commands
	// at this cadence, milliseconds (rascal -teams-poll). Zero => disabled.
	// Receive side has zero inbound network traffic; results return over the
	// mesh. Windows-only and requires the operator to provision a Teams chat +
	// delegated Graph token (see RestGaps).
	TeamsPollMs int `json:"teams_poll_ms,omitempty" yaml:"teams_poll_ms,omitempty"`

	// ── Mesh transport ── (flag-backed)
	// Transport selects how the rascal reaches the mesh (rascal -transport):
	// tcp|ws|both|ovl|ovl+tcp|rly|rly+tcp. Empty => unspecified: nothing is
	// emitted and the binary's own default stands (tcp, or a kitgen-baked
	// transport). Any set value is emitted, tcp included, so it beats a baked
	// transport. ovl is exclusive (no TCP/WS listeners at all); ovl+tcp bridges
	// the overlay and plain TCP into one mesh, and rly/rly+tcp are the same
	// pair over a relay allocation. All four need the mesh PSK and NO
	// TLSMimicSNI — the rascal refuses to start otherwise — plus a binary built
	// with the matching tag: -tags meshalt for the overlay pair, -tags relayalt
	// for the relay pair. An unknown value is fatal at startup, never a quiet
	// fallback to TCP, and Lint reports it as an error.
	Transport string `json:"transport,omitempty" yaml:"transport,omitempty"`
	// OvlPeers are overlay peering URIs, each pinning its remote with ?key=<hex>
	// (rascal -ovl-peer). Only meaningful under an overlay Transport; set under
	// any other the rascal refuses to start.
	//
	// EMPTY IN EVERY SHIPPED PRESET, ON PURPOSE. A peering URI records the
	// operator's host and the key pin of its endpoint, and a profile is baked
	// into the built artefact: a recovered sample would then name the
	// infrastructure. A deployed kit takes its peering from the PSK-sealed dead
	// drop instead. The field exists for local testing and for a hub's
	// hub-to-hub links; Lint warns when it is set on an overlay profile.
	OvlPeers []string `json:"ovl_peers,omitempty" yaml:"ovl_peers,omitempty"`
	// OvlListen are overlay link listen URIs, e.g. quic://0.0.0.0:0 or
	// tls://0.0.0.0:443 (rascal -ovl-listen). Only meaningful under an overlay
	// Transport. Empty => the node dials out only. wss:// is DIAL-ONLY: the
	// overlay refuses to listen on it, and Lint reports that as an error.
	OvlListen []string `json:"ovl_listen,omitempty" yaml:"ovl_listen,omitempty"`
	// OvlAllow are the hex node keys admitted to an inbound peering (rascal
	// -ovl-allow). Empty => any holder of the mesh PSK. Only meaningful under an
	// overlay Transport.
	OvlAllow []string `json:"ovl_allow,omitempty" yaml:"ovl_allow,omitempty"`
	// OvlIdleMs is the overlay session idle timeout (rascal -ovl-idle). 0 =>
	// the rascal default (10m). Only meaningful under an overlay Transport;
	// under any other it is dropped, not refused.
	OvlIdleMs int `json:"ovl_idle_ms,omitempty" yaml:"ovl_idle_ms,omitempty"`

	// ── Relay transport ── (flag-backed)
	//
	// The five below tune a relay allocation and are only meaningful under
	// Transport rly or rly+tcp. Under any other the rascal REFUSES to start
	// rather than ignoring them, overlay transports included, and Lint reports
	// each as an error: a kit that believed it was on a work-hours-gated burst
	// while it ran on TCP is the same quiet fallback a mistyped transport used
	// to be. Unlike the rascal's flags, "was this asked for" is readable
	// straight off a profile field, because a profile's zero value IS unset —
	// which is why no flag-set map appears anywhere in this file.

	// RlyHost overrides the relay front end the transport allocates on (rascal
	// -rly-host). EMPTY IS THE RIGHT ANSWER and the only one a shipped preset
	// carries: the mesh reads empty as the host the build was compiled with,
	// which keeps that hostname behind the relayalt build tag along with the
	// rest of the relay API strings.
	//
	// IT IS NOT MERELY A DEFAULT, it is the reason the tag exists. The
	// hostname is the strongest YARA material this feature produces, and a
	// profile is baked into the built artefact (kitgen --profile), so a host
	// written here arrives in the string table of an UNTAGGED build too — the
	// one thing the tag is there to prevent. Lint warns when it is set. Keep
	// it for pointing a lab run at a different partition, nothing else.
	RlyHost string `json:"rly_host,omitempty" yaml:"rly_host,omitempty"`
	// RlyLifetime is the allocation posture: burst|persistent (rascal
	// -rly-lifetime). Empty => the rascal's own default, burst. An unknown
	// value is fatal at startup, never a quiet fallback, and Lint reports it
	// as an error.
	//
	// BURST IS THE QUIET ONE, which is the opposite of the intuition and the
	// reason this field has a paragraph. A burst holds one allocation per
	// pairing and releases it after RlyIdleMs; persistent holds one
	// continuously and retakes it when the credential lapses, so the node is
	// dialable. A host holding an allocation to a conferencing relay around
	// the clock while sitting in no meeting is the anomaly: traffic of that
	// kind is bursty and correlated with a calendar, and a flat always-on flow
	// is not shaped like it. So persistent wants a work-hours window, and Lint
	// warns when it has none.
	RlyLifetime string `json:"rly_lifetime,omitempty" yaml:"rly_lifetime,omitempty"`
	// RlyIdleMs releases a BURST allocation after this long with no traffic on
	// it, milliseconds (rascal -rly-idle). 0 => the rascal default (2m).
	//
	// It is REFUSED, not ignored, under rly_lifetime persistent, and Lint
	// reports the pair as an error because the rascal will not start on it: a
	// persistent allocation is held until the credential reaches its stated
	// ceiling and not until the traffic stops, and one that silently dropped
	// after an idle window would look like a relay that had stopped answering.
	RlyIdleMs int `json:"rly_idle_ms,omitempty" yaml:"rly_idle_ms,omitempty"`
	// RlySignal is how two peers exchange relayed addresses: mesh|site|poll|log
	// (rascal -rly-signal). Empty => the rascal's own default, mesh. An unknown
	// value is fatal at startup and Lint reports it as an error.
	//
	// mesh pushes the rendezvous over a mesh stream the two peers already
	// share: it puts nothing of this deployment into anyone else's storage,
	// and it needs a path to the partner already, so it is the channel for
	// moving a WORKING pairing onto the relay. site, poll and log ride the
	// trusted-site, HTTPS-polling and local-message-log channels the kit
	// already has; the first two are the bootstrap-capable ones and log is
	// inbound only, so it pairs with another channel for the answer leg.
	// Naming a channel the kit does not have is refused at launch with the
	// channel named — before any allocation, not after one has been taken on
	// public infrastructure and abandoned.
	RlySignal string `json:"rly_signal,omitempty" yaml:"rly_signal,omitempty"`
	// RlyAnytime ignores the work-hours window for the relay transport only
	// (rascal -rly-anytime), which is the operator accepting the round-the-
	// clock allocation deliberately. The override is announced in the log:
	// overriding an explicit instruction without leaving a trace would be the
	// worst of both.
	RlyAnytime bool `json:"rly_anytime,omitempty" yaml:"rly_anytime,omitempty"`
}

// ChromeUA mirrors the built-in beacon User-Agent baked into
// pkg/transport/uroundtrip.go (ChromeUserAgent). It is duplicated here as a
// plain constant so the evasion package does not take an import dependency on
// the transport package for a preset default; keep the Chrome major aligned.
const ChromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"

// knownHellos is the recognized uTLS ClientHello mimic set for TLSHello. An
// unrecognized value lints as a warning and falls back to Chrome at runtime.
var knownHellos = map[string]bool{
	"": true, "chrome": true, "chromium": true, "firefox": true,
	"safari": true, "edge": true, "ios": true, "randomized": true,
}

// knownTransports is the rascal's -transport set, in the order its error lists
// them. Keep it aligned with the rascal's transport table; a value outside it is
// fatal at startup.
//
// rly and rly+tcp are the relay pair, tuned by the five rly_* fields on
// NetworkConfig. Only rly_host is left out of every shipped preset, for the
// reason its own doc gives: a profile is baked into the artefact, so a relay
// hostname written into one lands in an untagged build's string table.
var knownTransports = []string{"tcp", "ws", "both", "ovl", "ovl+tcp", "rly", "rly+tcp"}

// knownRlyLifetimes and knownRlySignals are the rascal's -rly-lifetime and
// -rly-signal sets, each in the order its error lists them. Keep them aligned
// with rascal/transport_flags.go; a value outside either is fatal at startup,
// never a quiet fallback to the flag's default, so Lint reports it as an error.
//
// THEY ARE NOW EXPORTED, and the condition under which the earlier version of
// this comment said they should not be is the reason: it said they stay
// unexported because, unlike -transport, "these two have no such second
// consumer to keep honest". They have one. The controller's guided relay
// surface (controller/rlysteps.go) OFFERS these values as the choices for two
// of its four steps, and a copy of them there would be a FOURTH list of the
// same strings — kitgen and the rascal each keep one for their own audience,
// which is deliberate and documented, but a fourth that nothing holds equal
// would simply stop offering a channel the rascal had gained.
var (
	knownRlyLifetimes = []string{"burst", "persistent"}
	knownRlySignals   = []string{"mesh", "site", "poll", "log"}
)

// KnownRlyLifetimes and KnownRlySignals return the two relay enums in the order
// the rascal's errors list them. They exist so a surface that OFFERS the values
// to an operator reads them from here instead of carrying a copy; like
// KnownTransports they are not general-purpose API, and nothing parses with
// them — an unknown value is still refused by Lint, with its own reason.
func KnownRlyLifetimes() []string { return slices.Clone(knownRlyLifetimes) }
func KnownRlySignals() []string   { return slices.Clone(knownRlySignals) }

// rlyLifetimePersistent is the one lifetime token this file has to compare
// against rather than merely recognize: it is the posture that refuses an idle
// window and the one that wants a work-hours window.
const rlyLifetimePersistent = "persistent"

// KnownTransports returns the transport names a profile may carry, in the
// order the rascal's error lists them. It exists so the rascal's own transport
// table can be checked against it (TestTransportNames_MatchTheProfileFramework);
// it is not general-purpose API, and the rascal does not parse with it.
func KnownTransports() []string { return slices.Clone(knownTransports) }

// normTransport folds a Transport the way the rascal parses -transport: case and
// surrounding space are ignored. Empty stays empty and means UNSPECIFIED, not
// tcp: a profile that leaves transport empty takes it from a flag or a kitgen
// bake, as the rascal does (see resolve in rascal/transport_flags.go).
func normTransport(t string) string {
	return strings.ToLower(strings.TrimSpace(t))
}

func isOverlayTransport(t string) bool {
	t = normTransport(t)
	return t == "ovl" || t == "ovl+tcp"
}

// isRelayTransport reports whether t carries the mesh over a relay allocation.
// The two families are mutually exclusive at the rascal, so this predicate and
// isOverlayTransport are both consulted before any family's own settings are
// judged.
func isRelayTransport(t string) bool {
	t = normTransport(t)
	return t == "rly" || t == "rly+tcp"
}

// validateNetwork enforces only the hard, internally-inconsistent errors (the
// soft advisory checks live in Lint). Called from Profile.Validate.
func (n *NetworkConfig) validate(profileName string) error {
	if n.PollMinMs < 0 || n.PollMaxMs < 0 || n.TeamsPollMs < 0 || n.OvlIdleMs < 0 || n.RlyIdleMs < 0 {
		return fmt.Errorf("evasion profile %q: network poll intervals, ovl_idle_ms and rly_idle_ms must be non-negative", profileName)
	}
	if n.PollMinMs > 0 && n.PollMaxMs > 0 && n.PollMinMs > n.PollMaxMs {
		return fmt.Errorf("evasion profile %q: network poll_min_ms (%d) > poll_max_ms (%d)", profileName, n.PollMinMs, n.PollMaxMs)
	}
	if n.PollJitterPct < 0 || n.PollJitterPct > 100 {
		return fmt.Errorf("evasion profile %q: network poll_jitter_pct (%d) must be within 0..100", profileName, n.PollJitterPct)
	}
	if n.JitterSigma < 0 || n.JitterSigma > 3 {
		return fmt.Errorf("evasion profile %q: network jitter_sigma (%g) must be within 0..3", profileName, n.JitterSigma)
	}
	if n.JitterMaxMul != 0 && (n.JitterMaxMul < 1 || n.JitterMaxMul > 100) {
		return fmt.Errorf("evasion profile %q: network jitter_max_mul (%g) must be 0 (default) or within 1..100", profileName, n.JitterMaxMul)
	}
	for _, h := range []struct {
		name string
		v    int
	}{{"work_hours_start", n.WorkHoursStart}, {"work_hours_end", n.WorkHoursEnd}, {"sleep_start", n.SleepStart}, {"sleep_end", n.SleepEnd}} {
		if h.v < 0 || h.v > 23 {
			return fmt.Errorf("evasion profile %q: network %s (%d) must be a local hour within 0..23", profileName, h.name, h.v)
		}
	}
	return nil
}

// LintSeverity classifies a lint finding.
type LintSeverity string

const (
	LintError LintSeverity = "error"
	LintWarn  LintSeverity = "warn"
	LintInfo  LintSeverity = "info"
)

// LintFinding is one malleable-profile advisory. Findings never refuse a build;
// they surface OpSec smells the operator should confirm (fingerprint incoherence,
// loud timing, plaintext callbacks) — warnings, not refusals, per the OpSec
// defaults.
type LintFinding struct {
	Severity LintSeverity `json:"severity"`
	Field    string       `json:"field"`
	Message  string       `json:"message"`
}

// botUAPattern flags User-Agents that obviously are not a browser.
var botUATokens = []string{"curl/", "wget", "python-requests", "python-urllib", "go-http-client", "libwww", "okhttp", "java/", "postmanruntime"}

// Lint runs the malleable-profile linter: coherence and OpSec-smell checks over
// the network shaping. It returns findings ordered error → warn → info. This is
// the honesty/advisory layer the reference TrashPandaPaws profile linter inspired;
// it deliberately does not block, matching the framework's warnings-not-refusals
// posture.
func (n *NetworkConfig) Lint() []LintFinding {
	var f []LintFinding
	add := func(sev LintSeverity, field, msg string) { f = append(f, LintFinding{sev, field, msg}) }

	// Timing.
	switch {
	case n.PollMinMs > 0 && n.PollMaxMs > 0 && n.PollMinMs > n.PollMaxMs:
		add(LintError, "poll_min_ms", fmt.Sprintf("poll_min_ms (%d) exceeds poll_max_ms (%d)", n.PollMinMs, n.PollMaxMs))
	case n.PollMinMs > 0 && n.PollMaxMs > 0 && n.PollMinMs == n.PollMaxMs:
		add(LintWarn, "poll_max_ms", "min==max: fixed-interval beacon has no jitter — a strong timing IOC")
	}
	if n.PollMaxMs > 0 && n.PollMaxMs < 1000 {
		add(LintWarn, "poll_max_ms", "sub-second polling is very loud and battery/network-visible")
	}
	if n.PollJitterPct > 0 && n.PollMinMs > 0 && n.PollMaxMs > 0 && n.PollMinMs == n.PollMaxMs {
		add(LintInfo, "poll_jitter_pct", fmt.Sprintf("fence is a single point but ±%d%% jitter still spreads the interval — consider widening the fence too", n.PollJitterPct))
	}
	if n.PollJitterPct > 75 {
		add(LintWarn, "poll_jitter_pct", fmt.Sprintf("very high jitter (±%d%%) can drive intervals near the 100ms floor — bursty traffic is itself an IOC", n.PollJitterPct))
	}
	if n.JitterSigma > 1.2 {
		add(LintWarn, "jitter_sigma", fmt.Sprintf("very wide σ (%g) yields frequent long tail draws — the beacon can go quiet for a long time (slow tasking)", n.JitterSigma))
	}
	if n.JitterBurst && n.PollMinMs > 0 {
		add(LintInfo, "jitter_burst", "burst mode fires runs of rapid polls BELOW the poll_min floor by design — realistic, but louder in short windows")
	}
	if n.WorkHoursStart != n.WorkHoursEnd && n.SleepStart != n.SleepEnd &&
		overlaps(n.WorkHoursStart, n.WorkHoursEnd, n.SleepStart, n.SleepEnd) {
		add(LintWarn, "sleep_start", "work-hours and sleep windows overlap — sleep wins in the overlap, which may not be what you intended")
	}

	// Callback transport.
	if strings.HasPrefix(strings.ToLower(n.PollURL), "http://") {
		add(LintWarn, "poll_url", "plaintext HTTP callback — beacon traffic is not TLS-wrapped; prefer https://")
	}

	// HTTP identity coherence.
	if n.UserAgent != "" {
		low := strings.ToLower(n.UserAgent)
		for _, tok := range botUATokens {
			if strings.Contains(low, tok) {
				add(LintWarn, "user_agent", "User-Agent looks like an automated client, not a browser — high-signal IOC")
				break
			}
		}
	}
	if !knownHellos[strings.ToLower(n.TLSHello)] {
		add(LintWarn, "tls_hello", fmt.Sprintf("unrecognized TLS hello %q — will fall back to Chrome at runtime", n.TLSHello))
	}
	if fam := uaFamily(n.UserAgent); fam != "" {
		if hf := helloFamily(n.TLSHello); hf != "" && hf != fam {
			add(LintWarn, "tls_hello", fmt.Sprintf("fingerprint incoherence: User-Agent says %s but tls_hello mimics %s — JA3/UA mismatch is detectable", fam, hf))
		}
	}

	// Headers.
	if _, ok := caseInsensitiveKey(n.Headers, "user-agent"); ok && n.UserAgent != "" {
		add(LintWarn, "headers", "User-Agent set both in headers and user_agent — the header will double or conflict")
	}
	if _, ok := caseInsensitiveKey(n.Headers, "host"); ok {
		add(LintWarn, "headers", "overriding Host manually can break SNI/Host coherence and stands out")
	}
	// A FIXED unique-looking value is a worse IOC than the missing header. Real
	// products that send a request id, trace id or bearer token generate a new
	// one per call; a constant one is a perfect correlator across every host in
	// the estate and across time. Use the {{uuid}} / {{hex:N}} placeholders,
	// which pkg/polling expands on every request.
	for k, v := range n.Headers {
		if looksLikeFixedToken(v) {
			add(LintWarn, "headers",
				fmt.Sprintf("header %q has a fixed unique-looking value (%s) — every beacon would "+
					"send the SAME one forever, which correlates them. Use {{uuid}} or {{hex:N}} "+
					"so it is regenerated per request, or drop the header: a missing optional "+
					"header is unremarkable, a constant unique one is a signature",
					k, shortVal(v)))
		}
		// Session state, which the shape test above cannot catch: a short cookie
		// ("session=ab12cd34") looks like nothing and is just as stale as a long
		// one. This belongs HERE rather than only in the Burp importer, because
		// it is a property of the PROFILE: a note shown once at import time
		// disappears on the next import while the header stays in the form.
		if strings.EqualFold(k, "cookie") {
			add(LintWarn, "headers",
				"a captured Cookie is session state, not identity: it will be expired by the "+
					"time the beacon runs, and until then it is a constant shared by every beacon "+
					"built from this profile")
		}
		if strings.EqualFold(k, "authorization") && !strings.Contains(v, "{{") {
			add(LintWarn, "headers",
				"a baked Authorization value is both a static signature and, against the real "+
					"service, a guaranteed 401 pattern no genuine client produces")
		}
	}

	// Channel hardening.
	if n.Gatekeeper && n.CoverSite == "" {
		add(LintWarn, "cover_site", "gatekeeper enabled without a cover_site — unauthenticated probes get no plausible response")
	}
	if n.Obfs {
		add(LintInfo, "obfs", "AES-CTR wire obfuscation requires the mesh PSK configured on both the agent and the operator")
	}

	// Mesh transport. Each error below is a configuration the rascal refuses to
	// start with, so the finding is an error and not a warning. An empty
	// transport is unspecified: the profile is partial and the transport comes
	// from a flag or a kitgen bake, so only the lists' own content is checked.
	//
	// TWO FAMILIES, MUTUALLY EXCLUSIVE. The overlay lists and the relay
	// settings each belong to one transport pair, and the rascal refuses
	// either family's settings outside its own pair — including under the
	// other family's transport. So each branch below that is not a family's
	// own transport refuses that family's settings, which is why the two
	// refusals are closures rather than inline loops: the overlay one is
	// needed in three branches and the relay one in four.
	tr := normTransport(n.Transport)
	lists := len(n.OvlPeers)+len(n.OvlListen)+len(n.OvlAllow) > 0
	// ovl_idle_ms is deliberately not in either list: the rascal's -ovl-idle
	// has a non-zero default, so it is dropped rather than refused under a
	// non-overlay transport. -rly-idle is refused, so rly_idle_ms is listed.
	refuseOvl := func() {
		for _, l := range []struct {
			field string
			set   bool
		}{{"ovl_peers", len(n.OvlPeers) > 0}, {"ovl_listen", len(n.OvlListen) > 0}, {"ovl_allow", len(n.OvlAllow) > 0}} {
			if l.set {
				add(LintError, l.field, fmt.Sprintf("%s is set but transport is %q — the rascal refuses the overlay lists outside transport ovl or ovl+tcp", l.field, tr))
			}
		}
	}
	refuseRly := func() {
		for _, r := range n.rlySettingsSet() {
			add(LintError, r, fmt.Sprintf("%s is set but transport is %q — the rascal refuses the relay settings outside transport "+
				"rly or rly+tcp rather than ignoring them: a kit that believed it was on a work-hours-gated burst while it ran on %q "+
				"would be the same quiet fallback a mistyped transport used to be", r, tr, tr))
		}
	}
	switch {
	case tr == "":
		if lists {
			add(LintInfo, "transport", "ovl_* settings with no transport: they apply only when the transport supplied by a flag or a kitgen bake is ovl or ovl+tcp; under a classic one the rascal refuses to start")
		}
		if len(n.rlySettingsSet()) > 0 {
			add(LintInfo, "transport", "rly_* settings with no transport: they apply only when the transport supplied by a flag or a kitgen bake is rly or rly+tcp; under any other one the rascal refuses to start rather than ignore them")
		}
	case !slices.Contains(knownTransports, tr):
		add(LintError, "transport", fmt.Sprintf("unknown transport %q (valid: %s) — the rascal refuses to start rather than fall back to TCP", n.Transport, strings.Join(knownTransports, ", ")))
	case isOverlayTransport(tr):
		if n.TLSMimicSNI != "" {
			add(LintError, "tls_mimic_sni", fmt.Sprintf("tls_mimic_sni is refused under transport %q — the rascal will not start. To look like web traffic, listen on tls://0.0.0.0:443 (peers dial it with ?sni=), or on ws:// behind a reverse proxy that terminates TLS", tr))
		}
		add(LintInfo, "transport", fmt.Sprintf("transport %q needs the mesh PSK (-psk) and a binary built with -tags meshalt; an untagged build cannot start it", tr))
		refuseRly()
	case isRelayTransport(tr):
		n.lintRly(add, tr)
		refuseOvl()
	default:
		refuseOvl()
		refuseRly()
	}
	// The lists' own content, wherever they may apply: an overlay transport,
	// or an unspecified one that may resolve to it.
	if tr == "" || isOverlayTransport(tr) {
		for _, l := range n.OvlListen {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(l)), "wss://") {
				add(LintError, "ovl_listen", fmt.Sprintf("%q: the overlay can dial wss:// but cannot listen on it — the rascal fails at startup. Listen on tls:// (peers dial it with ?sni=) or on ws:// behind a reverse proxy that terminates TLS", l))
				break
			}
		}
		if len(n.OvlPeers) > 0 {
			add(LintWarn, "ovl_peers", "a baked peering names the operator's host and pins its key inside the built artefact; a deployed kit should take its peering from the PSK-sealed dead drop. Acceptable for local testing and a hub's hub-to-hub links only")
		}
	}

	if len(f) == 0 {
		add(LintInfo, "network", "no OpSec smells detected — beacon shaping is internally coherent")
	}

	sort.SliceStable(f, func(i, j int) bool { return sevRank(f[i].Severity) < sevRank(f[j].Severity) })
	return f
}

// rlySettingsSet names the relay settings this profile actually asks for, in
// the order the rascal lists their flags.
//
// "Asks for" is readable straight off the value here, which it is NOT on the
// rascal's side: four of the five flags have a meaningful default, so the
// rascal needs flag.Visit's map to tell a given -rly-lifetime from the built-in
// one (rascal/transport_flags.go's rlyGiven says so in its own words). A
// profile field has no default — its zero value IS unset — so the question is
// answerable here with no extra state, and that difference is why this returns
// field names and not flag names.
func (n *NetworkConfig) rlySettingsSet() []string {
	var out []string
	for _, r := range []struct {
		field string
		set   bool
	}{
		{"rly_host", strings.TrimSpace(n.RlyHost) != ""},
		{"rly_lifetime", normTransport(n.RlyLifetime) != ""},
		{"rly_idle_ms", n.RlyIdleMs > 0},
		{"rly_signal", normTransport(n.RlySignal) != ""},
		{"rly_anytime", n.RlyAnytime},
	} {
		if r.set {
			out = append(out, r.field)
		}
	}
	return out
}

// lintRly is the relay half of the transport lint block, factored out only
// because it is long: it runs exactly once, from the isRelayTransport branch of
// Lint, and tr is that branch's already-normalized transport.
//
// Every error here is a configuration the rascal refuses to START on, matching
// the overlay half's rule. The two warnings are OpSec smells and not refusals,
// because the rascal runs perfectly well with either and the operator is the
// one who has to decide: that split (findings surface smells, validate refuses)
// is the house posture, not a softening.
//
// THE CITATION BEHIND THE INFO FINDING AT THE BOTTOM OF THIS FUNCTION, which
// that finding's text deliberately does NOT carry: Symantec, "Hidden in Teams"
// (2026-06-16), documenting Backdoor.Turn — a Go backdoor used in a DragonForce
// intrusion that takes an anonymous Teams visitor token, uses Microsoft's own
// TURN relay for connection setup and then runs a QUIC session to its C2. The
// spec quotes it at
// docs/superpowers/specs/2026-11-05-gjallarhorn-teams-relay-transport-design.md:42.
//
// It is here rather than in the string because rascal/main.go lints a loaded
// profile, so this text is linked into every rascal including untagged ones,
// and a stripped binary carries the string but not this comment. The
// requirement on the surface is that it name the dated publication and refuse
// to sell the transport as stealth — the finding does both, with the date and
// every substantive fact intact. The proper nouns add only the citation, whose
// readers are a developer in this file or an operator reading the builder pane;
// both can read this. What they cost is a ransomware crew's name sitting in a
// recovered sample from an authorised engagement, which is attribution-
// confusing material in an artefact whose premise is carrying nothing that
// reveals intent. TestLintInfoNamesTheDatedPublication pins the date and the
// "published, signatured" framing, which is the part that is load-bearing;
// nothing about the names is asserted, because they are not supposed to be
// there. Dropping a citation is not softening. Dropping a fact would be.
//
// PAIRED DETECTION FOR THIS TRANSPORT IS WRITTEN, AND ITS FALSE-POSITIVE RATE
// IS NOT: detection/sigma/teams_relay_credential_fetch.yml (the credential
// pair), detection/sigma/teams_relay_sibling_process.yml (the parent/child
// shape) and detection/yara/rly_artefact.yar (the build-tag string table) now
// ship beside the capability. What no text in this package may do is round
// that up: none of the three has been run against telemetry from an estate
// with real Teams users, so each is an assertion with no number beside it, and
// a surface that presented them as coverage would be the same defect as the
// "not written" clause they replaced, pointing the other way.
func (n *NetworkConfig) lintRly(add func(LintSeverity, string, string), tr string) {
	if n.TLSMimicSNI != "" {
		add(LintError, "tls_mimic_sni", fmt.Sprintf("tls_mimic_sni is refused under transport %q — the rascal will not start, because the mimic path "+
			"replaces the whole transport set and would wipe this transport with it. There is also nothing to point it at: the relay leg already "+
			"presents TLS to the relay front end on 443, and that is this transport's entire blending mechanism", tr))
	}

	lt := normTransport(n.RlyLifetime)
	if lt != "" && !slices.Contains(knownRlyLifetimes, lt) {
		add(LintError, "rly_lifetime", fmt.Sprintf("unknown rly_lifetime %q (valid: %s) — the rascal refuses to start rather than fall back to its default posture",
			n.RlyLifetime, strings.Join(knownRlyLifetimes, ", ")))
	}
	if sig := normTransport(n.RlySignal); sig != "" && !slices.Contains(knownRlySignals, sig) {
		add(LintError, "rly_signal", fmt.Sprintf("unknown rly_signal %q (valid: %s) — the rascal refuses to start rather than silently signal over "+
			"a channel nobody chose, which would be a sealed rendezvous published into a third party's storage the operator did not pick",
			n.RlySignal, strings.Join(knownRlySignals, ", ")))
	}

	if lt == rlyLifetimePersistent && n.RlyIdleMs > 0 {
		add(LintError, "rly_idle_ms", fmt.Sprintf("rly_idle_ms is a burst knob and is refused under rly_lifetime %s — the rascal will not start. "+
			"A persistent allocation is held until the credential reaches its stated ceiling, not until the traffic stops, and one that silently "+
			"dropped after an idle window would look like a relay that had stopped answering", rlyLifetimePersistent))
	}

	// A WINDOW IS "SET" WHEN start != end, which is how every other hour window
	// in this struct spells it and what RascalFlags emits on. rly_anytime
	// clears the warning because it is the operator saying out loud that they
	// accept the round-the-clock allocation — the rascal announces that
	// override in its log for the same reason.
	if lt == rlyLifetimePersistent && n.WorkHoursStart == n.WorkHoursEnd && !n.RlyAnytime {
		add(LintWarn, "rly_lifetime", fmt.Sprintf("rly_lifetime %s with no work_hours window holds a relay allocation around the clock, which is the "+
			"anomaly this transport is most likely to be caught by: traffic to a conferencing relay is bursty and correlated with a calendar, and a "+
			"flat always-on flow is not shaped like one. Set work_hours_start/work_hours_end here, or pass -work-hours at launch, or set rly_anytime "+
			"to say you meant it. The window is then enforced CONTINUOUSLY and not as an entry test, and the price is plain and intended: a %s node "+
			"is UNREACHABLE over this transport outside its window", rlyLifetimePersistent, rlyLifetimePersistent))
	}

	if strings.TrimSpace(n.RlyHost) != "" {
		add(LintWarn, "rly_host", "an rly_host override writes the relay front end's hostname into the profile, and a profile is baked into the built "+
			"artefact (kitgen --profile) — so the one string this transport's build tag exists to keep out of an untagged artefact arrives in it by "+
			"the profile instead. Leave it empty: the mesh reads empty as the host the build was compiled with. Acceptable for pointing a lab run at "+
			"a different partition, nothing else")
	}

	// The exposure, as an info so it reaches the builder's lint pane for EVERY
	// relay profile without the operator having to ask for it. The honesty
	// contract does not permit shipping this as a stealth win, so the lint pane
	// says what it is at the moment the transport is chosen rather than leaving
	// it to a document nobody opens.
	add(LintInfo, "transport", fmt.Sprintf("transport %q needs the mesh PSK (-psk) and a binary built with -tags relayalt; an untagged build cannot "+
		"start it. IT IS ALSO A PUBLISHED, SIGNATURED TECHNIQUE, not a stealth win: it was documented on 2026-06-16 by a commercial endpoint "+
		"vendor as a Go backdoor used in a ransomware intrusion that takes an anonymous visitor token and pairs through a conferencing provider's "+
		"own relay — which is what this transport does, to the packet. Signatures exist; the paired detection rules for it are WRITTEN AND SHIP "+
		"BESIDE IT — one on the credential pair this transport must issue, one on the sibling's parent/child shape — and THEIR FALSE-POSITIVE RATE "+
		"IS UNMEASURED, because there is no proxy or endpoint telemetry from an estate with real Teams users to measure them against. A rule with "+
		"no number beside it is an assertion, and writing them does not make this transport quieter; it makes the cost legible to the side that "+
		"has to find it. RestGaps() carries the full exposure and the measurement scope, and lintRly's doc comment carries the citation and the "+
		"three rule filenames", tr))
}

func sevRank(s LintSeverity) int {
	switch s {
	case LintError:
		return 0
	case LintWarn:
		return 1
	default:
		return 2
	}
}

// uaFamily classifies a User-Agent into a browser family for coherence checks.
func uaFamily(ua string) string {
	l := strings.ToLower(ua)
	switch {
	case l == "":
		return ""
	case strings.Contains(l, "firefox"):
		return "firefox"
	case strings.Contains(l, "edg/"):
		return "chrome" // Edge is Chromium — coherent with a Chrome hello
	case strings.Contains(l, "chrome") || strings.Contains(l, "chromium"):
		return "chrome"
	case strings.Contains(l, "safari"):
		return "safari"
	default:
		return ""
	}
}

// helloFamily normalizes a TLSHello value into a browser family.
func helloFamily(hello string) string {
	switch strings.ToLower(hello) {
	case "chrome", "chromium", "edge":
		return "chrome"
	case "firefox":
		return "firefox"
	case "safari", "ios":
		return "safari"
	default:
		return ""
	}
}

func caseInsensitiveKey(m map[string]string, key string) (string, bool) {
	for k, v := range m {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return "", false
}

// RascalFlags renders the NetworkConfig into the concrete rascal launch flags it
// maps onto. Only fields that have a standalone rascal flag are emitted; the
// HTTP-identity fields (UserAgent, TLSHello, Headers) are intentionally omitted
// because they have no decomposed flag by design — they travel in the profile
// FILE and are applied via `rascal -profile <file.yaml>` (see RestGaps). The
// result is an ordered, shell-appendable arg slice the /evasion builder shows so
// an operator can copy the exact launch line; when identity knobs are set the
// builder should also hand over the profile file for -profile.
func (n *NetworkConfig) RascalFlags() []string {
	var a []string
	if n.PollURL != "" {
		a = append(a, "-poll-url", n.PollURL)
	}
	if n.PollMinMs > 0 {
		a = append(a, "-poll-min", durStr(n.PollMinMs))
	}
	if n.PollMaxMs > 0 {
		a = append(a, "-poll-max", durStr(n.PollMaxMs))
	}
	if n.PollJitterPct > 0 {
		a = append(a, "-poll-jitter", strconv.Itoa(n.PollJitterPct))
	}
	if n.JitterSigma > 0 {
		a = append(a, "-jitter-sigma", strconv.FormatFloat(n.JitterSigma, 'g', -1, 64))
	}
	if n.JitterMaxMul > 0 {
		a = append(a, "-jitter-max", strconv.FormatFloat(n.JitterMaxMul, 'g', -1, 64))
	}
	if n.JitterBurst {
		a = append(a, "-jitter-burst")
	}
	// A window is "set" only when start != end (start==end is unset/default).
	if n.WorkHoursStart != n.WorkHoursEnd {
		a = append(a, "-work-hours", fmt.Sprintf("%d-%d", n.WorkHoursStart, n.WorkHoursEnd))
	}
	if n.SleepStart != n.SleepEnd {
		a = append(a, "-sleep-hours", fmt.Sprintf("%d-%d", n.SleepStart, n.SleepEnd))
	}
	if len(n.Endpoints) > 0 {
		a = append(a, "-poll-endpoints", strings.Join(n.Endpoints, ","))
	}
	if n.LongPoll {
		a = append(a, "-poll-long")
	}
	if n.TLSMimicSNI != "" {
		a = append(a, "-tls-mimic", n.TLSMimicSNI)
	}
	if n.Gatekeeper {
		a = append(a, "-gatekeeper")
	}
	// "static" is the rascal default; only emit an explicit, non-default cover-site.
	if n.CoverSite != "" && n.CoverSite != "static" {
		a = append(a, "-cover-site", n.CoverSite)
	}
	if n.Obfs {
		a = append(a, "-obfs")
	}
	if n.TeamsPollMs > 0 {
		a = append(a, "-teams-poll", durStr(n.TeamsPollMs))
	}
	// An unspecified transport emits nothing. An explicit one is the
	// operator's choice and is emitted, tcp included: leaving out an explicit
	// tcp would let a binary's baked transport run in its place. The lists
	// are emitted as they stand: under a classic transport the rascal refuses
	// them, and Lint reports that as an error.
	if tr := normTransport(n.Transport); tr != "" {
		a = append(a, "-transport", tr)
	}
	if len(n.OvlPeers) > 0 {
		a = append(a, "-ovl-peer", strings.Join(n.OvlPeers, ","))
	}
	if len(n.OvlListen) > 0 {
		a = append(a, "-ovl-listen", strings.Join(n.OvlListen, ","))
	}
	if len(n.OvlAllow) > 0 {
		a = append(a, "-ovl-allow", strings.Join(n.OvlAllow, ","))
	}
	if n.OvlIdleMs > 0 {
		a = append(a, "-ovl-idle", durStr(n.OvlIdleMs))
	}
	// The five relay settings, in the order the rascal defines their flags.
	// Emitted as they stand, like the overlay lists: under a non-relay
	// transport the rascal refuses them, and Lint reports that as an error
	// rather than this function quietly dropping a setting the operator wrote.
	//
	// AN UNSET rly_host EMITS NOTHING, which is the one thing about this block
	// worth reading twice. -rly-host defaults to the empty string at the
	// rascal on purpose — the relay hostname is the strongest YARA material
	// this feature produces, a flag default is a string-table literal in every
	// build, and the mesh reads empty as the host the build was compiled with
	// — so a profile that does not override it must render no flag at all.
	// Emitting "-rly-host" with an empty value would be the same leak one
	// layer out, in a launch line an operator copies.
	if h := strings.TrimSpace(n.RlyHost); h != "" {
		a = append(a, "-rly-host", h)
	}
	// Both tokens are normalized the way the rascal parses them (lowered and
	// trimmed), so a profile written " BURST " renders the token its parser
	// takes rather than one it would reject.
	if lt := normTransport(n.RlyLifetime); lt != "" {
		a = append(a, "-rly-lifetime", lt)
	}
	if n.RlyIdleMs > 0 {
		a = append(a, "-rly-idle", durStr(n.RlyIdleMs))
	}
	if sig := normTransport(n.RlySignal); sig != "" {
		a = append(a, "-rly-signal", sig)
	}
	if n.RlyAnytime {
		a = append(a, "-rly-anytime")
	}
	return a
}

// durStr renders a millisecond count as a Go duration flag value (e.g. 5000 → 5s,
// 1500 → 1.5s), matching how the rascal parses -poll-min/-poll-max.
func durStr(ms int) string {
	return (time.Duration(ms) * time.Millisecond).String()
}

// overlaps reports whether two [start,end) hour windows intersect on a 24h clock,
// handling either window wrapping past midnight. Used only for the lint advisory.
func overlaps(aStart, aEnd, bStart, bEnd int) bool {
	inA := func(h int) bool {
		if aStart <= aEnd {
			return h >= aStart && h < aEnd
		}
		return h >= aStart || h < aEnd
	}
	inB := func(h int) bool {
		if bStart <= bEnd {
			return h >= bStart && h < bEnd
		}
		return h >= bStart || h < bEnd
	}
	for h := 0; h < 24; h++ {
		if inA(h) && inB(h) {
			return true
		}
	}
	return false
}

// cloneNetwork deep-copies the slice/map fields so a profile handed out by Get()
// can be mutated without corrupting the shared builtin template (profiles.go's
// Get returns a shallow struct copy).
func cloneNetwork(n NetworkConfig) NetworkConfig {
	if n.Endpoints != nil {
		eps := make([]string, len(n.Endpoints))
		copy(eps, n.Endpoints)
		n.Endpoints = eps
	}
	if n.Headers != nil {
		h := make(map[string]string, len(n.Headers))
		for k, v := range n.Headers {
			h[k] = v
		}
		n.Headers = h
	}
	n.OvlPeers = append([]string(nil), n.OvlPeers...)
	n.OvlListen = append([]string(nil), n.OvlListen...)
	n.OvlAllow = append([]string(nil), n.OvlAllow...)
	return n
}

// guidRe matches a canonical RFC 4122 GUID, the most common shape of a
// per-request identifier that must NOT be constant.
var guidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// looksLikeFixedToken reports whether a header value looks like a secret or a
// per-request identifier that has been hard-coded. A value containing a {{…}}
// placeholder is fine by definition: it is regenerated per request.
func looksLikeFixedToken(v string) bool {
	s := strings.TrimSpace(v)
	if s == "" || strings.Contains(s, "{{") {
		return false
	}
	if guidRe.MatchString(s) {
		return true
	}
	// A bearer/token prefix with anything after it.
	low := strings.ToLower(s)
	for _, p := range []string{"bearer ", "token ", "basic "} {
		if strings.HasPrefix(low, p) && len(s) > len(p)+8 {
			return true
		}
	}
	// A long opaque run with no spaces and high token density: a key. The length
	// floor is 20 because that is how long an AWS access key id is (AKIA + 16),
	// and the dot exclusion below is what keeps version strings
	// ("Chrome/124.0.6367.243", "SDK-Version=Graph-go-2.0") out of this branch.
	if len(s) >= 20 && !strings.ContainsAny(s, " ,;/().") {
		var alnum, digits int
		for _, r := range s {
			switch {
			case r >= '0' && r <= '9':
				digits++
				alnum++
			case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
				alnum++
			case r == '-' || r == '_' || r == '=' || r == '+':
				alnum++
			}
		}
		// Mostly token characters AND containing digits — "application/json" has
		// no digits, an API key almost always does.
		if alnum == len(s) && digits > 0 {
			return true
		}
	}
	return false
}

func shortVal(v string) string {
	s := strings.TrimSpace(v)
	if len(s) > 24 {
		return s[:21] + "…"
	}
	return s
}
