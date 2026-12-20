# Rascal (Agent)

`rascal` is the implant / mesh node. It joins the P2P mesh, executes Ed25519-signed commands, and offers a large set of transport, discovery, stealth, and fallback options. Non-transport flags are defined in `rascal/main.go`; `-transport`, `-ovl-*` and `-rly-*` are defined in `rascal/transport_flags.go:259-283`.

> **PSK and tokens come from the environment, never argv:** `$MESH_PSK` (or `-psk`), `$LOTS_TOKEN`. Node identity is **ephemeral by default** (fresh Ed25519 keypair per process); use `-identity` for a stable one.

## Core

| Flag | Default | Purpose |
|---|---|---|
| `-debug` | false | Debug logging |
| `-port <n>` | 0 (random) | Fixed listen port |
| `-bootstrap <csv>` | "" | Bootstrap peer multiaddrs |
| `-relay` | false | Circuit relay for NAT traversal (offer this node as a relay) |
| `-auto-relay` | false | Reserve a circuit on a relay-capable mesh peer **when AutoNAT reports this node is unreachable** (client-side complement to `-relay`) |
| `-force-relay` | false | Skip AutoNAT and assume the configured relay role: with `-auto-relay`, assume private and always reserve a circuit on the bootstrap relay; with `-relay` alone, assume public so the hop service starts. For pnet/isolated segments where AutoNAT cannot converge |
| `-transport <tcp\|ws\|both\|ovl\|ovl+tcp\|rly\|rly+tcp>` | tcp | Transport mode. `ovl` carries libp2p over the second mesh transport and is exclusive (no TCP/WS); `ovl+tcp` bridges both. `rly`/`rly+tcp` are the same pair over a **TURN allocation on a public conferencing relay** (see [Gjallarhorn](Transport-and-Networking.md#gjallarhorn-relay-transport)). All four need `-psk` (the group password / rendezvous labels are derived from it, never passed) and no `-tls-mimic`, and none starts mDNS whatever `-discovery` says. An unknown value is a **startup error**, not a quiet fallback to TCP. `ovl` modes need a `meshalt` build and `rly` modes a `relayalt` build; an untagged build refuses the mode at runtime |
| `-ovl-peer <csv>` | "" | Peering URIs, each pinned to its remote with `?key=<hex>`. **For lab use and hub-to-hub links.** A target kit does not bake one: it receives its peering from the PSK-sealed dead-drop cascade, because a baked peering names the operator's host and pins its key inside a recoverable sample. Any `?password=` is overwritten with the PSK-derived value |
| `-ovl-listen <csv>` | "" | Link listen URIs, e.g. `tls://0.0.0.0:443` (a hub) |
| `-ovl-allow <csv>` | "" | Hex keys admitted to an inbound peering (empty = any holder of the PSK) |
| `-ovl-idle <dur>` | 10m | Session idle timeout |
| `-discovery <mdns\|dht\|both>` | mdns | Discovery mode |
| `-ws-port <n>` | 443 | WebSocket listen port |
| `-rendezvous <key>` | own peer ID | DHT rendezvous key |
| `-mdns-tag <tag>` | "" → PSK-derived | mDNS service tag. Empty derives `_<12-hex>._udp.local.` from the PSK (`pkg/discovery/mdns.go:17-31`), falling back to `_p2p-mesh._udp.local.` only when no PSK is set — `_services._dns-sd` is a reserved meta-query and is **not** used (the flag's help text in `rascal/main.go:305` still shows the old default and is stale) |
| `-psk <key>` | `$MESH_PSK` | Pre-shared key for private-network isolation |
| `-dht-bootstrap <csv>` | "" | DHT bootstrap peer multiaddrs |
| `-doh <url>` | cloudflare-dns | DNS-over-HTTPS endpoint (empty disables) |
| `-cover-dns` | false | Emit throwaway decoy DNS lookups (common domains, jittered) through the DoH channel so a repeated DoH-TXT dead-drop query does not stand alone on the wire (requires `-doh`) |
| `-tls-mimic <sni>` | "" | uTLS Chrome fingerprint with this SNI (must actually front your C2) |
| `-identity <path>` | "" | Persist node identity across restarts (empty = ephemeral) |
| `-fs` | false | Per-direct-stream forward secrecy: a fresh ephemeral X25519 handshake per direct C2 stream, so a later PSK compromise cannot decrypt earlier captured direct-stream payloads (requires `-psk`; **all mesh peers must enable it**) |
| `-op-name <name>` | "" | Operator display name for the multi-operator chat + presence roster (default: short node id) |
| `-stealth-logging` | false | Discard all log output |

## Polling fallback and human jitter

`-poll-url <url>`, `-poll-min <dur>` (5s), `-poll-max <dur>` (30s), `-poll-endpoints <csv>`, `-poll-long <dur>` (0 = off). Timing shaping: `-poll-jitter <pct>` (0 = hard fence), `-jitter-sigma <float>` (0.6, range 0..3), `-jitter-max <x>` (15, range 1..100), `-jitter-burst` (occasional 3–8 rapid polls below the `-poll-min` floor), `-work-hours <START-END>` (`8-20`; `START==END` disables) and `-sleep-hours <START-END>` (`22-6`, may wrap midnight; cadence slowed ×2; `START==END` disables). See [Transport and Networking](Transport-and-Networking.md#polling-channel-pkgpolling).

## Relay transport (`rly` / `rly+tcp`) — five flags

All five need `-transport rly` or `rly+tcp`; the rascal refuses them under any
other transport rather than ignoring them. See
[Gjallarhorn](Transport-and-Networking.md#gjallarhorn-relay-transport) for the
transport itself and **its honest costs** — this is a published, signatured
technique with paired detection whose false-positive rate is unmeasured.

| Flag | Default | Purpose |
|---|---|---|
| `-rly-lifetime <burst\|persistent>` | burst | Allocation posture. `burst` holds one allocation per pairing and releases it after `-rly-idle`; `persistent` holds one and retakes it when it lapses. **`burst` is the QUIET one** — there is no always-on flow to a conferencing relay to notice |
| `-rly-idle <dur>` | 2m | Release a **burst** allocation after this long with no traffic. **Refused** under `-rly-lifetime persistent` (which holds until the credential lapses, not until traffic stops) |
| `-rly-signal <mesh\|site\|poll\|log>` | mesh | How two peers exchange relayed addresses. `mesh` pushes over an existing mesh stream and so needs a path to the partner **already**; `site`, `poll` and `log` ride the trusted-site, HTTPS-polling and local-message-log channels — and the kit must actually have the one you name, which is checked **before** an allocation is taken |
| `-rly-anytime` | false | Ignore `-work-hours` **for the relay transport only**. For the operator-side hub, whose availability has nothing to do with the beacon's office hours. The override is **announced in the log** — overriding an explicit instruction without leaving a trace would be the worst of both |
| `-rly-host <host>` | **empty** | Relay front end. **Leave it unset.** Empty means the host the build was compiled with; that hostname is the strongest YARA material this transport produces, which is why it lives behind the build tag and why **this flag's default is the empty string** — a flag default is a string-table literal in *every* build, tagged or not |

`-work-hours` is shared with the beacon's cadence schedule and gates the relay
allocation **continuously**, not as an entry test: the allocation is released as
the window closes and retaken when it reopens, so a `persistent` node is
unreachable over this transport outside its window. Two presets set the postures
by name — `gjallarhorn-burst` (the delivered sibling) and `gjallarhorn-hub` (the
operator-side endpoint). **No other preset carries this transport**, and a test
iterates every builtin to keep it that way.

## Malleable-C2 profile

`-profile <path>` loads a **malleable-C2 YAML profile** that shapes the beacon's HTTP identity (`user_agent`, `tls_hello`, `headers`) and timing. Its network knobs are **DEFAULTS**: any flag passed explicitly on the command line overrides the matching profile value (so `-profile` sets a baseline you can still override per-launch). JSON is a subset of the accepted YAML. The evasion builder ([Web UI](Web-UI.md)) emits a compatible `profile.json`. The profile can also be **baked into the kit** (`kitgen generate --profile`) and, on Unix, **hot-reloaded** into a running agent with `SIGHUP` — which re-reads the file and live-swaps both the HTTP identity (UA/`tls_hello`/`headers`) and the beacon cadence (poll fence, ±jitter, log-normal σ/cap, burst, activity schedule). See [Evasion and Kit Generation](Evasion-and-Kit-Generation.md).

## Teams-log covert channel

`-teams-poll <dur>` (default `0` = disabled) polls **Teams' local message log** for covert commands at this interval. **Zero inbound network traffic** on the receive side; results return over the **mesh**, never Teams. Cross-platform (Windows/macOS/Linux) and **self-disables** on any host where no Teams log is present. Paired with the controller's `teams setup`/`teams inject` — see [Command Reference](Command-Reference.md) and [Living off Trusted Sites](Living-off-Trusted-Sites.md). Command authenticity is **PSK/AES-GCM, not the operator Ed25519 signature**.

## Self-destruct

`-max-lifetime <dur>` (self-destruct after duration), `-max-silence <dur>` (self-destruct after no mesh contact). `0` disables each.

## Stealth (require `-psk` + `-tls-mimic`)

| Flag | Purpose |
|---|---|
| `-gatekeeper` | Active-probing resistance |
| `-cover-site <static\|url>` | Gatekeeper cover site (built-in page or reverse-proxied URL) |
| `-obfs` | AES-CTR wire obfuscation |
| `-require-signed-bofs` | Refuse unsigned BOFs. **Aborts honestly:** fatal at startup if set with no baked operator key |

## Dead-drop bootstrap

`-deaddrop-http`, `-deaddrop-doh-txt`, `-deaddrop-static`, `-deaddrop-gist`, `-deaddrop-lots`, `-deaddrop-chain`, `-deaddrop-image` (all comma-lists; `-deaddrop-image` carries the payload in the pixel structure and survives hosts that re-render the file). See [Discovery and Bootstrap](Discovery-and-Bootstrap.md).

## LoTS backends

`-lots-slack <CHANNEL_ID>`, `-lots-sheets <SPREADSHEET_ID>`, `-lots-notion <BLOCK_ID>`, `-lots-msgraph`, `-lots-dropbox <FOLDER>`, `-lots-s3 <region/bucket[/prefix]>`, `-lots-min <dur>` (30s), `-lots-max <dur>` (5m). Token via `$LOTS_TOKEN`; S3 creds `ACCESS_KEY:SECRET_KEY`. See [Living off Trusted Sites](Living-off-Trusted-Sites.md).

## Fail-closed / aborts-honestly behaviour

- A LoTS backend **without** a PSK is refused loudly — there is no static-marker fallback.
- LoTS requested but `$LOTS_TOKEN` empty → LoTS disabled with a warning.
- No baked operator signing key → signature verification is fail-closed with a loud warning; `-require-signed-bofs` becomes a hard startup abort.
- Backend precedence when several are set: Slack → Sheets → Notion → msgraph → Dropbox → S3.

_Source: `rascal/main.go` (non-transport flags) and `rascal/transport_flags.go` (`-transport`, `-ovl-*`, `-rly-*`)._
