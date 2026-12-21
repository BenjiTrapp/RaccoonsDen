# OpSec and the Honesty Contract

This page defines the operational-security defaults that govern offensive modules and the status vocabulary used to report what has actually been verified. Read it before trusting any "done" claim elsewhere in the wiki.

## OpSec defaults

| Principle | Meaning |
|---|---|
| Quiet by default; loud collectors opt-in | e.g. `harvest` runs a quiet file-core always; browser/registry collectors are explicit flags |
| Redacted by default; raw behind explicit `full=` | findings mask secrets unless the operator asks for raw bytes |
| OpSec surfaced as warnings, not refusals | loud/full options print warnings; they never block the operator |
| Offline decryption, no on-host crypto | collectors locate and raw-store secret stores for offline decrypt; no on-host DPAPI/Keychain/libsecret calls |
| Audit logs options and targets only | never secrets or harvested material |
| Operator-driven, default-deny scope gate | `lateral`/`deploy` require an explicit `scope=` allowlist; not an autonomous worm |
| Static implant | `CGO_ENABLED=0`; prefer stdlib and x-packages over new external deps |

Secrets come from the environment only: `$MESH_PSK` (mesh key / staging wrap key), `$LOTS_TOKEN` (SaaS token, or S3 `ACCESS:SECRET`), `$APP_SYNC_KEY` (operator private key), `$RD_SMB_CRED` (SMB cred). Never on argv, in the audit log, or in a web request body. The staging stub exits quietly (`os.Exit(2)`) rather than leak infrastructure when misconfigured.

Node identity is a fresh Ed25519 keypair per process by default; `-identity <path>` opts into a stable one. There is no central teamserver log; each rascal processes commands in memory.

## The Honesty Contract

Nothing may be reported as "active" or "working" if it is a documented rest-gap. Every gap is written down, and offensive techniques ship with their own detection.

Status vocabulary:

- **Verified** — implemented and exercised.
- **Compile-only** — builds clean, not run end-to-end.
- **Rest-gap** — documented residual gap.
- **Fallback** — no-PSK / dev-only.

Runtime-verification claims are scoped to the exact host and architecture tested.

Enforcement:

- **Code aborts honestly instead of faking success.** The Mode-3 loader stages `return -1`; `kitgen --mode shellcode` aborts pointing at the README; shellcode `build.sh` exits `3` rather than emit a fake `.bin`; `--require-signed-bofs` with no baked key is a hard startup abort; a LoTS backend with no PSK is refused loudly.
- **Paired detection** is documented with confidence limits and gaps (see [Detection Engineering](Detection-Engineering.md)). A quiet detection rule does not mean the technique is absent.
- **Signing is fail-closed.** No baked operator key means every command is rejected.

`pkg/evasion/profiles.go` exposes `RestGaps(goos)`, which enumerates the requested evasion knobs that cannot be satisfied on a target OS (e.g. AMSI/ETW patching is N/A on Linux, Armory-BOF-only on Windows; network shaping is advisory-only). The tool states what it cannot do up front.

A "not detected" result is a claim about a sensor, a signature and a day. It must name which sensor, version and configuration were in the path, and what was not looked at; otherwise it reads as a property of the technique rather than of one measurement. Defender's quarantine is asynchronous, so a file-presence check seconds after a write can report "survived" for a file that is gone later.

## Phantom DLL Hollowing — measurement scope

Measured on Windows 11 ARM64 26200 (Defender engine 1.1.26080.3, signatures 1.459.691.0, real-time protection, behaviour monitoring, IOAV and cloud/MAPS on), writing to a non-excluded directory:

| Artefact | Verdict |
|---|---|
| BOF object alone (`phantom.coff.x64.o`) | survives an explicit targeted scan, even renamed `.exe` |
| Loader binary with no embedded object | survives and stays runnable |
| Loader plus embedded object in one PE | quarantined as `VirTool:Win64/Bofprocinj.A`, reproducibly, under any name |

The fileless path (object fetched into memory, `NtCreateSection(SEC_IMAGE)`, transacted write, thread started in the resulting `MEM_IMAGE` region) raised no detection.

What this establishes, narrowly:

- It was a **static file signature**, not a behavioural one. Behaviour monitoring did not fire on the `SEC_IMAGE` mapping or the remote thread start.
- **No EDR, ETW-TI consumer or call-stack analysis was in the path.** `detection/sigma/phantom_dll_hollowing.yml` targets sensors that were not present.
- **No memory scanner was pointed at the result.** `MEM_IMAGE` is proven; "evades Moneta/pe-sieve" is not. The mapping remains absent from PEB loader lists.
- The harness reproduced the operational shape, not the rascal, which has a different static surface.

## ATT&CK TTP tagging

`pkg/attack` maps each peer command to MITRE ATT&CK technique IDs (`attack.IDs(cmd)`). Audit entries are tagged through an injectable hook (`audit.TechniqueMapper = attack.IDs`, keeping `pkg/audit` free of a `pkg/attack` dependency). Tags surface as badges in the web console audit panel (with a "TTPs only" filter) and drive the technique breakdown in the [engagement HTML report](Evasion-and-Kit-Generation.md#engagements--reporting).

A TTP tag means "this command _can_ perform this technique"; nothing is tagged aspirationally. Navigation, session control, operator-local UX, feasibility probes, generic shell utilities and multi-purpose external runners are left untagged rather than force-fit.

Coverage is enforced by `controller/attack_coverage_test.go`:

- `TestPeerCommandTTPCoverage` — every peer command maps to ≥1 technique or sits on the documented `unmappedPeerCommands` allowlist with a reason; otherwise the build fails.
- `TestUnmappedAllowlistHasNoStaleEntries` — allowlist entries that are no longer commands, or that have gained a mapping, must be removed.
- `TestDispatcherSubtoolsAreAllMapped` — a dispatching command's bare form carries no technique, but every subtool must resolve to ≥1 catalogued technique.

`hash` is allowlisted as "implant/file hash for IOC/VT correlation (not a technique)".

### `gopacket` tag correction

The coverage tripwire asks "is this command tagged?", not "is the tag right?". `gopacket` / `gp` was wrongly tagged `T1040` Network Sniffing; it is a runner for the impacket-go tool family (`gopacket secretsdump` → `gopacket-secretsdump`). The technique is now resolved from the subtool, whose second word is the tool:

| `gopacket …` | Technique |
|---|---|
| `secretsdump` | T1003.002 · T1003.003 · T1003.006 (SAM / NTDS / DCSync) |
| `getuserspns` | T1558.003 Kerberoasting |
| `psexec`, `smbexec` | T1021.002 · T1569.002 |
| `wmiexec` | T1047 |
| `atexec` | T1053.005 |
| `ntlmrelayx` | T1557.001 · T1550.002 |
| `ticketer` | T1558.001 Golden Ticket |
| `getTGT` / `getST` | T1558 / T1550.003 |
| `addcomputer` | T1136.002 |
| `rbcd`, `dacledit` | T1098 |
| `getadusers`, `findDelegation` | T1087.002 |
| `getadcomputers` | T1018 |

`nxc` / `netexec` / `crackmapexec` stay unmapped: their second word is only a protocol (`nxc smb`), and the technique comes from the module flag that follows.

Paired detection ships with the re-tagging (`detection/sigma/impacket_go_toolkit.yml`, 7 rules): DCSync via 4662 replication rights, the smbexec/psexec service-to-admin-share pattern, NTDS extraction via VSS/esentutl/ntdsutil, machine-account creation by a non-machine principal (4741), S4U2Proxy delegation tickets, and an explicitly-labelled heuristic for forged-ticket RC4 downgrade. The toolkit rule matches the `gopacket-*` image name and notes that renaming the binary defeats it.

## Man-in-the-browser — `pkg/browserhook`

A clean-room reimplementation of BeEF-class browser hooking (and of Arcanum's WRAITH, Apache-2.0): a small JavaScript payload runs in a victim's browser, a victim-facing listener tasks it, and loot lands in the operator console. No code is ported or vendored, and no Node runtime is introduced.

Three WRAITH choices were deliberately not reproduced:

| Not reproduced | Reason |
|---|---|
| Screenshot module | Injects html2canvas from `cdnjs.cloudflare.com` (a third-party fetch from the compromised page) and fails under strict CSP. DOM capture carries the same evidence with no external fetch. |
| Its own operator console | Loads Google Fonts (the operator's browser contacts Google while logging into C2). Everything renders in the existing console, which uses system font stacks. |
| Its three fake-login overlays | Not the capability but the three skins. The overlay module renders any of this repo's 29 lure skins in 8 locales instead. |

**Listener.** Serves exactly two endpoints — the hook payload and the beacon — on PSK-derived paths. The operator console is a separate loopback mux with Ed25519-signed commands and an adiantum-encrypted store; a victim's browser must never reach it, and a test asserts that `/`, `/operator/`, `/api/exec` and friends fail there.

**Transport.** Not a WebSocket. The hook makes jittered POSTs where one request carries results up and tasks down, shaped like application telemetry. Cost: latency up to one beacon interval and no server push. Benefit: it makes the LoTS split possible.

**LoTS split.** Page JavaScript may send cross-origin freely but may only read a response the server opted into with CORS. Tasking is read from a host that sends the header (verified: `raw.githubusercontent.com`); results go out with `mode: 'no-cors'`. A no-cors response is opaque, so delivery is unacknowledged; the hook retries by sequence number and duplicates are possible. The listener drops replayed sequences and the hook de-duplicates tasks by id.

Victim environment requirements:

| Requirement | Needed? |
|---|---|
| A browser permission (notifications, clipboard, geolocation, camera, mic, persistent storage) | No. The hook touches no permission-gated API; no prompt appears. |
| HTTPS on the victim's page | No. |
| JavaScript executing in the page | Yes — the entire prerequisite. |
| An HTTPS hook URL for an HTTPS target | Yes (mixed content). An `https://` page will not load an `http://` script; the listener needs a TLS redirector in front. The listener itself speaks plain HTTP. |
| Root/elevated privilege on the operator host | No. Any port above 1024, no filesystem writes (loot is memory-only), no engagement-store access. |

**Secure-context handling.** `crypto.subtle` is available only in a secure context. Many internal apps are plain `http://`, where the original hook threw on its first seal and produced zero requests with no message. The hook now seals with AES-256-GCM via WebCrypto in a secure context and with a payload-implemented ChaCha20-Poly1305 otherwise, declaring the suite in the first envelope byte so the listener replies in a readable suite. The fallback is RFC 8439, verified against §2.3.2/§2.5.2 constants and cross-checked against `golang.org/x/crypto/chacha20poly1305` at ten payload lengths plus tamper and wrong-key rejection. Costs: ~1.9 KB of payload; the fallback is not constant-time.

**Verified in a real browser** (`scripts/browser-e2e.sh`, 29/29): a stored XSS hooks Chromium 131; `http://localhost` negotiates AES-256-GCM and `http://<hostname>` the ChaCha20-Poly1305 fallback; `capture` sees only the JS-visible cookie while the HttpOnly session cookie stays invisible; `mirror` returns the session-gated page with status 200; a strict `script-src 'self'` blocks the hook. The overlay is driven through CDP (`scripts/overlay-drive`, using `pkg/tunnel`): it mounts with two real inputs, one masked, and returns the typed credential once per submission including the Enter path.

**Sealing limit.** Traffic is AES-256-GCM under `keyderiv.Key32(psk, "browserhook")`. The derivation (argon2id + HKDF) cannot be recomputed in a browser, so the derived key is baked into the payload. Anyone who fetches the hook has that channel's key. Sealing defeats a network observer, not payload recovery; derivation is one-way, so a captured hook exposes neither the PSK nor another channel's key.

### Overlay module

`hook task <session> overlay <skin>[:<preset>[:<locale>]]` renders a lure as a re-authentication prompt inside the page the victim is already on, in a closed shadow root so host-page CSS and defensive script cannot reach it. `overlay-close` removes it.

- It returns **what the user typed** — a static secret. It is not a session hijack and does not beat MFA; it is worthless against origin-bound authentication (FIDO2/WebAuthn/passkeys).
- A BITB window is a fake window with a fake URL on an operator-controlled page; an overlay is a real URL on a page the operator does not control, so the address bar shows the genuine host and the pretext must be "re-authenticate".
- Rendering uses `Live`, which the lure builder is not by default: lure form fields are inert (`readonly`, `aria-hidden`, no `name`, no form) because BITB capture happens in the fake window. Each locale declares its secret field label (`LureStrings.PasswordLabel`); a wrong heuristic would render a password box as plain text. A hand-written label outside that set still renders unmasked.
- Only presets with a fields block can be used (`split-signin`, `vpn-portal`, `captive-portal`, `supplier-login`; default `vpn-portal`); `hook task` refuses others with the usable list.
- Submit and a click on the call-to-action are both harvested; keystrokes inside the shadow root are captured separately because they do not bubble. One submission fires two events (button click and form submit), so identical sets within two seconds collapse into one.
- The first beacon sends a `capture` unasked (build option `NoAutoCapture`) so a blind XSS records where it fired.
- `hook forget <session>` drops a ledger row locally; the browser re-registers on its next beat. There is no remote kill; closing the tab is the only stop.

`mirror` fetches a URL through the victim with `credentials: "include"`, reaching pages gated behind a cookie the operator never reads. A cross-origin target is refused with an explanation naming the Same-Origin Policy, not returned empty.

### Watering hole

A hook on a site the target visits is fetched by every visitor, including out-of-scope users, crawlers and mail scanners. Hooking all of them fills the roster, leaks the payload (which contains the channel key) into sandboxes, and gets the operation reported by someone out of scope.

`hook target` decides at the listener: source address, user agent, `Accept-Language`, `Referer`, a hook count (`--max`) and a time window (`--for`). Shipping the rule inside the payload would put the target list into every visitor's browser. A withheld visitor receives the same status and `Content-Type` with an empty body; a test asserts the armed and withheld responses differ only in the body. Verified: a direct English `Accept-Language` fetch got 0 bytes; the same URL with German and a lure referer got 20,211.

Each rule's weakness is stated: an address range collapses NAT, VPN and proxy; a user agent is client-chosen; privacy-hardened browsers flatten `Accept-Language`; a `no-referrer` host policy stops the real victim; behind a redirector the peer address is the redirector's, and `X-Forwarded-For` is ranked below the real peer. The funnel reports `armed / withheld` per reason.

| Module | What it is | Limit |
|---|---|---|
| `netprobe` | Intranet reachability from inside the victim's network, by timing an opaque `no-cors` fetch | Inference, not a scan. `redirect:"manual"` is illegal with `no-cors` and made every host report "refused" in 0 ms. The browser refuses ~80 ports (`ERR_UNSAFE_PORT`): `:22` is refused, `:445` is not. A followed redirect can answer for a different host; Private Network Access blocks public pages reaching private addresses. |
| `swgen` | A service worker that survives the tab | Generates, does not install. It must be served from the victim's origin over HTTPS at its own URL, so only an operator who controls the site can place it. Scope is bounded by the file's path and it is visible (DevTools, `chrome://serviceworker-internals`, unregister, `Clear-Site-Data`). Persistence, not stealth. |

Detection: `detection/sigma/watering_hole_browser_hook.yml` (three rules) keys on selectivity (same script URL returning near-empty vs large bodies to a consistent subset), on the intranet probe's shape (`Sec-Fetch-Mode: no-cors` to many internal destinations), and on service-worker registration at paths that never had one.

### Page Mirror card

`mirror` returns HTML, displayed in a sticky card (`controller/mirrorapi.go` + the card in `static/graph.gohtml`) with a URL bar, back button, history counter, re-fetch, source view, and extracted links and forms.

The mirrored page is never injected into the console document. It is served from `/api/hook/mirror/view` into an iframe with `sandbox=""` (no `allow-scripts`, no `allow-same-origin`), and the response carries `default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'none'; sandbox`. The `sandbox` directive holds even if the URL is opened top-level. Verified: a mirrored page containing the hook's own `<script>` produced no new session.

| Cost | Reason |
|---|---|
| No script runs, so SPAs render as the server sent them | The card shows the HTTP response, not the assembled page; script would be target code execution in the console. |
| No subresource loads, so externally styled pages render unstyled | Fetching them would put the operator's address in the target's logs. The card reports what it did not load. |
| Links in the frame are inert | Navigation goes through the extracted link list, each click a new fetch through the victim. Cross-origin links are listed but not clickable. |
| A mirror is a snapshot | `↻ live` re-fetches through the victim rather than reloading the frame. |

The sandboxed frame has an opaque origin, so Chromium isolates it into its own process; it is missing from some development browser panels' capture (blank white frame) but paints correctly in a real Chromium.

Detection: no new rule; the existing mirror rule gained the link-walking shape (same-origin fetches with `Sec-Fetch-Dest: empty`, each URL taken from the previous response, no subresource requests).

`browserhook` is operator-side only and never imported by the rascal; `TestRascalDoesNotImportOperatorOnlyPackages` enforces this for `browserhook`, `teamsphish`, `attackgroups`, `webweapon` and `osint`. Loot is audited by count and module only.

Overlay detection is YARA-first, Sigma-second: a credential typed into an overlay never reaches the identity provider, so there is no authentication event to alert on. `detection/yara/browser_hook_overlay.yar` carries four rules (module by identifier, a structural script rule, a structural DOM rule, and a live-vs-inert discriminator); the Sigma side adds a CSP-violation burst, noting that CSP blocks the styles, not the injection. `detection/sigma/browser_hook_session_hijack.yml` adds a payload file rule, a `Sec-Fetch-Dest: empty` webserver rule for HTML documents, a proxy rule for the preflight-free `text/plain` POST, and a fourth document that fires on nothing to record uncovered cases.

## RaccoonRoute — `pkg/raccroute`

A planner that decides which rascal can see a target and emits the resulting command line, so the decision is not made from stale `recon` output. It distinguishes two pivot kinds that are easy to conflate:

| | What moves | Who sees it |
|---|---|---|
| A peer command (`recon`, `relayscan`, `ldap`…) | nothing; it runs on the rascal | that host, doing something it plausibly does. The quietest option. |
| `--via` / `socks --chain` | the connection | the forward peer's host and its EDR see a connection it never initiated. |

Only ten commands accept `--via`. `forward` mode refuses every other one by name and points at `on-peer`; a test compares the list against `cmdhelp.go`. The relay steps have a further constraint: the rogue capture front-end must be reachable by the victim, so it must listen inside the victim's segment and run on the rascal; `--via` forwards outbound connections, not inbound authentication.

**Evidence, not confidence.** Every hop is labelled `reported` (the mesh observed the peer on that network), `assumed` (no route reported; printed as a guess), or `verified` (a connection completed). The source is `/api/topology`'s per-peer `ip`/`cidr_range`, which is the one network the peer reached the mesh over; a second NIC is invisible. `route learn` folds a `recon` answer into the plan, session-local because it is operator belief, not a mesh fact.

**Verification.** `route test` opens a SOCKS circuit through the chain, performs one SOCKS5 CONNECT and maps the reply code: `closed` (refused), `network unreachable` (exit peer has no route), `host unreachable` (routable but silent), `timeout` (filtered, not the same as closed). Without `--confirm` it only describes what it would do.

**Relay matrix.** `route relay` carries the [rootsecdev/relay_bible](https://github.com/rootsecdev/relay_bible) table with the mechanism behind every ✗ (e.g. SMB-sourced NTLM includes signing flags that LDAP and ADCS enforce). It also carries the Kerberos-CNAME table (CVE-2026-20929), where the gate is the target's anti-relay control, and marks the paths `relay`/`relay krb` can drive. Every coercion entry is external: `pkg/command/relay.go` states coercion is out of scope.

**Wiring.** `ipc "topology"` and `route learn` feed `routePeers()`; `cmdhelp.go` supplies the `--via` flags (guarded by test); `raccroute.Plan` produces a `Route{hops,steps,gaps}` rendered identically by the REPL (`controller/raccroute.go`) and the `#rr-card` card, which is forbidden by test from building one itself. The only step that touches the target network is `route test --confirm`.

The hop designer marks rascal hops (no tunnel needed; the implant already dialled out) versus external tooling the repo neither ships nor runs, and enforces three refusals: a mesh chain cannot pass through a non-rascal; a drawing continuing past the last rascal is two stitched pivots and says so; a host leg behind the circuit is not reachable from the operator's desk, so the step names which end it runs from. It posts to `/api/route/design` and renders from `pkg/raccroute`; a test fails the card if its JavaScript contains `--via`, `socks start`, `chisel server`, `ssh -D` or similar.

The manifest is clickable only where a claim is earned: a step is clickable only if its verb exists in the REPL (checked against `cmdhelp.go` and the builtin list); a step with a `<placeholder>` is not clickable; external tools have no run button; an on-peer step refuses to run while a different rascal is selected; one click runs one step through the same executor and loud-action confirmation (a loop in the run handler fails the card); the done tick is the operator's, never derived from output. Row settings are the REPL's documented flags, narrowed to the subcommand, with `--via` withheld from on-peer steps.

**Transcribed catalogues.** The tunnelling playbooks come from benjitrapp.github.io/raccoon-route and the relay chains from relay_bible; neither is validated here. Nothing runs, pins or version-checks those commands; download URLs name release tags that will go stale, and every such step is marked External. Tests reject literal addresses (beyond `127.0.0.1`/`0.0.0.0`), credentials from the source examples, and concrete domains. Tokens the drawing cannot know stay visible placeholders (`<ATTACKER_IP>`, `<LPORT>`, `<PASSWORD>`), so those steps are not one-click. Every tool carries both a command that makes the hop and one that checks it, and states what it leaves on the hop (a `netsh portproxy` entry, a staged binary, auth-log lines, high-entropy DNS queries); a rascal hop leaves none. Every relay chain carries at least two detections with event IDs, the control that ends it, and its loudest step.

**`route probe`.** Until `route probe`, peer networks came from the connection the mesh used; in the demo lab that derivation reports `/24` for a host whose kernel says `/16`. `route probe <peer>` reads the hop's own routing table (`/proc/net/route`, `route print`, `netstat -rn`), a file read with no packets. Provenance is kept: `mesh` (derivation), `host-route` (kernel), `operator` (`route learn`). The host's answer supersedes the mesh's for the same space, and the disagreement is printed as a finding. A probed network makes a hop `reported`, never `verified`; only `route test --confirm` makes a connection. Probing is per peer.

**Doctrine and egress.** `route doctrine` carries the ordering sequence with the cost of skipping each step, and every OpSec rule carries what obeying it costs. The egress table is symptom → implication → mechanism → what the mechanism does not bypass, including a flat no for 802.1X/NAC.

**Generated scripts.** Every `<PLACEHOLDER>` becomes a required variable (`${ATTACKER_IP:?set this}` or an explicit `throw` in PowerShell), every script carries its own teardown commented out, and the header states what it leaves before the first command. A hop bound to a rascal gets no script, with the reason. There is no firewall mode: the implant dials out, so no inbound rule is needed.

## Relay transport — `relayalt`

Three entries, the first two being the transport's own costs:

1. **The technique was published before it shipped.** In June 2026 a commercial vendor documented a Go backdoor that takes an anonymous conferencing-visitor token, uses the provider's relay for setup, then runs a QUIC session to its C2 — the same shape as this transport. The relay transport is real, measured, and not a stealth win; both paths stay configurable with an explicit warning. Paired detection: `detection/sigma/teams_relay_credential_fetch.yml`, `detection/sigma/teams_relay_sibling_process.yml`, `detection/yara/rly_artefact.yar`. None has a measured false-positive rate; the credential rule's strongest clause rests on a process field many proxies do not log, and each rule's `falsepositives:` block says so. Writing the rules did not make the technique quieter. The TLS-inspection proxy bypass is **unmeasured** (no such appliance was in the path).
2. **The loudest artefact is a process relationship.** `rly deliver` starts a second rascal as a direct child of the running implant (same user and session, no shell), and the two meet on loopback. The child holds a loopback TCP connection to its parent and a sustained TLS session to a conferencing relay while no conferencing client runs on the host. This is readable from process and socket telemetry without inspecting relay traffic. Rules should key on the non-tunable `-transport rly+tcp` argv and the loopback `-bootstrap` (both `/ip4/127.0.0.1/…` and `/ip6/::1/…`), not on `argv[0]` (`--as`, default `a.out`) or the memfd label. On Linux, `comm` is the fd number `"3"`. The "no conferencing client running" half is host state, written as a host hunt rather than a stateless condition.
3. **The rascal already carries the whole pion WebRTC/TURN stack.** `go list -deps ./rascal` with no build tags links 76 pion packages (including `webrtc`, `turn`, `dtls`, `sctp`, `ice`, `stun`, `datachannel`, `srtp`, `sdp`) via go-libp2p's default transport table; no file imports pion outside the `relayalt`-gated `pkg/rlymesh/alloc.go`, and the count is 76 with the tag too. A plain rascal's symbol table therefore carries a stack it never uses. This also corrects an argument: the `relayalt` delta is 0.21 MiB (41,244,160 → 41,463,296 bytes, windows/amd64, `-s -w`, at `ec10382`), because the stack is already present; the tag withholds a string table, not a dependency. Nothing may claim pion is gated by `relayalt`.

`scripts/check-profiles.sh` holds the four capset budgets, the relay build's 40 MB ceiling (§4c), the `no-leak` dependency checks (§5/§5b) and the four-string artefact check (§7b). It is invoked by no GitHub workflow, Makefile target or `scripts/ci-local.sh`; the only other caller is `scripts/wiki-tour`. §5b and the source-level half of §7b are mirrored into `pkg/rlymesh/artefact_test.go`; §4c and §7b's binary-level half are mirrored nowhere. The size budget is a tripwire for whoever runs the script, not a CI gate.

## Phone OSINT — Recon card

The Phone tab (`pkg/osint/phone*.go`, `controller/phone.go`) separates two questions. `PhoneLocal` is what the console determines by itself: E.164 parse, country from the calling code, a `wa.me` link, a match against the client's own contacts — keyless, no egress, always present. `PhoneClaim` is what a paid third party (a RapidAPI service wrapping WhatsApp) claims: one HTTP request per endpoint, `Verified` always `false`, and no code path moves a claim into the local type. WhatsApp itself is never contacted.

Rest-gaps, as disclosed in the tab:

1. Every lookup discloses the target's number and the key to RapidAPI and its operator. The mesh SOCKS exit hides the operator's IP, not the number. The Local-only path sends nothing.
2. `about`, `devices`, `privacy`, `business` and the presence check are vendor assertions; nothing verifies them against WhatsApp. The `devices` endpoint's accuracy is unmeasured.
3. No carrier or network determination. Country only, from the calling code; number portability makes any offline carrier claim wrong.
4. No positive scope statement. A `contacts` match warns the number is the client's; everything else is unknown to this layer, because target numbers live in the unparsed `pretext_designs` document. "No match" is not "in scope".
5. `+1` is "North America (NANP)", not a country; `+7` and `+262` are shared zones too. A declared region is reported as `assumed`; the parsed country stays the zone's.
6. Which field of the presence answer means "registered" is unmeasured. Only a real JSON boolean (`registered` / `exists` / `is_registered` / `on_whatsapp`, top level or in `profile_info`) or a plainly "not registered / not found" status counts; a `"verified"` status counts as nothing; conflicting signals are indeterminate.
7. The region layer is not libphonenumber. It has one trunk rule per calling code. A country derived from the region is tagged `assumed`, and the E.164 to be sent is shown for confirmation first.

Additional behaviour:

- **Trunk-8 and trunk-06 countries.** Russia/Kazakhstan, Belarus, Lithuania, Uzbekistan and Turkmenistan use `8`, Hungary `06`. The table only supports strip-one-0 / strip-nothing / keep (Italy, San Marino, Vatican keep a leading 0), so national-format input for these is refused with the reason; international input parses normally.
- **Parsing refuses rather than guesses.** A bare `0` after the country code of a trunk-0 country is refused (the written `+49 (0)151 …` is accepted and `(0)` dropped). Under `+1` the number must be exactly 10 digits with an area code not starting 0 or 1.
- **Presence check is a gate.** It runs first and alone; "not registered" or a 401/429 skips the remaining endpoints and reports how many were skipped. Other outcomes are indeterminate and the rest run. A malformed body is an error entry; valid JSON with no modelled field is kept as a `raw` claim.
- **Client-contact hit is a stop with a recorded override.** On a match no provider endpoint is called and nothing is folded into the graph. Stored numbers are read under both the client's region and the lookup region. The override is written to the engagement journal (tags `recon`, `phone`, `override`) before requests go out. The check fails closed if contacts cannot be read, and reports how many numbers could not be parsed.
- **The profile photo is a real person's photograph**, shown in the pane and never saved automatically or written into the graph document; saving is an explicit button and the graph keeps only the filename.
- **The key is header-only** (`$RD_WHATSAPP_KEY`, env wins, or the encrypted engagement store); never in a URL, error, log, journal note or response.
- **No ATT&CK tag on phone entities**: the fitting parent technique is not in `pkg/attack`, and tagging a neighbouring sub-technique would be wrong.

## Cross-cutting limitations

- Fileless exec is runtime-verified only on Linux memfd; darwin/BSD leak a tempfile; Windows is tempfile-spawn (not ghosting). See [Staging and Crypto](Staging-and-Crypto.md).
- Process ghosting execution is unverified (needs native x64); only file-side steps are confirmed. See [BOFs](BOFs.md).
- HTTP/2 SETTINGS-frame fidelity (IOC-R8) is not reachable via `x/net/http2`. See [Transport and Networking](Transport-and-Networking.md).
- DoH dials its https endpoint through the uTLS RoundTripper (Chrome JA3/JA4 + UA); an `http://` DoH endpoint still uses the stdlib client. RFC-8484 GET `?dns=` shape is unchanged.
- LoTS has no OAuth refresh and reads only the first listing page.
- Most BOFs are compile-only (symbol-clean), not runtime-detonated, and load only where the rascal has a loader (Windows COFF always; Linux ELF needs CGO; macOS none).

## Live container audit (2026-09-09)

An audit inside a rascal container (alpine, linux/amd64, `raccoon-demo` image built with `-trimpath -ldflags="-s -w"`).

Passing:

| Check | Evidence |
|---|---|
| IPC socket disguised as D-Bus | `/tmp/dbus-0` + `/tmp/dbus-0.pid`, PSK-derived naming |
| PSK not in environment variables | `/proc/1/environ` holds only HOME, HOSTNAME, PATH |
| Go build-ID note stripped | no `.note.go.buildid` ELF section |
| Replay guard | 4/4 tests |
| Self-destruct / TTL | `--max-lifetime` / `--max-silence`, 4/4 tests |
| Gatekeeper + Knock | PSK-knock + cover site, 10/10 tests |
| Wire obfuscation | AES-256-CTR, opaqueness confirmed |
| Environmental keying | `/proc/meminfo`, `TracerPid`, hostname, nproc readable |
| Evasion profile system | 5 profiles, YAML/JSON codec, 8/8 tests |
| Scan OPSEC config | `--stealth` preset, jitter, shuffle, SYN-scan, 7/9 tests |

Open findings:

| # | Finding | Severity | Detail |
|---|---|---|---|
| O-1 | PSK visible in `/proc/1/cmdline` | HIGH | `--psk demo-mesh-key` readable by any host process. Use `-e MESH_PSK=…` instead of `--psk`. |
| O-2 | Process name not disguised | FIXED (ADV-6) | `DisguiseConfig.Apply()` runs at startup and on SIGHUP when a profile carries `disguise.process_name`. Profile-gated: a rascal with no profile is unchanged. |
| O-3 | Cmdline not scrubbed | FIXED (ADV-6) | `disguise.scrub_argv` drives the argv scrub. Same profile-gated caveat. |
| O-4 | Go import paths in binary (2028×) | MEDIUM | `internal/sync-mesh/pkg/*` embedded in PT_LOAD; `mutate/elf.go` leaves PT_LOAD intact. Mitigation: rename the Go module path. |
| O-5 | "raccoon" string residuals (4×) | LOW | Constant names and literal strings, including `"This rascal binary"` in `bof.go:164`. |
| O-6 | Go version exposed | LOW | `go1.27.4` visible via `strings`. Standard Go artifact. |
| O-7 | No timestomping active | FIXED (ADV-6) | `disguise.timestomp` (+ `timestomp_ref`) drives `os.Chtimes`. Same profile-gated caveat. |

Recommended fixes:

1. Done (ADV-6): `DisguiseConfig.Apply()` and `KeyingConfig.Evaluate()` are wired into `rascal/main.go`; residual is that the demo container runs with no profile, so demo scripts must ship a disguise-carrying profile.
2. Pass PSK via env, not flag — update `docker-live-demo-windows.ps1` and `docker-live-demo.sh` (fixes O-1).
3. Rename the Go module path (mitigates O-4).
4. Run `mutate.File()` post-build in demo scripts (mitigates O-5, O-6).

Non-blocking Windows test failures:

- `TestFileRoundTripPE`: Windows cannot preserve Unix file modes (0o755 → 0o666); guard with `runtime.GOOS != "windows"`.
- `TestScanConnect_LiveListener`: `--rand-src-port` relies on `reusePortControl`, a no-op on Windows; skip or implement native socket options.

Authorized red-team / lab use only. Active techniques (`relay`, `relayscan`, lateral `deploy`) are gated and must be used within an engagement's ROE scope.
