# OpSec and the Honesty Contract

Two design commitments run through the entire codebase: an **OpSec model** that governs how offensive modules behave, and an **Honesty Contract** that governs how their status is reported. Read this page before trusting any "done" claim elsewhere in the wiki.

## OpSec defaults

| Principle | Meaning |
|---|---|
| **Quiet by default; loud collectors opt-in** | e.g. `harvest` runs a quiet file-core always; browser/registry collectors are explicit flags |
| **Redacted by default; raw behind explicit `full=`** | findings mask secrets unless the operator asks for raw bytes |
| **OpSec surfaced as WARNINGS, not refusals** | loud/full options print warnings — they never block the operator |
| **Offline decryption, no on-host crypto** | collectors locate + raw-store secret stores for *offline* decrypt — no on-host DPAPI/Keychain/libsecret calls |
| **Audit logs options/targets ONLY** | never secrets or harvested material |
| **Operator-driven, default-deny scope gate** | `lateral`/`deploy` require an explicit `scope=` allowlist — not an autonomous worm |
| **Static implant** | `CGO_ENABLED=0` static; prefer stdlib / x-packages over new external deps |

**Secrets-from-env-only** is enforced consistently: `$MESH_PSK` (mesh key / staging wrap key), `$LOTS_TOKEN` (SaaS token, or S3 `ACCESS:SECRET`), `$APP_SYNC_KEY` (operator private key), `$RD_SMB_CRED` (SMB cred). Never on argv, never in the audit log or a web request body. The staging stub exits quietly (`os.Exit(2)`) rather than leak infra when misconfigured.

**Ephemeral identity:** node identity is a fresh Ed25519 keypair per process by default; `-identity <path>` opts into a stable one. There is no central teamserver log — each rascal processes commands in-memory.

## The Honesty Contract

> **Nothing may be reported as "active" / "working" if it is a documented rest-gap.** Every gap is written down, and offensive techniques ship with their own detection.

Observable enforcement in this codebase:

- **Rest-gaps are labelled, not hidden.** Docs and this wiki use **Verified** (implemented + exercised), **Compile-only** (builds clean, not run end-to-end), **Rest-gap** (documented residual gap), and **Fallback** (no-PSK/dev-only). Runtime-verification claims are scoped to the exact host/arch tested.
- **Code aborts honestly instead of faking success:** the Mode-3 loader stages `return -1` rather than pretend; `kitgen --mode shellcode` aborts pointing at the README; shellcode `build.sh` exits `3` rather than emit a fake `.bin`; `--require-signed-bofs` with no baked key is a hard startup abort; a LoTS backend with no PSK is refused loudly.
- **Paired detection:** document the associated detection rules, confidence limits and any gaps (see [Detection Engineering](Detection-Engineering.md)). *Do not read a quiet detection rule as "technique absent."*
- **Signing is fail-closed:** no baked operator key ⇒ every command rejected.

### The RestGaps surface

`pkg/evasion/profiles.go` exposes `RestGaps(goos)` — a function that, given a target OS, enumerates which requested evasion knobs are **not** satisfiable there (e.g. AMSI/ETW patching is N/A on Linux, Armory-BOF-only on Windows; network shaping knobs are advisory-only). This is the contract encoded as code: the tool tells you what it *cannot* do for your target, up front.

### "Not detected" is a claim about a sensor, a signature and a day

The clearest worked example in this repository is Phantom DLL Hollowing
(`bof-src/phantom`), because the measurement produced **two different answers to
two questions that are easy to conflate**.

Measured on the TDC (Windows 11 ARM64 26200, Defender engine 1.1.26080.3,
signatures 1.459.691.0, real-time protection + behaviour monitoring + IOAV on,
cloud/MAPS reporting enabled), writing to a directory that is **not** excluded:

| artefact | contents | verdict |
|---|---|---|
| the BOF object alone | `phantom.coff.x64.o` | **survives** an explicit targeted scan — even renamed `.exe` |
| a loader binary with **no** embedded object | the pure-Go COFF loader | **survives**, and stays runnable |
| loader **+** embedded object in one PE | the shape of a BOF-carrying dropper | **quarantined**, `VirTool:Win64/Bofprocinj.A`, reproducibly, under any name |

And the **fileless** path — object fetched over the network into memory and
handed straight to the loader, `NtCreateSection(SEC_IMAGE)` + a transacted write
+ a thread started in the resulting `MEM_IMAGE` region — raised **no detection
at all**.

So: *"Defender does not catch Phantom DLL Hollowing"* is true, and it is also
nearly worthless on its own. What was actually established is narrower and
therefore useful:

* **It was a static file signature, not a behavioural one.** Defender's
  behaviour monitoring was enabled and did not fire on the `SEC_IMAGE` mapping or
  the remote thread start. That is a statement about Defender's behavioural
  coverage **on that day**, not about the technique being unobservable — and
  `detection/sigma/phantom_dll_hollowing.yml` is written for the sensor that
  *does* watch those, which was **not in the path**.
* **No EDR was in the path.** No kernel telemetry, no ETW-TI consumer, no
  call-stack analysis. A quiet Defender says nothing about any of them.
* **No memory scanner was pointed at the result.** `MEM_IMAGE` is *proven*;
  "evades Moneta/pe-sieve" is *not*, and the mapping is still absent from the PEB
  loader lists, which is itself the artifact those tools look for.
* **The harness is not the agent.** The fileless test reproduced the operational
  *shape* (network bytes, in-memory loader, no file) and is explicitly not the
  rascal, which has a different static surface.

The transferable rule: a "not detected" result must name **which sensor, which
version, which configuration, and what was still not looked at** — otherwise it
is read as a property of the technique when it is a property of one measurement.
A corollary learned the hard way the same day: **Defender's quarantine is
asynchronous**, so a file-presence check 1.5 s after a write reported "survived"
for a binary that was gone 25 s later. The first version of that table was wrong
for exactly that reason.

### ATT&CK TTP tagging — the coverage tripwire

`pkg/attack` maps each peer command to its **MITRE ATT&CK technique IDs** (`attack.IDs(cmd)`). Audit entries are auto-tagged through an injectable hook (`audit.TechniqueMapper = attack.IDs`, so `pkg/audit` keeps no dependency on `pkg/attack`); the tags then surface as **badges in the web console's audit panel** (with a "TTPs only" filter) and drive the **technique breakdown** in the [engagement HTML report](Evasion-and-Kit-Generation.md#engagements--reporting).

The honesty rule is the same as everywhere else: **a TTP tag means "this command _can_ perform this technique"** — nothing is tagged aspirationally. Navigation, session/self control, operator-local UX, feasibility probes, generic shell utilities, and multi-purpose external runners (whose technique depends entirely on the operator's flags) have **no single honest technique**, so they are left untagged rather than force-fit.

A test enforces this both ways (`controller/attack_coverage_test.go`):
- **`TestPeerCommandTTPCoverage`** — every peer command must *either* map to ≥1 technique *or* sit on the documented intentionally-unmapped allowlist (`unmappedPeerCommands`, each entry carrying its reason). A newly added command that is neither **fails the build** until it's classified.
- **`TestUnmappedAllowlistHasNoStaleEntries`** — an allowlist entry that is no longer a peer command, or that has since gained a real mapping, must be removed, so the allowlist can't silently hide a mapping regression.

- **`TestDispatcherSubtoolsAreAllMapped`** — a command that *dispatches to a named tool* is not waved through on the allowlist. Its **bare** form carries no technique (it only prints usage), but **every subtool it offers must resolve** to ≥1 catalogued technique (`attack.SubtoolIDs`, `attack.dispatcherSubs`).

Example of a conscious *non*-mapping: `hash` is allowlisted as "implant/file hash for IOC/VT correlation (**not** a technique)" — computing a hash is defensive posture awareness, not an ATT&CK behaviour.

#### A mis-tag the tripwire did not catch: `gopacket` as "Network Sniffing"

Worth recording, because it is the failure mode a coverage tripwire **cannot** see: the tripwire asks *"is this command tagged?"*, never *"is the tag right?"*. `gopacket` / `gp` was tagged **`T1040` Network Sniffing** — a technique **no** part of it performs. The command is a runner for the **impacket-go** tool family (`gopacket secretsdump` → the `gopacket-secretsdump` binary); the name was read as *gopacket, the packet-capture library*. The unit test encoded the same misreading, asserting `IDs("gopacket en0") == [T1040]` with an **interface name** as the argument.

The practical cost: an audit badge and an ATT&CK-matrix tile claiming the operator **sniffed the wire** when they had in fact run **DCSync** — a report that misstates what was done in the engagement, which is worse than an untagged command.

Fixed by resolving the technique from the **subtool**, which is determinable because `gopacket`'s second word *is* the tool:

| `gopacket …` | technique |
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

`nxc` / `netexec` / `crackmapexec` stay **unmapped on purpose** and are not given the same treatment: their second word is only a *protocol* (`nxc smb`), and the technique comes from the module flag that follows (`--sam`, `-M spider_plus`). Mapping the protocol would be a guess, which is the mistake this fix undoes.

**Paired detection shipped with the re-tagging** (`detection/sigma/impacket_go_toolkit.yml`, 7 rules), because six of the newly-claimed techniques had no coverage at all: DCSync via 4662 replication rights, the smbexec/psexec service-to-admin-share pattern, NTDS extraction via VSS/esentutl/ntdsutil, machine-account creation by a non-machine principal (4741), S4U2Proxy delegation tickets, and an **explicitly-labelled heuristic** for forged-ticket RC4 downgrade. The toolkit rule itself matches the `gopacket-*` image name and says plainly that renaming the binary defeats it.

## Man-in-the-browser — what the hook is and is not (`pkg/browserhook`)

A clean-room reimplementation of BeEF-class browser hooking (and of Arcanum's **WRAITH**, Apache-2.0): a small JavaScript payload runs in a victim's browser, a **victim-facing** listener tasks it, and the loot lands in the operator console. No code is ported, vendored or copied, and **no Node runtime is introduced**.

**Three of WRAITH's choices were deliberately not reproduced**, each for a reason that is an OPSEC rule here:

| Not reproduced | Why |
|---|---|
| Screenshot module | It injects **html2canvas from `cdnjs.cloudflare.com`** into the victim page — a network IOC originating from the compromised page, and it simply fails under a strict CSP. The DOM capture carries the same evidence with no third-party fetch, so **there is no screenshot module**. |
| Its own operator console | It loads **Google Fonts**, i.e. the operator's browser phones Google while logging in to the C2. Everything here renders in the existing console (system font stacks, nothing remote) — and a second console would be a drift machine, which is the lesson of the output-dispatch and subcommand-table work. |
| Its three fake-login overlays | Not the *capability* — the **three skins**. The overlay module below renders **any of this repo's 29 lure skins in 8 locales** into the victim's page instead, so taking upstream's three would have been a regression. |

**The listener serves exactly two endpoints** — the hook payload and the beacon — on **PSK-derived paths**, and nothing else. That is a security property, not a simplification: the operator console is a separate loopback mux with Ed25519-signed commands and an adiantum-encrypted store, and a victim's browser must never reach it. Mounting the hook under the console mux (the way `pkg/tlsview`'s viewer is reached) would do exactly that, so a test asserts the boundary and that `/`, `/operator/`, `/api/exec` and friends all fail there.

**Not a WebSocket, on purpose.** BeEF and WRAITH hold a WebSocket open to the operator. This hook does jittered POSTs where one request carries results up and tasks down, shaped like ordinary application telemetry. The honest cost is latency — a task waits up to one beacon interval and there is no server push — and the benefit is that it also makes the LoTS split possible.

**The LoTS split, and the browser rule that forces it.** A page's JavaScript may **send** cross-origin freely but may only **read** a response the server opted into with a CORS header. Mainstream SaaS APIs do not send one for authenticated calls, and putting a bearer token in the page to use them would burn the token — so "LoTS from the browser" is **not symmetrical**. Therefore: tasking is **read** from a host that does send the header (verified: `raw.githubusercontent.com` does), and results go out with `mode: 'no-cors'`, which needs no CORS at all. Consequence, stated plainly: a no-cors response is **opaque**, so delivery is unacknowledged, the hook retries by sequence number and **duplicates are possible** — the listener drops replayed sequences and the hook de-duplicates tasks by id, which is what stops a task published on a trusted host from looping forever.

**What the victim's environment must provide — the whole list.** This was audited rather than assumed:

| Requirement | Needed? |
|---|---|
| A browser **permission** (notifications, clipboard, geolocation, camera, mic, persistent storage) | **None.** The hook touches no permission-gated API, so the victim sees **no prompt** of any kind. Audited by enumerating every API the payload references. |
| **HTTPS on the victim's page** | **No** — see below. It used to be required, silently. |
| JavaScript executing in the page | **Yes.** That is the entire prerequisite. |
| An **HTTPS hook URL** for an HTTPS target | **Yes** — mixed content. An `https://` page will not load an `http://` script, so the listener needs a TLS redirector in front for an HTTPS target. The listener itself speaks plain HTTP on purpose: no certificate, no privileged port. |
| **Root / elevated privilege on the operator host** | **No.** Any port above 1024, no filesystem writes (loot is memory-only and discarded on stop), no engagement-store access. A port below 1024 would need root or `CAP_NET_BIND_SERVICE` — `hook start` says so and points at a redirector instead. |

**The secure-context trap, and how it was closed.** `crypto.subtle` is available **only in a secure context** (MDN, confirmed against the spec page). A great many internal applications are plain `http://` — and there the hook threw on its first seal, the loop swallowed the error, and the measured result was **zero requests and no message, forever**: the worst way for a tool to fail, because the operator cannot tell it apart from "nobody opened the lure".

So the hook now seals with **AES-256-GCM through WebCrypto where the page is a secure context, and ChaCha20-Poly1305 implemented in the payload where it is not**, declaring which it used in the first envelope byte so the listener answers in the suite that browser can open. Without that last part the channel would be silently one-way — loot arriving, tasks never running.

The fallback is **RFC 8439, not invented**: verified against the RFC's own §2.3.2 and §2.5.2 constants *and* cross-checked against `golang.org/x/crypto/chacha20poly1305` in both directions at ten payload lengths including the block boundaries, plus tamper and wrong-key rejection. Its first version **failed the RFC vector** — the 26-bit-limb Poly1305 reconstructed from memory was wrong — so it was rewritten with `BigInt`, which reads like §2.5.1 line for line. Costs: ~1.9 KB of payload, and the fallback is **not constant-time** (stated in the code, not implied; the limb version would not have been either).

**Verified in a real browser** (`scripts/browser-e2e.sh`, **29/29**): a stored XSS in a containerised vulnerable app hooks Chromium 131; `http://localhost` negotiates **AES-256-GCM** and `http://<hostname>` the **ChaCha20-Poly1305** fallback, confirming the secure-context rule from the browser rather than the spec; `capture` sees only the JS-visible cookie while the HttpOnly session cookie stays invisible; **`mirror` returns the session-gated page with status 200**, i.e. it rides the cookie it cannot read; a strict `script-src 'self'` blocks the hook outright. The overlay is driven through **CDP** (`scripts/overlay-drive`, using the repo's own `pkg/tunnel` client — page script cannot reach a closed shadow root, which is the point of closing it): it mounts with **2 real inputs, one masked**, and the typed credential comes back, once per submission including the Enter path. Reusing that client also exposed a bug in `iwa exec`: **Chrome 111+ refuses a DevTools WebSocket upgrade with a disallowed `Origin`**, `x/net/websocket` always sends one, and `LaunchHeadlessIWA` did not pass `--remote-allow-origins` — so every CDP call after `Connect` was unreachable. It hid because the harness had only checked the `/json/*` HTTP endpoints and called that "the CDP layer answers". That run also found a bug node could never have: the **beacon response had no `Access-Control-Allow-Origin`**, so the request was sent and tasks were drained but the page could not read the reply — an *alive* browser with `0 queued · 0 result(s)` forever.

**Sealing, and its honest limit.** Traffic is AES-256-GCM under `keyderiv.Key32(psk, "browserhook")`. The derivation is argon2id + HKDF, which a browser cannot practically recompute, so the **derived key is baked into the payload**. Anyone who fetches the hook therefore has that channel's key. The sealing defeats a **network observer**, not payload recovery — and because derivation is one-way, a captured hook exposes neither the PSK nor any other channel's key. WRAITH does not encrypt its channel at all, so this is strictly better; it is not a secret-keeping mechanism.

### The `overlay` module — an in-page credential prompt, and the two things it is not

`hook task <session> overlay <skin>[:<preset>[:<locale>]]` renders a lure as a re-authentication prompt **inside the page the victim is already on**, in a **closed shadow root** so the host page's CSS cannot reach in and defensive page script cannot read it back out. `overlay-close` removes it.

**It is not a session hijack, and it does not beat MFA.** What it returns is **what the user typed** — a static secret. That is strictly weaker than `mirror`, which rides a live session, and it is worthless against origin-bound authentication (FIDO2/WebAuthn/passkeys). Saying so is the point: an overlay is the capability a defender neutralises with a passkey rollout, and no rule in this repo is a stronger statement than that.

**It makes the opposite trade from BITB.** A BITB window is a *fake* window with a *fake* URL on a page the operator controls; an overlay is a *real* URL on a page the operator does not control. The address bar still shows the genuine host — which is the tell, and also why the pretext has to be "re-authenticate", the one prompt that plausibly appears on a page you are already signed in to.

**Rendering is `Live`, which the lure builder is not by default.** A lure *page*'s form fields are **inert by construction** (`readonly`, `aria-hidden`, no `name`, no form) because in the BITB flow the capture happens in the fake window — a form that looked like it posted and silently dropped the input would be a trap for the operator, not the target. `LurePage.Live` turns them into real inputs inside a real form, and it exists **only** because the hook is there to read them. Two consequences worth stating:

- Each locale now **declares which of its field labels is the secret one** (`LureStrings.PasswordLabel`), and a test asserts it still matches that locale's field lists. A heuristic over eight translations that guessed wrong would render a password box as plain text and **show the victim their own password in clear** — the loudest possible tell. A hand-written label outside that set still renders unmasked; that limit is real and reported.
- Only the presets that actually **have** a fields block can be used (`split-signin`, `vpn-portal`, `captive-portal`, `supplier-login`; default `vpn-portal`). The others open a fake window instead, so an overlay built from one would harvest nothing — `hook task` **refuses** with the usable list rather than mounting an empty modal, and the console's picker offers only those four.

**What it captures, and the de-duplication nobody expects.** Submit **and** a click on the call-to-action are both harvested, because a lure fragment is not guaranteed to be a `<form>`; keystrokes inside the shadow root are captured separately, because they never bubble out to the document listener — without that the live keystroke view would go blank exactly when the victim starts typing a password. One submission fires **two** events (the button's click and the form's submit, and Enter synthesises a click on the hidden submit that makes Enter work at all), so identical sets inside two seconds collapse into one. Measured: before that, the Enter path reported every credential twice.

**Auto-capture on the first beacon.** A blind XSS exists to answer *where did my payload fire*, and waiting for an operator to notice the new row loses that answer if the tab closes first — so the first beat sends a `capture` unasked. It is a build option (`NoAutoCapture`), not a hardcoded behaviour.

**Eviction is local, and says so.** `hook forget <session>` (and the `×` on a roster row) drops a row. It does **not** reach the browser: the hook keeps beaconing and **re-registers on its next beat** — verified, not assumed. There is no remote kill; closing the tab is the only stop.

**`mirror` is the capability that matters, and the Same-Origin Policy is its boundary.** It fetches a URL through the victim with `credentials: "include"`, so it reaches pages gated behind a cookie the operator never reads — HttpOnly does not help, which is why the technique exists. A cross-origin target is **refused with an explanation naming the SOP**, not returned empty, because "the page was blank" and "the browser stopped me" are different findings.

### Watering hole: the problem is not the hook, it is everyone else

A hook planted on a site the target visits is fetched by **every visitor** — the target, their colleagues, the site's other customers, a crawler, a URL-scanning mail gateway, whoever the link was forwarded to. Hooking all of them is three failures at once: the roster fills with noise, the payload (which **contains the channel key**) lands in a sandbox that keeps it, and the operation gets reported by someone who was never in scope.

**`hook target` decides at the listener, and that placement is the security property.** Filtering by source address, user agent, `Accept-Language`, `Referer`, a hook count (`--max`) and a time window (`--for`). The alternative — shipping the rule inside the payload and letting the page decide — would put the **target list into every visitor's browser**: the first researcher to read the payload would learn which network, which browser and which language the operation is after. A targeting rule is intelligence about the operator's intent, and it does not belong on the victim's side of the wire.

**A withheld visitor is told nothing.** Same status, same `Content-Type`, empty body — to their browser it is a feature-flagged asset that happens to be empty, which a great many real scripts are. A test asserts the armed and withheld responses differ **only** in the body, because a different status code would tell a researcher they were filtered, which is the one thing the gate must not reveal. Verified end to end: a direct fetch with an English `Accept-Language` got **0 bytes**, the same URL with German and a referer from the lure page got **20 211**.

**Every rule prints its own weakness, because a filter whose limits are not in front of you is a filter you will over-trust:** an address range collapses a NAT, a VPN pool and a proxy into one value; a user agent is a string the *client* chooses; `Accept-Language` is flattened by privacy-hardened browsers, so the rule filters *them* out too; a `Referer` rule stops a bare fetch of the hook URL but a `no-referrer` policy on the host page also stops the real victim. Behind a redirector the peer address is the **redirector's**, so address filtering is only as trustworthy as whatever it puts in `X-Forwarded-For` — and the forwarded header is explicitly ranked *below* the real peer, so one header cannot bypass the filter.

**The funnel is part of the feature.** `armed / withheld` with a per-reason breakdown, because "nobody visited" and "everybody was filtered out" are opposite problems with opposite fixes, and a card that showed only the armed count could not tell them apart.

**Two BeEF-class modules belong to this scenario**, and both are reported with what they cannot do:

| Module | What it is | Measured limit |
|---|---|---|
| `netprobe` | Intranet reachability from inside the victim's network, by timing an opaque `no-cors` fetch | **Inference, not a scan.** The first version used `redirect:"manual"`, which is *illegal* with `no-cors`: the request constructor threw synchronously and **every host came back "refused" in 0 ms** — including two that were demonstrably listening. It would have filled a report with phantom closed ports. The browser also refuses ~80 ports outright (`ERR_UNSAFE_PORT`): measured, `:22` is refused by Chrome while `:445` is not, because Chrome's list differs from Firefox's. A followed redirect can answer for a different host, and Private Network Access blocks a public page from reaching private addresses at all. |
| `swgen` | A service worker that survives the tab — the hook's one answer to "it dies with the tab" | **Generates, does not install.** A worker must be served from the victim's **origin over HTTPS at its own URL**, so only an operator who controls the site can place it — which is exactly the watering-hole case, and nowhere else. Scope is bounded by the file's path, and it is **visible**: DevTools lists it, `chrome://serviceworker-internals` lists it, an unregister or `Clear-Site-Data` removes it. Persistence, not stealth. |

Paired detection: `detection/sigma/watering_hole_browser_hook.yml` — three rules whose reasoning is the interesting part. The compromised site is a site users are *supposed* to visit, so reputation and TLD indicators come back clean; what is anomalous is the **selectivity**, i.e. the same script URL returning a near-empty body to most clients and a large one to a consistent subset (and the honest separator from a feature-flagged asset: real variation correlates with *site* logic, not with a subnet or a language). The intranet probe is caught on the internal services themselves by its shape — many internal destinations in seconds with `Sec-Fetch-Mode: no-cors`, which is a page asking for things it will not read — and the rule states that a sweep hitting SSH is therefore *not* this technique, because the browser would have refused it. The service-worker rule is marked **informational on purpose**: every PWA registers one at those paths, so its value is on an origin that never had one.

### The Page Mirror card — displaying hostile HTML without running it

`mirror` returns a page. A page belongs in a viewer, not in a loot pane beside a cookie count, so it gets its own sticky card (`controller/mirrorapi.go` + the card in `static/graph.gohtml`): a URL bar, a back button, a history counter, a re-fetch, a source view, and the extracted links and forms beside the render.

**The safety problem decides the whole design.** A mirrored page is HTML from a host the operator does not control, and the operator console is the one place it must never run: this mux signs commands with Ed25519 and holds an adiantum-encrypted engagement store. So the markup is **never** injected into the console document. It is served from `/api/hook/mirror/view` into an iframe with `sandbox=""` — **no `allow-scripts`, no `allow-same-origin`** — and the response carries `default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'none'; sandbox`. The `sandbox` **directive** matters as much as the attribute: it holds even if that URL is opened in a top-level tab, where the attribute would not apply.

**Verified against the loot itself, in a real browser.** The mirrored page in the lab *contains the hook's own `<script src=…>`* — it came from the stored-XSS ticket. Opening the viewer on it in a real Chromium produced **no new session**: the console did not hook itself, and the browser's own console says why (`Blocked script execution … the document's frame is sandboxed and the 'allow-scripts' permission is not set`). That is the test worth running, because it is the failure that would matter.

**What the lockdown costs, stated rather than discovered:**

| Cost | Why it is accepted |
|---|---|
| **No script runs**, so a single-page application renders as whatever its server sent — often an empty shell. | The card shows the **HTTP response**, not the page a browser would assemble. Allowing script would be code execution from the target inside the console. |
| **No subresource loads**, so a page styled by an external stylesheet renders unstyled. | Fetching them would make the **operator's own browser connect to the target**, putting the operator's address in its logs beside the victim's. The card reports what it did not load (`not loaded: 1 stylesheet, 1 script`) so a page *we* broke is distinguishable from a page that *is* broken. |
| **Links in the frame are inert.** | Navigation goes through the extracted link list, where each click is a **new fetch through the victim** — the only route that keeps the operator's browser off the target. Cross-origin links are listed but **not clickable**, because the SOP means the mirror cannot read them and finding that out by clicking wastes a beacon. |
| A mirror is a **snapshot**. | `↻ live` re-fetches through the victim rather than reloading the frame; showing the same bytes again and calling them live would be the one lie this card could tell. |

**A note for whoever screenshots this next.** The sandboxed frame has an *opaque* origin, so Chromium isolates it into its own process — and an out-of-process frame is **missing from the development browser panel's capture**, which renders as a blank white frame. A real Chromium paints it correctly (verified over CDP with the same origin and the same sandbox attribute). The feature looks broken in exactly one place: the tool used to look at it.

Paired detection: no new rule. Nothing new happens on the victim — it is the same `mirror` module, called more often — so the existing mirror rule gained the shape that link-walking produces instead: same-origin fetches with `Sec-Fetch-Dest: empty`, each URL taken from the previous response, and **no subresource requests at all**, which is what separates a programmatic page walk from a human clicking around.

**Operator-side only.** Like `pkg/teamsphish`, this is never imported by the rascal — and that is now **enforced** rather than asserted in a comment: `TestRascalDoesNotImportOperatorOnlyPackages` runs `go list -deps ./rascal/` and fails if `browserhook`, `teamsphish`, `attackgroups`, `webweapon` or `osint` appear in the graph.

**Loot is audited by count and module only.** The DOM, cookies and keystrokes of a third party do not belong in an audit log that gets exported into a report.

Paired detection for the overlay is **YARA first, Sigma second, and that ordering is the finding**: a credential typed into an overlay **never reaches the identity provider**, so there is no failed sign-in, no new-device notice and no authentication event of any kind to alert on. `detection/yara/browser_hook_overlay.yar` carries four rules — this toolkit's module by identifier, a **structural script rule** (closed shadow root + max-z full-viewport overlay + an input *sweep* + a capture-phase listener), a **structural DOM rule** for a saved page or triage dump, and one that tells a **live** harvesting fragment from the inert lure render. The structural pair is deliberately two rules: the first version required markers from both the script and the DOM, and therefore matched **neither** — the script has no password field and the dump has no `attachShadow`. Measured against a benign consent banner (shadow DOM + max-z fixed overlay), which stays clean because it never sweeps the inputs. The Sigma side adds the one server-side trace that exists, a **CSP violation burst** — and states plainly that CSP blocks the *styles*, not the injection, so the victim sees an unstyled form and the credential is still harvested.

Paired detection: `detection/sigma/browser_hook_session_hijack.yml` — a file rule on the payload's WebCrypto+jitter structure, a webserver rule on `Sec-Fetch-Dest: empty` for HTML documents (the one field script cannot forge, and the strongest signal for `mirror`), a proxy rule on the preflight-free `text/plain` POST, **and a fourth document that fires on nothing and exists only to record what the other three do not catch** — so a coverage heatmap built from that directory does not overstate itself.

## RaccoonRoute — a planner that refuses to look more certain than it is (`pkg/raccroute`)

Every pivoting primitive already existed: `socks` builds a multi-hop circuit, nine commands take `--via`, `proxy` puts a MITM on a target's loopback. What did not exist was the step before all of it — deciding **which** rascal can see the thing you want, and what the resulting command line actually is. That decision was being made from a `recon` output scrolled past twenty minutes ago.

**The distinction it exists to enforce.** There are two completely different kinds of pivot here, and conflating them produces commands that cannot work:

| | What moves | Who sees it |
|---|---|---|
| **A peer command** (`recon`, `relayscan`, `ldap`…) | nothing — it runs ON the rascal | that host, doing something that host plausibly does. The quietest option, and the one most often skipped in favour of a tunnel nobody needed |
| **`--via` / `socks --chain`** | the **connection** | the forward peer's host and its EDR see a connection it never initiated |

Only **ten** commands accept `--via`. `forward` mode refuses every other one **by name** and points at `on-peer`, and a test compares that list against `cmdhelp.go` — because a list that drifts emits a command line that fails while the operator blames the pivot. That guard earned itself immediately: it caught `relay` in the list, which does **not** take `--via` (its only mention of the flag is prose about forwarding the krbrelay bridge *port* with some other command). The relay steps were wrong in a more interesting way too: the rogue capture front-end has to be **reachable by the victim**, so it must listen inside the victim's segment — it runs on the rascal, and no amount of `--via` fixes that, because `--via` forwards *outbound* connections, not *inbound* authentication.

**Evidence, not confidence.** Every hop is labelled `reported` (the mesh observed the peer on that network), `assumed` (nobody reported a route — printed as a guess, with ❓ instead of 🦝) or `verified` (a connection completed). The source is `/api/topology`'s per-peer `ip`/`cidr_range`, which is **one** network the peer is in: the one it reached the mesh over. A second NIC into a segment the mesh never traversed is invisible, and `route learn` is how a `recon` answer gets back into the plan — session-local, because it is the operator's belief and not a mesh fact, and persisting it would quietly turn one into the other.

**Verification sends a real packet, and says so first.** `route test` opens a SOCKS circuit through the chain, performs **one** SOCKS5 CONNECT and maps the reply code: `closed` (actively refused — the host is up and nothing listens), `network unreachable` (the exit peer has no route, so the reported route was wrong), `host unreachable` (routable but silent), `timeout` (filtered — *not* the same as closed). That mapping is what makes the answer a finding, and all eight codes are tested against a fake SOCKS server. Without `--confirm` it only describes what it would do.

**Relay is a matrix question, not a routing one.** `route relay` carries the table from [rootsecdev/relay_bible](https://github.com/rootsecdev/relay_bible) with the **mechanism** behind every ✗ rather than ticks: SMB-sourced NTLM includes signing flags in its NEGOTIATE, and LDAP and ADCS enforce them, so the relayed session would need a signing key the attacker does not have — which is *why* the answer to "SMB→LDAP is dead" is "coerce WebDAV", not "try harder". It also carries the Kerberos-CNAME table (CVE-2026-20929), where the gate is the **target's** anti-relay control rather than the source class, and marks the paths this repo's own `relay`/`relay krb` can actually drive. **Every coercion entry is an external tool**, because `pkg/command/relay.go` says coercion is out of scope — a planner that implied otherwise would be the dishonest kind.

**The wiring**, because "where does this number come from" is the question that decides whether the output is worth anything:

```
  mesh reality                 planner                      operator surfaces
  ────────────                 ───────                      ─────────────────
  rascal ──┐
  rascal ──┤  ipc "topology"   ┌──────────────────┐         ┌─ REPL  `route …`
  rascal ──┼─ ip + cidr_range ─▶ routePeers()     │         │   controller/raccroute.go
  rascal ──┘   (ONE net each:  │   + route learn  │         │   (renders the 🦝 trail)
               the one the     │     (operator    │         │
               mesh used)      │      belief,     │         └─ CARD  #rr-card
                               │      session-    │             static/graph.gohtml
  cmdhelp.go ── --via flags ──▶│      local)      │             reads JSON, builds nothing
   (TestViaCapableList…        │        │         │                    ▲
    guards the copy)           │        ▼         │                    │
                               │  raccroute.Plan ─┼── Route{hops,steps,gaps} ──┘
  relay_bible (transcribed) ──▶│  RelayMatrix()   │        via /api/route/{state,plan,relay,test}
                               └──────────────────┘
                                        │
                                        ▼  route test --confirm
                        socks start <exit> --chain …  ──▶  ONE SOCKS5 CONNECT
                        (local rascal, async)              reply code → finding
```

Three properties of that picture are the point. The `--via` list is a **copy** of a fact in `cmdhelp.go`, so a test compares them. The planner never invents a command — both the REPL and the card render the same `Route`, and the card is forbidden by test from building one itself. And the only arrow that touches the target network is the bottom one, which needs `--confirm`.

**The hop designer draws two kinds of hop, and the difference is the whole point.** A generic pivot diagram gives every hop a tunnel — `ssh -D`, chisel, ligolo-ng, sshuttle, socat. A hop that is a **rascal** needs none of them, because the implant already dialled out; the mesh forwards through it with one command. So the designer's real job is to mark which hops are rascals, and the planner then emits two completely different kinds of step for the two — ours, and **external tooling that this repo neither ships nor runs**, marked as such on every step.

That split forces three refusals a drawing tool would not make:

- A mesh chain **cannot pass through a non-rascal**: `socks --chain` and `--via` chain *peers*. Drawing rascal → host → rascal gets the mechanism, not a silent plan.
- A drawing that continues **past the last rascal** is *two pivots stitched together*. The SOCKS circuit ends at the last peer, so the closing step says that instead of pretending the circuit reaches the target.
- A host leg **behind** the circuit is not reachable from the operator's desk. Telling somebody to run `chisel server … # on YOUR host` there is a command that cannot connect, so the step names which end it runs from and whose address ends up in the logs.

And the designer is a **view**: the drawing is posted to `/api/route/design`, every command comes back from `pkg/raccroute`, and a test fails the card if its JavaScript ever contains `--via`, `socks start`, `chisel server`, `ssh -D` or any of the others. A drawn plan and a typed plan render through the same function, so a picture cannot be presented as more certain than a sentence. A drawn host is the operator's **claim**, never evidence.

**The manifest is clickable, and that is exactly why it refuses things.** A checklist with buttons invites trust, so every button is a claim that had to be earned:

- A step is clickable only if the verb is one the REPL actually has — checked against `cmdhelp.go` and the builtin list, for every verb the planner can emit, by test. A manifest that offers a dead click is worse than plain text, because the operator finds out by pressing it mid-engagement.
- A step whose command still contains a `<placeholder>` is **not** clickable. Those are decisions — the relay target most of all — and auto-filling one would be choosing a victim for the operator.
- An external tool has no run button at all, and the row says so rather than looking broken.
- An on-peer step refuses to run while a **different** rascal is selected, naming both peers. Sending a peer command to the wrong host is not a mistake the output reveals.
- One click runs **one** step, through the same executor (and the same loud-action confirmation) as a typed command. A test fails the card if a loop appears in the run handler: a prepared checklist that advances itself is an automated chain wearing a checklist's clothes.
- The *done* tick is the operator's, never derived from output — the playbook rule again.

The **settings** on each row are the REPL's own documented flags (`cmdhelp.go`, the source TAB completion already derives from), narrowed to the subcommand on the line and with `--via` withheld from on-peer steps, because a chip that quietly converts the quietest mode into the loud one is a trap.

**Two catalogues are TRANSCRIBED, and transcription has its own failure modes.** The tunnelling playbooks come from benjitrapp.github.io/raccoon-route and the relay chains from rootsecdev/relay_bible. Neither is validated here:

- Nothing in this repo runs, pins or version-checks those commands. The download URLs name **release tags that will go stale**, and every step built from them is marked External.
- A transcription inherits its author's lab. Tests therefore reject any literal address (beyond `127.0.0.1` and `0.0.0.0`, which are instructions rather than addresses), any credential from the source's examples, and any concrete domain in a chain — a plan that tells an operator to connect somewhere real is the worst possible kind of helpful.
- Tokens the drawing cannot know stay **visible placeholders** — `<ATTACKER_IP>`, `<LPORT>`, `<PASSWORD>` — which also means the manifest refuses to make those steps one-click. The planner does not know the operator's own address, and a guessed one connects somewhere else.
- A half-copied tool entry is a real risk, so every tool must carry **both** a command that makes the hop and a command that checks it worked. The verify half is what an invented one-liner always forgot: an unverified tunnel turns every later failure into a question with two answers, the route or the tool.
- Each tool states **what it leaves on the hop** — a persistent `netsh portproxy` entry, a staged binary and a long-lived outbound connection, an auth-log line on every hop in an ssh chain, high-entropy DNS queries. That column is the planner's own addition, and it exists to make the contrast concrete: a rascal hop leaves none of them, because it is already the thing dialling out.
- A relay chain without its **defender column reads as a capability**, so every chain must carry at least two detections with concrete event IDs, the control that ends it, and the name of its loudest step. Tests enforce all three. Every coercion step is external — `pkg/command/relay.go` disclaims coercion, and a chain that marked one as ours fails the build.

**The planner now MEASURES where it used to infer, and the difference is kept visible.** Until `route probe`, everything the planner knew about a peer's networks came from one derivation: the connection the mesh itself used. In the demo lab that derivation is **wrong** — it reports `172.23.0.0/24` for a host whose own kernel says `/16`, so three quarters of a reachable network was being labelled a guess. `route probe <peer>` reads the hop's own routing table (`/proc/net/route`, `route print`, `netstat -rn`), which is a **file read**: no packets, nothing a firewall, an IDS or the target can see.

Four rules keep that honest:

- **Provenance is kept, not flattened.** `mesh` (a derivation), `host-route` (the kernel's own answer) and `operator` (`route learn`, an assertion) are three different claims with three different failure modes. A planner that merges them into one list of CIDRs cannot tell an operator which of its answers to doubt.
- **The host's answer supersedes the mesh's for the same space.** Keeping both would make the planner call one target `reported` and `assumed` at the same time, depending on which entry it matched first. The disagreement is printed as a **finding** when it is discovered — and then it is gone, because the planner has adopted the better answer.
- **A probed network makes a hop `reported`, never `verified`.** A routing table is the host's *intent*: a route can exist through a link that drops everything. Only `route test --confirm` makes an actual connection, and only for one port.
- **Probing is per peer, and the card shows it.** In the screenshots one exit carries `/16` and the three unprobed ones still carry `/24`. Nothing is extrapolated from one host to its neighbours.

**Order is treated as data, not as a README.** Every expensive mistake in pivoting is an *ordering* mistake — a tunnel built before anybody checked whether the quietest option would have done, a second hop planned on an unverified first one, a teardown that never happens because the artefact list was never written down while it was being created. Those are not knowledge gaps. So `route doctrine` carries the sequence with the **cost of skipping each step** attached (a named consequence convinces where "best practice" does not), and every OpSec rule carries **what obeying it costs** — a rule with no cost attached is a rule nobody believes.

**The egress table is a symptom table, and its last column is mandatory.** Symptom → what it implies → the mechanism → **what that mechanism does not bypass**. Without the fourth column it would read as a promise that the next segment falls too. It includes a flat **no** for 802.1X/NAC, because an operator should not spend an hour trying tunnels against an admission-control problem.

**Generated scripts earn their keep in three ways, or they are worse than a pasted snippet.** A snippet with an unreplaced token sometimes works — against the wrong host. So every `<PLACEHOLDER>` becomes a required variable (`${ATTACKER_IP:?set this}`, or an explicit `throw` in PowerShell, which has no equivalent), every script carries **its own teardown commented out** (the netsh portproxy entry survives a reboot; iptables nat rules survive until flushed), and the header states what it leaves before the first command runs. A hop bound to a rascal gets **no script at all**, with the reason — that absence is the designer's whole argument.

**There is no firewall mode**, and that absence is deliberate: in this mesh the implant dials **out**, so no inbound rule has to be punched on a pivot. The hole a classic ssh/chisel pivot needs does not exist here, and inventing a mode for it would teach the wrong model.

## The relay transport — three entries, one of which is not about the relay

Added with the Gjallarhorn relay transport (`relayalt`,
[Transport and Networking](Transport-and-Networking.md#gjallarhorn-relay-transport)).
The first two are its own costs. The **third** was found by this work and is a
standing fact about **every** build of this project, including ones with no
relay in them.

### 1. The technique was published before we shipped it

On **2026-06-16** a commercial endpoint vendor documented a Go backdoor used in
a ransomware intrusion that takes an anonymous conferencing-visitor token, uses
the conferencing provider's own relay for connection setup, and then runs a QUIC
session to its C2. That is, to the packet, what this transport does.

The framework's position, enforced in `pkg/evasion`'s `RestGaps` so an operator
meets it in the builder pane and not only here: **the relay transport is real,
measured, and not a stealth win.** Both paths stay configurable **with an
explicit warning** — nothing is hidden, and nothing claims the signatures do not
exist.

Three things follow, and all three are uncomfortable in the right direction:

- **Paired detection ships beside the capability**:
  `detection/sigma/teams_relay_credential_fetch.yml` (the credential pair),
  `detection/sigma/teams_relay_sibling_process.yml` (the parent/child shape),
  `detection/yara/rly_artefact.yar` (the build-tag string table).
- **None of the three has a measured false-positive rate.** There is no proxy or
  endpoint telemetry here from an estate with real conferencing users to measure
  against, and the credential rule's strongest clause rests on a process field
  **many proxies do not log at all** — where it is absent the negation is
  vacuously true and the rule degrades towards a destination filter. Each rule's
  own `falsepositives:` block says so. **A rule with no number beside it is an
  assertion.**
- **Writing the rules did not make the technique quieter.** They make the cost
  legible to the side that has to find it. Anything that read "we ship the
  detection, so this is handled" would be the same inversion the honesty
  contract exists to prevent.
- **The proxy bypass — the premise of the whole technique — is UNMEASURED.** The
  measurement network had no TLS-inspecting proxy in the path. *"It bypasses TLS
  inspection"* is a property of the target's configuration, never of this code,
  and per the rule above it may not be stated without naming the appliance it was
  measured against.

### 2. The loudest artefact is a process relationship, not traffic

The capability is normally *delivered* rather than baked: `rly deliver` starts a
second rascal as a **direct child** of the running implant — same user, same
session, **no shell or interpreter in between** — and the two meet on the local
mesh over loopback.

That child holds **two sockets at once**: a loopback TCP connection to its own
parent, and a sustained TLS session to a conferencing relay while **no
conferencing client is running on the host** and nothing in its ancestry is a
user session or a browser. **That pair does not occur by accident.**

It is louder than anything on the wire, and for a reason that has nothing to do
with the relay: it is readable from **process and socket telemetry with no
inspection of the relay traffic at all**, and EDR telemetry reads process
relationships well. It is a stronger signal than the transport's own traffic and
stronger than the credential fetch.

What is **not** operator-tunable, and therefore what a rule should key on: the
`-transport rly+tcp` argv and the **loopback `-bootstrap`** (either family —
`/ip4/127.0.0.1/tcp/…` or `/ip6/::1/tcp/…`; the launcher accepts both and a rule
keying on only one is silent on the other). What **is** operator-chosen, and
therefore what a rule must not key on: `argv[0]` (`--as`, default `a.out`) and
the memfd label. On Linux there is a third anchor the operator does **not**
choose — `comm` is the fd **number** `"3"`, because the kernel derives `comm`
from the basename of `/proc/self/fd/3`, and a task whose `comm` is a bare
integer is itself anomalous. Measured, not assumed — see

Two halves of the shape a stateless rule **cannot** express are written into the
rule as a host hunt rather than pretended into a condition: that *no*
conferencing client is running is host state and not an event, and the loopback
peering is usually filtered out of endpoint network telemetry.

### 3. The rascal already carries the whole pion WebRTC/TURN stack — for a capability it never uses

**This is not about the relay transport, and it is not gated by `relayalt`.** It
was found while measuring the build tag and it is a standing property of this
tree.

**Measured:** `go list -deps ./rascal` with **no build tags** links **76 pion
packages**, including `webrtc`, `turn`, `dtls`, `sctp`, `ice`, `stun`,
`datachannel`, `srtp` and `sdp`. They arrive through **go-libp2p's default
transport table**, and **no file in this tree imports pion** outside the
`relayalt`-gated `pkg/rlymesh/alloc.go`. The count is **76 with the tag as
well**.

Why it matters as an artefact-surface fact, independent of any feature:

- **A YARA author can key on it today.** A plain rascal's symbol table carries
  the complete WebRTC/TURN stack of a framework that, untagged, never opens a
  WebRTC connection or a TURN allocation. That is a large, stable, distinctive
  surface nobody chose.
- **It corrects an argument, not just a document.** The relay transport's build
  tag was nearly justified on binary size. Built standalone, `pion/turn` costs
  +1.78 MB and `pion/webrtc` +3.77 MB over an empty Go program — but in the
  rascal the stack is already there, so the measured `relayalt` delta is
  **0.21 MiB** (41 244 160 → 41 463 296 bytes, windows/amd64, `-s -w`, at
  `ec10382`). **The tag withholds a string table, not a dependency**, and any
  document that said otherwise was wrong.
- **Nothing anywhere may claim pion is gated by `relayalt`.** It is not.
  `scripts/check-profiles.sh` §7b states the same number in the same breath as
  the four strings the tag *does* withhold, precisely so the two are not
  confused.
- **No gate asserts anything about it.** The `no-leak` checks cover
  `yggdrasil-network`/`Arceliar` (untagged) and `pkg/rlyback`/`pkg/rlycreds`
  (relay). Pion is in neither, because there is no claim to make: it cannot be
  removed without removing go-libp2p's default transports.

### The size budget is a tripwire for whoever runs the script

Said here because it is the thing a reader is most likely to assume wrongly.
`scripts/check-profiles.sh` — which holds the four capset budgets, the relay
build's 40 MB ceiling (§4c), the `no-leak` dependency checks (§5/§5b) and the
four-string artefact check (§7b) — **is invoked by no GitHub workflow, by no
Makefile target, and not by `scripts/ci-local.sh`.** Verified rather than
assumed: `grep -rn check-profiles .github/` matches only two *comments* in
`ci.yml` and no `run:` line, and `grep -n check-profiles Makefile` matches
nothing. The only other caller in the tree is `scripts/wiki-tour`'s manifest
entry, a human-run documentation tool.

**What that means per gate**, so the asymmetry is visible rather than implied:
§5b and the **source-level** half of §7b are mirrored into
`pkg/rlymesh/artefact_test.go`, which carries no build tag and therefore runs in
**both** of CI's test legs. **§4c (the size ceiling) and §7b's binary-level half
are mirrored nowhere** — no workflow builds a rascal and measures its size or
reads its bytes. So the honest reading of the budget is *"a tripwire for whoever
runs this script"*, never *"a tripwire on every push"*. Describing it as a CI
gate anywhere would be false.

## Phone OSINT in the Recon card — what this console derived, and what a vendor merely claims

The Phone tab (`pkg/osint/phone*.go`, `controller/phone.go`, [Web UI](Web-UI.md)) answers two different questions and refuses to let one pass for the other. **What this console can determine about a number by itself** — E.164 parse, country from the calling code, a `wa.me` link, a match against the client's own contacts — is the `PhoneLocal` type: keyless, no egress, always present. **What a paid third party claims** about the number (a RapidAPI service wrapping WhatsApp) is the `PhoneClaim` type: one HTTP request per endpoint, `Verified` always `false`, and no code path moves a claim into the local type. The separation is in the types, so the JSON, the UI tag (`Anbieter-Angabe`) and the graph tag (`unverified`) cannot drift apart from it. **WhatsApp itself is never contacted**; every WhatsApp-specific fact in the tab is hearsay from the API operator.

The seven rest gaps, as stated in the tab's own *What this tab cannot tell you (7)* disclosure:

1. **Every lookup discloses the target's number *and* your key to RapidAPI and to the API's operator.** The mesh SOCKS exit hides the operator's IP, not the number. The Local-only path sends nothing.
2. **`about`, `devices`, `privacy`, `business` and the presence check are vendor assertions.** Nothing here verifies them against WhatsApp. The accuracy of the `devices` endpoint is **unmeasured** — it is the strongest claim the API makes and the one least possible to check from here.
3. **No carrier or network determination.** Country only, from the calling code; number portability makes any offline carrier claim wrong.
4. **No positive scope statement.** A `contacts` (or client-switchboard) match warns that the number is the *client's*. Everything else is simply **unknown to this layer**, because the target numbers live in the unparsed `pretext_designs` document — "no match" is not "in scope".
5. **`+1` is "North America (NANP)", not a country.** `+7` and `+262` are shared zones too. A declared region (say *Canada*) is reported as `assumed`; the parsed country stays the zone's.
6. **Which field of the presence answer means "registered" is unmeasured** — no key and no live sample existed when this shipped. An answer this console cannot read is **indeterminate**, never a confirmed account. Only a real JSON boolean (`registered` / `exists` / `is_registered` / `on_whatsapp`, top level or inside `profile_info`) or a status that plainly says *not registered / not found* counts as an answer; a `"verified"` status counts as nothing, because its meaning is unmeasured; and **conflicting signals** (a `true` boolean next to a "not registered" status) are indeterminate too, not resolved in either direction.
7. **The region layer is not libphonenumber.** It has one trunk rule per calling code. A country derived from the region rather than from the number is tagged `assumed`, and the E.164 that would be sent is always shown for confirmation first.

What the code adds to that list, each one something a reader would otherwise assume the other way:

- **Known gap — the trunk-8 and trunk-06 countries.** Russia/Kazakhstan, Belarus, Lithuania, Uzbekistan and Turkmenistan write their national trunk prefix as `8`, Hungary as `06`. The table is limited to *strip one 0 / strip nothing / keep it* (Italy, San Marino and the Vatican keep a leading 0), so for these countries national-format input is **refused**: the confirmation line shows the reason and asks for the number with `+` or `00`, and Lookup stays disabled. Nothing malformed is presented as valid. The same numbers typed internationally (`+7 912 …`, `+36 30 …`) parse normally.
- **Parsing refuses rather than guesses.** A bare `0` directly after the country code of a trunk-0 country (`+49 0151 …`) is refused, since sending it would disclose the wrong number; the *written* form `+49 (0)151 …` is the one accepted notation and its `(0)` is dropped. Under `+1` the number must be exactly 10 digits after the code, with an area code that does not start with 0 or 1 (a typed 11-digit national input with a leading `1` loses it); anything else is refused with the reason.
- **The presence check is a gate with explicit stop rules.** It runs first and alone. *Not registered* skips the remaining selected endpoints. A **401 or 429** on that answer also skips them — they would fail identically and each one would disclose the number again — and the result says how many were skipped. Every other outcome (404, 5xx, network error, a non-JSON body, an unreadable or conflicting answer) is indeterminate and the rest still run. A malformed body is an *error* entry, never a claim; valid JSON with no field we model is kept as a `raw` claim.
- **The client-contact hit is a stop, with a recorded override.** On a match no provider endpoint is called (`requests: 0`) and nothing is folded into the graph. A stored number written in national format is read under the client's own region **and** under the region of this lookup, and a match under either is a hit, so picking another country for the target cannot slip a client contact past the check. The operator can override only where the stop actually held something back (a key, at least one endpoint, a hit: the report says `stopped`); with no key, or on the zero-request path, the hit is shown as a warning with nothing to override. **The override is written to the engagement journal** (tags `recon`, `phone`, `override`, no key in the text) before the requests go out and is flagged in the report. The check **fails closed**: if the contacts cannot be read, no provider request is sent. Stored numbers are free text, so the result also reports how many were compared and how many **could not be parsed** — a number nobody could read cannot have been matched.
- **The profile photo is a real person's photograph.** It is shown in the pane and is never saved automatically and never written into the graph document; saving is an explicit button, and the graph keeps only the filename.
- **The key is header-only.** `$RD_WHATSAPP_KEY` (env wins) or the encrypted engagement store; never in a URL, an error string, a log line, the journal note or any response, and covered by a test that makes the fake server echo it back.
- **No ATT&CK tag on phone entities.** The fitting technique's parent id is not in `pkg/attack`, and tagging a neighbouring sub-technique would be a wrong tag rather than a missing one.

## Known honest limitations (cross-cutting)

- **Fileless exec** is runtime-verified only on **Linux memfd**; darwin/BSD leak a tempfile; Windows is tempfile-spawn (not ghosting). See [Staging and Crypto](Staging-and-Crypto.md).
- **Process ghosting** execution is **unverified** (needs native x64); only file-side steps are confirmed. See [BOFs](BOFs.md).
- **HTTP/2 SETTINGS-frame fidelity** (IOC-R8) is not reachable via `x/net/http2`. See [Transport and Networking](Transport-and-Networking.md).
- **DoH** now dials its https endpoint through the uTLS RoundTripper (Chrome JA3/JA4 + UA), matching the rest of the mesh traffic — the prior stock-client fingerprint mismatch is closed. (An `http://` DoH endpoint, local testing only, still uses the stdlib client since the uTLS RoundTripper is https-only. RFC-8484 GET `?dns=` query shape is unchanged — the mimicry covers the TLS/UA layer, not DoH GET-vs-POST semantics.)
- **LoTS** has no OAuth refresh and reads only the first listing page.
- Most **BOFs** are compile-only (symbol-clean), not runtime-detonated, and can only load where the rascal has a loader (Windows COFF always; Linux ELF needs CGO; macOS none).

## Live container audit (2026-09-09)

A live audit ran inside a rascal container (alpine, linux/amd64, `raccoon-demo` image built with `-trimpath -ldflags="-s -w"`). Findings below; full report in the wiki artifact.

### Passing

| Check | Evidence |
|---|---|
| IPC socket disguised as D-Bus | `/tmp/dbus-0` + `/tmp/dbus-0.pid` — PSK-derived naming |
| PSK not in environment variables | `/proc/1/environ` contains only HOME, HOSTNAME, PATH |
| Go build-ID note stripped | No `.note.go.buildid` ELF section |
| Replay guard | 4/4 unit tests pass |
| Self-destruct / TTL | `--max-lifetime` / `--max-silence` wired; 4/4 tests |
| Gatekeeper + Knock | PSK-knock + cover site; 10/10 tests |
| Wire obfuscation | AES-256-CTR; wire-opaqueness confirmed |
| Environmental keying | `/proc/meminfo`, `TracerPid`, hostname, nproc readable |
| Evasion profile system | 5 profiles, YAML/JSON codec; 8/8 tests |
| Scan OPSEC config | `--stealth` preset, jitter, shuffle, SYN-scan; 7/9 tests |

### Open findings

| # | Finding | Severity | Detail |
|---|---|---|---|
| **O-1** | **PSK visible in `/proc/1/cmdline`** | **HIGH** | `--psk demo-mesh-key` readable by any process on the host. `$MESH_PSK` env-var path already supported — demo scripts should use `-e MESH_PSK=…` instead of the `--psk` flag |
| **O-2** | **Process name not disguised** | ~~MEDIUM~~ **FIXED (ADV-6)** | `rascal/main.go` now calls `DisguiseConfig.Apply()` at startup (and re-applies on SIGHUP hot-reload) when a profile carries `disguise.process_name`. `Apply()` reports `Applied`/`Skipped` honestly (Linux `prctl` + argv scrub; macOS argv[0]; Windows PEB = documented rest-gap). **Caveat:** disguise is *profile-gated* — a rascal launched with no profile (`disguise` section) is unchanged, so the demo container closes this only once it ships a profile (see fix #1) |
| **O-3** | **Cmdline not scrubbed** | ~~MEDIUM~~ **FIXED (ADV-6)** | `disguise.scrub_argv` in the profile now drives the argv scrub via the same `Apply()` call. Same profile-gated caveat as O-2 |
| **O-4** | **Go import paths in binary (2028×)** | MEDIUM | `internal/sync-mesh/pkg/*` embedded by the Go compiler in PT_LOAD segments. `mutate/elf.go` deliberately leaves PT_LOAD intact. Mitigation: rename the Go module path to something generic |
| **O-5** | **"raccoon" string residuals (4×)** | LOW | Constant names and literal strings. Includes `"This rascal binary"` in `bof.go:164` |
| **O-6** | **Go version exposed** | LOW | `go1.27.4` visible via `strings`. Standard Go build artifact |
| **O-7** | **No timestomping active** | ~~LOW~~ **FIXED (ADV-6)** | `disguise.timestomp` (+ `timestomp_ref`) in the profile now drives the `os.Chtimes` clone via the same `Apply()` call. Same profile-gated caveat as O-2 |

### Recommended fixes

1. ✅ **DONE (ADV-6):** `DisguiseConfig.Apply()` + `KeyingConfig.Evaluate()` are now wired into `rascal/main.go` (after flag parse, before node start; disguise re-applies on SIGHUP hot-reload, keying is a startup-only gate that `os.Exit(0)`s quietly on a mismatch). This closes O-2/O-3/O-7 **for any rascal launched with a profile** that carries a `disguise` section — via `rascal -profile <file.yaml>` or a `kitgen generate --profile` bake. **Residual:** the demo container still runs with no profile, so to close these findings *in the demo* the demo scripts must ship a disguise-carrying profile (a default-disguise-under-`--stealth-logging` was deliberately NOT added — inventing a process name with no operator intent is a worse tell than none).
2. **Pass PSK via env, not flag** — update `docker-live-demo-windows.ps1` and `docker-live-demo.sh` to use `-e MESH_PSK=…` instead of `--psk`. Fixes O-1.
3. **Rename Go module path** — `internal/sync-mesh` → a generic path (e.g. `internal/app`). Mitigates O-4.
4. **Run `mutate.File()` post-build in demo scripts** — strips build IDs, symbols, debug sections. Mitigates O-5, O-6.

### Windows-specific test failures (non-blocking)

- `TestFileRoundTripPE`: Windows cannot preserve Unix file modes (0o755 → 0o666). Platform-specific, not a real bug — guard the assertion with `runtime.GOOS != "windows"`.
- `TestScanConnect_LiveListener`: `--rand-src-port` binds to a random ephemeral port but `reusePortControl` is a no-op on Windows (no `SO_REUSEADDR` via syscall). Skip or implement Windows-native socket options.

Authorized red-team / lab use only. Active techniques (`relay`, `relayscan`, lateral `deploy`) are gated and must be used within an engagement's ROE scope.

*Figure — The OpSec map across binary hardening, cryptographic trust, network anonymity, and local security.*

```mermaid
graph TB
    subgraph Binary Hardening
        strip[Symbol Stripping<br/>-s -w]
        trim[Trimpath<br/>No build paths in binary]
        static[Static Binary<br/>CGO_ENABLED=0]
        ldflags[Compile-Time Key Injection<br/>-ldflags -X]
        mutate[Metadata Cleaner<br/>PE/ELF scrub — kitgen --mutate]
    end

    subgraph Cryptographic Trust
        ed[Ed25519 Command Signing]
        verify[Signature Verification<br/>on every node]
        noise[Noise Protocol<br/>E2E Encrypted Streams]
        ephem[Node Identity<br/>Ephemeral by default, --identity to persist]
    end

    subgraph Network Anonymity
        gossip[GossipSub Broadcast<br/>No origin IP attribution]
        mesh[Unstructured P2P Mesh<br/>No central server]
        dht[Kademlia DHT Discovery<br/>PSK-derived rendezvous]
        deaddrop[Dead-Drop Cascade<br/>Encrypted resilient bootstrap]
        wstransport[WebSocket Transport<br/>Port 443 HTTPS blending]
        utlswrap[uTLS Fingerprint Mimicry<br/>Chrome 133 JA3/JA4 on wire]
        obfs[AES-CTR Wire Obfuscation<br/>Hides libp2p markers]
        poll[HTTPS Polling Fallback<br/>Beacon for restrictive egress]
        cdn[CDN Fronting<br/>Operator-controlled edge]
        dohres[DNS-over-HTTPS<br/>RFC 8484 — no plaintext DNS]
        psknet[Private Network PSK<br/>libp2p pnet isolation]
        replay[Replay Protection<br/>LRU dedup + 5min expiry]
        gater[Gatekeeper + ConnectionGater<br/>Active-probing resistance]
        dynport[Dynamic Port Allocation<br/>OS-assigned random port]
        jitter[Connection Jitter<br/>500-2000ms crypto/rand]
        connlimit[Connection Limits<br/>Low 6 / High 12 peers]
    end

    subgraph Local Security
        ipc_unix[Unix Domain Socket<br/>Not network-accessible]
        ipc_win[Windows Named Pipe<br/>Mimics Chromium Mojo IPC]
        timeout[30s Execution Timeout]
        outlimit[1MB Output Cap]
        pgid[Process Group Isolation<br/>Clean child cleanup]
        ttl[Self-Destruct / TTL<br/>--max-lifetime / --max-silence]
    end

    ed --> verify
    verify --> gossip
    noise --> mesh
    strip --> static

    style ed fill:#2d6a4f,color:#fff
    style noise fill:#2d6a4f,color:#fff
    style gossip fill:#1b4332,color:#fff
    style strip fill:#4a1942,color:#fff
    style ipc_win fill:#6b3a2a,color:#fff
```

