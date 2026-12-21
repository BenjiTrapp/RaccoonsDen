# Evasion and Kit Generation

`kitgen` is the air-gapped implant factory: an embedded Go toolchain plus vendored source. It generates implants, manages engagements, runs the private BOF armory, and applies build- and run-time evasion transformations.

## `kitgen generate`

```
kitgen generate --os <linux|windows|darwin> --arch <amd64|arm64|386|arm> [flags]
```

### Generation flags

| Flag | Default | Purpose |
|---|---|---|
| `--key <b64>` | auto | Ed25519 operator public key(s); comma-separated for multi-operator. Ignored for `--mode staged` |
| `--mode <stageless\|staged\|nim-loader\|shellcode>` | stageless | Deployment artifact (see [Deployment Modes](Deployment-Modes.md)) |
| `--capset <full\|standard\|minimal\|sleeper>` | full | Capability profile: scopes what the implant can do. Distinct from `--profile`, which shapes evasion |
| `--caps <a,b,c>` | — | Explicit capability allowlist instead of `--capset` (profile becomes `custom`) |
| `--payload-url` / `--key-url` / `--argv0` | "" | Staged-mode object URLs and launched process name |
| `--profile <name\|file.yaml>` | `teams-stealth` | Bake a malleable-C2 profile (HTTP identity, beacon cadence, disguise, keying) into `main.profileDefaultB64`. Accepts a built-in name or a YAML path; `--profile none` bakes nothing. Validated and linted at build; rest-gaps for the target are printed. Stageless only; an on-target `-profile` overrides it. `--mode staged` ignores it |
| `--kdf-salt <salt>` | public default | Deployment-unique key-derivation salt (defeats argon2id tables precomputed for the public default). Not secret, but every artifact of one engagement phase must use the same salt |
| `--teams-poll <dur>` | "" | Bake the covert Teams-log poll interval (e.g. `2s`), so the rascal reads PSK-sealed commands from Teams' local log with no on-target flag. Windows-only at runtime; stageless only. Pair with `controller teams-inject` |
| `--out <path>` | `rascal` / `stub-<os>-<arch>` | Output path |
| `--variants <n>` | 1 | Build N distinct-hash variants (`-v1…-vN`) for morphing |
| `--transport <tcp\|ws\|both\|ovl\|ovl+tcp\|rly\|rly+tcp>` | "" (rascal: tcp) | Bake the rascal's `-transport` default. An unknown value fails at parse. `ovl`/`ovl+tcp` always add `-tags meshalt`; `rly`/`rly+tcp` always add `-tags relayalt` (as does a baked profile whose transport is one of them). The kit then needs `-psk` on target and refuses `-tls-mimic`, and the baked profile is linted under this transport so a refused setting fails the build. Must agree with the profile's transport if it names one; the profile's wins at runtime. Stageless/nim-loader only |
| `--ratatoskr` | false | Shorthand for `--transport ovl --profile ratatoskr` (QUIC listener, no baked peering). Replaces the default `teams-stealth` profile; a conflicting `--transport`/`--profile` is an error. For the hub, `--profile ratatoskr-hub` |

### Canary tripwires

| Flag | Default | Purpose |
|---|---|---|
| `--canary` | off | Arms sandbox and debugger checks; the running rascal self-detects analysis and raises a sealed alarm on the mesh |
| `--canary-react <notify\|morph\|scrub\|all>` | — | Reaction to a tripped canary |
| `--canary-interval <sec>` | 300 | Check interval |
| `--canary-sandbox` / `--canary-debugger` / `--canary-doh` | off | Individual checks |
| `--canary-out-of-scope` | off | Requires a keyed `--profile` |
| `--canary-honeyfile <path>` / `--canary-dns <fqdn>` / `--canary-http <url>` | — | Tripwire targets |

Canaries are stageless/nim-loader only.

### Nim-loader flags

| Flag | Default | Purpose |
|---|---|---|
| `--loader-disguise <name>` | teams | On-disk disguise: teams/onedrive/chrome/edge/slack/zoom/adobe/java/sevenzip/firewall/vpn/ipv4/json. The last five mirror common installer/updater binaries for wrapper mode |
| `--loader-key <s>` / `--loader-sidecar` | project key / embed | RC4 key (obfuscation, not confidentiality — ships in the loader and is exposed in the web Builder); ship the disguised blob as a sidecar instead of embedding it |
| `--loader-proc-name <name>` | profile's | Override the dropped rascal-image name (default: the disguise profile's, e.g. `Update.exe`) |
| `--loader-data-name <name>` | profile's | Override the on-disk disguised-blob filename. The disguise encoding is baked, so a renamed sidecar still decodes |
| `--rascal-drop-dir <dir>` | temp | Drop and run the rascal here instead of the Windows temp dir |
| `--loader-harden` | false | Shorthand for all three hardening knobs below |
| `--loader-strobf` | false | Compile-time XOR-obfuscate the loader's string literals — no operational plaintext in `.rdata` (obfuscation, not crypto) |
| `--loader-iat-camouflage` / `--loader-camouflage-mask <n>` | false / 0 | Pad the IAT with benign imports across 5 DLLs. Mask `0` = fresh random per build (IAT polymorphism); else pin `0..524287` |
| `--loader-indirect-syscalls` | false | Route the loader's own sleep-mask `Virtual*` through an ntdll syscall gadget (Hell's/Halo's Gate). Compile-verified only |

### Installer wrapper (`--installer-mode wrap`)

| Flag | Default | Purpose |
|---|---|---|
| `--installer-mode <off\|wrap>` | off | `wrap` embeds an operator-supplied installer and runs it alongside the rascal. Scope-gated — the framework ships and downloads none |
| `--installer-binary <path>` / `--installer-name <name>` | — / basename | The operator's own authorized installer to embed and launch, and its dropped filename |
| `--installer-args <str>` | "" | Installer command line (e.g. `"/S /quiet /norestart"`) |
| `--installer-drop-dir <dir>` | temp | Drop and run the installer here instead of the Windows temp dir |
| `--installer-hidden` / `--installer-wait` | false / false | Launch hidden (pair with silent args); block until exit |
| `--rascal-first` | false | Start the rascal before the installer (default: installer first, so the expected setup window appears promptly) |
| `--rascal-delay <dur>` | 0 | Wait this long (Go duration, e.g. `3s`) before starting the rascal |
| `--rascal-gate` | false | Start the rascal only if the installer exits 0 (implies `--installer-wait`; incompatible with `--rascal-first`) |

### Build transformations and hardening

| Flag | Default | Purpose |
|---|---|---|
| `--mutate[=<goal>]` | off | Post-build metadata pass. `--mutate` and `--mutate=fingerprint` strip toolchain/build metadata to defeat hash and signature matching (Go build ID, timestamps, section names, debug paths, PE Rich header, ELF section table). `--mutate=conform` (also `=conformity`) targets header-anomaly hunting and static ML instead (correct PE checksum, plausible build date, kept section names and ELF section table). No-op on darwin |
| `--garble` | false | Compile through garble (`-tiny -seed=random`): rename packages/funcs/vars and drop line tables. String literals stay plaintext unless `--garble-literals`. Needs `garble` on the build host; kitgen errors if absent (no silent plain build). Applies to stageless/staged/nim-loader |
| `--garble-literals` | false | Also obfuscate string literals (`-literals`). Removes residual Win32 API-name strings; roughly 2.6× image size. Not encryption, and not every literal (garble skips <8 B and >2 KiB, and cannot touch `const` declarations) |
| `--junk-code` / `--no-junk-code` | on | Control-flow junk plus Windows IAT camouflage, on by default. Generates `pkg/buildtag/junkcode.go` with 3–6 random junk functions retained past linker DCE, guarded by an ldflags-keyed opaque predicate, so each build's `.text` and basic blocks differ while the junk never runs. `--junk-code` is still accepted and means on; `--no-junk-code` is the off switch |
| `--iat-camouflage <n\|off>` | random 96–133 | Sizes the benign imports `--junk-code` adds on Windows. Cost: the image load-time-depends on user32/gdi32/ole32/oleaut32/shlwapi/shell32/version/winmm/comdlg32/advapi32 — in-box on desktop and Server Core, but a trimmed install (Nano Server) may not start, and an analyst sees GUI imports a headless implant never calls |

### macOS `.app` flags

| Flag | Default | Purpose |
|---|---|---|
| `--app-bundle` | false | darwin only: also wrap the rascal in a macOS `.app` bundle. Rejected off darwin |
| `--app-name <name>` | output stem | `.app` display/bundle name |
| `--bundle-id <id>` | `com.example.<name>` | `CFBundleIdentifier` (a default-id warning is printed) |
| `--app-agent` | false | `LSUIElement`: run as a background agent (no Dock icon) |

### Overlay transport flags

| Flag | Default | Purpose |
|---|---|---|
| `--ovl-listen <uri>` | "" | Bake overlay link listeners (comma-separated, repeatable), e.g. `quic://0.0.0.0:0`, `tls://0.0.0.0:443`. `wss://` is dial-only and fails the build |
| `--ovl-peer <uri>` | "" | Bake overlay peerings, each pinned with `?key=<hex>`. Lab and hub-to-hub only: a baked peering names the operator's host inside a recoverable sample; a target kit takes its peering from the PSK-sealed dead drop |
| `--ovl-allow <hex>` | "" | Bake the node keys admitted to an inbound peering (empty = any PSK holder) |

All three `--ovl-*` require `--transport ovl` or `ovl+tcp`.

### Relay transport flags

All five `--rly-*` require `--transport rly` or `rly+tcp`.

| Flag | Default | Purpose |
|---|---|---|
| `--rly-lifetime <burst\|persistent>` | "" (rascal: burst) | Relay allocation posture. `burst` holds one allocation per pairing and releases it after `--rly-idle`; `persistent` holds one and retakes it when it lapses. `burst` is the quiet posture — there is no always-on flow to a conferencing relay |
| `--rly-idle <dur>` | "" (rascal: 2m) | How long a burst allocation survives with no traffic (e.g. `90s`, `2m`). Refused under `--rly-lifetime persistent` |
| `--rly-signal <mesh\|site\|poll\|log>` | "" (rascal: mesh) | How two peers exchange relayed addresses. `mesh` pushes over an existing mesh stream and so needs a path already; `site`/`poll`/`log` ride the trusted-site, HTTPS-polling and local-message-log channels, and the kit must have the one named |
| `--rly-anytime` | false | Removes the continuous work-hours gate on the relay transport only. For the operator-side hub, not a target-host kit; the rascal announces the override in its log |
| `--rly-host <host>` | "" | Bake a different relay front end. Leave unset: empty means the host the build was compiled with, and that hostname is the strongest YARA material this transport produces. Baking one writes it into the string table and warns in the lint |

The relay transport has no shorthand flag by design. It is `--transport rly --profile gjallarhorn-burst` (delivered sibling) or `--transport rly+tcp --profile gjallarhorn-hub` (operator-side endpoint). No other preset carries this transport; `TestNoExistingPresetGainsRly` iterates every builtin to hold that. Read [Deployment Modes ▸ when a relay transport is the wrong answer](Deployment-Modes.md#when-a-relay-transport-is-the-wrong-answer) before baking one.

### Aborts and platform support

- `--mode shellcode` prints a rest-gap error and exits (the PIC stub is not buildable via kitgen; see [Deployment Modes](Deployment-Modes.md)).
- `--mode staged` requires `--payload-url`, `--key-url`, and `$MESH_PSK` from env; rejects single quotes in baked values; ignores `--key`.
- `--installer-mode wrap` requires `--mode nim-loader` and an existing `--installer-binary`.

Supported platforms: linux amd64/arm64/386/arm, darwin amd64/arm64, windows amd64.

## Build-time transformations

| Capability | What it does | Status |
|---|---|---|
| Permutation (always on) | Per-build `-ldflags -X …Stamp=<hex>` plus a generated `pkg/buildtag/junk.go` (4–8 random globals, OS-idiomatically styled via `flavorFor(goos)`) shifts `.data`/`.bss` and gives a distinct hash per build | Verified (`buildtag/tag_test.go`) |
| Control-flow junk code (`--junk-code`, on by default) | On top of the data-layout shift, generates `pkg/buildtag/junkcode.go` with 3–6 junk functions (loop, `if/else`, multi-arm `switch`) whose addresses are taken by a package-level `_junkSink` and called from `init()` behind an opaque-false predicate keyed on `Stamp`. On Windows it also adds benign IAT entries. Defeats naive whole-`.text` hashing and simple CFG signatures. Disable with `--no-junk-code` | Verified (`buildtag/tag_test.go`: parse validity, per-build uniqueness, in-tree build) |
| Symbol/literal obfuscation (`--garble` / `--garble-literals`) | Compiles the target through [garble](https://github.com/burrowers/garble) (`-tiny -seed=random`): renames packages/funcs/vars, drops line tables, re-obfuscates each build. Drives kitgen's embedded toolchain (PATH-shimmed), so the target Go version stays fixed | Verified structurally (host build shows far fewer clear symbols). Not runtime-detonated by kitgen |
| Variants | `--variants N` builds N distinct-hash binaries, each re-permuted | Verified |
| Metadata cleaner (`--mutate[=fingerprint\|conform]`) | Two disagreeing goals. `=fingerprint` (default) strips Go build ID, PE TimeDateStamp/CheckSum/Rich header/section names/Debug+PDB, ELF build-id notes and symbol/comment/debug sections, and zeroes the section-header table. `=conform` keeps section names and the ELF section table, writes a correct PE checksum and a plausible build date | Verified structurally (re-parse assertions). Rest-gap: not execution-tested on the dev host; Mach-O is a no-op |
| Runtime morphing | `morph` / `morph-sign`: Ed25519-verify a variant against the baked pubkey, then in-place `syscall.Exec` | Done (unix); Windows in-place swap is a rest-gap |
| Signing / keygen | `kitgen keygen` → Ed25519 keypair (public embeds in the rascal; private is the operator secret) | Verified |
| Loader hardening (`--loader-harden` / `--loader-strobf` / `--loader-iat-camouflage` / `--loader-indirect-syscalls`) | Build-time ML-metadata and syscall hardening for the nim-loader PE only (not the rascal). Adapted from [NimSyscallPacker](https://github.com/S3cur3Th1sSh1t/NimSyscallPacker) (BSD-3) and [msecops ML-evasion](https://msecops.de/blog/posts/ml-evasion/). Also carried in a profile's `loader:` block and the web Builder's *Loader Hardening* section | strobf and IAT camouflage: verified. Indirect syscalls: compile-verified only |

Measured trade-offs: `--garble` raises one static-classifier score (EMBER2024 0.088→0.848 on a rascal build), so pick it for symbol and attribution defeat rather than for an ML score. `--mutate=fingerprint` leaves a Go binary unique on 4 properties versus 0 for `=conform` against 171 System32 PEs, and `=fingerprint` raised one static-AI score.

### Per-build polymorphism: two layers

kitgen shifts every build across two orthogonal axes, so two kits from the same source never share a hash and — with junk code, the default — never share a `.text`.

1. **Data-layout entropy (always on, `buildtag.Permute`).** A random `Stamp` is injected via `-ldflags -X internal/sync-mesh/pkg/buildtag.Stamp=<hex>`, and a generated `pkg/buildtag/junk.go` adds 4–8 random package-level globals. This reshuffles `.data`/`.bss` and changes the whole-file hash, but the code section is byte-identical across builds; two builds differing only here differ by ~59 bytes (Go's build ID), because the linker eliminates the unused globals.
2. **Control-flow entropy (on by default, `buildtag.InjectJunkCode`).** A fresh `pkg/buildtag/junkcode.go` is emitted with 3–6 junk functions, each a randomized-but-valid body (a `for` loop with overflow-safe arithmetic, an `if/else`, a multi-arm `switch` where every path returns). Random iteration counts, moduli and constants mean every build compiles to different basic blocks and a different call graph. On Windows the same path adds benign import-table entries.

### OS-idiomatic styling (`flavorFor(goos)`)

Both layers are styled for the selected target `GOOS` so the dead code reads like idiomatic platform Go:

| GOOS | local identifiers | constant shapes | loop / else op |
|---|---|---|---|
| `linux` (and other unix, default) | `snake_case` (`acc_val`, `mode_bits`, `err_no`) | octal file-mode `0o755`, errno-ish `1..133`, mask/page-size bits `1 << n` | `^=` / `^` |
| `darwin` | `CamelCase` (`accVal`, `nodeRef`, `portTmp`) | mach-ish `0x…`, kqueue `EVFILT`-ish negatives `-1..-15`, option flags `1 << n` | `+=` / `+` |
| `windows` | Hungarian-ish (`dwAcc`, `hKey`, `uMask`, `lpBuf`) | access-mask bits `1 << n`, handle-ish `0x…`, error-code-ish `0x%04X` | `\|=` / `&` |

Styling is appearance only: still pure Go, imports nothing (no OS-API calls, no new IOCs), randomized per build, never executed. Every generated constant is capped inside `int32` range (max `1 << 30`) so the junk compiles for 32-bit targets (`386`/`arm`).

### Retention and the opaque predicate

Two mechanisms keep generated dead code in the binary without letting it run:

- **Retention against linker DCE.** A package-level `var _junkSink = []func() int{ _jXXXX, _jYYYY, … }` takes the address of every junk function in its initializer, so the linker treats them as reachable and keeps them.
- **An opaque-false predicate keyed on `Stamp`.** `init()` calls the sink functions only inside `if _opaqueFalse()`. `_opaqueFalse()` sums the bytes of `Stamp` and returns `sum < 0`; a byte sum is never negative, so the junk never executes (cost is one byte-sum at startup). Because `Stamp` is a `var` assigned at link time, the compiler cannot constant-fold the predicate and must emit the guarded call edges as real basic blocks.

```mermaid
graph TD
    subgraph gen["kitgen: permute(workDir, junkCode=true, goos)"]
        A["buildtag.Permute(workDir, goos)<br/>always-on: random Stamp ldflag + junk.go globals<br/>→ shifts .data/.bss"] --> B["buildtag.InjectJunkCode(workDir, goos)<br/>writes pkg/buildtag/junkcode.go"]
    end
    A -.->|"styled by"| S["flavorFor(goos)<br/>linux: snake_case, octal/errno<br/>darwin: CamelCase, mach/kqueue<br/>windows: Hungarian, mask/handle"]
    B -.->|"styled by"| S
    B --> C["3–6 funcs _jNNNN()<br/>loop + if/else + multi-arm switch<br/>all paths return · overflow/div-safe"]
    C --> D["var _junkSink = []func() int{ _j…, _j… }"]
    D --> E{"linker dead-code elimination"}
    E -->|"reachable via _junkSink"| F["junk funcs RETAINED in .text"]
    F --> H["init(): if _opaqueFalse() { call every _junkSink fn }"]
    H --> I["_opaqueFalse(): sum bytes of Stamp; return sum less-than 0"]
    I -->|"a byte-sum is never negative"| J["junk NEVER runs"]
    I -->|"Stamp is a link-time -X var<br/>→ branch cannot be folded dead"| K["guarded call edges emitted<br/>as REAL basic blocks"]
    F --> L["distinct .text / basic-blocks / call-graph per build"]
    K --> L
```

### Limitations

Junk code is source-level insertion into buildtag's own compilation unit. It does not interleave junk instructions inside the rascal's real functions or flatten their control flow (Go's `gc` exposes no control-flow-flattening pass). It defeats naive whole-`.text` hashing and simple CFG matching, but a data-flow-aware analyzer can isolate `junkcode.go`'s output as a self-contained, never-taken, side-effect-free island and factor it out. Pair with `--garble` for symbol coverage, and `--garble-literals` for literals.

Verified by `pkg/buildtag/tag_test.go` (generated file always parses; two injections differ; each `GOOS` carries its own idiom with no foreign tokens and no constant over `int32`), an in-tree `CGO_ENABLED=0 go build ./rascal/`, and a cross-arch `GOOS=… GOARCH=386/arm` compile of each flavor's output.

## `pkg/evasion` — the profile framework

A `Profile` holds Launch, Disguise, Telemetry, Runtime, Keying, Network and Loader configs. It serializes to both JSON (`Encode`/`DecodeProfile`) and YAML (`EncodeYAML`/`DecodeProfileYAML`, the malleable-C2 DSL); every field carries matching `json:`/`yaml:` tags so a profile round-trips identically through either codec.

There are thirteen built-ins (`pkg/evasion/profiles.go`):

| Group | Profiles |
|---|---|
| Posture ladder | `minimal` → `standard` → `stealth` → `stealth-max` |
| Cover profiles | `teams-stealth` (the `kitgen generate` default), `onedrive-stealth`, `edge-stealth`, `slack-stealth`, `zoom-stealth` |
| Transport profiles | `ratatoskr` / `ratatoskr-hub` (QUIC overlay), `gjallarhorn-burst` / `gjallarhorn-hub` (relay) |

The relay profiles are deliberately not on the ladder and are not reachable from any shorthand (see [`--transport`](#kitgen-generate)).

### Malleable-C2 profile (`rascal -profile <file.yaml>`)

`rascal -profile <file.yaml>` loads the YAML and threads the HTTP-identity knobs into the polling client:

- `network.user_agent` and `network.tls_hello` reach `pkg/transport/uroundtrip.go` (`SetUserAgent` / `SetClientHello`), so the beacon's UA and its JA3/JA4 ClientHello mimic Chrome/Firefox/Safari/Edge/iOS/randomized.
- `network.headers` merge over the browser-mimicry set in `pkg/polling/mimicry.go` (an operator value wins).

The flag-backed knobs (poll URL/intervals/endpoints/long-poll, human-jitter shaping — `jitter_sigma`/`jitter_max_mul`/`jitter_burst` and the `work_hours_*`/`sleep_*` activity schedule — plus tls-mimic SNI, gatekeeper, cover-site, obfs and teams-poll) act as defaults; any flag passed explicitly on the command line overrides the profile. On load the profile is linted (`NetworkConfig.Lint()`) and warnings are logged, not refused — e.g. a Firefox `tls_hello` under a Chrome `user_agent`, or an unrecognized hello falling back to Chrome. The Chrome-only `sec-ch-ua*` client hints are emitted only for a Chromium-family UA.

### Per-request header placeholders

A `network.headers` value may contain:

| Placeholder | Substitution |
|---|---|
| `{{uuid}}` | A fresh RFC 4122 v4 UUID |
| `{{hex:N}}` | N random hex characters (1–128, clamped) |
| `{{ts}}` | Unix milliseconds |

`pkg/polling`'s `expandHeaderValue` substitutes them on every single request, over both GET and POST. An unknown placeholder is left verbatim rather than blanked, so a typo shows up in the request.

A fixed unique-looking header value is a worse IOC than an absent header: several real products (Microsoft Graph's optional `client-request-id`, many SDKs' per-call trace ids) send a different value on every call, so a constant would be a perfect correlator across hosts and time. `NetworkConfig.Lint()` therefore warns on a hard-coded GUID, bearer/basic/token value, or long opaque key, while `application/json`, `en-US,en;q=0.9`, `true`, `SDK-Version=Graph-go-2.0` and any `{{…}}` value stay clean.

### What built-in profiles send

Only documented headers ship, because an invented header is a signature rather than a disguise.

| Profile | `headers` | Rationale |
|---|---|---|
| `onedrive-stealth` | `Accept: application/json`, `client-request-id: {{uuid}}`, `return-client-request-id: true` | Microsoft Graph documents both optional request headers; the id is a placeholder so it is fresh per request |
| `slack-stealth` | `Accept: application/json` | Slack's Web API returns JSON |
| The other eleven | none | Zoom's client protocol and Edge's Omaha updater headers are not publicly documented, and a GA4 `collect` beacon sends none of its own. The mimicry defaults still produce a coherent request |

Both header-carrying profiles deliberately omit `Authorization: Bearer …` (required by both real APIs — a baked fake is a static signature and a guaranteed 401 pattern) and `X-Slack-Req-Id` (a response header Slack sends back). Paired detection: `detection/sigma/cover_profile_product_headers.yml`.

Examples in [`examples/profiles/`](../../examples/profiles/): [`firefox-cdn.yaml`](../../examples/profiles/firefox-cdn.yaml), [`onedrive-sync.yaml`](../../examples/profiles/onedrive-sync.yaml), [`slack-desktop.yaml`](../../examples/profiles/slack-desktop.yaml), [`zoom-lowslow.yaml`](../../examples/profiles/zoom-lowslow.yaml). All decode and lint clean and are ready for `--profile`.

### Cover profile ↔ loader disguise pairing

The `*-stealth` cover profiles each have a 1:1 matching on-disk disguise in `pkg/loaderpack`, so the network cover story and the dropped-file cover story agree end to end. Example: `kitgen generate --mode nim-loader --profile onedrive-sync.yaml --loader-disguise onedrive …` produces a Microsoft-shaped beacon dropped as `OneDrive.Sync.dat` and run as `OneDriveStandaloneUpdater.exe`. The web Builder auto-aligns the loader disguise when a `*-stealth` preset is loaded.

### Disguise and keying

`rascal/main.go` calls `prof.Keying.Evaluate()` first, then `prof.Disguise.Apply()` at startup when a profile is loaded:

- **Keying** runs before any network activity. A mismatch (wrong hostname/user/domain, too few CPUs/RAM, debugger present) triggers a quiet `os.Exit(0)`; the reason is visible only under `-debug`.
- **Disguise** applies process name (`/proc/…/comm`), argv scrub (`/proc/…/cmdline`) and timestomp. `Apply()` never aborts; it reports `Applied`/`Skipped` so unsupported steps are honest rest-gaps.

A rascal launched with no `disguise`/`keying` section is unchanged. The whole profile can also be baked at build with `kitgen generate --profile <file.yaml>` (base64 into `main.profileDefaultB64`). Both the HTTP identity (UA/`tls_hello`/`headers` via `pollClient.UpdateIdentity`) and the beacon cadence (poll fence, ±jitter, log-normal σ/cap, burst, activity schedule via `pollClient.UpdateTiming`) hot-reload on `SIGHUP` (Unix).

Environmental keying constraints (host/user/domain/domain-joined/IP-CIDR subnet/min-CPU/mem/abort-if-debugged) are ANDed: every populated constraint must match (empty = don't-care) or the implant exits `0`.

| Constraint | Behaviour |
|---|---|
| `require_domain_joined` | Authoritative on Windows (`NetGetJoinInformation` → `NetSetupDomainName`). Positive-only best-effort on Linux (realm/SSSD `/etc/sssd/sssd.conf`, Kerberos `default_realm`, or Samba `security = ads`): it confirms membership but cannot disprove it, so an unconfirmed host is skipped, not blocked — pair with `require_domain_suffix`/`require_ip_cidr` for a hard Linux lock. Skipped (never fail-closed) on macOS |
| `require_ip_cidr` | Locks the payload to a network segment by matching local interface IPs against comma-separated CIDR ranges (any-match). Makes no outbound "what's-my-IP" call, so it keys on the internal RFC-1918 subnet, not the public egress IP |

### Rest-gaps (`RestGaps(goos)`)

`RestGaps(goos)` reports which enabled knobs are not satisfiable on a target GOOS:

- `patch_amsi`/`blind_etw`/`unhook_ntdll` are N/A on Linux/macOS and Armory-BOF-only on Windows (never claimed active in-Go).
- `network.user_agent`/`tls_hello`/`headers` are applied via `-profile` or `kitgen generate --profile`. The only residual is that they are not emitted by `RascalFlags()` (no decomposed flag); they travel in the profile.
- `runtime.scrub_transient_buffers` is real and portable: the polling client zeroes decrypted task/result `[]byte` plaintext after use (`ScrubBuffers`). Only `[]byte` buffers are wiped; derived Go strings are immutable and GC-managed, so it shrinks the plaintext residency window rather than guaranteeing none.
- `runtime.sleep_obfuscation` is not done in Go. It ships as an embedded Windows/x64 Ekko-style BOF (`bof-src/sleepmask`, `pkg/bof/sleepmaskbof`, run via the `sleepmask` command) that flips a region RW→RC4→RX on a timer-queue worker while the caller parks. It masks only the region it is pointed at, never the Go runtime image/stacks/heap. The full `RtlCaptureContext`/`NtContinue` thread-stack ROP chain is a further rest-gap. N/A on non-Windows.
- `runtime.threadless_inject` is an Armory BOF (`bofs/threadless-exec`), not in-Go.
- Disguise is native on Linux (`prctl(PR_SET_NAME)` plus argv rewrite) and macOS (argv rewrite; the `ps`/`KERN_PROCCARGS2` view reflects live argv memory, verified on host, so no cgo is needed). Windows PEB disguise is a documented rest-gap.
- macOS residuals: the EndpointSecurity exec event captures argv before the self-scrub, and the Mach-O image path and code-signing authority are untouched. A daemon name from a non-system path is the durable IOC (paired `detection/sigma/macos_process_masquerade.yml`).
- The `loader:` knobs (`strobf`/`iat_camouflage`/`camouflage_mask`/`indirect_syscalls`) are reported on every GOOS as nim-loader build-time only — they shape the native loader PE and never the running rascal. `indirect_syscalls` additionally carries a compile-verified-only caveat.

### Import from Burp

The Builder's Network/C2 section has an **Import from Burp** box: paste a raw HTTP request and `POST /api/evasion/burp2profile` (`evasion.NetworkFromBurp`) maps it into the malleable knobs.

| Capture element | Maps to |
|---|---|
| Request line + `Host` | `poll_url` (plus `tls_mimic_sni`) |
| `User-Agent` | `user_agent` (plus an inferred `tls_hello` so JA3/JA4 stays coherent with the advertised browser) |
| Remaining headers | `headers` (hop-by-hop and identity headers dropped) |

Limitations:

- No method or body field — the rascal chooses its own verbs, and a POST body is not represented.
- The query string is stripped from `poll_url` (request-time state, not identity).
- Only the request half of a request/response pair is read.
- `tls_hello` is inferred from the UA, not imported; verify it against the capture's real ClientHello.

A real capture carries real secrets — `Authorization`, `Cookie`, a per-request `client-request-id`. These are imported verbatim and flagged, never silently dropped: `NetworkFromBurp` runs the linter and surfaces its header findings as import notes, plus a dedicated note for `Cookie` (which the linter cannot judge by shape, since `s=1` looks like nothing and is just as stale). Notes render as `⚠` warnings; a clean capture shows `✓` and no warning block. Replace per-request values with `{{uuid}}`/`{{hex:N}}` and delete the rest.

Import merges headers (imported keys win, previously set ones persist) and has no replace option. A clean import after a dirty one shows `✓` because the notes describe that import, while the earlier capture's token remains. The standing **Malleable Lint** panel covers this, since `Lint()` is evaluated against the whole profile; the **Profile Editor** (`✎`) is the only place the full merged header set is visible at once.

The web UI exposes this as the **Evasion Profile Builder** (`/evasion`), which renders validation, rest-gaps and the generated `kitgen` command. See [Web UI](Web-UI.md).

### Malleable C2 import / export (Builder section **Malleable C2** → `⇄ Editor`)

The Builder's profile is a struct (`NetworkConfig`); a Cobalt Strike malleable profile is a language. They overlap partly, so this is a translator that names what it cannot carry. The report pane is the feature.

The section sits between `Network / C2 Shaping` and `Delivery` and holds one button, `⇄ Editor`, which opens the editor (toolbar, profile text, report, status line) inside the section. The header link `⇄ Malleable C2` un-collapses the section, reveals the panel and scrolls to it.

**Mapped directives**

| Malleable directive | Target |
|---|---|
| `set useragent` | `network.user_agent` |
| `http-get` → `client` → `header "X" "Y"` | `network.headers` |
| `http-get set uri "/a /b /c"` | `network.endpoints` (both are rotation sets) |
| `https-certificate set CN` | `network.tls_mimic_sni` |
| `set sleeptime` + `set jitter` | `poll_min_ms` / `poll_max_ms` |

Two mappings are lossy and say so: Cobalt Strike jitters downward from `sleeptime`, so `30000 ±40%` becomes the fence `[18000, 30000]`; and `poll_url` is inferred from the certificate CN plus the first URI, because a malleable profile carries no host.

**Not representable — reported by name**

The transform blocks (`metadata`, `id`, `output`) have no equivalent, because this transport has its own framing and no placement language. Each comes back in the report with that reason and its full content:

```
metadata { base64url; prepend "xoxb-"; header "Authorization"; }
```

`server { … }` is also unrepresentable (in Cobalt Strike the team server shapes responses; here the C2 is the console). `http-post set uri` is deliberately not folded into `endpoints`, since a GET to a POST-only path is a conspicuous 405.

Directives that describe a Beacon rather than a network identity (`spawnto`, `process-inject`, `stage`, `pipename`, …) are listed separately as internals, not gaps.

Import touches only the `network` section: telemetry, keying, runtime and loader settings have no counterpart and would be destroyed by an import.

**Export** writes the identity layer back as profile text, with a header naming what it does not carry: the transform blocks (so the result is not a working Cobalt Strike profile until they are added), the uTLS ClientHello family, and this transport's gatekeeper/long-poll/obfuscation/cover-site behaviour.

Verified against eight community-style profiles (Slack, Amazon CDN, Google APIs, OneDrive, jQuery CDN, GitHub API, Outlook/O365, Cloudflare Workers); all eight parse. Example report: `7 directives mapped, 10 could not be represented, 1 are Beacon internals`. Backed by `POST /api/evasion/malleable/import` and `/export`.

### Live build pipeline (Execute)

The Builder can build the payload live and stream the pipeline. The **Build pipeline** block renders the ordered kitgen stages as a stepper:

`kitgen` (resolve/build the builder) → `toolchain` (embedded Go) → `workspace` (source extract) → `permute` (per-build permutation, plus junk code) → `compile` (`go build`/`garble`) → `corecfg` (rust only) → `nim-wrap` (windows/amd64 nim-loader only) → `mutate` (metadata clean) → `app-bundle` (darwin only) → `package`

Pre-Execute states are derived client-side from the current config (`skipped(reason)` for stages a mode/OS/flag turns off). **Execute** drives them live over Server-Sent Events (`/api/evasion/build/stream`), turning each row `running`→`done`/`failed` and appending the build log. On success a **Download** button serves the artifact (`/api/evasion/build/artifact`).

The engine is parametrizable via a strategy selector (advisory OPSEC hints, never refusals):

| Strategy | What it does | Requirements / OPSEC |
|---|---|---|
| `host-kitgen` (default) | Resolve a `kitgen` on `PATH`, else build `./kitgen/` from source once, then `kitgen generate`. Fully self-contained. | None — no network, no daemon. Needs a `kitgen` on `PATH`, or the repo (a `go.mod` above the working directory) plus `go`; otherwise Execute ends at `kitgen not on PATH and repo root not found` |
| `raw-host` | Direct host `go build` / `garble build` of the rascal or stub, baking key and profile via `-ldflags` | Kitgen-only stages (permute/junk/mutate) are skipped; nim-loader not supported |
| `docker` | Containerized build via `build/Dockerfile.kitgen` (pinned go + garble + zig), run with `--network none` | Needs a Docker daemon (`$DOCKER`); nim-loader not supported. Never joins the `raccoon-mesh` network |
| `release-download` | Download a prebuilt `kitgen-<os>-<arch>` from the GitHub Release, verify against `checksums.txt`, cache it, then run like `host-kitgen` | Reaches out to GitHub from the operator host — an OPSEC deanon risk. No silent fallback if unreachable |

All strategies support `stageless`/`staged`/`nim-loader`; `shellcode` remains a documented rest-gap surfaced as a failed compile stage. Mode/OS-specific stages that do not apply show as `skipped(reason)`.

Running the Builder from a container: kitgen is a single static binary carrying its own Go toolchain, so putting it on the image's `PATH` is enough to make Execute build for real. The full-live demo does exactly that (`KITGEN=1`, ~100 MB, first build downloads the toolchain once). Paste your own signing pubkey into **Signing key**, or the Builder mints a throwaway one and the result is a rascal nobody in the engagement can command.

Cross-building kitgen itself: `make kitgen HOST_OS=linux HOST_ARCH=arm64`. The embedded toolchain must match the kitgen binary's platform, so the Makefile caches one tarball per platform and writes `kitgen/assets/toolchain.platform`, which kitgen enforces at startup.

### OPSEC

The built binary is a deliberate operator-side artifact; the intermediate workspace is transient and swept on a TTL. The staged-mode PSK is read from the controller's own `$MESH_PSK` env and passed via `cmd.Env` — never the request body, argv or log. When no signing key is supplied, a fresh Ed25519 keypair is generated in-process; only the public half goes to `kitgen --key`, and the private half is delivered to the operator's own loopback browser as a one-time `keypair` event, never logged or audited. A defensive redactor masks any stray "Private Key" line in the stream. The audit entry records `strategy`/`os`/`arch`/`mode` only.

## macOS `.app` bundle and SMB Gatekeeper delivery

An unsigned `.app` that reaches a default Mac without the `com.apple.quarantine` xattr launches without the first-launch Gatekeeper prompt (T1204.002 + T1553.001). Files arriving over a mounted SMB share (or an internal copy) are not quarantined the way browser and Mail downloads are.

**Packaging.**

```
kitgen generate --os darwin --arch arm64 --key <pub> --app-bundle \
  [--app-name "System Update" --bundle-id com.apple.softwareupdate --app-agent]
```

This writes `<AppName>.app` next to the raw rascal (`pkg/appbundle`: `Contents/{MacOS/<exec>, Info.plist, PkgInfo, Resources/}`) and prints an UNSIGNED warning plus a default-`CFBundleIdentifier` warning. `pkg/mutate` still disclaims Mach-O; the bundle is a separate post-build step, and signing/notarization is a documented rest-gap.

**Delivery.** `kitgen smb-serve <dir> [--addr host:port]` serves a directory over a minimal read-only SMB 2.0.2 guest share (`pkg/smbserve`), default `0.0.0.0:4455`; real macOS `smbfs` expects `445` (needs root).

**Verify on target.** The `gatekeeper <path> [clear] [json]` peer command reads (and optionally strips) `com.apple.quarantine`. Off darwin it reports `Supported=false`. `clear` is active evasion, lab-only. See [Command Reference](Command-Reference.md).

### Rest-gaps

The SMB wire encoding is unit-tested against an in-process client only; it is not interop-verified against a real smbfs/Finder client, is SMB 2.0.2-only, guest-only and read-only, and will not complete against clients requiring SMB 3.x, encryption or enforced signing. "Mount → copy → double-click" stays an authorized-lab task.

Paired detection: `detection/sigma/macos_smb_app_bundle_execution.yml` (SMB mount, exec from `/Volumes/…app/Contents/MacOS/`, `xattr -d com.apple.quarantine`; notes that `smbserve` is server-side and emits nothing on the victim). Authorized-lab use only.

## Output-container matrix

Two axes are often conflated:

- **Byte renderings** — `bin`, `base64`, `c`, `ruby`, `python`, `powershell`, `csharp`, `hex`. `pkg/shellcode` produces these with Fritter's numbering, so `-f 7` means the same thing in both tools. They are text, not containers.
- **Containers** — a file a target platform will load and run. That is this table.

`pkg/scfit` holds the matrix as code and is the single source of truth: the build refuses a mismatch from it, the UI renders it, and the table below is generated from it.

| Container | Runs on | Takes | How the payload gets control | Implemented in | Verification |
|---|---|---|---|---|---|
| `dll` | windows/amd64 | shellcode | DllRegisterServer (regsvr32) plus a rundll32-style Start export | `loader/sc` (Nim) via the `scload` build stage | executed |
| `xll` | windows/amd64 | shellcode | xlAutoOpen, called by Excel after the add-in loads | `loader/sc` (Nim) via `scload` | compiled, not executed |
| `cpl` | windows/amd64 | shellcode | CPlApplet, called by control.exe / Control_RunDLL | `loader/sc` (Nim) via `scload` | executed |
| `exe` | windows/amd64 | shellcode | main(), detonating immediately | `loader/sc` (Nim) via `scload` | executed |
| `dylib` | darwin/arm64 | shellcode | `__attribute__((constructor))`, which runs before main of the host process | `pkg/scwrap` | executed |
| `macho-exe` | darwin/arm64 | shellcode | main(), mapping the payload MAP_JIT and jumping to it | `pkg/scwrap` | executed |
| `so` | linux/arm64 | shellcode | `__attribute__((constructor))` | `pkg/scwrap` | executed |
| `elf-exe` | linux/arm64 | shellcode | main(), mapping the payload and jumping to it | `pkg/scwrap` | executed |
| `hta` | windows | command | mshta.exe runs the embedded script on open | `pkg/htaweapon` | executed |
| `lnk` | windows | command | Explorer resolves the shortcut when the user clicks it | `pkg/lnkweapon` | generated, not compiled or executed |
| `iso` | windows | files | The user mounts it; Explorer shows the contents | `pkg/isoweapon` | generated, not compiled or executed |
| `vhd` | windows | files | Explorer attaches it on double-click | `pkg/vhdweapon` | generated, not compiled or executed |
| `app` | darwin | executable | LaunchServices runs CFBundleExecutable | `pkg/appbundle` | compiled, not executed |
| `msi` | windows | files | msiexec runs the install sequence, including custom actions | — | needs an external tool that is not installed here |

The verification column is `pkg/scfit`'s `Tier` for that row. `xll` is deliberately still *compiled, not executed*: its export detonates, but Excel's own loading path has never been exercised. See [Verification Status](Verification-Status.md).

### `loader/sc` injection techniques

The container decides who loads the artefact; the technique decides how the payload starts running inside it. `loader/sc/build.sh --technique <name>` selects one at compile time, and only the chosen branch compiles. `controller/buildengine.go` gates the same list for the web Builder's injection dropdown. There are seven; the per-technique table is [`loader/sc/README.md`](../../loader/sc/README.md), and that file plus the five inventories `controller/sctechnique_parity_test.go` holds in agreement are the authority.

Two flags belong to one technique each:

- **`--proxy-load` / `--proxy-callback <module!func>`** — `pool_direct` only; a no-op warned about with any other technique. The fully parametrizable version of that surface is the `proxyload` armory BOF ([BOFs](BOFs.md)).
- **`--callback-wait-ms N`** — `callback_enum` only. It bounds how long `run()` waits on the enumeration thread instead of the `INFINITE` that `local_mapping` and `pool_direct` use. In a library format the host stalls at most N ms; in the `exe` format the same bound is the payload's maximum lifetime, because the process exits when the wait expires. `0` detaches (meaningful for `dll`/`xll`/`cpl`) and in `exe` means the payload will not run at all. `build.sh` warns on both `exe` cases and refuses a wait that is not digits-only within `0..4294967295`.

`callback_enum` has never been detonated and carries two tiers: the artefact is compile-/export-/import-verified but not detonated, and the kernel32 frame above the payload — the only reason to prefer it over `local_mapping` — is unmeasured, because no native x64 host with a stack-walk trail is available. The callback fires once per installed UI language while the payload keeps returning TRUE; a run-once guard would reintroduce the direct call site the technique exists to remove. Paired detection: [`detection/yara/office_addin_loader.yar`](../../detection/yara/office_addin_loader.yar) (`loader_sc_callback_enum_technique`) for the artefact and [`detection/sigma/callback_enum_kernel32_callback_windows.yml`](../../detection/sigma/callback_enum_kernel32_callback_windows.yml) for the behaviour. See [`detection/README.md`](../../detection/README.md) for tiers.

### Fit refusals

`scfit.Fit` validates the container/payload pair:

```
xll   + darwin/arm64  → refused: "xll runs on windows; the payload is darwin/arm64.
                         A darwin/arm64 payload cannot execute in a windows process
                         no matter how it is wrapped."
dll   + windows/386   → refused: "dll is windows/amd64; the payload is windows/386.
                         The instruction encodings are not interchangeable."
app   + any shellcode → refused: "app takes executable, not shellcode."
msi   + any           → refused: "msi is not implemented in this tree."
xll   + undeclared    → ALLOWED, with a warning naming what will happen.
```

An undeclared platform is allowed on purpose: refusing it would block every BYO payload whose provenance only the operator knows, and accepting it silently would be worse.

A payload the tree recognises overrides a wrong declaration. `scfit.Detect` knows `pkg/scgen`'s stubs by the same anchor the paired YARA rule uses, and catches the mistake of passing a file where raw bytes were expected:

> this is a 64-bit Mach-O FILE, not raw shellcode — it has a header and load
> commands, and jumping to offset 0 would execute the header

`Detect` does not classify arbitrary bytes: shellcode has no header, and a heuristic that guesses wrong would override a correct declaration.

### `pkg/scwrap` — the four native containers

A dylib or Mach-O executable on macOS, a shared object or ELF executable on Linux. All four were executed:

| Container | How it was run | Result |
|---|---|---|
| Mach-O executable | run directly on an Apple Silicon host | exit 11, marker file written |
| dylib | `DYLD_INSERT_LIBRARIES` into a locally built unsigned host | exit 13, marker file written |
| ELF executable | `debian:bookworm-slim`, `--platform linux/arm64` | exit 21, marker file written |
| shared object | `LD_PRELOAD=… /bin/true` in the same container | exit 23, marker file written |

Reproducible with `RD_SCWRAP_EXEC=1 go test ./pkg/scwrap/` for the macOS pair and `RD_SCWRAP_EXEC_LINUX=1` for the Linux pair (which needs docker). Both gates skip with a reason rather than passing quietly.

The containers are compiled from generated C, which is returned in the result so it can be read. The cost is that a C compiler is needed on the build host; when it is missing, the error names the one it looked for.

### Windows EXE format

`loader/sc` builds a standalone executable with `--app:console` plus `--passL:-Wl,--subsystem,windows`. (Nim's `--app:gui` takes the Mac app-bundle path even when cross-compiling to Windows, ignores `-o`, and exits 0.)

The export check does not apply to an EXE, so what is verified instead is that the PE characteristics say executable image and not DLL: `PE32+ executable (GUI) x86-64`, 115 200 bytes, no DLL characteristic. The other three formats still export `DllRegisterServer`, `xlAutoOpen` and `CPlApplet`.

### HTA and MSI

**An HTA cannot carry shellcode.** `mshta.exe` runs script, so an HTA carries a command, like a LNK. `pkg/htaweapon` produces an HTA with `HTA:APPLICATION` (without which the script runs in the Internet zone and `ActiveXObject` is blocked), JScript or VBScript, and escaping tested against hostile commands. `"Hidden"` hides a window, not the `mshta.exe` process.

**No MSI is produced.** A Windows Installer package is an OLE compound document carrying the Installer table schema, and none of `wixl`, `msibuild`, `msiinfo` or `gcab` is installed. `WiXSource()` emits WiX source — including the `Execute="deferred" Impersonate="no"` custom action — plus the command to compile it elsewhere. The generated file says "THIS IS WiX SOURCE, NOT AN MSI" in its own header.

### Paired detection for containers

- **`detection/yara/scwrap_native_containers.yar`** anchors on the API sequence needed to get executable memory rather than on code (which varies with the compiler); on macOS `pthread_jit_write_protect_np` is rare enough to discriminate. Measured: 0 false positives across 973 system Mach-O files and 0 across 677 files in a slim Debian container. The Linux corpus is narrow and the size bounds do most of the work; padding a file defeats them.
- **`detection/sigma/linux_shellcode_container_exec.yml`** keys on an anonymous mapping becoming executable, a pid whose executable image is replaced without a fork, and `LD_PRELOAD` pointing at a path no package manager writes to. Without eBPF or auditd rules on `mprotect`, the first arm is invisible and the rule degrades to "something exec'd a shell".
- **`detection/sigma/windows_mshta_hta_launcher.yml`** keys on `mshta.exe → cmd.exe → something`, on `mshta` with an `http(s)` or UNC argument, and on an HTA under a user-writable path. Nothing was executed on a Windows host, and AMSI is probably the better detection in most environments.

## `pkg/scgen` — generating shellcode

Everything else takes shellcode as input: `pkg/shellcode` formats it, `pkg/packer` binds it to a launcher, `pkg/fritter` drives a mutator over it. `pkg/scgen` produces it. (The Evasion Builder's shellcode mode is called BYO for that reason.)

### Targets and verification

| Target | Payloads | Verification |
|---|---|---|
| `darwin/arm64` | `exec`, `reverse-tcp` | executed — `exec` exec'd `/bin/sh -c` and the marker file appeared; `reverse-tcp` accepted a real connection, ran a command and returned output, and exits 1 without spawning a shell when no listener exists |
| `linux/amd64` | `exec`, `reverse-tcp` | executed — `exec` on a Debian 12 x86_64 VM from an ELF and from an `LD_PRELOAD` `.so`; `reverse-tcp` matches clang's assembler at all 125 bytes and returned a shell over a real socket, but under QEMU user emulation rather than a native kernel |
| `linux/arm64` | `exec`, `reverse-tcp` | executed — in a native `debian:bookworm-slim` arm64 container: `exec` returned exit 21 and wrote the marker; `reverse-tcp` delivered a shell answering `id` with `uid=0` |

Every `Target` carries its verification tier verbatim in `Targets()`, and every `Spec` missing `Payload` defaults to `exec`.

Windows is not in the table. Windows has no stable syscall numbers: a payload must walk the PEB to kernel32 and resolve `LoadLibrary`/`GetProcAddress` by hash, or carry per-build ntdll stubs. That is a much larger job and could not be executed from the host. Windows is served instead by driving an external tool (`msfvenom`, `donut`) through `exec.LookPath`, and by the Bandit PIC blob the framework already builds and tests.

### Encoder

`pkg/scgen/arm64.go` is a minimal AArch64 encoder — `adr`, `sub sp`, `stp`, `mov`, `svc`. Each function was checked against the bytes Apple's assembler emits for the same mnemonic (twelve known-answer tests), and the complete 66-byte payload for the command `id` is asserted byte-for-byte against an assembled reference.

### exec payload (darwin/arm64)

Thirteen instructions build an argv on the stack and call `execve("/bin/sh", {"/bin/sh", "-c", CMD, NULL}, NULL)`. Every pointer is formed with `ADR`, so there is no absolute address and no relocation.

```
adr  x0, +52            ; x0 = "/bin/sh"
adr  x3, +60            ; x3 = "-c"
adr  x4, +63            ; x4 = the command
sub  sp, sp, #32        ; room for a 4-entry argv
stp  x0, x3, [sp]       ; argv[0] = path, argv[1] = "-c"
stp  x4, xzr, [sp,#16]  ; argv[2] = cmd,  argv[3] = NULL
mov  x1, sp             ; x1 = argv
mov  x2, #0             ; x2 = envp = NULL
mov  x16, #59           ; SYS_execve
svc  #0x80
mov  x0, #1             ; only reached if execve failed
mov  x16, #1            ; SYS_exit
svc  #0x80
```

A shell is used rather than a direct exec because running an arbitrary command means parsing it into argv, and a stub doing its own word-splitting would disagree with the operator's shell about quoting. Linux poses the same job in the amd64/arm64 encodings with their own syscall numbers and trap instructions; the payloads are separate stubs, not flags on one.

### reverse-tcp payload

A separate stub per target: `socket` → `connect` → `dup`/`dup3` all three standard descriptors onto the socket → `execve("/bin/sh", {"/bin/sh", NULL}, NULL)`. `LHost` must be a literal IPv4 address (the stub embeds four bytes of `sockaddr_in` and has no resolver; a hostname is refused rather than resolved at generate time). `connect`'s return value is checked: with nothing listening the payload exits 1 without spawning a shell. The code block is bit-identical for every listener — only the trailing 16-byte `sockaddr_in` changes — which makes the paired YARA rules robust across infrastructure. arm64 Linux uses `dup3` with flags `0`.

### Rest-gaps

Every `Result.RestGaps` names what that stub does not do:

- **It spawns a shell.** `/bin/sh -c` (exec) or a fresh `/bin/sh` with stdio on a socket (reverse-tcp) puts the behaviour in front of process-creation and egress telemetry.
- **No NULL-free form.** Embedded strings are NUL-terminated, MOV immediates carry zero bytes, and `sockaddr_in` contains zeros. Bad bytes are reported with their offsets; nothing is rewritten, because avoiding a byte needs an encoder with a decoder stub.
- **No fork.** `execve` replaces the calling process, so a loader does not survive to clean up or report back.
- **No cover for other architectures.** Only the three targets exist: `darwin/amd64` needs the `0x2000000` syscall class bit and a different encoding; Windows has no stable syscall numbers; reverse-tcp is IPv4 only (`AF_INET6` would need a 28-byte `sockaddr_in6` and a different socket family).
- **reverse-tcp extras:** one `connect`, no retry/sleep/jitter (listener down at connect time means exit 1); cleartext, no TLS or listener authentication; the listener address is in the bytes.
- **No anti-analysis.** `"/bin/sh"` sits in the bytes as plain ASCII.

### Paired detection

- **`detection/yara/scgen_darwin_arm64_exec.yar`** anchors on the 40 fixed code bytes. Measured 0 hits across `/bin` and `/usr/bin` (964 files), and it misses the payload after a single four-bit register change — which `pkg/fritter` exists to make.
- **`detection/yara/scgen_darwin_arm64_revtcp.yar`** keys on the bit-identical 132-byte code block, not the mutable `sockaddr_in`.
- **`detection/yara/scgen_linux_revtcp.yar`** carries two rules, one per architecture (125 B amd64, 144 B arm64), because Linux syscall numbers and instruction sets differ (`socket` 41 vs 198; `dup2` vs `dup3`; `syscall` vs `svc #0`).

Both reverse-tcp rules miss any change to the instruction stream. The behavioural arm — **`detection/sigma/macos_shellcode_shell_exec.yml`** plus the Linux shell rules — survives mutation, because it keys on what `execve` does: a pid whose executable image is replaced without a fork, running `/bin/sh -c`, from code in anonymous executable memory. It needs EndpointSecurity-class telemetry to be more than a hunt filter.

### Reproducing the "executed" claim

```
RD_SCGEN_EXEC=1 go test -run ActuallyRuns ./pkg/scgen/
```

Gated, because it executes generated shellcode: the harness runs only when asked, only on `darwin/arm64`, and only if `clang` is present. Everywhere else it skips and says why. The `linux/amd64` and `linux/arm64` tiers were taken on the VMs and containers named in each target's `Note`. Both falsifications were checked: a wrong syscall number makes the harness exit 1, and a wrong argv offset makes the shell exit 127.

## Validating the paired detection rules

```
kitgen detect validate [--dir detection] [--json]
```

Pure Go (no libyara / sigma-cli). It enforces the Sigma required schema (title/id/logsource/detection+condition), unique UUID ids, and this repo's convention fields (author/date/level/tags/references/status/description/falsepositives), and lints YARA rule blocks (rule declarations, balanced braces, a `condition:` per rule, duplicate names). Warnings flag convention drift; only real schema/lint errors set a non-zero exit. It does not compile rules against a Sigma or YARA backend — run `yara` / `sigma convert` before trusting backend semantics.

## Engagements and reporting

- `kitgen engagement new <name> [--scope a,b,c]` — isolated engagement (keys/armory/audit/notes). `--scope` is a host/CIDR ROE allowlist; an empty scope makes deploy default-deny. `use`/`list`/`show`/`close` manage them; `close` prints the manual follow-ups it cannot perform offline.
- `kitgen report generate [-e <name>] [-f markdown|json|html] [-o <path>]` — builds a redacted report from the engagement's isolated audit log. The `html` format is a single self-contained file that also folds in extracted IOCs (hosts, peer-ids and implant hashes from the audit trail, redacted by default), a MITRE ATT&CK technique breakdown (per-run frequency from the audit entries' TTP tags), operator journal notes, and screenshots base64-embedded inline. The same export is reachable from the web console's audit panel when a `-engagement` is active.
- **Operator journal (`note`)** — a per-engagement Markdown notepad (`notes/notebook.jsonl`) that survives a controller restart and feeds the report's notes section. Add entries with the `note` command (REPL) or the web-console notepad; attach screenshots with `note screenshot <file> [caption]`. Distinct from `notes` (per-peer annotation). See [Command Reference](Command-Reference.md).

State root: `$RD_ENGAGEMENTS_DIR` (else `~/.cache/app-build/engagements`). No secrets are accepted as arguments. Switching the active engagement also re-points the BlueCheck monitor at that engagement's directory (`Monitor.Relocate`).

## Private BOF armory (`kitgen armory`)

Commands: `init`, `add`, `build` (compile a `.c` BOF with gcc/cross-gcc), `list`, `info`, `serve` (loopback Private Armory Server, default `127.0.0.1:9090`). BOFs can be Ed25519-signed with `--sign <priv-b64>`. Cross-compile matrix: linux/x64→gcc, linux/arm64→aarch64-linux-gnu-gcc, windows/x64→x86_64-w64-mingw32-gcc.

`armory add` also accepts a complete EXE/DLL (BOF-PE): `--format` auto-detects `pe` from the `MZ` magic (stored as `<name>_<os>_<arch>.pe`, no `--entry`), and it is then signed, cached and mesh-distributed exactly like a COFF BOF. The rascal detonates it in memory via the reflective PE loader (`bof.RunPE`, MITRE T1620) rather than the object loader. This is the same reflective path as `run --reflect` (auto-selects: ELF→memfd on Linux, PE→reflective map on Windows). Paired detection: `detection/sigma/reflective_pe_loader_windows.yml`. Full write-up in [BOFs → BOF-PE](BOFs.md).

## Signing keys

A prior default keypair was committed to git history with its matching Ed25519 private key and is permanently burned. The current source ships no default key (`pkg/signing/signing.go` has `publicKeyB64 = ""`) and runs fail-closed: a binary built without `RD_OPERATOR_PUBKEY` rejects every command. Because runtime morphing and `--require-signed-bofs` both verify against the baked key, real ops must rotate:

1. `kitgen keygen`
2. Bake the new pubkey (`kitgen generate --key <pub>` or `-ldflags -X …publicKeyB64=`)
3. Sign variants with `morph-sign`

Never re-introduce a private key into the tree. See [OpSec and Honesty Contract](OpSec-and-Honesty-Contract.md).

```mermaid
graph TD
    subgraph "kitgen Binary (single file)"
        toolchain["Embedded Go Compiler<br/>(go:embed)"]
        source["Embedded Rascal Source<br/>+ Vendored Dependencies"]
    end
    subgraph "Generation"
        toolchain --> extract["Extract to<br/>~/.raccoons-den/toolchain/"]
        source --> tmpdir["Extract to<br/>temp directory"]
        key[Operator Public Key] --> ldflags["-ldflags -X<br/>publicKeyB64=..."]
        extract --> compile
        tmpdir --> compile
        ldflags --> compile[Cross-Compile]
    end
    subgraph "Output"
        compile --> linux_amd64["rascal-linux-amd64"]
        compile --> linux_arm64["rascal-linux-arm64"]
        compile --> darwin_arm64["rascal-darwin-arm64"]
        compile --> windows_amd64["rascal-windows-amd64.exe"]
    end
    compile -.->|"-s -w -trimpath<br/>CGO_ENABLED=0"| hardened[Hardened Static Binary]
```

_Source: `kitgen/`, `pkg/{evasion,buildtag,mutate,morph,signing}/`._
