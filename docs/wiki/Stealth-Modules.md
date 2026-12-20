# Stealth Modules

Raccoon's Den's tradecraft is organised as lettered modules. The network-stealth core lives in `pkg/stealth/`; other modules live in `pkg/discovery/`, `pkg/lots/`, `pkg/transport/`, `pkg/polling/`.

> Status: **Verified** (unit-tested / confirmed), **Done** (implemented core), **Open**, or **Rest-gap** (documented gap).

## Network-stealth core (verified, unit-tested)

| Module | Name / purpose | Status |
|---|---|---|
| **C — Gatekeeper** | Active-probing resistance: PSK-knock auth; a failed knock is handed to a **cover site** instead of libp2p `/multistream`. An active prober sees a plausible web server. | **Verified** (`gatekeeper_test.go`, 10 tests) |
| **Knock** (under C) | Port/PSK-knock: HMAC-SHA256 frame, ±30s window, 3s timeout, replay cache, `PrefixConn` stream reconstruction, `RandomDelay()` timing-oracle defense | **Verified** |
| **D — AES-CTR wire obfuscation** | After TLS+knock, both directions are XOR'd with AES-256-CTR (per-direction 16-byte IV) — hides `/multistream/1.0.0`, Noise, Yamux under TLS inspection. Key = `SHA-256("obfs:"+PSK)` | **Verified** (`obfs_test.go`, 6 tests incl. wire-opaqueness) |
| **F — uTLS hardening** | `UTLSRoundTripper` pinned `HelloChrome_133`, ALPN h2/http1.1, LRU session cache, Chrome UA; shared by polling + HTTP dead-drops | **Verified** — with **rest-gap IOC-R8** (full H2 SETTINGS-frame fidelity unreachable via `x/net/http2`) |
| **B — Bootstrap cascade / dead-drop** | NaCl-secretbox-sealed multiaddrs over 6 providers; `Cascade.StartResilient` re-resolves on low peer count | **Verified** — see [Discovery and Bootstrap](Discovery-and-Bootstrap.md) for per-provider rest-gaps |
| **E — LoTS + CDN C2** | Secretbox C2 over Slack/Sheets/Notion/MS-Graph; `CDNFront` (SNI=edge, Host=backend) | **Verified** — see [Living off Trusted Sites](Living-off-Trusted-Sites.md) |
| **G — Polling hardening** | Endpoint rotation, GET/POST method-mix, human-jitter timing, long-poll | **Verified** — rest-gap: the *default* endpoint set is itself a weak marker; override `--poll-endpoints` |
| **H — Self-destruct / TTL** | `MaxLifetime`/`MaxSilence`, 60s ticker, overwrite-with-random + remove + interrupt | **Verified** (`ttl_test.go`, 4 tests) |

### Two blueprint-vs-code corrections (code is authoritative)

- **Knock wire format:** the blueprint text says a 40-byte frame; the actual code is a **56-byte** frame (8-byte ts + **16-byte nonce** + 32-byte HMAC) with a `KnockReplayCache`. The code is newer/stronger.
- **Cover-site Server header:** the code picks the banner **once per instance** (per-request randomization is itself a fingerprint), not "randomized per request" as the blueprint text implies.

## Other lettered modules (per blueprint body + spot-checks)

| Module | Name | Status |
|---|---|---|
| A | IOC-string sanitation (protocol-ID, gossip topic, IPC socket, MCP name, DHT namespace) | Done |
| I | Runtime morphing: Ed25519-verified in-place `syscall.Exec` swap | **Done (unix core)**; **Windows in-place swap = rest-gap** (`morph_other.go` returns `ErrUnsupported` honestly) |
| J | Credential harvesting (`pkg/harvest/`) | Done (quiet file-core; opt-in browser/registry/keychain). **Rest-gap:** no on-host browser/DPAPI/Keychain decrypt (offline by design — macOS keychain is located + exfil-for-offline only, no `security dump-keychain`); registry only user-readable |
| K | Target discovery + SSH validation (`pkg/lateral/`) | Done (passive core). **Rest-gap:** no SMB/WinRM, IPv4-only conn parse |
| L | Lateral deployment (SSH, scope-gated, default-deny) | Done (operator-driven, one target/call). **Rest-gap:** SSH-only, POSIX launch only |
| M | Operator UX (tab-complete, connect-enum, `notes`, `stealth-status`) | Done. `stealth-status` discloses it only covers controller-visible surface, not per-agent evasion |
| N | Scan-OpSec (jitter/shuffle/rand-src-port/`--syn`) | Done. `--syn` without CAP_NET_RAW / on non-Linux falls back to connect-scan **and says so**; dual-stack IPv4+IPv6; opt-in `--syn-drop-rst` suppresses kernel RSTs (scoped nftables) |
| O | TrashPandaPaws integration (ARM64/systemd/Python beacon) | **Open** |
| P | Cross-platform BOF armory + private armory server + Ed25519 signing + mesh push | Done |
| Q | IWA "living off the browser" CDP client | Done |
| R | SOCKS5 operator tooling (proxy-env/config, krb5) | Done |
| S | BOF transport/exec OpSec: AES-GCM in-mem cache, fragmentation, verify-before-execute (`--require-signed-bofs`) | **Pragmatic core done**. **Rest-gap:** `memfd_create` anon mapping + deeper loader-buffer scrub not wired |
| T | Configurable EDR-evasion framework | **Pragmatic core done** (see [Evasion and Kit Generation](Evasion-and-Kit-Generation.md)); Windows launch BOFs = rest-gaps. **Wired:** `rascal/main.go` calls `prof.Disguise.Apply()` (`:735`) and `prof.Launch.Apply()` (`:751`) at startup when a profile is loaded, and `prof.Keying.Evaluate()` runs first (`:725`, mismatch exits `0`). Disguise is native on Linux + macOS; Windows PEB disguise remains a documented rest-gap |
| U | Post-compile metadata cleaner (Astral-PE Go port + ELF analog) | Done. **Rest-gap:** high-risk PE modules deliberately not ported; behaviour-preservation is structural, not empirically executed on the dev host |

## Diagrams

*Figure — Gatekeeper: a valid 56-byte knock reaches libp2p; anything else gets the cover site.*

```mermaid
sequenceDiagram
    participant P as Client / Prober
    participant G as Gatekeeper (listener)
    participant CS as Cover Site
    participant C2 as libp2p / Noise stack

    P->>G: TLS handshake (uTLS, Chrome 133)
    P->>G: Knock frame (56 bytes) within 3s

    alt Valid knock (HMAC ok, abs(now-ts) within 30s, nonce unseen)
        Note over G: Accepted++<br/>PrefixConn replays consumed bytes
        G->>C2: hand connection to libp2p upgrader
    else Missing / bad / replayed knock
        Note over G: Rejected++<br/>RandomDelay ~50-200ms (timing-oracle defense)
        G->>CS: hand connection to cover site
        CS-->>P: HTTP 200 "Site Under Maintenance"<br/>Server: nginx/1.24.0 (randomised)
        Note over C2: prober never reaches the C2 stack
    end
```

*Figure — Traffic shaper: padding, jittered drain, secretbox seal, and heartbeat cover traffic.*

```mermaid
graph LR
    send["publishMessage()"] --> pad["PadMessage()<br/>128-byte blocks"]
    pad --> queue["Shaper Queue<br/>(cap 256)"]
    queue --> drain["drainLoop<br/>jittered interval"]
    drain --> seal["Envelope.Seal()<br/>(NaCl Secretbox)"]
    seal --> pub["rawPublish()<br/>GossipSub"]

    heartbeat["heartbeatLoop<br/>15-45s random"] --> cover["generateCoverTraffic()<br/>0xFF + random"]
    cover --> seal

    style queue fill:#4a1942,color:#fff
    style seal fill:#1b4332,color:#fff
```

*Figure — Ligolo-IWA tunnel: operator proxy ↔ Chrome IWA over WebSocket+Yamux to the target network.*

```mermaid
graph TB
    subgraph "Operator Side"
        proxy["Ligolo-ng Proxy<br/>(WebSocket listener)"]
    end

    subgraph "Target Side"
        rascal["Rascal<br/>(deploys .swbn)"]
        chrome["Chrome (IWA)<br/>Direct Sockets API"]
        net["Target Network<br/>(TCP/UDP)"]
    end

    subgraph "Tunnel Layers"
        ws_layer["WebSocket<br/>(looks like Chrome traffic)"]
        yamux["Yamux Multiplexing<br/>(multiple streams)"]
        socks["SOCKS5 / Direct<br/>(tunnel requests)"]
    end

    proxy <-->|"WebSocket + Yamux"| chrome
    chrome <-->|"TCPSocket / UDPSocket"| net

    rascal -->|"1. Write .swbn to disk<br/>2. Enable IWA dev mode<br/>3. Launch Chrome"| chrome

    style proxy fill:#2d6a4f,color:#fff
    style chrome fill:#1b4332,color:#fff
    style yamux fill:#4a1942,color:#fff
```

*Figure — tunnel deploy: write .swbn, enable IWA, launch Chrome, connect, tunnel.*

```mermaid
sequenceDiagram
    participant Op as Operator Controller
    participant R as Target Rascal
    participant FS as Target Filesystem
    participant CS as Chrome State
    participant Ch as Chrome Process
    participant Pr as Ligolo Proxy

    Op->>R: tunnel deploy <base64:.swbn> ws://proxy:443
    R->>FS: Write .swbn to temp dir

    R->>R: FindChrome()<br/>(locate Chrome binary)
    R->>R: IsChromeRunning()?

    alt Chrome not running
        R->>CS: EnableIWADevMode()<br/>(modify Local State JSON)
    end

    R->>Ch: LaunchChromeWithIWA()<br/>--user-data-dir=<temp><br/>--enable-features=IsolatedWebApps<br/>--install-isolated-web-app-from-file=<.swbn>

    Ch->>Pr: WebSocket connect to ws://proxy:443
    Pr-->>Ch: Yamux session established

    loop Tunnel traffic
        Pr->>Ch: Yamux stream: connect 10.0.0.5:22
        Ch->>Ch: new TCPSocket("10.0.0.5", 22)
        Ch-->>Pr: Tunnel data
    end

    R-->>Op: Tunnel deployed successfully
```

_Source: `pkg/stealth/{knock,gatekeeper,obfs,coversite,ttl}.go`._
