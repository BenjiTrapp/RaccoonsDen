# Transport and Networking

Raccoon's Den presents a **deterministic Chrome TLS fingerprint** on both the libp2p transport and all agent-originated HTTPS, and gives the operator several egress shapes for hostile networks. This page covers uTLS, the HTTP RoundTripper, the polling fallback channel, and DoH.

> Status labels: **Verified** = implemented and exercised; **Rest-gap** = documented residual gap; **Fallback** = no-PSK / dev-only.

*Figure — Transport × discovery combinations mapped to LAN / WAN-stealth / full-coverage profiles.*

```mermaid
graph TD
    subgraph "Transport Layer"
        tcp["TCP Transport<br/>(default)"]
        ws["WebSocket Transport<br/>Port 443 — HTTPS blending"]
        both_t["Both<br/>TCP + WebSocket"]
    end

    subgraph "Discovery Layer"
        mdns["mDNS<br/>LAN auto-discovery<br/>PSK-derived service tag"]
        kad["Kademlia DHT<br/>WAN via operator bootstrap<br/>PSK-derived rendezvous"]
        both_d["Both<br/>mDNS + DHT"]
    end

    subgraph "Operational Profiles"
        lan["LAN Mode<br/>--transport tcp --discovery mdns<br/>(default)"]
        wan["WAN Stealth<br/>--transport ws --discovery dht<br/>--ws-port 443"]
        full["Full Coverage<br/>--transport both --discovery both<br/>--relay"]
    end

    lan --> tcp
    lan --> mdns
    wan --> ws
    wan --> kad
    full --> both_t
    full --> both_d

    style tcp fill:#2d6a4f,color:#fff
    style ws fill:#1b4332,color:#fff
    style kad fill:#1b4332,color:#fff
    style wan fill:#4a1942,color:#fff
```

## uTLS wrapper (`pkg/transport/utls.go`)

`TLSWrapper` dials with a pinned Chrome ClientHello (`ChromeHelloID`, see below); SNI defaults to `www.google.com` when unset.

- `InsecureSkipVerify: true` — peers use self-signed certs (ECDSA P-256, `generateSelfSigned`) and payloads carry their own PSK encryption, so the TLS cert is disposable camouflage, not a trust anchor.
- **Session resumption:** a shared `utls.NewLRUClientSessionCache(32)` enables TLS session-ticket resumption across dials (closes blueprint IOC-R7). **Verified.**
- Optional hooks: knock (`SetKnockKey`), gatekeeper (`SetGatekeeper`), and AES-CTR obfuscation (`SetObfsKey`) — see [Stealth Modules](Stealth-Modules.md).

*Figure — uTLS Chrome-133 ClientHello passes DPI JA3 checks; Noise runs inside the tunnel.*

```mermaid
sequenceDiagram
    participant A as Rascal A (dialer)
    participant DPI as DPI / Firewall
    participant B as Rascal B (listener)

    A->>B: TCP SYN
    B-->>A: SYN-ACK

    Note over A: uTLS ClientHello<br/>JA3/JA4 = Chrome 133
    A->>DPI: TLS ClientHello (Chrome fingerprint)
    DPI-->>DPI: JA3 check: matches Chrome ✓
    DPI->>B: Forward (allowed)

    B-->>A: TLS ServerHello + Certificate
    Note over A,B: TLS handshake complete

    Note over A,B: Inside TLS tunnel:
    A->>B: Noise XX message 1 (e_I)
    B-->>A: Noise XX message 2 (e_R, s_R)
    A->>B: Noise XX message 3 (s_I)

    Note over A,B: Noise session + yamux established<br/>All traffic double-encrypted

    Note over DPI: Sees: TLS 1.3 with Chrome fingerprint<br/>Cannot inspect inner Noise layer
```

## libp2p uTLS transport (`pkg/transport/transport.go`)

`NewUTLSTransportConstructor(sni, gkCfg…)` wires gatekeeper/obfs from a `GatekeeperConfig{PSK, CoverSite, EnableGatekeeper, EnableObfs}`. `UTLSTransport` implements Dial/Listen/CanDial over **TCP only** (`Protocols() = [P_TCP]`). A failed knock connection is handed to the **cover site** and skipped by the listener rather than closed — an active prober sees a plausible web server, not a dropped socket. **Verified.**

## HTTP RoundTripper (`pkg/transport/uroundtrip.go`)

`UTLSRoundTripper` is the reusable Chrome-fingerprint HTTP client used by the [polling channel](#polling-channel-pkgpolling) and by the HTTP/Gist/LoTS/Chain [dead-drops](Discovery-and-Bootstrap.md).

- **Version coupling — one source of truth:** `ChromeMajorVersion = 133`, `ChromeHelloID = utls.HelloChrome_133` (pinned, *not* `HelloChrome_Auto`, to avoid JA3/JA4 drift), and a matching `ChromeUserAgent`.
- **ALPN dispatch:** after handshake, `h2` → `roundTripH2` (via `http2.Transport.NewClientConn` on the raw uTLS conn); otherwise `roundTripH1`.
- **Persistent HTTP/2 reuse (blueprint 3.4):** an authority-keyed pool (`host:port → *http2.ClientConn`) keeps the H2 connection open and multiplexes follow-up requests over it, so repeated beacons no longer pay a full TLS handshake each time (a per-beacon handshake is itself an IOC, and reuse is what finally makes the session cache pay off). `CanTakeNewRequest()` retires dead/draining conns — the 30 s `ReadIdleTimeout` / 15 s `PingTimeout` health-check catches silently-dropped sockets — and a fresh dial is only retried for **replayable** requests (bodyless, or with `GetBody`). The h1 path stays single-use (h1 is the rare ALPN fallback). **Verified** (`TestUTLSRoundTripper_H2ConnectionReuse`: 4 requests → 1 accepted connection).
- **Session resumption:** own LRU cache (used when a pooled conn does die and we redial).
- **Proxy support:** `SetProxy` tunnels via HTTP CONNECT while keeping end-to-end uTLS *inside* the tunnel.
- `NewHybridRoundTripper` routes `https` through uTLS and `http` through a plain transport (nothing to hide on plaintext).

> **Rest-gap (IOC-R8):** Full HTTP/2 SETTINGS-frame fidelity (exact order + values) is **not reachable through `x/net/http2`** — only `MaxHeaderListSize = 262144` is a Chrome-approximate knob. This is the documented "Parrot-is-Dead" residual: the JA3/JA4 and ALPN match Chrome, but a determined H2-fingerprinting middlebox could still distinguish the stack. **Not** presented as eliminated.

## Polling channel (`pkg/polling/`)

An **HTTPS beacon-style fallback** for restrictive-egress environments where P2P is blocked. The **server runs on the controller**; the **client on the rascal**. Results ride back on the next poll. Enabled on the rascal only when `--poll-url` is set.

- Payloads are secretbox-sealed with `keyderiv.Key32(psk, "polling")`, base64'd inside a JSON wrapper to pass proxies/WAFs.
- **Client:** `buildHTTPClient` uses the uTLS RoundTripper (Chrome fingerprint + resumption, closing IOC-R9/R7 on the polling path) and CONNECT tunneling. Failed sends are re-queued so output is never dropped.
- **Server:** long-poll holds an empty poll open up to `LongPollWait` (cuts beacon rate). Requests with no agent id get a **decoy paginated JSON API response**, not a task set.
- **REST mimicry (`mimicry.go`):** weighted verb mix (~70/25/5 GET/POST/PUT on fetch; ~80/20 POST/PUT on submit), Chrome `fetch()` headers (`sec-ch-ua`, `Sec-Fetch-*`), and the log-normal `humanDelay` timing model below.

### Human-jitter timing model (`humanDelay` / `HumanTimer`)

After the `[--poll-min, --poll-max]` fence draw and the `--poll-jitter` ± smear, the inter-poll gap is shaped by a **log-normal** human-browsing model — the empirically observed shape of real browser HTTP timing — instead of a flat/uniform (or the old bi-modal) gap. This is what defeats the statistical beacon detectors that uniform/bi-modal jitter fails (KS-test against a reference distribution, inter-arrival entropy, autocorrelation of the beacon period).

- **Log-normal draw.** A crypto-secure normal `Z` (Box–Muller over `crypto/rand`, no `math/rand` seed to leak) gives multiplier `m = exp(σ·Z)`, clamped to `[1, maxMul]`. The delay is `base·m`, so it is **always ≥ base** (an intentional point-mass at the floor) and capped at `maxMul×`. `--jitter-sigma` (σ, default **0.6**, range 0..3) is the tail width; `--jitter-max` (default **15×**) is the hard cap.
- **Activity schedule.** The drawn delay is then scaled by local hour-of-day: `×1` in the **office/work** window, `×2` in the **sleep** window (browsers go quiet overnight), `×1.5` in the **shoulder** hours between them. Windows are `[start,end)` on a 0–23 clock and may wrap midnight (sleep 22→6); `start==end` means unset. `--work-hours "8-20"` / `--sleep-hours "22-6"` (default schedule when both omitted).
- **Burst mode (`--jitter-burst`).** A small state machine occasionally opens a burst of 3–8 rapid polls (200 ms–3 s each) modelling "user opens five tabs then reads". Burst intervals run **below** the `poll-min` floor by design — realistic, but louder in short windows.

All of this is configurable per malleable profile (`jitter_sigma`, `jitter_max_mul`, `jitter_burst`, `work_hours_start/end`, `sleep_start/end`) and has a dual-slider **Activity Schedule & Human Jitter** widget in the web Builder (analogous to the Jitter Fence Generator). KAT/property-tested in `pkg/polling/human_test.go` (never-below-base, cap, median≈base, heavy tail, schedule scaling, burst).

**Reconfiguring a running agent.** The whole cadence is hot-reloadable at runtime, two ways (both via `pkg/polling` `Client.UpdateTiming`, snapshotted under the client lock so it never tears an in-flight poll): a **SIGHUP** on Unix re-reads the profile file and live-swaps the timing (alongside the HTTP identity), and the operator-signed **[`retime`](Command-Reference.md) peer command** pushes a partial cadence change over the mesh to a running agent that has no local profile / no SIGHUP (e.g. Windows). `retime` reshapes the cadence only (not the HTTP identity) and needs a live polling beacon (`-poll-url`); it rides the ordinary signed command path, so no new wire type is introduced.

> **Rest-gap:** `Accept-Encoding` is deliberately *not* set to Chrome's `gzip, deflate, br` — the transport only transparently handles gzip, and emitting `br` without decoding it would be a lie on the wire. Documented rather than faked.

Flags: `--poll-url`, `--poll-min`, `--poll-max`, `--poll-jitter`, `--jitter-sigma`, `--jitter-max`, `--jitter-burst`, `--work-hours`, `--sleep-hours`, `--poll-endpoints`, `--poll-long`. See [Rascal Agent](Rascal-Agent.md).

## Resolver / DoH (`pkg/resolver/doh.go`)

RFC 8484 DNS-over-HTTPS. Default endpoint `https://cloudflare-dns.com/dns-query`, 5s timeout.

- `LookupHost` queries A then AAAA.
- **`LookupTXT`** queries TXT (type 16) — this is what carries encrypted bootstrap payloads for the [DoH-TXT dead-drop](Discovery-and-Bootstrap.md).
- The DNS wire message is hand-built and base64url-encoded into `?dns=`; responses are parsed by hand (A/AAAA/TXT, name-pointer skipping).
- `InstallGlobal` swaps `net.DefaultResolver` so stdlib lookups route through DoH.
- **uTLS-carried (blueprint L1, now closed):** `dohHTTPClient()` routes an https endpoint through the Chrome-mimicking `UTLSRoundTripper`, so DoH queries present the **same JA3/JA4 + User-Agent** as the rest of the mesh traffic (SNI = the endpoint host, exactly what a browser doing DoH presents). A plain `http://` endpoint (local testing only) falls back to the stdlib client. **Verified** (`TestNewDoHResolver_HTTPSUsesUTLSTransport`). *(This supersedes the old "DoH uses a stock http.Client" rest-gap — that gap is closed.)*
- **Cover-DNS (blueprint 3.3, `pkg/resolver/cover_dns.go`):** with `--cover-dns`, a `CoverDNS` driver interleaves jittered decoy A/AAAA lookups for generic high-volume domains (Google/MS/Apple/CDN/OCSP) over the same DoH channel, so a repeated DoH-TXT dead-drop query does not stand alone on the wire.
  > **Rest-gap (honest):** this raises query *diversity*, not undetectability — a DNS-analytics pipeline that baselines a host's normal resolution set can still flag the dead-drop domain or the decoy cadence. There is deliberately **no paired Sigma rule**: reliable detection is a stateful DNS-baseline analytic, not a stateless signature, so it is documented as a rest-gap rather than faked. Opt-in (extra DNS traffic is a behaviour change, not a silent default).

Flags: `--doh <endpoint>` (empty disables), `--cover-dns` (requires `--doh`).

## WebSocket transport (Port 443 blending)

*Figure — Normal HTTPS vs. a rascal WebSocket session as an IDS sees it.*

```mermaid
graph TD
    subgraph "Normal HTTPS Traffic"
        browser["Browser"] -->|"TLS 1.3<br/>port 443"| server["Web Server"]
        note1["SYN → SYN-ACK → ACK<br/>ClientHello → ServerHello<br/>Encrypted application data"]
    end

    subgraph "Raccoon's Den WebSocket Traffic"
        rascal_a["Rascal A"] -->|"WebSocket<br/>port 443"| rascal_b["Rascal B"]
        note2["SYN → SYN-ACK → ACK<br/>HTTP Upgrade → 101 Switching<br/>Noise-encrypted frames"]
    end

    subgraph "IDS / Firewall Perspective"
        ids["Network Monitor"]
        verdict["Both look like:<br/>✓ Port 443<br/>✓ TLS-like handshake<br/>✓ Encrypted payload<br/>✓ Standard TCP behavior"]
    end

    note1 -.-> ids
    note2 -.-> ids
    ids --> verdict

    style ids fill:#6b3a2a,color:#fff
    style verdict fill:#4a1942,color:#fff
```

*Figure — WebSocket handshake on :443 wrapping the Noise XX exchange.*

```mermaid
sequenceDiagram
    participant A as Rascal A
    participant FW as Firewall / Proxy
    participant B as Rascal B<br/>(WS listener on :443)

    A->>FW: TCP SYN to port 443
    FW-->>A: SYN-ACK (port 443 allowed)
    A->>FW: ACK

    A->>B: HTTP GET / Upgrade: websocket
    B-->>A: HTTP 101 Switching Protocols

    Note over A,B: WebSocket connection established

    A->>B: WS Frame: Noise XX message 1 (e_I)
    B-->>A: WS Frame: Noise XX message 2 (e_R, s_R)
    A->>B: WS Frame: Noise XX message 3 (s_I)

    Note over A,B: Noise session established<br/>All further WS frames are Noise-encrypted

    A->>B: WS Frame: [Noise encrypted C2 data]
    B-->>A: WS Frame: [Noise encrypted response]

    Note over FW: Sees: WebSocket on 443<br/>= Normal web traffic ✓
```

## Noise on the wire

*Figure — On the wire, Noise shows only encrypted bytes — no cert, no JA3 to match.*

```mermaid
graph LR
    subgraph "What an observer sees"
        obs["Network Tap / IDS"]
        note["Encrypted bytes on TCP/WS<br/>No static fingerprint<br/>No certificate to extract<br/>No JA3 hash to match"]
    end

    subgraph "What's actually happening"
        a[Rascal A] -->|"Noise XX + ChaChaPoly"| b[Rascal B]
        b -->|"Noise XX + ChaChaPoly"| a
    end

    obs -.->|"sees only"| note

    style obs fill:#6b3a2a,color:#fff
    style note fill:#4a1942,color:#fff
```

## GossipSub mechanics

*Figure — Message flooding across a D=6 GossipSub mesh.*

```mermaid
graph TD
    subgraph "GossipSub Mesh (D=6)"
        A((A)) --- B((B))
        A --- C((C))
        B --- C
        B --- D((D))
        C --- E((E))
        D --- E
        D --- F((F))
        E --- F
        E --- G((G))
        F --- G
    end

    subgraph "Message Flow: A → G"
        direction LR
        step1["A publishes to topic"] --> step2["B and C receive"]
        step2 --> step3["B → D, C → E"]
        step3 --> step4["D → F, E → F, E → G"]
        step4 --> step5["F → G (already received)"]
    end

    style A fill:#2d6a4f,color:#fff
    style G fill:#8B0000,color:#fff
```

*Figure — Mesh self-healing: low-degree nodes GRAFT, high-degree nodes PRUNE.*

```mermaid
sequenceDiagram
    participant A as Node A (degree=3)
    participant B as Node B
    participant C as Node C (new peer)

    Note over A: degree < D_lo (4)<br/>Need more mesh peers

    A->>C: GRAFT (add me to your mesh)
    C-->>A: Accept (degree < D_hi)

    Note over A: degree = 4 ✓

    Note over B: degree > D_hi (8)<br/>Too many mesh peers

    B->>A: PRUNE (remove me, here are other peers via PeerExchange)
    Note over A: Receives PX peers from PRUNE<br/>Can GRAFT them later if needed
```

*Figure — Origin is unknowable: a node sees only which neighbor relayed a message.*

```mermaid
graph LR
    subgraph "Operator publishes from Node A"
        OP([Operator]) --> A((A))
    end

    A -->|"msg"| B((B))
    A -->|"msg"| C((C))
    B -->|"msg"| D((D))
    C -->|"msg"| D
    B -->|"msg"| E((E))

    subgraph "Node E perspective"
        note["Received from: B<br/>Origin: unknown<br/>Could be from A, B, or any<br/>upstream node"]
    end

    E -.-> note

    style OP fill:#2d6a4f,color:#fff
    style note fill:#4a1942,color:#fff
```

## Circuit Relay v2 (NAT traversal)

*Figure — Circuit Relay v2 bridges two NAT'd peers via a public relay (`--relay`).*

```mermaid
graph TD
    subgraph "Without Relay"
        a1["Rascal A<br/>(behind Symmetric NAT)"] -.->|"Cannot connect"| b1["Rascal B<br/>(behind Symmetric NAT)"]
    end

    subgraph "With --relay"
        a2["Rascal A<br/>(behind NAT)"]
        relay["Rascal R<br/>(public IP, relay enabled)"]
        b2["Rascal B<br/>(behind NAT)"]

        a2 -->|"outbound to R"| relay
        b2 -->|"outbound to R"| relay
        relay -.->|"relay traffic<br/>A ↔ R ↔ B"| a2
        relay -.->|"relay traffic<br/>A ↔ R ↔ B"| b2
    end

    style relay fill:#2d6a4f,color:#fff
```

## Operator egress-IP rotation (`egress`)

Everything above shapes the **mesh** and **agent-originated** traffic. The `egress` command shapes the **operator's own** outbound traffic instead: it stands up a serverless proxy fleet (AWS API Gateway/Lambda, GCP Cloud Run, Azure Container Apps) on the operator's *own* attack-cloud and routes tooling through its rotating IP pool — a go-native adaptation of the fireprox/tmt family for AWS + GCP + Azure (AWS via hand-rolled SigV4, no aws-sdk) — to defeat single-IP blocking, per-IP rate-limits and coarse geo-blocking. On AWS the `proxy-per-region` backend is pure API Gateway (per-request IP rotation, no container); `jump-host` is a Lambda behind a Function URL. A local rotating MITM proxy (`egress up`) fans traffic across the deployed endpoints; point any tool at it with `HTTPS_PROXY=http://127.0.0.1:8080`.

This is **operator-local and the inverse of the peer-side `cloud` command** — `pkg/egress` is imported only by the controller and `cmd/`, never by the rascal; nothing is sent to a peer and no egress artifact touches a target. Cloud serverless egress ranges are **published**, so this raises single-IP defences, not attribution — full command surface, backends (`jump-host` vs `proxy-per-region`) and the honest rest-gaps are in [Command Reference ▸ `egress`](Command-Reference.md#egress--operator-side-egress-ip-rotator).

_Source: `pkg/transport/{utls,uroundtrip,transport}.go`, `pkg/polling/{polling,mimicry}.go`, `pkg/resolver/{doh,cover_dns}.go`, `pkg/egress/`, `controller/egress.go`._

## Local port-forward (`forward`) — and how RDP actually works here

`forward` opens a listener on the **operator's own machine** and splices every accepted
connection to one far-side `host:port` through a mesh circuit: `ssh -L`, with the mesh instead
of SSH.

```
forward start 10.0.0.5:3389 --port 33389
mstsc /v:127.0.0.1:33389
xfreerdp /v:127.0.0.1:33389 /u:CORP\\admin /dynamic-resolution
```

**This is the RDP answer.** The console's in-browser screen view (`pkg/rdpview`) streams
screenshots and sends synthetic input; it speaks no RDP and never did. Reimplementing RDP —
X.224, MCS/BER-PER, CredSSP/NLA, the bitmap codecs — is months of work, and a half-finished
stack is a worse promise than none. A forward instead gives the operator's **own** client
reach, so full NLA, clipboard, drive and printer redirection and multi-monitor come free: it is
real RDP because it *is* a real RDP client. `socks` already served FreeRDP via
`/proxy:socks5://…`, but `mstsc` has no proxy setting at all — hence a plain forward.

It is not RDP-specific: WinRM 5985, SMB 445, SQL 1433 and anything else TCP work identically.

### When the client is not on the rascal's host — `--bind`

The forward opens its port **on the rascal that runs the command**, which is loopback-only by
default.

**When the controller runs on the operator's own machine, that is already the right place.** The
controller requires a rascal on its own host — it dials a Unix socket, refuses one whose owner
process is not alive, and exits with "No running rascal found" otherwise — so there is always a
rascal next to it, and `forward start … --port 33389` puts the port on the operator's own
`127.0.0.1`. Nothing further is needed: point Microsoft Remote Desktop or `xfreerdp` at it.

The default is wrong for the other common setup: **the controller and its rascal inside a
container, the operator's client on the host.**
`docker run -p 33389:33389` delivers the connection to the container's `0.0.0.0`, and with a
loopback-only listener nothing is there to answer. Measured on a macOS host against a published
port: a listener on `127.0.0.1` inside the container is **unreachable**, one on `0.0.0.0` is
reachable.

```
forward start 10.0.0.5:3389 <exitPeer> --port 33389 --bind 0.0.0.0
```

`--bind` takes a bare IP and defaults to `127.0.0.1`. The client hint changes with it:
`0.0.0.0` is not an address a client can be pointed at, so the output says `<this-host>` rather
than repeating the wildcard back.

### Who may walk through — `--allow`, and it is not optional

A forward on a reachable address is an **unauthenticated tunnel into the mesh** for anyone who
finds the port, and there is no password to put in front of it: `mstsc` has nowhere to type one.
So `--bind` beyond loopback is **refused without `--allow`**, and the refusal names the way to
say "anyone" on purpose:

```
forward start 10.0.0.5:3389 <exitPeer> --port 33389 --bind 0.0.0.0 --allow 172.17.0.0/16
```

`--allow` takes CIDRs, or bare addresses meaning that host alone. The check happens **on
accept** — before a byte is read and before the circuit is touched, so a refused address cannot
make the mesh do any work. Refusals are counted and shown by `forward status`, with the source of
the last one, because a listener quietly turning away the operator's own client looks exactly
like a tunnel that does not work.

**The source address is not what you expect behind `docker run -p`.** Measured in a container
with a published port: the connection arrives from **the bridge gateway**, `172.17.0.1`, not from
the host's own address.

```
tcp  172.17.0.2:35390  172.17.0.1:57336  TIME_WAIT
```

So `--allow <your-host-ip>/32` admits nothing and looks like a broken feature; the right
permission for that setup is the container's own bridge network (`ip route` inside the container
names it — `172.17.0.0/16` above). That is still far narrower than `0.0.0.0/0`.

**Several at once, keyed by local port.** `forward status` lists them all; `forward stop <port>`
closes one and `forward stop all` closes every one. A bare `forward stop` with more than one
running is **refused** rather than guessing which was meant. `--port any` takes a free port and
reports it.

That limit used to be one-at-a-time, and the reason was good for a human — "so there is never a
doubt about which local port reaches which target". It became an obstacle the moment something
other than a human wanted a forward: the in-console RDP viewer opens one of its own.

**Mechanics.** It is the `socks` proxy with a fixed target and no SOCKS handshake, so chaining
(`--chain`), failover (`--backup`), padding (`--padding`) and rotation (`--rotate`,
`--rotate-bytes`) all apply unchanged. The exit side runs the **shipped, unmodified** SOCKS exit
handler — the wire bytes are identical — so an already-deployed fleet carries a forward with no
upgrade. The **exit peer** makes the final TCP connection, so the target sees it from there, and
a hostname is resolved **by the exit**, never locally (no DNS leak, and the name may mean
something else on the target network; a test hooks `net.DefaultResolver.Dial` to prove nothing
looks it up here).

**Verified against real RDP** (Test 116): an X.224 Connection Request through the mesh returns
`0e d0` — Connection Confirm — followed by a Negotiation Response of type `0x03`, code `5`
(`SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER`), because the probe deliberately asks for Standard RDP
Security and the host enforces NLA. A real client retries with TLS+CredSSP.

### Self-addressed commands (why `socks start` used to do nothing)

`socks` and `forward` run on the operator's **own** rascal, so the controller sends them to the
local node's peer ID. The GossipSub receive loop drops anything the node published itself —
correct, it is what stops a broadcast mesh looping (see *GossipSub mechanics* above) — and
`Protocol.Send` falls through to GossipSub for any target that is not an established peer, which
one's own ID never is. Such a command was signed, published and silently discarded; the REPL and
console both report `[cmd:…] command sent` when no reply arrives, so it looked like a slow
success.

`Protocol.deliverSelf` now runs a self-addressed message through the inbound path on **both**
legs (the answer to a self-addressed command is itself self-addressed), keeping signature
verification so a binary with no baked operator key refuses rather than running unverified work.
This also resolved the long-standing "`socks start` accepted, no listener appears" symptom.

_Source: `pkg/socks/socks.go` (`ForwardHost`/`ForwardPort`, `FixedTargetPayload`, `relayLive`),
`pkg/command/forward.go`, `controller/localcmd.go`, `pkg/protocol/protocol.go` (`deliverSelf`)._

## In-console RDP (`pkg/rdp`, `pkg/rdpclient`) — the protocol, not a screenshot stream

> 🎞 **Clips:** three recorded loops live in [`docs/FEATURES.md` ▸ Remote desktop](../FEATURES.md#remote-desktop--real-rdp-and-the-in-memory-vnc-server)
> — the viewer connecting and taking keyboard input, the same viewer going **through the mesh**, and
> the in-memory VNC BOF streaming a target's X display. They were captured against the live lab, and
> the RDP ones also show the boundary described below: a GDI window renders pixel-exact while the
> compositor's chrome does not.

![RDP Viewer — a live Windows 11 session inside the console: NLA, bitmap updates, keyboard and mouse](../img/rdp-viewer.gif)

![RDP through the mesh — the viewer opens a forward on the operator's own rascal and dials the local port](../img/rdp-mesh.gif)

![VNC — the in-memory VNC server BOF streaming a target's X display, next to the live mesh topology](../img/vnc-viewer.gif)


`forward` gives the operator's **own** client reach. `pkg/rdp` is the other half: a from-scratch
RDP client, so the desktop can be driven **inside the console**.

Written from MS-RDPBCGR, MS-RDPEGDI, MS-CSSP and MS-NLMP, with the section numbers quoted at the
code. **No new dependency** — importing an RDP library was weighed and rejected on the ground this
project rejected katana.

| layer | what is implemented |
| --- | --- |
| TPKT / X.224 | framing, protocol negotiation, every failure code named with its remedy |
| TLS | 1.2 (see below), self-signed cert, SHA-256 fingerprint shown **before** credentials are sent |
| CredSSP / NLA | TSRequest DER, NTLMv2 with sealing, key exchange and MIC, PKCS#1 channel binding |
| MCS / T.125 | Connect-Initial (BER) + GCC conference-create (PER), erect domain, attach user, channel join |
| activation | Client Info (auto-logon), licence skip, Demand/Confirm Active, synchronise, font list |
| output | slow path **and** fast path, interleaved-RLE bitmaps at 16bpp RGB565 |
| input | pointer, scancodes, and Unicode events for characters |

`cmd/rdpview` serves it standalone; the console carries `/rdpview` and `/ws/rdp`. Changed 64×64
tiles travel to the browser as PNG over one WebSocket — measured at ~173 KiB/s for an active
desktop, against ~2 MB *per frame* if the whole canvas were re-sent.

**Three findings worth knowing outside this package** (full list in Test 117):

- **Windows' CredSSP goes silent on TLS 1.3.** The handshake completes, the authenticate is
  accepted, and no answer ever comes — no alert, no error code. Capping at TLS 1.2 fixes it.
- **Modern Windows sends screen output on the fast path regardless of what the client advertised.**
  A slow-path-only session logs on, starts its shell and then sends nothing at all.
- **`pkg/ntlmv2` wrote `NegotiateFlags` at offset 60 as 56**, leaving the real field zero. Windows
  then could not read the username at all: event 4625, `SEC_E_INVALID_TOKEN`, `TargetUserName`
  empty. Fixed in the sealed path; the shared path is a documented follow-up.

### Through the mesh: the `peer` parameter

The viewer dials from the **console**, which is the operator's machine — so a host the console can
reach needs nothing else. For a host only a PEER can reach, add `peer=<peerID>`:

```
/rdpview?addr=10.0.0.5:3389&user=Administrator&peer=12D3KooW…
```

The viewer then opens `forward start <target> <peer> --port <n>` on the operator's own rascal,
dials that local port, and stops the forward again when the session ends. The exit peer makes the
final TCP connection, so the target sees it from there.

The controller is **not** a mesh node — it drives the rascal over a unix socket — so this is a
hook (`rdpclient.Config.RunLocal`, the same function `/api/exec` uses, so the audit entry is not
quietly skipped) rather than a dial option. `pkg/rdp` gained `Config.Dial` for the same reason:
its job ends at "give me a stream to the server".

Three things that were wrong first and are worth knowing (Test 117 follow-up):

- the local port is chosen **before** the command is sent. Learning it from the reply loses it when
  the reply is late, and the forward then leaks — observed once as "failed: timeout" next to a live
  forward on port 41219 that nothing would ever stop;
- shutdown closes the **transport**, not just a channel. `Run` blocks in a read with no deadline
  (correct for an idle desktop), so closing the browser tab could not otherwise end the session;
- a port taken between probe and command is retried rather than reported as a failure.

### Two faults a non-Windows target found

Every earlier RDP test ran against a Windows host with NLA **on**, and against a
target the console could reach. `demos/rdp-mesh` changed both — an xrdp/x11vnc
Debian container in a segment only a pivot can route to — and each change
surfaced a bug the old setup could not express.

**The viewer could not talk to a server with NLA disabled.** `pkg/rdpclient`
called `Client.Authenticate()` unconditionally. `Dial` deliberately offers
`protocolHybrid|protocolSSL` and records the answer, because — in `pkg/rdp`'s own
words — *"a host that has NLA disabled answers protocolSSL and the CredSSP stage
must then be skipped"*. `Authenticate` returns a hard error for a non-Hybrid
session, so xrdp, most other Linux RDP servers, and any Windows host with
*Require NLA* unticked all died with `there is nothing to authenticate at this
layer` while the rest of the stack was able to continue. The stage is now
conditional on `Client.CredSSPSelected()`, and the viewer reports `nla: false`
to the browser — because without NLA the password is not consumed by a CredSSP
exchange, it travels in the Client Info PDU: inside TLS, but to a server whose
self-signed certificate nobody verified.

**A `forward` to a target NAME moved zero bytes.** Two documented intentions
were in conflict and one silently defeated the other. `pkg/socks` resolves
target hostnames *at the exit*, on purpose: *"the exit peer resolves it, on the
target network, where the name may well mean something different."* But the
rascal installs DNS-over-HTTPS as Go's **global** `net.DefaultResolver`, and
`--doh` defaults to Cloudflare rather than being opt-in — so the exit asked a
public resolver for an internal name. With no egress that is an `i/o timeout`;
with egress it is `NXDOMAIN`. Either way the exit answers `0x01`, the operator's
listener resets the connection, and the only symptom is a forward sitting at
`3 conns (0 active) · 0 bytes` with no error logged anywhere. The same forward
to the target's **IP** carried 41 KB.

Fixed in `pkg/socks/exitdial.go`: exit-side target names resolve through the
*system* resolver, bypassing whatever the implant installed for its own lookups.
That is also the better OpSec answer on this path — a plaintext query from a host
inside the segment to its own DNS server is the most ordinary packet on that
wire, whereas a DoH query to Cloudflare from the same host is the anomaly. The
implant's own lookups are unchanged.

**The headless check.** `cmd/deskprobe` drives the same `pkg/rdp` the viewer
uses, plus a minimal RFB client, and reports the stages it completed and the
pixels it received. A screenshot cannot distinguish a working session from a
black canvas with a broken decoder, and cannot run unattended; the probe can do
both, which is what `demos/rdp-mesh`'s `smoke` and the full demo's RDP/VNC stage
are built on.

**Characters go as Unicode events, not scancodes.** A scancode is a key POSITION and the server
applies its own layout, so "z" sent as a scancode types "y" on a German host.

**What it is not:** no drawing orders (bitmaps for everything, so more bandwidth), 16bpp only, no
RemoteFX/H.264, no audio, no clipboard, no drive redirection, no pointer shape. For those,
`forward` plus mstsc/xfreerdp is still the right answer and the console says so.

_Source: `pkg/rdp/` (`wire.go`, `credssp.go`, `mcs.go`, `mcsconnect.go`, `pdu.go`, `caps.go`,
`fastpath.go`, `rle.go`, `framebuffer.go`, `input.go`), `pkg/rdpclient/`, `cmd/rdpview/`._

## RDP and VNC from a macOS operator machine

A native Mac client — Microsoft Remote Desktop, or macOS's own Screen Sharing for VNC — needs a
listener **on the Mac**. `forward` opens one wherever the operator's rascal runs, so the question
is only where that is.

**In the containerised demo it is in `fld-a-op`, and the Mac cannot reach container IPs** (verified:
a direct connect to `172.23.0.2` times out). The browser-based viewers are unaffected, because the
console is bridged to a published port — but a native client has nothing to connect to.

**The answer is to run the operator side natively.** `rascal` and `controller` both build for
`darwin/arm64`, and a Mac-hosted rascal joins a containerised mesh in one direction: the Mac cannot
dial into the Docker network, but a container CAN dial out to `host.docker.internal`. So:

```
# on the Mac — same PSK as the mesh, operator public key baked in
rascal --discovery dht --port 4101 --identity ~/.rd/id.key --psk <PSK> --op-name macop

# from any console already on that mesh, dial the Mac once
connect /dns4/host.docker.internal/tcp/4101/p2p/<macPeerID>

# on the Mac
controller            # sign -path <op.key>
forward start 10.0.0.5:3389 <exitPeer> --port 33389
forward start 127.0.0.1:5900 <vncPeer> --port 55900
```

Both listeners are then on the Mac's loopback, and both ran at once in the measurement below —
which is only possible because `forward` lost its one-at-a-time limit.

**Measured** (Test 118), Mac → mesh → targets:

| | |
| --- | --- |
| RDP via `fld-a-r1` to Windows 11 | full session through `127.0.0.1:33389` — 1832 updates, 9.07 MB decoded |
| X.224 from the Mac | `03 00 00 13 0e d0 …` — Connection Confirm |
| VNC via the VNC-BOF peer | `RFB 003.008`, security None accepted, desktop **1280x800** named `desktop` |

For VNC, `open vnc://127.0.0.1:55900` hands that port to macOS Screen Sharing. The transport is
proven to the end of the RFB handshake; whether Screen Sharing accepts security type **None** was
not verified here, and a server offering only `None` is the one link in that chain this page does
not claim.

**One trap worth recording:** probing the BOF's port with `nc -z` KILLS it. The in-memory VNC server
serves a single client, and an open-then-close probe is that client — the listener was gone before
the real handshake started. Connect with the client you mean to use.

_Source: `pkg/command/forward.go`, `pkg/socks/socks.go`, `pkg/rdpclient/handler.go`,
`pkg/bof/vncbof/`._

## Ratatoskr (Yggdrasil overlay transport)

![Overlay film — selecting a world tree and running `info` on it, then the same for a raccoon head](../img/overlay-film.gif)

*Recorded from a live demo mesh with `scripts/film-overlay.sh`. The point is not
the picture but that the picture and the fact agree: the peer drawn as a **world
tree** answers `Transport: ovl` with its sessions **over the overlay**, and the
peer drawn as a **raccoon head** answers `tcp` with its sessions **over IP**. The
script asks both peers before it records, so a film whose caption disagreed with
its own frames cannot be produced — which is exactly what the first take did.*

Ratatoskr adds Yggdrasil as a second peer-to-peer mesh transport under libp2p.
Every node is reachable at a stable cryptographic address derived from its
ed25519 key; the network routes through whichever nodes happen to be in between,
with no relay reservation and no dependence on the host's current IP. A Ratatoskr
node is an ordinary mesh member — same `peer.ID` space, same pnet PSK, same Noise,
same GossipSub, same ten stream protocols.

**Build tag:** `meshalt` (positive tag, off by default — a build without it is
byte-for-byte unchanged). **Transport flags:** `-transport ovl` (overlay only) or
`-transport ovl+tcp` (bridge posture). Both require `-psk` and refuse `-tls-mimic`.

**ATT&CK:** T1572 (Protocol Tunneling — libp2p inside the Yggdrasil overlay),
T1095 (Non-Application Layer Protocol — QUIC carried by the Yggdrasil link).

### No mDNS, no DHT in overlay mode

Neither mDNS nor the IPFS Kademlia DHT can work for an ovl-only node: mDNS
needs a LAN broadcast domain, the DHT needs addresses the public network can
route. Discovery in overlay mode comes from three sources that already exist:
**peering URIs** (`-ovl-peer tls://…?key=…`), the **encrypted dead-drop
cascade** (which carries overlay multiaddrs exactly as it carries TCP ones), and
**GossipSub peer exchange** once one peering is up. `-discovery dht|both` is
rejected at startup for an ovl-only node; `-discovery mdns` is a silent no-op.

### wss:// listener not supported

`vendor/.../yggdrasil-go/src/core/link_wss.go:79-81` returns *"WSS listener not
supported, use WS listener behind reverse proxy instead"*, and a failed listener
is fatal. The `ratatoskr-hub` preset therefore listens on `tls://0.0.0.0:443`.
A `ws://` listener behind a TLS-terminating reverse proxy (nginx, Caddy, a CDN)
is the **stronger** posture because the proxy rather than Go's `crypto/tls`
presents the server-side TLS stack.

**Known limitation — TLS fingerprint.** The dialling side uses Go's `crypto/tls`;
the agent's ClientHello is Go-shaped and fingerprintable. The project's
`-tls-mimic` option is refused in both overlay modes (it would conflict with
`libp2p.NoTransports`). The `ratatoskr-hub` does not blend at the TLS level in
the way the project's `-transport ws --tls-mimic` mode does. The `ws://` + reverse
proxy posture moves TLS off the rascal entirely and is preferred precisely because
it removes this fingerprint from the agent's traffic path.

### The quic-go pin

The Yggdrasil transport (`meshalt` build tag) imports only `yggdrasil-go/src/core`
and `src/address`. The tag is deliberately named so it does not name the
technology: Go records `-tags=` in the binary's buildinfo, and `-s -w` does not
strip it. (Kit-generated output is garbled with `garble -tiny`, which does strip
buildinfo — but plain builds keep it, hence the opaque name.) `yggdrasil-go`
v0.5.15 requires quic-go **v0.64.1**, but `go.mod` pins quic-go at **v0.59.1**
with a `replace`: `quic-go/webtransport-go` v0.10.0, which go-libp2p v0.48.0
brings in, does not compile against v0.64.1 (`http3.ParseCapsule` no longer
exists), and that breaks every rascal, tagged or not. `src/core` builds against
v0.59.1 without change. Revisit the pin when go-libp2p moves to a release that
requires quic-go ≥ v0.64.

### Size

A `meshalt` build measures **+1.425 MiB** larger than the same capset untagged
(windows/amd64, plain build) and **+1.216 MiB** garbled (darwin/arm64). The
budget in `scripts/check-profiles.sh` is 41 MB — both figures are well under it.
The delta is ironwood + ygg-core only; quic-go is already in the graph.

### Dependency guard

`pkg/yggmesh/deps_test.go` asserts: the closure of those two packages must not
contain wireguard, wintun, netlink, netns, minwinsvc, cheggaaa/pb, tablewriter,
suah.dev/protect or `src/tun`, `src/multicast`, `src/ipv6rwc`; and an untagged
`./rascal` must contain no `yggdrasil-network` or `Arceliar/` package. Run
`make vendor` before `make kitgen` — the embedded source snapshot compiles with
`-mod=vendor`.

_Source: `go.mod`, `pkg/yggmesh/deps_test.go`, `pkg/yggmesh/`, `pkg/transport/ygg.go`._

## Gjallarhorn (relay transport)

Gjallarhorn carries libp2p over a **TURN allocation on Microsoft Teams' public
relay infrastructure** (RFC 8656). Two agents each take an allocation on
`worldaz.relay.teams.microsoft.com` with the anonymous visitor credentials the
Teams **web** client itself takes, permit each other, and run a QUIC session
between the two relayed addresses. Above that, nothing changes: pnet (the mesh
PSK), Noise XX and yamux all apply unchanged, exactly as for the uTLS and
overlay transports, so `socks`, file transfer, screen streaming and every other
stream protocol are unaware of how the bytes arrived.

**Read [the honesty section below](#what-this-is-not-and-the-published-technique-it-is) before
choosing it.** This is a published, signatured technique, not a stealth win, and
this page will not report it as one.

**Build tag:** `relayalt` (positive tag, off by default). **Transport flags:**
`-transport rly` (relay only) or `-transport rly+tcp` (bridge posture). Both
require `-psk` and refuse `-tls-mimic`. An untagged build refuses a relay mode
at runtime, the same way it refuses `ovl`.

**ATT&CK:** **T1572** (Protocol Tunneling — libp2p inside a TURN allocation)
and **T1102** (Web Service — the credential fetch takes its authority from a
legitimate web service rather than from operator infrastructure, the same reason
LoTS is tagged `T1102.002`). **T1095 is deliberately not claimed**: this is an
application-layer protocol, and the coverage tripwire catches missing tags but
never wrong ones. Documentation-level tagging only, as for Ratatoskr — a
transport is not a peer command and so has no `pkg/attack` entry. The `rly`
**command** does: `rly deliver` maps to `T1105`, `T1620`, `T1572` and `T1090`,
and `status`/`close`/`step` deliberately map to nothing
(`pkg/attack/attack.go:517-529`).

### Why the relay and not a relay of our own

One port, one destination. The relay answers TURN **behind TLS on 443** to a
Microsoft host that a corporate network has no reason to find interesting, and
the relayed address is allocated by **Microsoft** rather than by anything the
operator owns. That last point is the one thing this transport genuinely buys
over Ratatoskr, and it is narrower than it sounds: there is **no
operator-controlled endpoint** for a defender to correlate a persistent
connection against, the way an `ovl`-only node's hub connection can be
correlated. It does **not** mean there is nothing to correlate — the agent still
holds a TLS session to a named destination, and that destination is in a
vendor's detection content. The credentials are anonymous and unauthenticated:
no tenant, no account, nothing to burn.

### Wire stack

```
TLS 1.2+/TCP:443 to worldaz.relay.teams.microsoft.com   (certificate VERIFIED)
  └─ TURN (RFC 8656) allocation, UDP relayed address
       └─ QUIC session (quic-go, TLS cert from the node's ed25519 identity)
            └─ libp2p upgrader (pnet PSK → Noise XX → yamux)
                 └─ stream protocols (/app/sync/1.0.0, /app/file/1.0.0, …)
```

`pkg/rlymesh/session.go` is adapted from `pkg/yggmesh/session.go` (itself from
`yggquic`, MPL-2.0 — see `THIRD-PARTY-NOTICES.md`) for exactly this reason: QUIC
over a packet conn to get reliable streams is the same problem the overlay
transport already solved. `InitialPacketSize` is **1200**, which is a
measurement and not QUIC's own minimum repeated by coincidence — 2000 × 1200 B
through the live relay arrived with 0.0 % loss, so it is the largest datagram
this path is *known* to carry.

The relay front end's certificate **is** verified. Skipping that would hand the
whole mesh to any middlebox willing to re-sign the session.

### Credentials, and why they are their own package

Two unauthenticated HTTPS calls to `teams.microsoft.com`, through `pkg/lots`'
Chrome-mimicking uTLS round-tripper:

| call | what it returns |
|---|---|
| `POST /api/authsvc/v1.0/authz/visitor` | an anonymous visitor SkypeToken (measured `expiresIn` 86 399 s) |
| `GET /trap-exp/tokens` with `X-Skypetoken` | the TURN username/password, realm `rtcmedia`, measured `expires` 604 800 s |

The fetch lives in `pkg/rlycreds`, **not** in `pkg/rlymesh`, and the reason is
an import cycle rather than a taste for small packages: `pkg/lots` imports
`pkg/transport` for the round-tripper, and `pkg/transport` is where the
transport itself has to live, so a credential fetch inside `pkg/rlymesh` closes
`transport → rlymesh → lots → transport`. Of this project's packages
`pkg/rlymesh` may import `pkg/keyderiv` and `pkg/rlysig` and nothing else —
`pkg/rlysig` because `Config.Signaler` has its type declared there, and its own
cone is `pkg/keyderiv` alone, so the two relay leaves reach no further than the
one leaf did. `pkg/rlymesh/deps_test.go` is what holds that line: its `allowed`
set is exact rather than a ceiling (`deps_test.go:64-68`), so a new in-module
import fails there and has to be added deliberately, and `pkg/transport`,
`pkg/lots`, `pkg/polling` and `pkg/teamsc2` are named in its `forbidden` list
(`:45-50`).

**Nothing in `Creds` is logged, printed or persisted** anywhere.

### Two lifetimes, and the burst is the quiet one

This is the opposite of the intuition, so it is worth stating plainly.

| `-rly-lifetime` | behaviour | when it is right |
|---|---|---|
| `burst` (default) | one allocation per pairing, released after `-rly-idle` (default **2m**) with no traffic | a target-host kit: there is **no** always-on flow to a conferencing relay for anyone to notice |
| `persistent` | holds one allocation and retakes it when it lapses; registers and listens, so the relayed address is a dialable mesh address | the **operator-side** endpoint, where a continuously held allocation is the operator's own exposure |

`-rly-idle` is a burst knob and is **refused** under `persistent` — a persistent
kit that dropped its allocation on an idle window would look like a relay that
had stopped answering.

**The seven-day ceiling is a claim, not an observation.** 604 800 s is the
server's stated `expires` on the credential it issues. The longest allocation
this transport has actually been measured holding is **90 seconds**. At the
ceiling it re-fetches, re-allocates and re-signals, and the gap while it does
that is unreachability, not a solved problem.

### The work-hours window gates **continuously**

When `-work-hours` is set, the allocation is **released as the window closes**
and taken again when it reopens. It is not an entry test. So a `persistent` node
is **unreachable over this transport outside its window**, and a peer dialling
it gets a refusal that names the window and when it reopens. That is the
intended trade: a host holding an allocation to a conferencing relay around the
clock while sitting in no meeting is precisely the anomaly the window exists to
avoid. `-rly-anytime` skips the gate **and announces the override in the log** —
overriding an explicit instruction silently would be the worst of both.

### Signaling — a relayed address has to be exchanged somehow

A relayed address is allocated by the relay and says nothing about who answers
on it, so the two sides have to tell each other. `pkg/rlysig` seals a frame
under the mesh PSK and publishes it at a **PSK-derived rendezvous label**; four
channels can carry it (`-rly-signal`):

| channel | carries the rendezvous over | the honest limit |
|---|---|---|
| `mesh` (default) | an existing libp2p mesh stream | needs a mesh path to the partner **already** — it is for moving a working pairing onto the relay, and for a bridge node |
| `site` | the trusted-site channel (`pkg/lots`) | needs the backend configured **and its token present on the agent side**, where agents today only beacon: an out-of-band provisioning step, not a flag |
| `poll` | the HTTPS polling channel | needs `-poll-url` |
| `log` | the local message-log channel | **inbound only** |

A frame carries `Issued` and is refused past `DefaultMaxAge` (**2 minutes**).
Freshness is load-bearing rather than tidy: a stale dead-drop address means
every burst after the first dials a corpse. The flag layer checks what the
kit's *other* flags say about the channel it was told to use, so `-rly-signal
poll` with no `-poll-url` is refused **before** an allocation is taken — an
allocation taken and abandoned over a typo is the one failure mode this
transport cannot make quiet.

**It cannot bootstrap a host with no other live channel.** `site` and `poll`
make it nearly bootstrap-capable — a slow channel pulls up a fast one with no
mesh required — but a host whose last remaining channel is already dead cannot
be resurrected by this.

### Addressing

`rlymesh.Multiaddr` renders a relayed address as
`/ip4/<relayed-ip>/udp/<port>/<name>`, where `<name>` is a **PSK-derived**
protocol name (`keyderiv.IDHex(psk, "rly-name", 6)`, falling back to the literal
`rly` with no PSK) registered at multicodec private-use code **`0x37A1C1`**. The
name is derived rather than fixed so that one recovered agent's addresses are
not a fleet-wide marker. `ma.AddProtocol` panics on a duplicate and the protocol
table is an unsynchronised global, so `rlymesh.Register` runs **exactly once**,
at startup, before any multiaddr is parsed; a second call errors rather than
silently succeeding.

### No mDNS, and no DHT for the exclusive mode

**mDNS is off for `rly` *and* `rly+tcp`**, whatever `-discovery` says. A relay
node is reached through a rendezvous a third party stores and cannot read;
announcing itself on the local segment would hand the same fact away for free to
every host on it, including the one running the EDR. The guard lives in
`rascal/transport_flags.go` (`startsMDNS`) rather than in `pkg/node`, because
mDNS is the **zero value** of the discovery enum and refusing it down there
would force every relay user to pass `-discovery` explicitly. The bridge mode
gets the same treatment — it keeps its TCP leg and would otherwise multicast a
reachable address.

**DHT discovery is refused for `rly` only** (`pkg/node/rly.go:102`,
`errRelayDiscovery`): the DHT cannot reach a peer whose only address is a relay
allocation nobody else can resolve, so peers come from the signaling
rendezvous, dead drops and peer exchange instead. `rly+tcp` is **not** refused —
it keeps its TCP leg and the DHT can run over that
(`pkg/node/rly.go:144-148`; `TestRlyWithDHTDiscoveryIsRefused` holds both
halves).

### Size — and the finding that corrected the design document

Measured at `ec10382`, `CGO_ENABLED=0 GOOS=windows GOARCH=amd64`, plain
`go build -ldflags="-s -w"`:

| build | bytes |
|---|---|
| untagged rascal | 41 244 160 (39.33 MiB) |
| `relayalt` rascal | 41 463 296 (39.54 MiB) |
| **delta** | **219 136 (0.21 MiB)** |

**The tag buys nothing in size, and that is the honest summary.** `go list -deps
./rascal` links **76 pion packages** — `webrtc`, `turn`, `dtls`, `sctp`, `ice`,
`stun` — **without** the tag, pulled in by go-libp2p's default transports even
though no file in the tree imports pion; the count is 76 **with** the tag too.
So `relayalt` withholds a **string table**, not a dependency, and the budget in
`scripts/check-profiles.sh` §4c is purely a regression tripwire with no
capability to reserve headroom for. (That section also records that **nothing
runs it** except a person typing the command — see
[OpSec and the Honesty Contract](OpSec-and-Honesty-Contract.md#the-size-budget-is-a-tripwire-for-whoever-runs-the-script).)

### What the tag *does* withhold

Four strings, checked two-sidedly by `scripts/check-profiles.sh` §7b and
mirrored as a build-tag-free test in `pkg/rlymesh/artefact_test.go` (so it runs
in both of CI's test legs): `relay.teams.microsoft.com`, `authz/visitor`,
`trap-exp` and `X-Skypetoken`. They are 0 in an untagged rascal and 1 in a
tagged one. Two whole packages — `pkg/rlyback` (the four signaling backends) and
`pkg/rlycreds` (the credential fetch) — carry the tag on **every** file and so
do not exist at all without it.

What the tag does **not** remove, stated because the asymmetry is easy to
misread: `pkg/rlymesh`, `pkg/rlysig` and `pkg/rlysibling` are linked by an
**untagged** rascal. The first two have `_off.go` halves that are how the
off-switch works; `pkg/rlysibling` is untagged on purpose, because delivery is
meant to exist in a default build.

### Delivery — the capability is handed to a host, not retrofitted

The transport set and listen addresses are fixed at `libp2p.New`, so **a rascal
that came up on `tcp` can never open a relay tunnel later, however it is
tasked.** Baking the relay into every kit is refused for the string-table reason
above. So the capability is *delivered*: `rly deliver` starts a second rascal —
built `-tags relayalt --transport rly+tcp --capset sleeper` — as a direct child
of the running implant, and the two meet on the local mesh over loopback. See
[Command Reference](Command-Reference.md) for the full cost list, and
[Deployment Modes](Deployment-Modes.md#when-a-relay-transport-is-the-wrong-answer)
for when not to.

### What this is **not**, and the published technique it is

- **The proxy bypass is UNMEASURED.** The premise of the whole technique is that
  enterprises exempt this destination from TLS inspection on the vendor's own
  advice — but the measurement network had **no TLS-inspecting proxy in the
  path**. *"It gets through inspection"* is a property of the target's
  configuration, never of this code, and must not be claimed without naming the
  appliance it was measured against.
- **It is not WebRTC fidelity.** The relayed payload is QUIC. Real Teams media
  through the same relay is DTLS + SRTP. Inside the relay these differ, so
  *"indistinguishable from Teams"* would be false.
- **It is a published, signatured technique.** It was documented on
  **2026-06-16** by a commercial endpoint vendor: a Go backdoor used in a
  ransomware intrusion that takes an anonymous visitor token, uses a
  conferencing provider's own relay for connection setup and then runs a QUIC
  session to its C2 — which is, to the packet, what this transport does.
  Signatures exist. Paired detection ships beside the capability
  (`detection/sigma/teams_relay_credential_fetch.yml`,
  `teams_relay_sibling_process.yml`, `detection/yara/rly_artefact.yar`) and
  **none of the three has a measured false-positive rate.**
- **Measurement scope: one host, one network, one day.** Region `emea` /
  partition `emea01` only; both peers shared **one egress IP**; throughput is
  one point, not a curve.

### Dependency guard

`pkg/rlymesh/deps_test.go` asserts the cone: of this project's packages
`pkg/rlymesh` may import `pkg/keyderiv` and the relay leaves only — never a SaaS
channel package — because that is the import cycle the `pkg/rlycreds` split
exists to break. `pkg/rlysig/deps_test.go` and `pkg/rlyback/deps_test.go` hold
the same line from their side.

_Source: `pkg/rlymesh/`, `pkg/rlysig/`, `pkg/rlyback/`, `pkg/rlycreds/`,
`pkg/rlysibling/`, `pkg/transport/rly.go`, `rascal/transport_flags.go`,
`rascal/rly_wiring.go`._
