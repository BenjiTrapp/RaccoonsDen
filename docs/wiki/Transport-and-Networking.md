# Transport and Networking

Raccoon's Den presents a deterministic Chrome TLS fingerprint on the libp2p transport and on agent-originated HTTPS, and offers several egress shapes for restricted networks. This page covers uTLS, the HTTP RoundTripper, the polling fallback, DoH, the WebSocket and overlay transports, and local forwarding.

> Status labels: **Verified** = implemented and exercised; **Rest-gap** = documented residual gap; **Fallback** = no-PSK / dev-only.

```mermaid
graph TD
    subgraph "Transport Layer"
        tcp["TCP (default)"]
        ws["WebSocket, port 443"]
        both_t["TCP + WebSocket"]
    end

    subgraph "Discovery Layer"
        mdns["mDNS — LAN, PSK-derived service tag"]
        kad["Kademlia DHT — WAN via operator bootstrap"]
        both_d["mDNS + DHT"]
    end

    subgraph "Profiles"
        lan["LAN: --transport tcp --discovery mdns"]
        wan["WAN stealth: --transport ws --discovery dht --ws-port 443"]
        full["Full: --transport both --discovery both --relay"]
    end

    lan --> tcp
    lan --> mdns
    wan --> ws
    wan --> kad
    full --> both_t
    full --> both_d
```

## uTLS wrapper (`pkg/transport/utls.go`)

`TLSWrapper` dials with a pinned Chrome ClientHello (`ChromeHelloID`); SNI defaults to `www.google.com` when unset.

- `InsecureSkipVerify: true` — peers use self-signed ECDSA P-256 certificates (`generateSelfSigned`), and payloads carry their own PSK encryption; the TLS certificate is disposable camouflage, not a trust anchor.
- **Session resumption:** a shared `utls.NewLRUClientSessionCache(32)` resumes TLS sessions across dials. **Verified.**
- Optional hooks: knock (`SetKnockKey`), gatekeeper (`SetGatekeeper`) and AES-CTR obfuscation (`SetObfsKey`). See [Stealth Modules](Stealth-Modules.md).

```mermaid
sequenceDiagram
    participant A as Rascal A (dialer)
    participant DPI as DPI / Firewall
    participant B as Rascal B (listener)

    A->>B: TCP SYN
    B-->>A: SYN-ACK
    A->>DPI: TLS ClientHello (Chrome 133 fingerprint)
    DPI->>B: JA3/JA4 matches Chrome, forwarded
    B-->>A: ServerHello + Certificate
    A->>B: Noise XX message 1 (e_I)
    B-->>A: Noise XX message 2 (e_R, s_R)
    A->>B: Noise XX message 3 (s_I)

    Note over A,B: Noise session + yamux; all traffic double-encrypted
    Note over DPI: Sees TLS 1.3 with a Chrome fingerprint; inner Noise is opaque
```

## libp2p uTLS transport (`pkg/transport/transport.go`)

`NewUTLSTransportConstructor(sni, gkCfg…)` wires gatekeeper and obfs from a `GatekeeperConfig{PSK, CoverSite, EnableGatekeeper, EnableObfs}`. `UTLSTransport` implements Dial/Listen/CanDial over **TCP only** (`Protocols() = [P_TCP]`). A failed knock connection is handed to the **cover site** and skipped by the listener rather than closed, so an active prober sees a plausible web server. **Verified.**

## HTTP RoundTripper (`pkg/transport/uroundtrip.go`)

`UTLSRoundTripper` is the Chrome-fingerprint HTTP client used by the [polling channel](#polling-channel-pkgpolling) and the HTTP/Gist/LoTS/Chain [dead-drops](Discovery-and-Bootstrap.md).

- **Version coupling:** `ChromeMajorVersion = 133`, `ChromeHelloID = utls.HelloChrome_133` (pinned, not `HelloChrome_Auto`) and a matching `ChromeUserAgent`.
- **ALPN dispatch:** after the handshake, `h2` uses `roundTripH2` (via `http2.Transport.NewClientConn` on the raw uTLS connection); otherwise `roundTripH1`.
- **Persistent HTTP/2 reuse (blueprint 3.4):** an authority-keyed pool (`host:port → *http2.ClientConn`) keeps the H2 connection open and multiplexes follow-up requests, avoiding a per-beacon TLS handshake. `CanTakeNewRequest()` retires dead or draining connections; `ReadIdleTimeout` 30 s and `PingTimeout` 15 s catch silently dropped sockets. A fresh dial is retried only for replayable requests (bodyless, or with `GetBody`). The h1 path stays single-use. **Verified** (`TestUTLSRoundTripper_H2ConnectionReuse`: 4 requests → 1 accepted connection).
- **Session resumption:** an own LRU cache, used when a pooled connection dies and is redialled.
- **Proxy support:** `SetProxy` tunnels via HTTP CONNECT while keeping end-to-end uTLS inside the tunnel.
- `NewHybridRoundTripper` routes `https` through uTLS and `http` through a plain transport.

### Rest-gap (IOC-R8)

Full HTTP/2 SETTINGS-frame fidelity (exact order and values) is not reachable through `x/net/http2`; only `MaxHeaderListSize = 262144` is a Chrome-approximate knob. JA3/JA4 and ALPN match Chrome, but an H2-fingerprinting middlebox can still distinguish the stack.

## Polling channel (`pkg/polling/`)

An HTTPS beacon-style fallback for environments where P2P egress is blocked. The server runs on the controller and the client on the rascal; results return on the next poll. The rascal enables it only when `--poll-url` is set.

- Payloads are secretbox-sealed with `keyderiv.Key32(psk, "polling")` and base64-encoded inside a JSON wrapper to pass proxies and WAFs.
- **Client:** `buildHTTPClient` uses the uTLS RoundTripper (Chrome fingerprint, resumption, CONNECT tunneling). Failed sends are re-queued so output is not dropped.
- **Server:** a long-poll holds an empty poll open up to `LongPollWait`. Requests with no agent id receive a decoy paginated JSON API response instead of a task set.
- **REST mimicry (`mimicry.go`):** weighted verb mix (~70/25/5 GET/POST/PUT on fetch; ~80/20 POST/PUT on submit), Chrome `fetch()` headers (`sec-ch-ua`, `Sec-Fetch-*`), and the `humanDelay` timing model below.

### Human-jitter timing model (`humanDelay` / `HumanTimer`)

Inter-poll gaps are drawn from a log-normal human-browsing model after the `[--poll-min, --poll-max]` fence and the `--poll-jitter` smear.

- **Log-normal draw.** A crypto-secure normal `Z` (Box–Muller over `crypto/rand`, no `math/rand` seed) gives multiplier `m = exp(σ·Z)`, clamped to `[1, maxMul]`. The delay is `base·m`, so it is always ≥ base (an intentional point mass at the floor) and capped at `maxMul×`. `--jitter-sigma` (default **0.6**, range 0..3) sets tail width; `--jitter-max` (default **15×**) is the hard cap.
- **Activity schedule.** The drawn delay is scaled by local hour: `×1` in the work window, `×2` in the sleep window, `×1.5` in shoulder hours. Windows are `[start,end)` on a 0–23 clock and may wrap midnight; `start==end` means unset. `--work-hours "8-20"` and `--sleep-hours "22-6"` are the default schedule when both are omitted.
- **Burst mode (`--jitter-burst`).** A state machine occasionally opens a burst of 3–8 rapid polls (200 ms–3 s each). Burst intervals run below the `poll-min` floor by design.

The model is configurable per malleable profile (`jitter_sigma`, `jitter_max_mul`, `jitter_burst`, `work_hours_start/end`, `sleep_start/end`) and the web Builder exposes an Activity Schedule & Human Jitter widget. Tests are in `pkg/polling/human_test.go` (floor, cap, median, heavy tail, schedule scaling, burst).

**Reconfiguring a running agent.** `Client.UpdateTiming` swaps the cadence under the client lock. A **SIGHUP** on Unix re-reads the profile file and live-swaps the timing and HTTP identity. The operator-signed [`retime`](Command-Reference.md) peer command pushes a partial cadence change over the mesh to an agent with no local profile or no SIGHUP (e.g. Windows); it reshapes cadence only (not HTTP identity), needs a live polling beacon (`-poll-url`), and uses the ordinary signed command path.

### Rest-gap

`Accept-Encoding` is deliberately not set to Chrome's `gzip, deflate, br`; the transport only handles gzip transparently, and advertising `br` without decoding it would be inaccurate on the wire.

Flags: `--poll-url`, `--poll-min`, `--poll-max`, `--poll-jitter`, `--jitter-sigma`, `--jitter-max`, `--jitter-burst`, `--work-hours`, `--sleep-hours`, `--poll-endpoints`, `--poll-long`. See [Rascal Agent](Rascal-Agent.md).

## Resolver / DoH (`pkg/resolver/doh.go`)

RFC 8484 DNS-over-HTTPS. Default endpoint `https://cloudflare-dns.com/dns-query`, 5 s timeout.

- `LookupHost` queries A then AAAA; `LookupTXT` queries TXT (type 16), which carries encrypted bootstrap payloads for the [DoH-TXT dead-drop](Discovery-and-Bootstrap.md).
- The DNS wire message is hand-built and base64url-encoded into `?dns=`; responses are parsed by hand (A/AAAA/TXT, name-pointer skipping).
- `InstallGlobal` swaps `net.DefaultResolver` so stdlib lookups route through DoH.
- **uTLS-carried (blueprint L1):** `dohHTTPClient()` routes an HTTPS endpoint through `UTLSRoundTripper`, so DoH queries present the same JA3/JA4 and User-Agent as mesh traffic (SNI = the endpoint host). A plain `http://` endpoint (local testing only) falls back to the stdlib client. **Verified** (`TestNewDoHResolver_HTTPSUsesUTLSTransport`).
- **Cover-DNS (blueprint 3.3, `pkg/resolver/cover_dns.go`):** with `--cover-dns`, a `CoverDNS` driver interleaves jittered decoy A/AAAA lookups for generic high-volume domains (Google/MS/Apple/CDN/OCSP) over the same DoH channel.

### Rest-gap

Cover-DNS raises query diversity, not undetectability: a DNS-baseline analytic can still flag the dead-drop domain or the decoy cadence. No paired Sigma rule ships, because reliable detection is a stateful baseline analytic rather than a stateless signature. Cover-DNS is opt-in.

Flags: `--doh <endpoint>` (empty disables), `--cover-dns` (requires `--doh`).

## WebSocket transport (port 443 blending)

The WebSocket transport (`--transport ws`, `--ws-port` default 443) carries libp2p over an HTTP Upgrade, with Noise-encrypted frames after the handshake.

```mermaid
sequenceDiagram
    participant A as Rascal A
    participant FW as Firewall / Proxy
    participant B as Rascal B (WS listener :443)

    A->>FW: TCP SYN to port 443
    FW-->>A: SYN-ACK
    A->>B: HTTP GET, Upgrade: websocket
    B-->>A: HTTP 101 Switching Protocols
    A->>B: WS frame: Noise XX message 1 (e_I)
    B-->>A: WS frame: Noise XX message 2 (e_R, s_R)
    A->>B: WS frame: Noise XX message 3 (s_I)

    Note over A,B: Noise session established; further frames are Noise-encrypted
    Note over FW: Appears as WebSocket traffic on 443
```

## Noise on the wire

Noise XX with ChaChaPoly is the inner layer. An observer sees only encrypted bytes on TCP or WebSocket: no static fingerprint, no certificate to extract, no JA3 hash to match.

## GossipSub mechanics

```mermaid
graph TD
    subgraph "GossipSub mesh (D=6)"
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

    A -->|"publish"| B
    A -->|"publish"| C
    B --> D
    C --> E
    D --> F
    E --> F
    E --> G
```

- Messages flood through the mesh; a node may receive a message from several neighbours and forwards the first copy.
- Mesh maintenance: a node with degree below `D_lo` (4) sends `GRAFT`; above `D_hi` (8) it sends `PRUNE` with PeerExchange peers.
- Origin is unknowable to a receiver: it sees only which neighbour relayed a message.

```mermaid
sequenceDiagram
    participant A as Node A (degree 3)
    participant B as Node B (degree 9)
    participant C as Node C (new peer)

    Note over A: degree < D_lo (4)
    A->>C: GRAFT
    C-->>A: Accept
    Note over A: degree = 4

    Note over B: degree > D_hi (8)
    B->>A: PRUNE + PeerExchange {C}
    Note over A: Stores C for a later GRAFT
```

## Circuit Relay v2 (NAT traversal)

`--relay` offers the node as a circuit relay. Two NAT'd peers that cannot connect directly reach each other through a relay with a public address.

```mermaid
graph LR
    subgraph "Without relay"
        a1["Rascal A (symmetric NAT)"] -.->|"cannot connect"| b1["Rascal B (symmetric NAT)"]
    end

    subgraph "With --relay"
        a2["Rascal A (NAT)"] --> relay["Rascal R (public IP, relay enabled)"]
        b2["Rascal B (NAT)"] --> relay
        relay -.-> a2
        relay -.-> b2
    end
```

## Operator egress-IP rotation (`egress`)

The `egress` command shapes the operator's own outbound traffic rather than mesh traffic. It deploys a serverless proxy fleet (AWS API Gateway/Lambda, GCP Cloud Run, Azure Container Apps) on the operator's attack-cloud and routes tooling through its rotating IP pool, a go-native adaptation of the fireprox/tmt family for AWS, GCP and Azure (AWS via hand-rolled SigV4, no aws-sdk). On AWS, the `proxy-per-region` backend is pure API Gateway with per-request IP rotation; `jump-host` is a Lambda behind a Function URL. A local rotating MITM proxy (`egress up`) fans traffic across the deployed endpoints; point tools at it with `HTTPS_PROXY=http://127.0.0.1:8080`.

`pkg/egress` is imported only by the controller and `cmd/`, never by the rascal; nothing is sent to a peer and no egress artifact touches a target. Cloud serverless egress ranges are published, so this raises single-IP defences, not attribution. Full command surface, backends and rest-gaps are in [Command Reference ▸ `egress`](Command-Reference.md#egress--operator-side-egress-ip-rotator).

_Source: `pkg/transport/{utls,uroundtrip,transport}.go`, `pkg/polling/{polling,mimicry}.go`, `pkg/resolver/{doh,cover_dns}.go`, `pkg/egress/`, `controller/egress.go`._

## Local port-forward (`forward`) — and how RDP works here

`forward` opens a listener on the operator's own machine and splices every accepted connection to one far-side `host:port` through a mesh circuit: `ssh -L` with the mesh instead of SSH.

```
forward start 10.0.0.5:3389 --port 33389
mstsc /v:127.0.0.1:33389
xfreerdp /v:127.0.0.1:33389 /u:CORP\\admin /dynamic-resolution
```

This is the supported RDP path. The console's in-browser screen view (`pkg/rdpview`) streams screenshots and sends synthetic input; it does not speak RDP. A forward gives the operator's own client reach, so NLA, clipboard, drive and printer redirection and multi-monitor work come from the client. `socks` already served FreeRDP via `/proxy:socks5://…`, but `mstsc` has no proxy setting. The forward is not RDP-specific: WinRM 5985, SMB 445, SQL 1433 and any other TCP service work identically.

### When the client is not on the rascal's host — `--bind`

The forward opens its port on the rascal that runs the command, loopback-only by default.

A controller running on the operator's machine requires a rascal on the same host (it dials a Unix socket, refuses one whose owner process is not alive, and exits with "No running rascal found" otherwise), so `forward start … --port 33389` already binds the operator's `127.0.0.1`.

When the controller and rascal run in a container and the client is on the host, `docker run -p 33389:33389` delivers connections to the container's `0.0.0.0`, and a loopback-only listener is unreachable. Bind the wildcard address:

```
forward start 10.0.0.5:3389 <exitPeer> --port 33389 --bind 0.0.0.0
```

`--bind` takes a bare IP and defaults to `127.0.0.1`. With `0.0.0.0` the client hint prints `<this-host>` rather than the wildcard.

### Who may walk through — `--allow`, and it is not optional

A forward on a reachable address is an unauthenticated tunnel into the mesh, and `mstsc` cannot supply a password. `--bind` beyond loopback is refused without `--allow`:

```
forward start 10.0.0.5:3389 <exitPeer> --port 33389 --bind 0.0.0.0 --allow 172.17.0.0/16
```

`--allow` takes CIDRs, or bare addresses meaning a single host. The check runs on accept, before any byte is read and before the circuit is touched. Refusals are counted and shown by `forward status` with the source of the last one.

Behind `docker run -p`, the connection arrives from the bridge gateway (e.g. `172.17.0.1`), not the host's address:

```
tcp  172.17.0.2:35390  172.17.0.1:57336  TIME_WAIT
```

`--allow <host-ip>/32` therefore admits nothing. Use the container's bridge network instead (`ip route` inside the container names it; `172.17.0.0/16` above).

Several forwards can run at once, keyed by local port. `forward status` lists them; `forward stop <port>` closes one and `forward stop all` closes every one; a bare `forward stop` with more than one running is refused. `--port any` takes a free port and reports it.

**Mechanics.** A forward is the `socks` proxy with a fixed target and no SOCKS handshake, so `--chain`, `--backup`, `--padding`, `--rotate` and `--rotate-bytes` apply unchanged. The exit side runs the shipped, unmodified SOCKS exit handler. The exit peer makes the final TCP connection, and a hostname is resolved by the exit, never locally.

**Verified against real RDP** (Test 116): an X.224 Connection Request returns `0e d0` (Connection Confirm), followed by a Negotiation Response of type `0x03`, code `5` (`SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER`); a real client retries with TLS+CredSSP.

### Self-addressed commands

`socks` and `forward` run on the operator's own rascal, so the controller sends them to the local node's peer ID. The GossipSub receive loop drops messages the node published itself, and `Protocol.Send` falls through to GossipSub for a target that is not an established peer, which one's own ID never is. `Protocol.deliverSelf` runs a self-addressed message through the inbound path on both legs, keeping signature verification, so an unkeyed binary refuses rather than running unverified work.

_Source: `pkg/socks/socks.go` (`ForwardHost`/`ForwardPort`, `FixedTargetPayload`, `relayLive`), `pkg/command/forward.go`, `controller/localcmd.go`, `pkg/protocol/protocol.go` (`deliverSelf`)._

## In-console RDP (`pkg/rdp`, `pkg/rdpclient`) — the protocol, not a screenshot stream

> Clips of the viewer, the viewer through the mesh, and the in-memory VNC BOF are in [`docs/FEATURES.md` ▸ Remote desktop](../FEATURES.md#remote-desktop--real-rdp-and-the-in-memory-vnc-server).

![RDP Viewer — a live Windows 11 session inside the console: NLA, bitmap updates, keyboard and mouse](../img/rdp-viewer.gif)

![RDP through the mesh — the viewer opens a forward on the operator's own rascal and dials the local port](../img/rdp-mesh.gif)

![VNC — the in-memory VNC server BOF streaming a target's X display, next to the live mesh topology](../img/vnc-viewer.gif)

`forward` gives the operator's own client reach. `pkg/rdp` is a from-scratch RDP client so the desktop can also be driven inside the console. It is written from MS-RDPBCGR, MS-RDPEGDI, MS-CSSP and MS-NLMP, with section numbers quoted at the code, and adds no dependency.

| Layer | Implemented |
| --- | --- |
| TPKT / X.224 | framing, protocol negotiation, failure codes named with remedies |
| TLS | 1.2, self-signed cert, SHA-256 fingerprint shown before credentials are sent |
| CredSSP / NLA | TSRequest DER, NTLMv2 with sealing, key exchange and MIC, PKCS#1 channel binding |
| MCS / T.125 | Connect-Initial (BER) and GCC conference-create (PER), erect domain, attach user, channel join |
| Activation | Client Info (auto-logon), licence skip, Demand/Confirm Active, synchronise, font list |
| Output | slow path and fast path, interleaved-RLE bitmaps at 16bpp RGB565 |
| Input | pointer, scancodes, and Unicode events for characters |

`cmd/rdpview` serves it standalone; the console carries `/rdpview` and `/ws/rdp`. Changed 64×64 tiles travel to the browser as PNG over one WebSocket (measured ~173 KiB/s for an active desktop, against ~2 MB per frame for a full canvas).

Findings (Test 117):

- Windows CredSSP goes silent on TLS 1.3; capping at TLS 1.2 fixes it.
- Modern Windows sends screen output on the fast path regardless of what the client advertised; a slow-path-only session logs on and then sends nothing.
- `pkg/ntlmv2` wrote `NegotiateFlags` at offset 60 as 56, leaving the real field zero, so Windows reported event 4625, `SEC_E_INVALID_TOKEN` and an empty `TargetUserName`. Fixed in the sealed path; the shared path is a documented follow-up.

### Through the mesh: the `peer` parameter

The viewer dials from the console (the operator's machine), so a host the console can reach needs nothing else. For a host only a peer can reach, add `peer=<peerID>`:

```
/rdpview?addr=10.0.0.5:3389&user=Administrator&peer=12D3KooW…
```

The viewer opens `forward start <target> <peer> --port <n>` on the operator's own rascal, dials that local port, and stops the forward when the session ends. The exit peer makes the final TCP connection. The controller is not a mesh node (it drives the rascal over a unix socket), so this is a hook (`rdpclient.Config.RunLocal`, the same function `/api/exec` uses, so the audit entry is not skipped) rather than a dial option; `pkg/rdp` gained `Config.Dial` for the same reason.

Implementation notes (Test 117 follow-up):

- The local port is chosen before the command is sent; learning it from the reply loses it when the reply is late and leaks the forward.
- Shutdown closes the transport, not just a channel: `Run` blocks in a read with no deadline.
- A port taken between probe and command is retried.

### Non-Windows targets

- **NLA disabled:** `pkg/rdpclient` called `Client.Authenticate()` unconditionally. `Dial` offers `protocolHybrid|protocolSSL` and records the answer; a host with NLA disabled answers `protocolSSL`, and the CredSSP stage must be skipped. The stage is now conditional on `Client.CredSSPSelected()`, and the viewer reports `nla: false` to the browser. Without NLA the password travels in the Client Info PDU inside TLS, to a server whose self-signed certificate is not verified.
- **Target hostnames:** `pkg/socks` resolves target names at the exit, but the rascal installs DoH as the global `net.DefaultResolver` and `--doh` defaults to Cloudflare, so the exit asked a public resolver for an internal name (timeout or NXDOMAIN, and the listener reset the connection). Fixed in `pkg/socks/exitdial.go`: exit-side target names resolve through the system resolver. The implant's own lookups are unchanged.

**Headless check.** `cmd/deskprobe` drives `pkg/rdp` plus a minimal RFB client and reports completed stages and received pixels; `demos/rdp-mesh`'s `smoke` and the full demo's RDP/VNC stage are built on it.

**Characters go as Unicode events, not scancodes**, because a scancode is a key position and the server applies its own layout.

**Not implemented:** drawing orders (bitmaps only, higher bandwidth), 16bpp only, no RemoteFX/H.264, no audio, no clipboard, no drive redirection, no pointer shape. Use `forward` plus mstsc/xfreerdp for those.

_Source: `pkg/rdp/` (`wire.go`, `credssp.go`, `mcs.go`, `mcsconnect.go`, `pdu.go`, `caps.go`, `fastpath.go`, `rle.go`, `framebuffer.go`, `input.go`), `pkg/rdpclient/`, `cmd/rdpview/`._

## RDP and VNC from a macOS operator machine

A native Mac client (Microsoft Remote Desktop, or Screen Sharing for VNC) needs a listener on the Mac. `forward` opens one wherever the operator's rascal runs.

In the containerised demo the operator rascal is in `fld-a-op`, and the Mac cannot reach container IPs. Browser viewers are unaffected because the console is bridged to a published port.

Running the operator side natively works: `rascal` and `controller` both build for `darwin/arm64`, and a Mac-hosted rascal joins a containerised mesh in one direction, because containers can dial `host.docker.internal`.

```
# on the Mac — same PSK as the mesh, operator public key baked in
rascal --discovery dht --port 4101 --identity ~/.rd/id.key --psk <PSK> --op-name macop

# from any console on that mesh, dial the Mac once
connect /dns4/host.docker.internal/tcp/4101/p2p/<macPeerID>

# on the Mac
controller            # sign -path <op.key>
forward start 10.0.0.5:3389 <exitPeer> --port 33389
forward start 127.0.0.1:5900 <vncPeer> --port 55900
```

Measured (Test 118), Mac → mesh → targets:

| Path | Result |
| --- | --- |
| RDP via `fld-a-r1` to Windows 11 | full session through `127.0.0.1:33389` — 1832 updates, 9.07 MB decoded |
| X.224 from the Mac | `03 00 00 13 0e d0 …` — Connection Confirm |
| VNC via the VNC-BOF peer | `RFB 003.008`, security None accepted, desktop 1280x800 named `desktop` |

For VNC, `open vnc://127.0.0.1:55900` hands the port to macOS Screen Sharing. The transport is proven to the end of the RFB handshake; whether Screen Sharing accepts security type **None** was not verified.

**Note:** probing the in-memory VNC BOF's port with `nc -z` kills it. The server serves a single client, and an open-then-close probe consumes that client; connect with the client you intend to use.

_Source: `pkg/command/forward.go`, `pkg/socks/socks.go`, `pkg/rdpclient/handler.go`, `pkg/bof/vncbof/`._

## Ratatoskr (Yggdrasil overlay transport)

![Overlay film — selecting a world tree and running `info` on it, then the same for a raccoon head](../img/overlay-film.gif)

The peer drawn as a world tree answers `Transport: ovl` with sessions over the overlay; the peer drawn as a raccoon head answers `tcp` with sessions over IP.

Ratatoskr adds Yggdrasil as a second peer-to-peer mesh transport under libp2p. Every node is reachable at a stable cryptographic address derived from its ed25519 key; the network routes through intermediate nodes, with no relay reservation and no dependence on the host's current IP. A Ratatoskr node is an ordinary mesh member: same `peer.ID` space, pnet PSK, Noise, GossipSub and ten stream protocols.

**Build tag:** `meshalt` (positive tag, off by default; a build without it is byte-for-byte unchanged). **Transport flags:** `-transport ovl` (overlay only) or `-transport ovl+tcp` (bridge). Both require `-psk` and refuse `-tls-mimic`.

**ATT&CK:** T1572 (Protocol Tunneling — libp2p inside the Yggdrasil overlay), T1095 (Non-Application Layer Protocol — QUIC carried by the Yggdrasil link).

### No mDNS, no DHT in overlay mode

mDNS needs a LAN broadcast domain and the IPFS Kademlia DHT needs publicly routable addresses; neither works for an ovl-only node. `-discovery dht|both` is rejected at startup for an ovl-only node; `-discovery mdns` is a silent no-op. Discovery comes from three existing sources: peering URIs (`-ovl-peer tls://…?key=…`), the encrypted dead-drop cascade (which carries overlay multiaddrs like TCP ones), and GossipSub peer exchange once a peering is up.

### wss:// listener not supported

`vendor/.../yggdrasil-go/src/core/link_wss.go:79-81` returns "WSS listener not supported, use WS listener behind reverse proxy instead", and a failed listener is fatal. The `ratatoskr-hub` preset therefore listens on `tls://0.0.0.0:443`. A `ws://` listener behind a TLS-terminating reverse proxy (nginx, Caddy, CDN) is the stronger posture, because the proxy rather than Go's `crypto/tls` presents the server-side TLS stack.

### Limitation — TLS fingerprint

The dialling side uses Go's `crypto/tls`; the agent's ClientHello is Go-shaped and fingerprintable. `-tls-mimic` is refused in both overlay modes (it would conflict with `libp2p.NoTransports`). The `ratatoskr-hub` does not blend at the TLS level like `-transport ws --tls-mimic`. The `ws://` plus reverse-proxy posture moves TLS off the rascal and is preferred because it removes this fingerprint from the agent's traffic path.

### The quic-go pin

The `meshalt` transport imports only `yggdrasil-go/src/core` and `src/address`. The tag is named so it does not name the technology: Go records `-tags=` in buildinfo, and `-s -w` does not strip it (garble `-tiny` does). `yggdrasil-go` v0.5.15 requires quic-go **v0.64.1**, but `go.mod` pins quic-go at **v0.59.1** with a `replace`: `quic-go/webtransport-go` v0.10.0, brought in by go-libp2p v0.48.0, does not compile against v0.64.1 (`http3.ParseCapsule` no longer exists), which would break every rascal. `src/core` builds against v0.59.1 unchanged. Revisit the pin when go-libp2p requires quic-go ≥ v0.64.

### Size

A `meshalt` build measures **+1.425 MiB** over the same capset untagged (windows/amd64, plain build) and **+1.216 MiB** garbled (darwin/arm64). The budget in `scripts/check-profiles.sh` is 41 MB. The delta is ironwood and ygg-core only; quic-go is already in the graph.

### Dependency guard

`pkg/yggmesh/deps_test.go` asserts that the closure of those two packages contains no wireguard, wintun, netlink, netns, minwinsvc, cheggaaa/pb, tablewriter, suah.dev/protect or `src/tun`, `src/multicast`, `src/ipv6rwc`, and that an untagged `./rascal` contains no `yggdrasil-network` or `Arceliar/` package. Run `make vendor` before `make kitgen`; the embedded source snapshot compiles with `-mod=vendor`.

_Source: `go.mod`, `pkg/yggmesh/deps_test.go`, `pkg/yggmesh/`, `pkg/transport/ygg.go`._

## Gjallarhorn (relay transport)

Gjallarhorn carries libp2p over a **TURN allocation (RFC 8656) on Microsoft Teams' public relay infrastructure**. Two agents each take an allocation on `worldaz.relay.teams.microsoft.com` with the anonymous visitor credentials the Teams web client uses, permit each other, and run a QUIC session between the relayed addresses. Above that, pnet, Noise XX and yamux apply unchanged, so `socks`, file transfer, screen streaming and every other stream protocol are unaware of the transport. This is a published, signatured technique, not a stealth win; see [What this is not](#what-this-is-not-and-the-published-technique-it-is).

**Build tag:** `relayalt` (positive tag, off by default). **Transport flags:** `-transport rly` (relay only) or `-transport rly+tcp` (bridge). Both require `-psk` and refuse `-tls-mimic`. An untagged build refuses a relay mode at runtime, as it refuses `ovl`.

**ATT&CK:** T1572 (Protocol Tunneling) and T1102 (Web Service — the credential fetch takes its authority from a legitimate web service; LoTS is likewise tagged T1102.002). T1095 is deliberately not claimed because this is an application-layer protocol. Tagging is documentation-level, as for Ratatoskr. The `rly` command maps `rly deliver` to T1105, T1620, T1572 and T1090, while `status`/`close`/`step` map to nothing (`pkg/attack/attack.go:517-529`).

### Why the relay

One port, one destination: TURN behind TLS on 443 to a Microsoft host, with the relayed address allocated by Microsoft rather than by anything the operator owns. There is no operator-controlled endpoint to correlate a persistent connection against, as there is with an `ovl`-only hub. The agent still holds a TLS session to a named destination that is in a vendor's detection content. The credentials are anonymous and unauthenticated: no tenant, no account to burn.

### Wire stack

```
TLS 1.2+/TCP:443 to worldaz.relay.teams.microsoft.com   (certificate VERIFIED)
  └─ TURN (RFC 8656) allocation, UDP relayed address
       └─ QUIC session (quic-go, TLS cert from the node's ed25519 identity)
            └─ libp2p upgrader (pnet PSK → Noise XX → yamux)
                 └─ stream protocols (/app/sync/1.0.0, /app/file/1.0.0, …)
```

`pkg/rlymesh/session.go` is adapted from `pkg/yggmesh/session.go` (itself from `yggquic`, MPL-2.0; see `THIRD-PARTY-NOTICES.md`), because QUIC over a packet conn is the same problem the overlay transport solved. `InitialPacketSize` is **1200**: 2000 × 1200 B through the live relay arrived with 0.0% loss, so it is the largest datagram this path is known to carry. The relay front end's certificate is verified; skipping that would hand the mesh to any middlebox willing to re-sign the session.

### Credentials

Two unauthenticated HTTPS calls to `teams.microsoft.com` through `pkg/lots`' Chrome-mimicking uTLS round-tripper:

| Call | Returns |
|---|---|
| `POST /api/authsvc/v1.0/authz/visitor` | anonymous visitor SkypeToken (measured `expiresIn` 86 399 s) |
| `GET /trap-exp/tokens` with `X-Skypetoken` | TURN username/password, realm `rtcmedia` (measured `expires` 604 800 s) |

The fetch lives in `pkg/rlycreds`, not `pkg/rlymesh`, to break an import cycle: `pkg/lots` imports `pkg/transport`, and `pkg/transport` is where the transport must live, so a fetch inside `pkg/rlymesh` would close `transport → rlymesh → lots → transport`. `pkg/rlymesh` may import `pkg/keyderiv` and `pkg/rlysig` only. `pkg/rlymesh/deps_test.go` enforces an exact `allowed` set (`deps_test.go:64-68`) and names `pkg/transport`, `pkg/lots`, `pkg/polling` and `pkg/teamsc2` in `forbidden` (`:45-50`). Nothing in `Creds` is logged, printed or persisted.

### Two lifetimes

| `-rly-lifetime` | Behaviour | Use |
|---|---|---|
| `burst` (default) | one allocation per pairing, released after `-rly-idle` (default **2m**) with no traffic | target-host kit: no always-on flow to a conferencing relay |
| `persistent` | holds one allocation, retakes it when it lapses; registers and listens, so the relayed address is a dialable mesh address | operator-side endpoint |

`-rly-idle` is a burst knob and is refused under `persistent`.

The seven-day ceiling (604 800 s) is the server's stated `expires` on the credential; the longest allocation measured holding is **90 seconds**. At the ceiling it re-fetches, re-allocates and re-signals, and the gap is unreachability.

### Work-hours window

When `-work-hours` is set, the allocation is released as the window closes and taken again when it reopens. A `persistent` node is therefore unreachable over this transport outside its window, and a dialling peer gets a refusal naming the window and when it reopens. `-rly-anytime` skips the gate and announces the override in the log.

### Signaling

A relayed address says nothing about who answers on it, so the two sides exchange it. `pkg/rlysig` seals a frame under the mesh PSK and publishes it at a PSK-derived rendezvous label. Four channels can carry it (`-rly-signal`):

| Channel | Carries the rendezvous over | Limit |
|---|---|---|
| `mesh` (default) | an existing libp2p mesh stream | needs a mesh path to the partner already; for moving a working pairing onto the relay, and for a bridge node |
| `site` | the trusted-site channel (`pkg/lots`) | needs the backend configured and its token present on the agent side — an out-of-band provisioning step, not a flag |
| `poll` | the HTTPS polling channel | needs `-poll-url` |
| `log` | the local message-log channel | inbound only |

A frame carries `Issued` and is refused past `DefaultMaxAge` (**2 minutes**). The flag layer checks the kit's other flags, so `-rly-signal poll` without `-poll-url` is refused before an allocation is taken.

It cannot bootstrap a host with no other live channel. `site` and `poll` make it nearly bootstrap-capable (a slow channel pulls up a fast one), but a host whose last channel is dead cannot be resurrected.

### Addressing

`rlymesh.Multiaddr` renders `/ip4/<relayed-ip>/udp/<port>/<name>`, where `<name>` is a PSK-derived protocol name (`keyderiv.IDHex(psk, "rly-name", 6)`, falling back to `rly` with no PSK), registered at multicodec private-use code **`0x37A1C1`**. The name is derived so that one recovered agent's addresses are not a fleet-wide marker. `ma.AddProtocol` panics on a duplicate and the protocol table is an unsynchronised global, so `rlymesh.Register` runs exactly once at startup; a second call errors.

### No mDNS, and no DHT for the exclusive mode

mDNS is off for `rly` and `rly+tcp` regardless of `-discovery`: a relay node is reached through a rendezvous a third party stores and cannot read, and announcing itself on the local segment would give that away. The guard lives in `rascal/transport_flags.go` (`startsMDNS`) because mDNS is the zero value of the discovery enum. The bridge mode gets the same treatment.

DHT discovery is refused for `rly` only (`pkg/node/rly.go:102`, `errRelayDiscovery`); peers come from the signaling rendezvous, dead drops and peer exchange. `rly+tcp` may run the DHT over its TCP leg (`pkg/node/rly.go:144-148`; `TestRlyWithDHTDiscoveryIsRefused` covers both halves).

### Size

Measured at `ec10382`, `CGO_ENABLED=0 GOOS=windows GOARCH=amd64`, plain `go build -ldflags="-s -w"`:

| Build | Bytes |
|---|---|
| untagged rascal | 41 244 160 (39.33 MiB) |
| `relayalt` rascal | 41 463 296 (39.54 MiB) |
| delta | 219 136 (0.21 MiB) |

`go list -deps ./rascal` links **76 pion packages** (`webrtc`, `turn`, `dtls`, `sctp`, `ice`, `stun`) without the tag, pulled in by go-libp2p's default transports even though no file imports pion; the count is 76 with the tag too. `relayalt` withholds a string table, not a dependency. The budget in `scripts/check-profiles.sh` §4c is a regression tripwire, and nothing runs it except a person typing the command (see [OpSec and the Honesty Contract](OpSec-and-Honesty-Contract.md#the-size-budget-is-a-tripwire-for-whoever-runs-the-script)).

### What the tag withholds

Four strings, checked two-sidedly by `scripts/check-profiles.sh` §7b and mirrored by `pkg/rlymesh/artefact_test.go`: `relay.teams.microsoft.com`, `authz/visitor`, `trap-exp` and `X-Skypetoken`. They are absent from an untagged rascal and present in a tagged one. `pkg/rlyback` (the four signaling backends) and `pkg/rlycreds` (the credential fetch) carry the tag on every file and do not exist without it.

`pkg/rlymesh`, `pkg/rlysig` and `pkg/rlysibling` are linked by an untagged rascal. The first two have `_off.go` halves that implement the off-switch; `pkg/rlysibling` is untagged on purpose, because delivery is meant to exist in a default build.

### Delivery

The transport set and listen addresses are fixed at `libp2p.New`, so a rascal that came up on `tcp` can never open a relay tunnel later. Baking the relay into every kit is refused to avoid the string table. `rly deliver` starts a second rascal (`-tags relayalt --transport rly+tcp --capset sleeper`) as a direct child of the running implant; the two meet on the local mesh over loopback. See [Command Reference](Command-Reference.md) and [Deployment Modes](Deployment-Modes.md#when-a-relay-transport-is-the-wrong-answer).

### What this is not, and the published technique it is

- **The proxy bypass is unmeasured.** The premise is that enterprises exempt this destination from TLS inspection on the vendor's advice, but the measurement network had no TLS-inspecting proxy in the path.
- **It is not WebRTC fidelity.** The relayed payload is QUIC; real Teams media through the same relay is DTLS + SRTP.
- **It is a published, signatured technique.** Documented on 2026-06-16 by a commercial endpoint vendor as the channel of a Go backdoor: anonymous visitor token, the conferencing provider's relay for setup, then a QUIC session to C2. Detection ships beside it (`detection/sigma/teams_relay_credential_fetch.yml`, `teams_relay_sibling_process.yml`, `detection/yara/rly_artefact.yar`); none of the three has a measured false-positive rate.
- **Measurement scope:** one host, one network, one day. Region `emea`, partition `emea01` only; both peers shared one egress IP.

### Dependency guard

`pkg/rlymesh/deps_test.go` asserts the cone: of this project's packages, `pkg/rlymesh` may import `pkg/keyderiv` and the relay leaves only, never a SaaS channel package. `pkg/rlysig/deps_test.go` and `pkg/rlyback/deps_test.go` hold the same line.

_Source: `pkg/rlymesh/`, `pkg/rlysig/`, `pkg/rlyback/`, `pkg/rlycreds/`, `pkg/rlysibling/`, `pkg/transport/rly.go`, `rascal/transport_flags.go`, `rascal/rly_wiring.go`._
