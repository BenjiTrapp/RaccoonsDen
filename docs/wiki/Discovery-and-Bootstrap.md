# Discovery and Bootstrap

How a rascal finds the mesh with no fixed C2 address. Discovery mode is selected with `-discovery mdns|dht|both`. All modes are implemented. **Verified** unless noted.

## DHT (`pkg/discovery/dht.go`)

`DHTDiscovery` runs a Kademlia DHT (`dht.ModeAutoServer`) with three loops:

- `connectBootstrapPeers` — jittered dial of `--dht-bootstrap` peers.
- `advertiseLoop` — `dutil.Advertise` on the rendezvous every 25–45s.
- `discoverLoop` — `routingDisc.FindPeers`, jittered connect, respecting PeerManager capacity.

**PSK-derived identity** (anti-correlation):
- `RendezvousFromPSK(psk)` = `sync/<IDHex(psk,"rendezvous",16)>`
- `protocolExtFromPSK(psk)` = `/<IDHex(psk,"dhtproto",12)>`

Fallbacks `defaultRendezvous = "sync/updates"` and `defaultProtocolExt = "/sync"` are **no-PSK only**. An explicit `--rendezvous` overrides PSK derivation for the rendezvous (but not the protocol extension).

*Figure — DHT bootstrap, advertise loop, and discover loop with per-peer connect.*

```mermaid
sequenceDiagram
    participant R as Rascal
    participant Boot as Operator Bootstrap<br/>Peers
    participant DHT as Kademlia DHT<br/>(distributed)
    participant P as Remote Rascal

    Note over R: --discovery dht --dht-bootstrap ...

    R->>Boot: Connect to bootstrap peers<br/>(with 300-1500ms jitter each)

    Note over R: DHT bootstrapped

    loop Advertise (every 25-45s, randomized)
        R->>DHT: Advertise(sync/<peer-id>)
        Note over DHT: Store provider record:<br/>rendezvous key → Rascal's addresses
    end

    loop Discover (every 20-40s, randomized)
        R->>DHT: FindPeers(sync/<peer-id>)
        DHT-->>R: PeerAddrInfo[] (addresses of matching peers)

        loop For each discovered peer
            Note over R: Skip if already connected<br/>Add to peerstore with PermanentAddrTTL
            Note over R: Jitter: 500-2000ms (crypto/rand)
            R->>P: Connect via TCP or WebSocket
            P-->>R: Noise handshake
            Note over R,P: PeerManager.Add(peer)<br/>GossipSub mesh join
        end
    end
```

*Figure — k-bucket routing by XOR distance; a rendezvous key resolves to provider records.*

```mermaid
graph LR
    subgraph "Kademlia Routing Table (Node A)"
        b0["Bucket 0<br/>XOR dist: 0-1<br/>(closest peers)"]
        b1["Bucket 1<br/>XOR dist: 2-3"]
        b2["Bucket 2<br/>XOR dist: 4-7"]
        bn["Bucket N<br/>XOR dist: 2^N - 2^(N+1)<br/>(farthest peers)"]
    end

    subgraph "Rendezvous Key"
        rk["sync/(peer-id)<br/>↓<br/>SHA256 → 256-bit key"]
    end

    subgraph "Lookup"
        rk --> b2
        b2 -->|"iterative queries"| closest["K closest nodes<br/>to rendezvous key"]
        closest -->|"provider records"| found["Discovered Rascal<br/>addresses"]
    end

    style rk fill:#2d6a4f,color:#fff
    style found fill:#1b4332,color:#fff
```

## mDNS (`pkg/discovery/mdns*.go`)

LAN zero-config discovery with a PSK-derived service tag. Good for lab / same-subnet scenarios.

*Figure — mDNS multicast query/response and connect on the LAN.*

```mermaid
sequenceDiagram
    participant R1 as Rascal A<br/>(newly started)
    participant LAN as Local Network<br/>(multicast 224.0.0.251:5353)
    participant R2 as Rascal B<br/>(already running)

    Note over R1: Start mDNS service<br/>Tag: _&lt;12-hex&gt;._udp.local.<br/>(PSK-derived; fallback _p2p-mesh._udp.local.)

    R1->>LAN: mDNS Query: _&lt;12-hex&gt;._udp.local?<br/>(fallback _p2p-mesh._udp.local.)
    R2-->>LAN: mDNS Response:<br/>Peer ID + Multiaddrs

    Note over R1: HandlePeerFound(R2)<br/>Skip if same ID or already connected

    Note over R1: Jitter: 500-2000ms (crypto/rand)

    R1->>R2: libp2p Connect<br/>(TCP + Noise handshake)
    Note over R1,R2: PeerManager.Add(peer)<br/>GossipSub mesh join

    Note over R2: Similarly discovers R1<br/>via mDNS announcements
```

*Figure — LAN mDNS vs WAN DHT: scope, protocol, speed, infrastructure, limits.*

```mermaid
graph LR
    subgraph "mDNS — LAN Discovery"
        mdns_scope["Scope: Local L2 segment"]
        mdns_proto["Protocol: UDP multicast<br/>224.0.0.251:5353"]
        mdns_speed["Speed: under 1 second"]
        mdns_infra["Infrastructure: None<br/>Zero configuration"]
        mdns_limit["Limitation: Same subnet only"]
    end

    subgraph "DHT — WAN Discovery"
        dht_scope["Scope: Global internet"]
        dht_proto["Protocol: Kademlia via<br/>operator bootstrap peers"]
        dht_speed["Speed: 10-30 seconds<br/>(bootstrap + discovery)"]
        dht_infra["Infrastructure: Operator-provided<br/>bootstrap peers"]
        dht_limit["Limitation: Requires egress<br/>to bootstrap peer IPs"]
    end

    subgraph "Operational Modes"
        lan["--discovery mdns<br/>(default, LAN only)"]
        wan["--discovery dht<br/>(WAN via bootstrap)"]
        both["--discovery both<br/>(full coverage)"]
    end

    lan --> mdns_scope
    wan --> dht_scope
    both --> mdns_scope
    both --> dht_scope

    style lan fill:#2d6a4f,color:#fff
    style wan fill:#4a1942,color:#fff
    style both fill:#1b4332,color:#fff
```

## GossipSub PeerExchange (passive discovery)

*Figure — Passive discovery: a PRUNE carries PeerExchange peers to GRAFT later.*

```mermaid
sequenceDiagram
    participant A as Node A
    participant B as Node B (degree > D_hi)
    participant C as Node C (unknown to A)
    participant D as Node D (unknown to A)

    Note over B: degree = 9 > D_hi (8)<br/>Must PRUNE one peer

    B->>A: PRUNE + PeerExchange<br/>{peers: [C, D]}

    Note over A: Receives PX peers<br/>Stores C and D for future GRAFT

    Note over A: Later: degree drops below D_lo

    A->>C: GRAFT (using PX peer)
    C-->>A: Accept

    Note over A: Discovered C without<br/>any explicit scanning
```

## Bootstrap (`pkg/discovery/bootstrap.go`)

`BootstrapDiscovery` does a jittered initial connect plus a periodic reconnect loop (30–90s). Fed from `--bootstrap`. `AddAddrs` is thread-safe so the **dead-drop cascade** can inject peers at runtime.

## The dead-drop cascade (`pkg/discovery/cascade.go`)

The killer feature for zero-infra resilience: an **ordered chain of dead-drops** tried in turn (200–1200 ms jitter) until one yields a fresh, decryptable, non-empty peer set. `StartResilient` re-resolves **only when the mesh is thin** (`peerCount() < minPeers`), so healthy nodes stay quiet.

*Figure — Ordered dead-drop provider walk with jitter, decrypt, dedupe, and merge.*

```mermaid
graph TD
    start["Rascal starts<br/>(no / stale bootstrap peers)"] --> cascade["Cascade.Resolve()"]

    cascade --> j["jitter 200-1200ms<br/>(crypto/rand) per drop"]
    j --> d1["HTTPDrop<br/>GET → base64 lines"]
    d1 -->|"0 peers / error"| d2["DoHTXTDrop<br/>TXT over DoH"]
    d2 -->|"0 peers / error"| d3["StaticDrop<br/>embedded --deaddrop-static"]
    d3 -->|"0 peers / error"| d4["GistDrop / LoTSDrop /<br/>BlockchainDrop"]

    d1 -->|"≥1 peer"| ok["Decrypt, dedupe,<br/>return peer set"]
    d2 -->|"≥1 peer"| ok
    d3 -->|"≥1 peer"| ok
    d4 -->|"≥1 peer"| ok

    ok --> merge["Merge into bootstrap<br/>addrs → dial → Noise"]

    style start fill:#2d6a4f,color:#fff
    style ok fill:#1b4332,color:#fff
    style d4 fill:#6b3a2a,color:#fff
```

**Envelope (`pkg/discovery/deaddrop.go`):** every payload is sealed with `keyderiv.Key32(psk, "deaddrop")` (XSalsa20-Poly1305 secretbox, 24-byte nonce). Because a drop only decrypts under the right PSK, a drop that decrypts is **authentic** — no separate signature needed. Plaintext is `{Peers, TS, TTL}` with TTL expiry enforced on decode. Operators produce blobs with `EncodeDrop` (base64 output → paste into any of the channels below).

### Dead-drop providers — all real, each with a scoped rest-gap

| Provider | Type | What it does | Honest note |
|---|---|---|---|
| **DoH-TXT** | `DoHTXTDrop` | Resolves base64 blobs from DNS TXT via the DoH resolver | Strongest covert channel; no attacker web server needed |
| **HTTP** | `HTTPDrop` | GET a body of base64-per-line blobs over the uTLS RoundTripper | Plain `http://` falls back to stdlib client (local testing) |
| **Static** | `StaticDrop` | Offline blobs from `--deaddrop-static` | Always-available air-gapped fallback |
| **Gist** | `GistDrop` | GET a raw Gist/snippet URL of base64 blobs | **Rest-gap:** reads the raw URL as-given; does not walk gist revision history — point at a HEAD-tracking raw URL |
| **LoTS** | `LoTSDrop` | Extracts a `[rd]…[/rd]`-marked blob from prose/HTML on a trusted site; markers PSK-derived (`keyderiv.Marker`) | **Rest-gap:** marker-based, not site-schema/API-aware; operator must place the blob where an unauth GET returns it |
| **Blockchain** | `BlockchainDrop` | Scans a chain-explorer response for OP_RETURN pushes (`0x6a`, PUSHDATA1/2/4) or hex | **Rest-gaps:** trusts a 3rd-party explorer over HTTPS (no P2P/Merkle proof; explorer sees the query); ~80-byte OP_RETURN cap splits large sets with no cross-tx ordering; ENS-TXT / contract-storage not parsed |
| **Image** | `ImageDrop` | Reads the blob out of the **pixel structure** of an image on a public host — the only provider that survives a host which **re-renders** the file | **Rest-gaps:** 759-byte capacity; decoding verified down to 192 px and **not monotonic** below that; a host that **crops** destroys it; tone changes (gamma/auto-contrast) are **not simulated and not claimed** |

#### Image drop — why it exists and what it costs

Every other provider carries text, so it needs a host that returns the body unchanged. The hosts worth using for a resolver do not: an avatar fetched from a mainstream identity CDN is the least remarkable request an implant can make, and those CDNs **re-render** on every request. Measured: `gravatar.com` and `avatars.githubusercontent.com` send `Access-Control-Allow-Origin` but return **four different byte streams** for `?s=255/256/257/512`. A base64 body cannot be published there; a byte-exact pixel carrier cannot either.

`ImageDrop` trades capacity for survival, and each choice is there for one failure mode:

| Choice | Buys |
|---|---|
| grid in **relative** coordinates (96×96 cells) | the decoder never needs to know the pixel size, so any resize keeps cell boundaries in place |
| 2 bits per cell as one of **four grey levels 64 apart** | a cell mean must drift by more than 32 before it reads wrong |
| only the **inner half** of each cell is sampled | resampling bleed from neighbouring cells never reaches the measurement |
| cells are **grey** (R=G=B) | survives chroma subsampling and a forced grayscale conversion — the signal lives in luma |
| every bit stored **three times, 32 cell rows apart**, majority vote | a watermark or a band of damage loses at most one copy. Damage with the *same* 32-row period defeats all three — then the CRC refuses the drop rather than returning noise |

**Measured resilience** (`deaddrop_image_test.go`, nearest / box / bilinear downscale + PNG and JPEG re-encode at q=95…60; the carrier is emitted at 1152×1152):

```
      size   1152  1024   800   512   384   288   256   192   128    96    80
nearest        ok    ok    ok    ok    ok    ok    ok    ok     -    ok     -
box            ok    ok    ok    ok    ok    ok    ok    ok     -    ok     -
bilinear       ok    ok    ok    ok    ok    ok    ok    ok    ok    ok     -
```

Read that honestly: it holds at **every size down to 192 px** (2 source pixels per cell) and fails at 80 px — but in between it is **not monotonic**. 96 px decodes because one source pixel per cell aligns exactly, while 128 px does not, because 1.33 px per cell puts the inner-region sample on a neighbour. Nothing below 192 px should be treated as reliable.

**Operator flow:** `deaddrop-encode <ttl> <addr…> --image avatar.png` writes the carrier (the same **sealed** bytes as the base64 blob, so publishing it reveals nothing without the PSK and cannot be forged), prints its measured limits, and the agent fetches it with `--deaddrop-image <url>`.

**It looks like what it is.** The carrier is a flat grey mosaic, not a photograph — unremarkable in a favicon or a tiny avatar slot, obvious at full size. **And it is statistically loud:** four grey levels means a luminance histogram with **four spikes and nothing between them** (asserted in the test suite: exactly 4 of 256 luminance values occupied). That is a far stronger detection than the entropy test that applies to a byte-exact carrier — the two carriers are statistically *opposite*, and neither detection finds the other. Paired rules: `detection/sigma/deaddrop_image_resolver.yml`.

> **These seven are all functional providers, not stubs** — there is no `ErrNotImplemented` in any discovery/networking package. Each documents a scoped rest-gap rather than faking an implementation.

Shared fetch path (`deaddrop_fetch.go`): `https://` routes through `transport.NewUTLSRoundTripper(host)` (Chrome fingerprint); `http://` through stdlib; responses capped at 1 MiB.

Flags: `--deaddrop-http`, `--deaddrop-doh-txt`, `--deaddrop-static`, `--deaddrop-gist`, `--deaddrop-lots`, `--deaddrop-chain`, `--deaddrop-image`. Encode a drop from the controller with `deaddrop-encode <ttl> <addr…> [--image <file.png>]` (see [Command Reference](Command-Reference.md)).

_Source: `pkg/discovery/{dht,bootstrap,cascade,deaddrop,deaddrop_channels,deaddrop_fetch,deaddrop_doh,deaddrop_http,deaddrop_static}.go`._

## Overlay mode (Ratatoskr) — why no mDNS or DHT

An `ovl`-only node (`-transport ovl`) cannot use mDNS or the IPFS Kademlia DHT:

- **mDNS** relies on link-local multicast. The Yggdrasil overlay is not a LAN;
  there is no broadcast domain to advertise on.
- **Kademlia DHT** requires the public IPFS DHT network to route to the
  node's address. An `0200::/7` Yggdrasil address is not globally routable.

`-discovery dht|both` is a startup error for an ovl-only node. `-discovery mdns`
is silently ignored (not an error — the node may become `ovl+tcp`, at which point
its TCP leg can use mDNS; refusing it early would make profiles harder to reuse).

Discovery in overlay mode uses three mechanisms, all of which already exist:

| Mechanism | How it applies to overlay mode |
|---|---|
| **Peering URIs** (`-ovl-peer tls://…?key=…`) | Same role as `-bootstrap`: direct analogue, mandatory `?key=` pin. The first peering is also how the node enters the overlay. |
| **Dead-drop cascade** | `pkg/discovery/cascade.go` resolves opaque address strings; overlay multiaddrs ride the existing cascade channels unchanged. The drop payload for a Ratatoskr kit must contain overlay-form strings, not TCP ones. |
| **GossipSub PeerExchange** | Once one peering is up, PRUNE/PeerExchange spreads overlay addresses exactly as it spreads TCP multiaddrs. |

An `ovl+tcp` bridge node may additionally run DHT and/or mDNS on its TCP leg;
the restrictions above apply to the ovl-only (`TransportOvl`) mode only.

_Source: `pkg/discovery/bootstrap_ygg_test.go`, `pkg/yggmesh/`, `pkg/node/ygg_integration_test.go`._
