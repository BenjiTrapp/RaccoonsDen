# Architecture

Raccoon's Den is a **decentralized, peer-to-peer C2 framework**. Unlike classic client–server C2 (Cobalt Strike, Sliver, Havoc), there is **no team server and no C2 domain**. The operator is whoever holds the Ed25519 operator private key; every implant verifies signed commands against a public key baked in at build time. The mesh self-heals across node failures — there is no single point of failure to seize or block.

> **Honesty contract.** Throughout this wiki, features are labelled **Verified** (implemented and exercised in code), **Rest-gap** (a deliberately documented residual gap — *not* a working feature), or **Fallback** (a no-PSK / dev-only path). We never present a documented gap as a shipping capability. See [OpSec and Honesty Contract](OpSec-and-Honesty-Contract.md).

## How it works

*Figure — Operator drives a local rascal over IPC; commands are signed, gossiped, executed.*

```mermaid
graph TD
    subgraph Operator Machine
        ctrl[Controller CLI] -->|IPC| agentOp[Rascal]
    end

    subgraph P2P Mesh Network
        agentOp <-->|libp2p| agent1[Rascal]
        agentOp <-->|libp2p| agent2[Rascal]
        agent1 <-->|libp2p| agent3[Rascal]
        agent2 <-->|libp2p| agent3
        agent1 <-->|libp2p| agent4[Rascal]
        agent3 <-->|libp2p| agent4
    end

    subgraph Command Flow
        direction LR
        sign[Sign with Ed25519] --> gossip[GossipSub Broadcast] --> exec[Execute on Target]
    end

    style ctrl fill:#2d6a4f,color:#fff
    style agentOp fill:#1b4332,color:#fff
```

## The three artifacts

| Artifact | Source | Role |
|---|---|---|
| **`rascal`** | `rascal/main.go` | The implant / mesh node. Joins the P2P mesh, executes Ed25519-signed commands. |
| **`controller`** | `controller/main.go` | Operator console (TUI, web graph UI via `-graph`, MCP server via `-mcp`). **Never touches the P2P network directly** — it drives a *local* rascal over platform IPC (`pkg/ipc`). |
| **`kitgen`** | `kitgen/main.go` | Air-gapped rascal factory (embedded Go toolchain + vendored source). See [Evasion and Kit Generation](Evasion-and-Kit-Generation.md). |

The controller/rascal split matters: the operator's console holds no libp2p state and never dials a peer itself. It issues commands to its own co-located rascal, which propagates them into the mesh. Compromising a rascal does not reveal the operator.

## Mesh model vs. client–server

Any rascal reaches any other through a **GossipSub 1.1 overlay** (libp2p). Commands are published to a PSK-derived topic and gossiped; when the target is already a connected peer, a **direct libp2p stream** is used as a latency fast-path.

- There is **no `route` message type** and no manual re-routing — GossipSub handles propagation.
- `Visited`/`TTL` fields survive only as legacy loop-guards. The primary dedup is a **signed-message-ID replay guard with a 5-minute freshness window**.

The one place a classic client–server pattern appears is the [HTTPS polling channel](Transport-and-Networking.md#polling-channel-pkgpolling), used as a fallback when P2P egress is blocked.

*Figure — Takedown surface of a teamserver chain vs. a key-holder joining a serverless mesh.*

```mermaid
graph TD
    subgraph "Traditional C2 — Attack Surface"
        domain[Domain / IP] -->|"DNS sinkhole<br/>Takedown"| ts[Teamserver]
        ts -->|"TLS cert pinning<br/>Known signatures"| redirector[Redirector]
        redirector --> agent1[Rascal]
        redirector --> agent2[Rascal]
        ts -->|Forensic seizure| disk[Disk / Logs]
    end

    subgraph "Raccoon's Den — No Attack Surface"
        op(["Operator<br/>Key Holder"]) -.->|"joins from<br/>any node"| mesh{P2P Mesh}
        mesh <--> a1([Rascal])
        mesh <--> a2([Rascal])
        mesh <--> a3([Rascal])
        mesh <--> a4([Rascal])
    end

    style ts fill:#8B0000,color:#fff
    style domain fill:#8B0000,color:#fff
    style mesh fill:#1b4332,color:#fff
    style op fill:#2d6a4f,color:#fff
```

*Figure — Two-tier routing: direct libp2p stream fast-path with GossipSub fallback, with signing + verify.*

```mermaid
graph TD
    send["Send(target, payload)"] --> sign{Is Command?}

    sign -->|Yes| dosign["Sign with Ed25519 private key"]
    sign -->|No| route

    dosign --> route{Target in<br/>PeerManager?}

    route -->|Yes| direct["Direct libp2p Stream<br/>/app/sync/1.0.0"]
    direct --> stream_ok{Stream<br/>opened?}
    stream_ok -->|Yes| done["Delivered O(1) ✓"]
    stream_ok -->|No| gossip

    route -->|No| gossip["GossipSub Publish<br/>Topic: update/feed/1.0.0"]
    gossip --> mesh["Mesh routing (D=6)"]
    mesh --> all["All subscribers receive"]
    all --> check{msg.Target<br/>== self?}
    check -->|Yes, Command| verify["Verify Ed25519 signature"]
    check -->|Yes, Other| process["Process message"]
    check -->|No| drop["Silent drop"]

    verify -->|Valid| process
    verify -->|Invalid| reject["Reject + warn"]

    style done fill:#2d6a4f,color:#fff
    style drop fill:#4a1942,color:#fff
    style reject fill:#8B0000,color:#fff
```

## Security posture

Ed25519 command signing is **fail-closed**: with no baked operator key, *every* command is rejected. Multi-operator is supported (comma-separated baked public keys).

The signature covers `type | source | target | payload | timestamp` and binds the message ID. It **deliberately excludes** `Visited` and `Signature` so the message survives multi-hop propagation without invalidating the signature.

Transport security is **Noise, always** (`libp2p.Security(noise.ID, …)`), running *inside* whichever transport is active (TCP / WebSocket / uTLS). When a PSK is set, a libp2p **private network (pnet)** gates transport access with a swarm key derived as `keyderiv.Key32(psk, "swarm")`.

*Figure — End-to-end message lifecycle: sign → direct-stream-or-gossip → verify → execute → respond.*

```mermaid
sequenceDiagram
    participant Op as Operator
    participant Ctrl as Controller CLI
    participant AgentOp as Local Rascal
    participant Mesh as P2P Mesh<br/>(GossipSub)
    participant Target as Target Rascal
    participant Shell as OS Shell

    Op->>Ctrl: whoami
    Ctrl->>AgentOp: IPC: send <peerID> whoami
    AgentOp->>AgentOp: Sign with Ed25519 private key

    alt Target is direct neighbor
        AgentOp->>Target: Direct libp2p stream<br/>/app/sync/1.0.0
    else Target is not a neighbor
        AgentOp->>Mesh: Publish to GossipSub topic
        Mesh->>Target: Mesh routing (D=6)
    end

    Target->>Target: Verify Ed25519 signature
    Target->>Shell: /bin/sh -c "whoami"
    Shell-->>Target: root

    alt Operator is direct neighbor
        Target-->>AgentOp: Direct stream response
    else Operator is not a neighbor
        Target-->>Mesh: Publish response
        Mesh-->>AgentOp: Mesh routing
    end

    AgentOp-->>Ctrl: IPC: async response (CmdID)
    Ctrl-->>Op: root
```

## Node internals (`pkg/node`, `pkg/pubsub`)

**Host construction — `NewNode` (`pkg/node/node.go`):**

- **Identity:** Ed25519 keypair; peer ID from the pubkey. Ephemeral per-process by default, or persisted with `--identity <path>`.
- **Transports:** TCP (default), WebSocket on `:443` for HTTPS blending, or both (`TransportMode`). When `--tls-mimic <SNI>` is set, all defaults are replaced with the uTLS Chrome-fingerprint transport.
- **Connection manager:** `LowWater=6`, `HighWater=12`, `GracePeriod=30s`. LowWater is kept ≥ GossipSub `D` so the mesh is never starved.
- **NAT:** `NATPortMap` + `EnableNATService`; optional Circuit Relay v2 via `--relay` (offer relay) and `--auto-relay` (reserve a circuit on a relay-capable peer when AutoNAT reports this node unreachable).
- **Connection gater (`pkg/node/gater.go`):** rejects *new* peers only when the PeerManager is full; known peers may always reconnect; nothing is rejected pre-handshake.

**Mesh health:**

- `healthCheckLoop` pings peers every **45s** via `/ipfs/ping/1.0.0`; **3** consecutive failures evict the peer.
- `reconnectLoop` re-dials known-but-disconnected peers every **30s** while capacity remains.
- `PeerManager` tracks connected-at, last-seen, and per-peer fail count.

**Mesh resilience (`pkg/node/{autorelay,bridge,partition,handoff}.go`):**

- **AutoRelay** (`autorelay.go`) — reserves a circuit on a relay-capable mesh peer when the node is unreachable (`--auto-relay`).
- **Bridge priority** (`bridge.go`) — `MarkBridge`/`ConnectedBridges` tag cross-segment peers so the connection manager protects those links first when trimming to HighWater.
- **Partition healing** (`partition.go`) — `PartitionHealer` detects isolation (`Partitioned()` when healthy-peer count drops below a floor) and runs registered re-bootstrap healers (dead-drop cascade, DHT) to rejoin.
- **Operator handoff** (`handoff.go`) — hands operator state between nodes so control survives losing the entry node.

> **Honest divergence from the blueprint.** These are pragmatic reimplementations: libp2p **v0.48** exposes no `AutoNat().Status()` / `Network().Reserve()`, so the code keys off connectivity signals it *can* observe (reachability callbacks, healthy-peer counts) rather than the blueprint's API snippet. Exercised by `resilience_test.go`. Paired detection: `detection/sigma/mesh_partition_heal.yml`.

**GossipSub (`pkg/pubsub/pubsub.go`):** `NewGossipSub` with peer-exchange on, flood-publish off. Mesh degree `D=6`, `Dlo=4`, `Dhi=8`.

**Protocol/topic identity (PSK-derived):** `DeriveProtocolID(psk, label, default)` → `/<IDHex>/1.0.0`; `DeriveTopic(psk, default)` → `feed/<IDHex>`. This prevents cross-deployment correlation. The literals `/app/sync/1.0.0` and topic `update/feed/1.0.0` are the **no-PSK dev fallback only**. Wire format is a custom binary encoding (`pkg/protocol/wire.go`), sealed in a NaCl secretbox envelope when a PSK is set.

**Forward secrecy (per direct stream, `--fs`):** with `--fs` set, every **direct** C2 stream runs a fresh ephemeral X25519 handshake before the payload; the derived ChaCha20-Poly1305 session key encrypts the payload *inside* the PSK envelope (`pkg/protocol/fs.go`). Because direct streams are single-use (one payload per stream, responses ride their own stream), a per-stream ephemeral ≈ per-message forward secrecy — a later PSK compromise cannot decrypt captured direct-stream payloads. The handshake frames themselves travel inside the PSK envelope + libp2p Noise, so the exchange is authenticated, not a new trust tier. **FS is mesh-wide**: all peers must run `--fs` to negotiate it; an FS responder stays backward-compatible with a legacy initiator, while an FS initiator dialling a legacy responder times out and Send() falls back to GossipSub. Broadcast (GossipSub) traffic is pairwise-impossible for DH and keeps the PSK envelope only — a documented rest-gap.

## Protocol stack

*Figure — The layered protocol stack: application, routing/discovery, security, transport, DNS, local IPC.*

```mermaid
graph TB
    subgraph "Application Layer"
        c2["C2 Protocol<br/>/app/sync/1.0.0"]
        file["File Transfer<br/>/app/file/1.0.0"]
        ipc["IPC Protocol<br/>JSON + newline"]
    end

    subgraph "Routing & Discovery Layer"
        gossip["GossipSub 1.1<br/>Pub/Sub Mesh Routing"]
        kad["Kademlia DHT<br/>Peer Discovery (WAN)"]
        mdns["mDNS<br/>Peer Discovery (LAN)"]
        pex["PeerExchange<br/>Passive Peer Sharing"]
        deaddrop["Dead-Drop Cascade<br/>Encrypted Rendezvous (PSK)"]
    end

    subgraph "Security Layer"
        noise_proto["Noise Protocol<br/>XX Handshake Pattern"]
        knock["Knock + Gatekeeper<br/>HMAC-SHA256 + Cover Site"]
        obfs["Wire Obfuscation<br/>AES-256-CTR keystream"]
        ed25519["Ed25519<br/>Command Signing"]
        replay["Replay Protection<br/>LRU Dedup + Expiry"]
        envelope["NaCl Secretbox Envelope<br/>XSalsa20-Poly1305"]
        shaper["Traffic Shaper<br/>Padding + Heartbeat + Burst"]
    end

    subgraph "Transport Layer"
        utls["uTLS Wrapper (optional)<br/>Chrome 133 JA3/JA4 Mimicry"]
        tcp["TCP<br/>Default Transport"]
        ws["WebSocket<br/>Port 443 Blending"]
        relay["Circuit Relay v2<br/>NAT Traversal"]
        poll["HTTPS Polling<br/>Beacon Fallback"]
        cdn["CDN Fronting<br/>Edge Blending"]
    end

    subgraph "DNS Layer"
        doh["DNS-over-HTTPS (optional)<br/>RFC 8484"]
    end

    subgraph "Local IPC Transport"
        unix["Unix Domain Socket<br/>/tmp/.dbus-session-bus"]
        pipe["Windows Named Pipe<br/>#92;#92;.#92;pipe#92;mojo.8524.*"]
    end

    c2 --> gossip
    c2 --> noise_proto
    file --> noise_proto
    gossip --> noise_proto
    gossip --> pex
    kad --> noise_proto
    noise_proto --> utls
    utls --> knock
    knock --> obfs
    obfs --> tcp
    noise_proto --> ws
    noise_proto --> relay
    doh -.->|resolves| tcp
    doh -.->|resolves| ws
    deaddrop -.->|"resolves peers"| kad
    deaddrop -.->|"NaCl Secretbox (PSK)"| doh
    c2 -.->|"P2P blocked"| poll
    cdn -.->|fronts| poll
    ipc --> unix
    ipc --> pipe
    ed25519 -.->|signs| c2
    replay -.->|dedup| c2
    envelope -.->|wraps| c2
    shaper -.->|normalizes| c2

    style c2 fill:#2d6a4f,color:#fff
    style noise_proto fill:#1b4332,color:#fff
    style ed25519 fill:#8B0000,color:#fff
    style gossip fill:#1b4332,color:#fff
    style kad fill:#4a1942,color:#fff
    style knock fill:#6b3a2a,color:#fff
    style obfs fill:#6b3a2a,color:#fff
    style deaddrop fill:#4a1942,color:#fff
    style poll fill:#4a1942,color:#fff
```

## Where to go next

- [Rascal Agent](Rascal-Agent.md) — every implant flag.
- [Controller](Controller.md) — operator console, graph UI, MCP.
- [Transport and Networking](Transport-and-Networking.md) — uTLS, polling, DoH.
- [Discovery and Bootstrap](Discovery-and-Bootstrap.md) — DHT, dead-drop cascade.
- [Command Reference](Command-Reference.md) — operator command surface.

_Source: `pkg/node/`, `pkg/pubsub/`._
