# Architecture

Raccoon's Den is a decentralized, peer-to-peer C2 framework. Unlike classic client–server C2 (Cobalt Strike, Sliver, Havoc) there is no team server and no C2 domain. The operator is whoever holds the Ed25519 operator private key; every implant verifies signed commands against a public key baked in at build time. The mesh self-heals across node failures.

Features are labelled **Verified**, **Rest-gap** (a documented residual gap — not a working feature) or **Fallback** (no-PSK / dev-only). See [OpSec and Honesty Contract](OpSec-and-Honesty-Contract.md).

## Command path

The controller drives a local rascal over IPC; commands are signed, gossiped, and executed.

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
```

## Artifacts

| Artifact | Source | Role |
|---|---|---|
| **`rascal`** | `rascal/main.go` | Implant / mesh node. Joins the P2P mesh, executes Ed25519-signed commands. |
| **`controller`** | `controller/main.go` | Operator console (TUI, web graph UI via `-graph`, MCP server via `-mcp`). Never touches the P2P network directly — it drives a *local* rascal over platform IPC (`pkg/ipc`). |
| **`kitgen`** | `kitgen/main.go` | Air-gapped rascal factory (embedded Go toolchain + vendored source). See [Evasion and Kit Generation](Evasion-and-Kit-Generation.md). |

The controller/rascal split means the console holds no libp2p state and never dials a peer itself. It issues commands to its own co-located rascal, which propagates them into the mesh. Compromising a rascal does not reveal the operator.

## Mesh vs. client–server

Any rascal reaches any other through a **GossipSub 1.1 overlay** (libp2p). Commands are published to a PSK-derived topic and gossiped; when the target is already a connected peer, a **direct libp2p stream** is used as a latency fast-path.

- There is no `route` message type and no manual re-routing; GossipSub handles propagation.
- `Visited`/`TTL` fields survive only as legacy loop-guards. Dedup is a **signed-message-ID replay guard with a 5-minute freshness window**.

The only client–server pattern is the [HTTPS polling channel](Transport-and-Networking.md#polling-channel-pkgpolling), a fallback when P2P egress is blocked. With no teamserver, domain or redirector, there is no central surface to sinkhole, seize or block: the operator is a key holder that joins the mesh from any node.

## Routing and signing

```mermaid
graph TD
    send["Send(target, payload)"] --> sign{Is Command?}

    sign -->|Yes| dosign["Sign with Ed25519"]
    sign -->|No| route

    dosign --> route{Target in PeerManager?}

    route -->|Yes| direct["Direct libp2p stream<br/>/app/sync/1.0.0"]
    direct --> stream_ok{Stream opened?}
    stream_ok -->|Yes| done["Delivered"]
    stream_ok -->|No| gossip

    route -->|No| gossip["GossipSub publish<br/>topic update/feed/1.0.0"]
    gossip --> mesh["Mesh routing (D=6)"]
    mesh --> all["All subscribers receive"]
    all --> check{msg.Target == self?}
    check -->|Yes, Command| verify["Verify Ed25519 signature"]
    check -->|Yes, Other| process["Process message"]
    check -->|No| drop["Silent drop"]

    verify -->|Valid| process
    verify -->|Invalid| reject["Reject + warn"]
```

## Security posture

Ed25519 command signing is **fail-closed**: with no baked operator key, every command is rejected. Multi-operator is supported via comma-separated baked public keys.

The signature covers `type | source | target | payload | timestamp` and binds the message ID. It deliberately excludes `Visited` and `Signature` so the message survives multi-hop propagation.

Transport security is **Noise, always** (`libp2p.Security(noise.ID, …)`), running inside whichever transport is active (TCP / WebSocket / uTLS). When a PSK is set, a libp2p **private network (pnet)** gates transport access with a swarm key derived as `keyderiv.Key32(psk, "swarm")`.

## Message lifecycle

1. Operator issues a command in the controller.
2. Controller sends it to the local rascal over IPC; the rascal signs it with the Ed25519 private key.
3. Delivery is a direct libp2p stream when the target is a neighbor, otherwise a GossipSub publish routed through the mesh (D=6).
4. The target verifies the signature, executes (`/bin/sh -c "<command>"` for shell commands), and returns the response by the same two-tier path.
5. The local rascal hands the async response to the controller keyed by `CmdID`.

## Node internals (`pkg/node`, `pkg/pubsub`)

**Host construction — `NewNode` (`pkg/node/node.go`):**

- **Identity:** Ed25519 keypair; peer ID from the pubkey. Ephemeral per process by default, or persisted with `--identity <path>`.
- **Transports:** TCP (default), WebSocket on `:443` for HTTPS blending, or both (`TransportMode`). With `--tls-mimic <SNI>`, all defaults are replaced with the uTLS Chrome-fingerprint transport.
- **Connection manager:** `LowWater=6`, `HighWater=12`, `GracePeriod=30s`. LowWater is kept ≥ GossipSub `D` so the mesh is never starved.
- **NAT:** `NATPortMap` + `EnableNATService`; optional Circuit Relay v2 via `--relay` (offer relay) and `--auto-relay` (reserve a circuit on a relay-capable peer when AutoNAT reports this node unreachable).
- **Connection gater (`pkg/node/gater.go`):** rejects new peers only when the PeerManager is full; known peers may always reconnect; nothing is rejected pre-handshake.

**Mesh health:**

- `healthCheckLoop` pings peers every **45s** via `/ipfs/ping/1.0.0`; **3** consecutive failures evict the peer.
- `reconnectLoop` re-dials known-but-disconnected peers every **30s** while capacity remains.
- `PeerManager` tracks connected-at, last-seen, and per-peer fail count.

**Mesh resilience (`pkg/node/{autorelay,bridge,partition,handoff}.go`):**

- **AutoRelay** (`autorelay.go`) — reserves a circuit on a relay-capable mesh peer when the node is unreachable (`--auto-relay`).
- **Bridge priority** (`bridge.go`) — `MarkBridge`/`ConnectedBridges` tag cross-segment peers so the connection manager protects those links first when trimming to HighWater.
- **Partition healing** (`partition.go`) — `PartitionHealer` detects isolation (`Partitioned()` when healthy-peer count drops below a floor) and runs registered re-bootstrap healers (dead-drop cascade, DHT).
- **Operator handoff** (`handoff.go`) — hands operator state between nodes so control survives losing the entry node.

Implementation note: libp2p **v0.48** exposes no `AutoNat().Status()` / `Network().Reserve()`, so this code keys off observable signals (reachability callbacks, healthy-peer counts) instead. Exercised by `resilience_test.go`; paired detection `detection/sigma/mesh_partition_heal.yml`.

**GossipSub (`pkg/pubsub/pubsub.go`):** `NewGossipSub` with peer-exchange on, flood-publish off. Mesh degree `D=6`, `Dlo=4`, `Dhi=8`.

**Protocol/topic identity (PSK-derived):** `DeriveProtocolID(psk, label, default)` → `/<IDHex>/1.0.0`; `DeriveTopic(psk, default)` → `feed/<IDHex>`. This prevents cross-deployment correlation. The literals `/app/sync/1.0.0` and topic `update/feed/1.0.0` are the **no-PSK dev fallback only**. Wire format is a custom binary encoding (`pkg/protocol/wire.go`), sealed in a NaCl secretbox envelope when a PSK is set.

**Forward secrecy (per direct stream, `--fs`):** with `--fs`, every direct C2 stream runs a fresh ephemeral X25519 handshake before the payload; the derived ChaCha20-Poly1305 session key encrypts the payload inside the PSK envelope (`pkg/protocol/fs.go`). Direct streams are single-use (one payload per stream, responses ride their own stream), so per-stream ephemeral ≈ per-message forward secrecy. The handshake frames travel inside the PSK envelope + libp2p Noise, so the exchange is authenticated. FS is mesh-wide: all peers must run `--fs` to negotiate it; an FS responder stays backward-compatible with a legacy initiator, while an FS initiator dialling a legacy responder times out and falls back to GossipSub. Broadcast (GossipSub) traffic keeps the PSK envelope only — a documented rest-gap.

## Protocol stack

```mermaid
graph TB
    subgraph "Application Layer"
        c2["C2 Protocol<br/>/app/sync/1.0.0"]
        file["File Transfer<br/>/app/file/1.0.0"]
        ipc["IPC Protocol<br/>JSON + newline"]
    end

    subgraph "Routing & Discovery Layer"
        gossip["GossipSub 1.1"]
        kad["Kademlia DHT (WAN)"]
        mdns["mDNS (LAN)"]
        pex["PeerExchange"]
        deaddrop["Dead-Drop Cascade"]
    end

    subgraph "Security Layer"
        noise_proto["Noise XX Handshake"]
        knock["Knock + Gatekeeper<br/>HMAC-SHA256 + Cover Site"]
        obfs["Wire Obfuscation<br/>AES-256-CTR"]
        ed25519["Ed25519 Command Signing"]
        replay["Replay Protection<br/>LRU dedup + expiry"]
        envelope["NaCl Secretbox<br/>XSalsa20-Poly1305"]
        shaper["Traffic Shaper<br/>padding + heartbeat + burst"]
    end

    subgraph "Transport Layer"
        utls["uTLS (optional)<br/>Chrome 133 JA3/JA4"]
        tcp["TCP (default)"]
        ws["WebSocket :443"]
        relay["Circuit Relay v2"]
        poll["HTTPS Polling"]
        cdn["CDN Fronting"]
    end

    subgraph "DNS Layer"
        doh["DNS-over-HTTPS (optional)<br/>RFC 8484"]
    end

    subgraph "Local IPC Transport"
        unix["Unix Domain Socket"]
        pipe["Windows Named Pipe"]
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
    deaddrop -.->|"NaCl secretbox (PSK)"| doh
    c2 -.->|"P2P blocked"| poll
    cdn -.->|fronts| poll
    ipc --> unix
    ipc --> pipe
    ed25519 -.->|signs| c2
    replay -.->|dedup| c2
    envelope -.->|wraps| c2
    shaper -.->|normalizes| c2
```

## Related pages

- [Rascal Agent](Rascal-Agent.md) — implant flags.
- [Controller](Controller.md) — operator console, graph UI, MCP.
- [Transport and Networking](Transport-and-Networking.md) — uTLS, polling, DoH.
- [Discovery and Bootstrap](Discovery-and-Bootstrap.md) — DHT, dead-drop cascade.
- [Command Reference](Command-Reference.md) — operator command surface.

_Source: `pkg/node/`, `pkg/pubsub/`._
