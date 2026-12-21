# Discovery and Bootstrap

A rascal finds the mesh without a fixed C2 address. Discovery mode is selected with `-discovery mdns|dht|both`; all modes are implemented and **Verified** unless noted.

## DHT (`pkg/discovery/dht.go`)

`DHTDiscovery` runs a Kademlia DHT (`dht.ModeAutoServer`) with three loops:

- `connectBootstrapPeers` — jittered dial of `--dht-bootstrap` peers.
- `advertiseLoop` — `dutil.Advertise` on the rendezvous every 25–45 s.
- `discoverLoop` — `routingDisc.FindPeers`, jittered connect, respecting PeerManager capacity.

**PSK-derived identity (anti-correlation):**

- `RendezvousFromPSK(psk)` = `sync/<IDHex(psk,"rendezvous",16)>`
- `protocolExtFromPSK(psk)` = `/<IDHex(psk,"dhtproto",12)>`

The fallbacks `defaultRendezvous = "sync/updates"` and `defaultProtocolExt = "/sync"` are no-PSK only. An explicit `--rendezvous` overrides PSK derivation for the rendezvous (but not the protocol extension).

```mermaid
sequenceDiagram
    participant R as Rascal
    participant DHT as Kademlia DHT
    participant P as Remote Rascal

    R->>DHT: connect bootstrap peers (--dht-bootstrap, 300-1500ms jitter each)
    loop every 25-45s
        R->>DHT: Advertise(sync/<IDHex>)
    end
    loop every 20-40s
        R->>DHT: FindPeers
        DHT-->>R: peer addresses
        R->>P: jittered connect (500-2000ms, crypto/rand), Noise handshake
        Note over R,P: PeerManager.Add; GossipSub mesh join
    end
```

The DHT routes by XOR distance through k-buckets; a rendezvous key hashes to a 256-bit key, and iterative queries return the provider records holding matching rascals' addresses.

## mDNS (`pkg/discovery/mdns*.go`)

LAN zero-config discovery with a PSK-derived service tag, for lab and same-subnet use.

```mermaid
sequenceDiagram
    participant R1 as Rascal A (starting)
    participant LAN as LAN multicast 224.0.0.251:5353
    participant R2 as Rascal B (running)

    R1->>LAN: query _<12-hex>._udp.local (PSK-derived; fallback _p2p-mesh._udp.local)
    R2-->>LAN: response: peer ID + multiaddrs
    R1->>R2: jittered connect (500-2000ms), Noise handshake
    Note over R1,R2: PeerManager.Add; GossipSub mesh join
```

| | mDNS | DHT |
|---|---|---|
| Scope | local L2 segment | global internet |
| Protocol | UDP multicast 224.0.0.251:5353 | Kademlia via operator bootstrap peers |
| Speed | under 1 s | 10–30 s (bootstrap + discovery) |
| Infrastructure | none | operator-provided bootstrap peers |
| Limitation | same subnet only | requires egress to bootstrap peer IPs |

Modes: `--discovery mdns` (default, LAN), `--discovery dht` (WAN via bootstrap), `--discovery both` (full coverage).

## GossipSub PeerExchange (passive discovery)

When a node's mesh degree exceeds `D_hi` (8), its `PRUNE` carries PeerExchange peers. The receiver stores them and may `GRAFT` one later, so peers are discovered without explicit scanning. See [Transport and Networking ▸ GossipSub mechanics](Transport-and-Networking.md#gossipsub-mechanics).

## Bootstrap (`pkg/discovery/bootstrap.go`)

`BootstrapDiscovery` does a jittered initial connect plus a periodic reconnect loop (30–90 s), fed from `--bootstrap`. `AddAddrs` is thread-safe so the dead-drop cascade can inject peers at runtime.

## The dead-drop cascade (`pkg/discovery/cascade.go`)

An ordered chain of dead-drops, tried in turn (200–1200 ms jitter) until one yields a fresh, decryptable, non-empty peer set. `StartResilient` re-resolves only when the mesh is thin (`peerCount() < minPeers`), so healthy nodes stay quiet.

```mermaid
graph TD
    start["Rascal starts with no / stale bootstrap peers"] --> cascade["Cascade.Resolve()"]
    cascade --> d1["HTTPDrop: GET → base64 lines"]
    d1 -->|"0 peers / error"| d2["DoHTXTDrop: TXT over DoH"]
    d2 -->|"0 peers / error"| d3["StaticDrop: --deaddrop-static"]
    d3 -->|"0 peers / error"| d4["GistDrop / LoTSDrop / BlockchainDrop / ImageDrop"]
    d1 -->|"≥1 peer"| ok["Decrypt, dedupe, return peer set"]
    d2 -->|"≥1 peer"| ok
    d3 -->|"≥1 peer"| ok
    d4 -->|"≥1 peer"| ok
    ok --> merge["Merge into bootstrap addrs → dial → Noise"]
```

**Envelope (`pkg/discovery/deaddrop.go`):** every payload is sealed with `keyderiv.Key32(psk, "deaddrop")` (XSalsa20-Poly1305 secretbox, 24-byte nonce). A drop decrypts only under the right PSK, so a decryptable drop is authentic and needs no separate signature. Plaintext is `{Peers, TS, TTL}` with TTL expiry enforced on decode. `EncodeDrop` produces the base64 blobs operators publish.

### Dead-drop providers

| Provider | Type | Behaviour | Note |
|---|---|---|---|
| **DoH-TXT** | `DoHTXTDrop` | resolves base64 blobs from DNS TXT via the DoH resolver | strongest covert channel; no attacker web server needed |
| **HTTP** | `HTTPDrop` | GET a body of base64-per-line blobs over the uTLS RoundTripper | plain `http://` falls back to stdlib (local testing) |
| **Static** | `StaticDrop` | offline blobs from `--deaddrop-static` | always-available air-gapped fallback |
| **Gist** | `GistDrop` | GET a raw Gist/snippet URL of base64 blobs | **Rest-gap:** reads the raw URL as given and does not walk gist revision history; point at a HEAD-tracking raw URL |
| **LoTS** | `LoTSDrop` | extracts a `[rd]…[/rd]`-marked blob from prose/HTML on a trusted site; markers PSK-derived (`keyderiv.Marker`) | **Rest-gap:** marker-based, not site-schema/API-aware; the operator must place the blob where an unauthenticated GET returns it |
| **Blockchain** | `BlockchainDrop` | scans a chain-explorer response for OP_RETURN pushes (`0x6a`, PUSHDATA1/2/4) or hex | **Rest-gaps:** trusts a third-party explorer over HTTPS (no P2P/Merkle proof; the explorer sees the query); ~80-byte OP_RETURN cap splits large sets with no cross-transaction ordering; ENS-TXT and contract storage are not parsed |
| **Image** | `ImageDrop` | reads the blob from the pixel structure of an image on a public host; survives a host that re-renders the file | **Rest-gaps:** 759-byte capacity; decoding verified to 192 px and not monotonic below it; cropping destroys it; tone changes (gamma/auto-contrast) are not simulated or claimed |

#### Image drop

Every other provider carries text and needs a host that returns the body unchanged. Mainstream identity CDNs, which serve the least remarkable requests an implant can make, re-render files: `gravatar.com` and `avatars.githubusercontent.com` returned four different byte streams for `?s=255/256/257/512`.

| Choice | Effect |
|---|---|
| grid in relative coordinates (96×96 cells) | decoder never needs the pixel size, so resizing keeps cell boundaries |
| 2 bits per cell as one of four grey levels 64 apart | a cell mean must drift by more than 32 before it reads wrong |
| only the inner half of each cell is sampled | resampling bleed from neighbours does not reach the measurement |
| cells are grey (R=G=B) | survives chroma subsampling and forced grayscale; the signal is in luma |
| every bit stored three times, 32 cell rows apart, majority vote | a watermark or damaged band loses at most one copy; damage with the same 32-row period defeats all three, and the CRC then refuses the drop |

Measured resilience (`deaddrop_image_test.go`; nearest/box/bilinear downscale plus PNG and JPEG re-encode at q=95…60; carrier emitted at 1152×1152):

```
      size   1152  1024   800   512   384   288   256   192   128    96    80
nearest        ok    ok    ok    ok    ok    ok    ok    ok     -    ok     -
box            ok    ok    ok    ok    ok    ok    ok    ok     -    ok     -
bilinear       ok    ok    ok    ok    ok    ok    ok    ok    ok    ok     -
```

Decoding holds at every size down to 192 px (2 source pixels per cell) and fails at 80 px, but is not monotonic in between: 96 px decodes because one source pixel per cell aligns exactly, while 128 px does not because 1.33 px per cell samples a neighbour. Nothing below 192 px is reliable.

The carrier is a flat grey mosaic, unremarkable in a favicon or small avatar slot and obvious at full size. It is statistically loud: four grey levels produce a luminance histogram with four spikes and nothing between (the test asserts exactly 4 of 256 luminance values occupied). Paired rule: `detection/sigma/deaddrop_image_resolver.yml`.

**Operator flow:** `deaddrop-encode <ttl> <addr…> --image avatar.png` writes the carrier (the same sealed bytes as the base64 blob), prints its measured limits, and the agent fetches it with `--deaddrop-image <url>`.

The seven providers are functional, not stubs; no discovery or networking package returns `ErrNotImplemented`. Shared fetch path (`deaddrop_fetch.go`): `https://` routes through `transport.NewUTLSRoundTripper(host)`, `http://` through stdlib, responses capped at 1 MiB.

Flags: `--deaddrop-http`, `--deaddrop-doh-txt`, `--deaddrop-static`, `--deaddrop-gist`, `--deaddrop-lots`, `--deaddrop-chain`, `--deaddrop-image`. Encode with `deaddrop-encode <ttl> <addr…> [--image <file.png>]` (see [Command Reference](Command-Reference.md)).

_Source: `pkg/discovery/{dht,bootstrap,cascade,deaddrop,deaddrop_channels,deaddrop_fetch,deaddrop_doh,deaddrop_http,deaddrop_static}.go`._

## Overlay mode (Ratatoskr)

An `ovl`-only node (`-transport ovl`) cannot use mDNS or the IPFS Kademlia DHT: mDNS needs a link-local multicast domain the overlay does not provide, and the DHT requires a globally routable address, which an `0200::/7` Yggdrasil address is not. `-discovery dht|both` is a startup error for an ovl-only node; `-discovery mdns` is silently ignored, because the node may become `ovl+tcp` and use mDNS on its TCP leg.

| Mechanism | Role in overlay mode |
|---|---|
| **Peering URIs** (`-ovl-peer tls://…?key=…`) | analogue of `-bootstrap`, with a mandatory `?key=` pin; the first peering also enters the overlay |
| **Dead-drop cascade** | `pkg/discovery/cascade.go` resolves opaque address strings, so overlay multiaddrs ride existing channels unchanged; a Ratatoskr kit's drop must contain overlay-form strings |
| **GossipSub PeerExchange** | once a peering is up, PRUNE/PeerExchange spreads overlay addresses as it spreads TCP multiaddrs |

An `ovl+tcp` bridge node may additionally run DHT and/or mDNS on its TCP leg; the restrictions apply to `TransportOvl` only.

_Source: `pkg/discovery/bootstrap_ygg_test.go`, `pkg/yggmesh/`, `pkg/node/ygg_integration_test.go`._
