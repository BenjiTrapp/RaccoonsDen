# Network Information Gathering

*Scope: how a rascal collects and exposes network information — passive topology/latency mapping (`rascal/main.go`, `pkg/protocol`) and the active `scan` sweep (`pkg/command/scan.go`).*

## Summary
A rascal gathers network information three ways:

1. **Passive topology** (`topology`) — reconstructs the mesh graph from GossipSub-collected peer lists and **enriches each node locally** with IP, CIDR range, and internet-reachability derived from libp2p multiaddrs, then groups nodes into CIDR clusters.
2. **Latency mapping** (`radar`) — broadcasts pings and records per-peer round-trip latency.
3. **Active scanning** (`scan`) — a CIDR TCP-connect (or half-open SYN) ping sweep with OPSEC controls.

> **On-wire caveat:** the topology *response* a remote peer sends (`sendTopologyResponse`) still carries only peer-ID lists. IP/CIDR enrichment happens on the **querying** node from its own libp2p connection table (`Node.GetPeerConnections()`), so IP data is known only for peers that node directly observes.

---

## 1. Node Details Collection

### Node Structure
```go
type Node struct {
	host      host.Host           // libp2p host (handles networking)
	ctx       context.Context
	cfg       NodeConfig          // transport/discovery/PSK/relay config
	peerMgr   *PeerManager        // Tracks connected peers
	ps        *pubsub.PubSub      // GossipSub for messaging
	protocol  Protocol
	protoLock sync.RWMutex
}
```

### Available Node Information
- **Node ID**: `n.ID()` → returns peer.ID (Ed25519 identity → `12D3KooW...`)
- **Addresses**: `n.Addrs()` → returns `[]multiaddr.Multiaddr`
  - Format: `/ip4/127.0.0.1/tcp/54321` or `/ip6/[::1]/tcp/54321`
  - Automatically discovered by libp2p with NAT traversal support
- **Connected Peers**: `n.PeerManager().List()` → returns `[]peer.ID`
- **Peer Connections (with addrs)**: `n.GetPeerConnections()` → peer ID → observed multiaddr(s), the basis for IP enrichment
- **Peer Connection Time**: Tracked in PeerManager via `time.Time`

### PeerManager Details
```go
type PeerManager struct {
	peers    map[peer.ID]time.Time  // Peer ID → Connection timestamp
	maxPeers int                     // = HighWater (12)
	callback PeerCallback
	mu       sync.RWMutex
}
```

The connection manager uses `LowWater = 6`, `HighWater = 12`, `GracePeriod = 30s`; `PeerManager` is constructed with `HighWater` (12).

---

## 2. IP Address Information

### Current State
The `TopoNode` struct carries IP, CIDR, and reachability fields, and the `topology` handler **populates them** from the querying node's connection table:

```go
type TopoNode struct {
	ID           string `json:"id"`
	CIDRRange    string `json:"cidr_range,omitempty"`
	IP           string `json:"ip,omitempty"`
	HasInternet  bool   `json:"has_internet,omitempty"`
	IsController bool   `json:"is_controller,omitempty"`
	IsSelf       bool   `json:"is_self,omitempty"`
	Color        string `json:"color,omitempty"`
}
```

Enrichment helpers (`rascal/main.go`):
- `extractIPFromMultiaddr(addr)` — first IPv4 from a multiaddr
- `calculateCIDRRange(ip)` — /24 (IPv4) grouping
- `hasInternetAccessFromIP(ip)` — global-reachability flag
- `groupNodesByCIDR(nodes)` — builds CIDR clusters for the topology view

### Data source
1. **From libp2p multiaddrs** (via `Node.GetPeerConnections()`):
   ```
   /ip4/192.168.1.100/tcp/12345
   /ip6/[fe80::1]/tcp/12345
   /dns/example.com/tcp/443
   /ip4/203.0.113.1/tcp/8080  (external IP with NAT traversal)
   ```

2. **Topology responses from remote peers** carry only peer IDs:
   ```go
   // sendTopologyResponse() in protocol.go
   peers := p.node.PeerManager().List()
   peerIDs := make([]string, len(peers))
   for i, pid := range peers {
       peerIDs[i] = pid.String()  // Just the ID — IP is added by the querier
   }
   ```

---

## 3. Topology Command Flow

### Command Invocation (`rascal/main.go`)
```go
case "topology":
    // 1. Initialize topology collection
    topoMu.Lock()
    topoGraph = make(map[string][]string)  // nodeID → list of peer IDs
    topoActive = true
    topoMu.Unlock()

    // 2. Add our own peer list + request topology from all nodes
    topoGraph[n.ID().String()] = peerIDStrings(n.PeerManager().List())
    reqID := fmt.Sprintf("topo-%d", time.Now().UnixNano())
    proto.BroadcastTopology(reqID)

    // 3. Wait for responses, then build node/edge sets
    time.Sleep(3 * time.Second)
    // ... build nodeSet + edges from topoGraph ...

    // 4. Enrich each node from our own connection table
    peerAddrs := n.GetPeerConnections()      // peer ID → observed multiaddr(s)
    nodes := make([]TopoNode, 0, len(nodeSet))
    for nodeID := range nodeSet {
        tn := TopoNode{ID: nodeID, IsSelf: nodeID == n.ID().String()}
        if addr, ok := peerAddrs[nodeID]; ok {
            if ip := extractIPFromMultiaddr(addr); ip != "" {
                tn.IP = ip
                tn.CIDRRange = calculateCIDRRange(ip)
                tn.HasInternet = hasInternetAccessFromIP(ip)
            }
        }
        nodes = append(nodes, tn)
    }

    // 5. Group into CIDR clusters and return
    clusters := groupNodesByCIDR(nodes)
    graph := TopoGraph{Nodes: nodes, Edges: edges, Clusters: clusters}
    data, _ := json.Marshal(graph)
    return string(data)
```

### Response Handling (`protocol.go`)
```go
proto.SetTopoCallback(func(peerID string, peers []string) {
    topoMu.Lock()
    defer topoMu.Unlock()
    if topoActive {
        topoGraph[peerID] = peers  // Store peer ID list
    }
})
```

### Message Format
- **Request**: `proto.BroadcastTopology()` → `MsgTypeTopoReq` (`t`) message
- **Response**: `sendTopologyResponse()` → JSON array of peer IDs
  ```json
  ["12D3KooWA...", "12D3KooWB...", "12D3KooWC..."]
  ```

---

## 4. Existing Mechanisms for Network Information

### A. Radar Command
Collects latency by broadcasting pings:
```go
case "radar":
    radarResults = make(map[string]RadarResult)
    radarActive = true
    pingID := fmt.Sprintf("radar-%d", time.Now().UnixNano())
    proto.Broadcast(pingID)
    time.Sleep(timeout)  // Default: 3 seconds
    // Returns JSON: [{"peer_id": "...", "latency_ms": 15, "timestamp": ...}]
```

```go
type RadarResult struct {
    PeerID    string `json:"peer_id"`
    Latency   int64  `json:"latency_ms"`
    Timestamp int64  `json:"timestamp"`
}
```

### B. Active Scan Command (`pkg/command/scan.go`)
`scan` is the framework's primary **active** network-info-gathering capability — a TCP ping sweep across a CIDR, exposed via the controller `scan` command.

```
scan 192.168.1.0/24                      → default ports
scan 10.0.0.0/24 22,443 --jitter 200-900 --shuffle --rand-src-port
scan 10.0.0.0/16 445 --stealth           → low-and-slow preset
```

- **Default ports**: `22, 80, 135, 443, 445, 3389, 5985, 8080`
- **Default concurrency**: 128 (connect scan)
- **`--stealth`**: low-and-slow preset — concurrency 8, jitter 250-1200 ms, host-order shuffle, randomized source port
- **`--jitter min-max`** (ms): per-probe sleep; **`--shuffle`/`--no-shuffle`**; **`--rand-src-port`**; **`--ports`**; **`--timeout` (ms)**; **`--concurrency` / `--rate n`**
- **`--syn`**: half-open SYN scan — Linux + `CAP_NET_RAW` only (`scan_syn_linux.go`); **dual-stack** (IPv4 via a hand-built IP+TCP header, IPv6 via an `AF_INET6` raw socket with kernel-computed checksum); **honest fallback** to connect scan when raw sockets are unavailable or a targeted address family has no route
- **`--syn-drop-rst`**: opt-in — implies `--syn` and installs a scoped `nftables` OUTPUT-drop rule for the scan source port (both families) so the kernel's unsolicited RST to each SYN-ACK never reaches the target. Needs `CAP_NET_ADMIN` + the `nft` binary; rule is torn down on exit. If it can't be installed the scan continues **without** suppression and says so (results are unaffected either way)
- **Host cap**: a /16 ceiling guards against unbounded sweeps
- **Reverse-DNS**: **disabled by default** for OPSEC

Result shape:
```go
type ScanResult struct {
    IP        string `json:"ip"`
    Alive     bool   `json:"alive"`
    OpenPorts []int  `json:"open_ports"`
    Latency   int64  `json:"latency_ms"`
    Hostname  string `json:"hostname"`  // empty unless reverse-DNS explicitly enabled
}
```

**Honest notes (SYN scan):** by default the kernel emits an RST to each unsolicited SYN-ACK — this does **not** affect results (the port is recorded from the SYN-ACK first) and is suppressible with `--syn-drop-rst`. Remaining rest-gaps: RST suppression is **nftables-only** (legacy `iptables`-only hosts are unsupported), and shelling out to `nft` is itself a host artifact (process creation) — the cost of opting in.

### C. Other network-info commands
- **`discover`** (`pkg/command/discover.go`) — local interface/route discovery
- **`netshare-search`** (`pkg/command/netshare.go`) — SMB/network-share enumeration
- **`addrs` / `known-peers`** (rascal IPC verbs) — expose local and known multiaddrs

### D. Protocol Message Handling
- **Message Types** (single-char wire codes, `pkg/protocol/message.go`): command `c`, response `r`, ping `p`, pong `q`, toporeq `t`, topores `u`. **There is no standalone `route` type** — GossipSub handles propagation.
- **Routing**: GossipSub broadcast; direct libp2p streams as a fast path to connected peers.
- **TTL/Loop Prevention**: `Visited` + `TTL` are legacy loop-guards; the primary dedup is the replay guard (5-min window).
- **Message Format**:
  ```go
  type Message struct {
      Type      MessageType // c, r, p, q, t, u
      ID        string      // Unique message ID
      CmdID     string      // Originating command ID (response correlation)
      Source    string      // Sender peer ID
      Target    string      // "*" for broadcast, or specific peer ID
      Payload   string      // Command/response content
      Timestamp int64
      TTL       int
      Visited   []string    // Path tracking (legacy loop-guard)
      Signature string      // Ed25519 command authentication
  }
  ```

### E. Info & Env Commands
```go
case "info": // system information (OS, host, user, PID, CWD)
case "env":  // environment variables
```

### F. libp2p Network Configuration
From `node.go` initialization (abbreviated — options are conditional on config):
```go
opts := []libp2p.Option{
    libp2p.Identity(priv),
    libp2p.ListenAddrs(listenAddrs...),        // transport-dependent
    libp2p.Security(noise.ID, noise.New),      // Noise transport encryption
    libp2p.ConnectionGater(gater),             // reject unknown peers when full
    libp2p.NATPortMap(),                        // UPnP/NAT-PMP
    libp2p.EnableNATService(),                  // detect external IP
    libp2p.ConnectionManager(cm),               // LowWater 6 / HighWater 12
}
// + conditional: EnableRelay()/EnableRelayService() vs DisableRelay() (--relay),
//   PrivateNetwork(psk), uTLS transport (--tls-mimic), WebSocket transport
```

---

## 5. Key Findings

| Aspect | Current State | Format |
|--------|---------------|--------|
| **Node ID** | ✅ Collected | Ed25519 peer ID (`12D3KooW...`) |
| **Node Addresses** | ✅ Available (via libp2p) | Multiaddr (`/ip4/x.x.x.x/tcp/port`) |
| **Peer List** | ✅ Collected | Array of peer ID strings |
| **IP in Topology** | ✅ **Populated on querier** | From own connection table |
| **CIDR Ranges / Clusters** | ✅ **Populated on querier** | /24 grouping + clusters |
| **Internet Reachability** | ✅ Populated | `has_internet` flag |
| **Latency** | ✅ Collected (via radar) | Milliseconds |
| **Active host/port sweep** | ✅ `scan` command | connect / SYN, OPSEC-jittered |
| **Connection Time** | ✅ Tracked in PeerManager | timestamp |

---

## 6. Data Collection Format

### Topology Response (current)
```json
{
  "nodes": [
    {"id": "12D3KooWA...", "ip": "192.168.1.100", "cidr_range": "192.168.1.0/24", "has_internet": false, "is_self": true},
    {"id": "12D3KooWB...", "ip": "203.0.113.7",   "cidr_range": "203.0.113.0/24", "has_internet": true}
  ],
  "edges": [
    {"source": "12D3KooWA...", "target": "12D3KooWB..."}
  ],
  "clusters": [
    {"cidr": "192.168.1.0/24", "nodes": ["12D3KooWA..."]}
  ]
}
```

### Radar Response
```json
[
  {"peer_id": "12D3KooWA...", "latency_ms": 15, "timestamp": 1711353600}
]
```

### Scan Response
```json
[
  {"ip": "192.168.1.10", "alive": true, "open_ports": [22, 445], "latency_ms": 3, "hostname": ""}
]
```

---

## Summary: What's Gathered

✅ **Passively gathered:** peer connectivity, peer IDs/lists, per-peer IP + CIDR + internet-reachability (on the querying node), CIDR clusters, network latency (radar).

✅ **Actively gathered:** live host/port state via `scan` (connect or SYN), with OPSEC jitter/shuffle/rand-src-port controls; local interfaces (`discover`); network shares (`netshare-search`).

🔌 **Infrastructure:** libp2p multiaddrs carry full IP/protocol info; NAT traversal detects external IPs; message payloads carry arbitrary data. On-wire topology responses remain peer-ID-only by design — IP enrichment is done locally by the querier.
