<p align="center">
  <img src="static/racc_logo.png" alt="Raccoon’s Den logo" width="280">
</p>
<h1 align="center">Raccoon's Den</h1>
<p align="center">
  <a href="docs/img/purple-team-c2.mp4"><img alt="Watch the Purple Team C2 trailer, 1 minute 36 seconds" src="https://img.shields.io/badge/%E2%96%B6%20Watch%20trailer-1%3A36-7941cc"></a>
  <a href="docs/C2_DEMO.md"><img alt="C2 Demo — 15 stills, 1 GIF and 3 MP4s" src="https://img.shields.io/badge/C2%20Demo-15%20stills%20%2B%201%20GIF%20%2B%203%20MP4s-blueviolet"></a>
  <a href=".github/workflows/release.yml"><img src="https://img.shields.io/badge/Release-workflow-24292f?logo=githubactions&amp;logoColor=white" alt="Release workflow"></a>
  <a href=".github/workflows/ci.yml"><img src="https://img.shields.io/badge/Tests-CI-2056a8?logo=githubactions&amp;logoColor=white" alt="Test workflow"></a>
  <a href="go.mod"><img alt="Go 1.27.4" src="https://img.shields.io/badge/Go-1.27.4-007d9c?logo=go&amp;logoColor=white"></a>
  <a href="core-rs/Cargo.toml"><img alt="Rust edition 2021" src="https://img.shields.io/badge/Rust-edition%202021-a44223?logo=rust&amp;logoColor=white"></a>
  <a href="detection/README.md"><img alt="Detection rules in Sigma and YARA" src="https://img.shields.io/badge/Detection-Sigma%20%2B%20YARA-156c59"></a>
  <a href="LICENSE"><img alt="License GPL v3" src="https://img.shields.io/badge/License-GPLv3-5654aa"></a>
</p>
<p align="center">
  <a href="#why-decentralized-c2">C2 diagrams</a> ·
  <a href="#core-features">Core Features</a> ·
  <a href="#offensive-capabilities">Offensive capabilities</a> ·
  <a href="#armory">Armory</a> ·
  <a href="#demo">Demo</a> ·
  <a href="#operator-console">Operator Console</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#detection-and-verification">Detection</a> ·
  <a href="#project-status">Project status</a>
</p>

**What did Red test? What did Blue see?**

**Raccoon's Den** is a **Purple Team C2 Framework** for authorized security
exercises. Red records the activity. Blue compares it with host events and
alerts. Together they can trace a finding from the exercise plan through
the MITRE ATT&CK matrix to a shared report.

The framework uses Go and Rust. **Rascal** agents form a peer-to-peer command
and control network without a central team server. The **Controller** brings
the map, remote sessions, exercise journal and report editor into one console.

> **[Watch the English trailer](docs/img/purple-team-c2.mp4)** · 1:36 · Full HD<br>
> [Chapter guide](docs/C2_DEMO.md#purple-team-c2-framework) · [Illustrated demo](docs/C2_DEMO.md) · [Feature overview](docs/FEATURES.md)

<p align="center">
  <a href="docs/C2_DEMO.md"><img src="docs/img/tour.gif" alt="Animated preview of the network map, exercise planner and team chat" width="820"></a>
</p>
<p align="center"><em>Two operators, three peers and a fictional exercise in the multi-operator lab.</em></p>

> [!IMPORTANT]
> Use only on systems you have written permission to test, within the agreed rules of engagement.

## Why decentralized C2?

What happens if one machine goes offline? The diagrams show two example
topologies. [View both diagrams as a PNG](docs/img/c2-topologies.png).

### Client-Server C2 (Cobalt Strike, Sliver, Havoc)

```mermaid
graph TD
    C2["C2 Server<br/>Single Point of Failure"]
    C2 --> pc1[Computer]
    C2 --> pc2[Computer]
    C2 --> pc3[Computer]
    C2 --> pc4[Computer]
    C2 --> pc5[Computer]

    style C2 fill:#8B0000,color:#fff,stroke:#ff4444
```

### Raccoon's Den — P2P Mesh (No Single Point of Failure)

```mermaid
graph LR
    n1([Node]) --- n2([Node])
    n2 --- n3([Node])
    n3 --- n4([Node])
    n1 --- n5([Node])
    n2 --- n6([Node])
    n3 --- n7([Node])
    n4 --- n8([Node])
    n5 --- n6
    n6 --- n7
    n7 --- n8
    n5 --- n9([Node])
    n6 --- n10([Node])
    n7 --- n11([Node])
    n8 --- n12([Node])
    n9 --- n10
    n10 --- n11
    n11 --- n12
    n1 --- n9
```

In the first diagram, all five computers depend on the central server. In the
second, the twelve peers share eighteen connections. **Any one peer can drop
out of this example and the other eleven remain connected.** A real mesh can
still split into separate groups when it loses a critical link or bridge.

| Question | Single-server example | Peer mesh |
| --- | --- | --- |
| Where does coordination happen? | At the team server | Across participating peers |
| What does one outage affect? | A server outage affects every client | The effect depends on the lost node and remaining edges |
| Who has a complete view? | The server sees its own sessions | Different peers may see different subsets of the network |
| Where is evidence retained? | Depends on server and endpoint logging | Controller records, endpoint logs and network observations can all contribute |

## Core Features

[Mesh](#mesh-and-discovery) · [Transport](#transport-and-communication) · [Trust](#identity-and-message-protection) · [Agents](#agent-builds-and-lifecycle) · [Console](#operator-tools) · [Teamwork](#collaboration-and-reporting)

### Mesh and discovery

- **Decentralized peer network.** Each Rascal maintains its own peer connections.
  The Controller presents the local view of the network in the [topology map](docs/img/operator-console.png).
- **Peer discovery.** The framework supports local discovery with mDNS and
  distributed discovery with Kademlia DHT. The latter depends on reachable bootstrap peers.
- **Direct and group messaging.** The Go mesh supports direct streams and
  GossipSub publish/subscribe messaging. GossipSub targets six neighbors per topic.
- **Connection management.** The Go connection manager uses low and high
  thresholds of 6 and 12 peers. Actual connection counts can fall outside that range.
- **Self-healing topology.** The mesh supports bridge discovery, partition
  detection, automatic reconnection and handoff between peers. Recovery
  depends on the remaining network paths.
- **NAT traversal.** AutoNAT reachability checks, hole punching and circuit
  relays address differences in peer reachability.

### Transport and communication

| Feature group | Scope |
| --- | --- |
| **Transport options** | TCP, WebSocket or both. Optional builds also support Ratatoskr (Yggdrasil overlay) and Gjallarhorn (relay transport). The console includes a **Guided relay posture** view. |
| **Name resolution** | Conventional DNS and DNS over HTTPS (DoH). |
| **Bootstrap and fallback** | Alternative peer discovery sources, dead drops and HTTPS polling. |
| **Alternative channels** | CDN fronting, Living off Trusted Sites (LoTS) and a Teams log channel. |
| **Traffic profiles** | TLS fingerprint mimicry, traffic normalization, timing profiles and wire obfuscation. |
| **Gatekeeper** | Connection admission and active-probing resistance. |

> [!NOTE]
> **Gjallarhorn test coverage.** The lab network had no TLS-inspecting proxy,
> so the evaluation could not establish how the relay behaves under inspection.
> The project includes [Sigma](detection/sigma/) and [YARA](detection/yara/) rules
> for this variant. Their false-positive rates remain unmeasured.

### Identity and message protection

- **Operator trust.** Ed25519 signatures authenticate signed commands against
  trusted operator keys. The framework supports multiple operator identities.
- **Connection security.** Noise protects peer connections. Optional private
  network membership uses a pre-shared key.
- **Payload protection.** The protocol supports binary message encoding and
  authenticated payload encryption.
- **Replay protection.** Direct streams and GossipSub both check for duplicate
  and expired messages.
- **Forward secrecy.** The optional per-stream mechanism covers direct streams
  only. Group broadcasts have a separate security model.

### Agent builds and lifecycle

- **Kitgen.** The standalone kit generator supports single-binary agents and
  selectable capability profiles. Offline builds depend on the toolchain and
  source assets included in the kit.
- **Platforms.** The repository covers Windows, Linux and macOS, including
  x86-64 and ARM targets. The [platform notes](#platform-and-build-coverage)
  explain where individual modules differ.
- **Loaders and binary variants.** The project includes a native Windows loader
  written in Nim, staged payloads, binary metadata cleanup and runtime morphing.
- **Agent lifetime (TTL).** The framework includes time limits, inactivity
  policies and automatic cleanup.
- **BlueCheck.** Each engagement can track artifact hashes and detection
  verdicts separately.

### Operator tools

| Capability | What appears in the framework |
| --- | --- |
| **Remote sessions** | Interactive terminals, host profiles, file transfers and a graphical SMB browser. |
| **Persistence and pivoting** | Cross-platform persistence management, proxying, forwarding and the RaccoonRoute network planner. |
| **Active Directory** | [AD Breaker](docs/C2_DEMO.md#ad-breaker) visualizes objects, permissions, trusts and policy findings. BOFHound exports directory relationships for BloodHound CE. |
| **Remote desktop** | The **RDP Viewer** uses a Go client. The in-browser VNC viewer has an in-memory VNC component. The RDP bitmap renderer can omit desktop compositor effects. |

The [offensive capability inventory](#offensive-capabilities) also covers initial
access, credential access, browser sessions, cloud assessments and evasion.

### Collaboration and reporting

- **Multi-operator work.** Teams share a mesh with signed chat, live presence
  and engagement summary synchronization. [See which records stay local](#multi-operator-collaboration).
- **Engagement records.** Each exercise has its own scope, rules of engagement,
  Markdown journal, screenshots and audit trail.
- **MITRE ATT&CK coverage.** Technique annotations connect recorded activity
  to the [coverage matrix](docs/img/attack-matrix.png). The matrix distinguishes
  planned activity, reference intelligence and performed techniques.
- **Reports.** HTML, Markdown and JSON exports cover indicators, events and
  technique summaries. The [report editor](#report-generation) adds collaborative
  LaTeX chapters, generated figures, PDF previews and source archives.
- **Detection engineering.** The [detection guide](detection/README.md) connects
  Sigma and YARA rules to the behaviors and artifacts they describe.

## Offensive capabilities

This inventory covers the repository as a whole. Individual builds can include
different modules. The [platform notes](#platform-and-build-coverage) distinguish
source code, optional components and third-party catalog entries.

[Agent and C2](#agent-and-c2) · [Identity and infrastructure](#identity-and-infrastructure) · [Initial access and browsers](#initial-access-and-browsers) · [Payloads and evasion](#payloads-and-evasion) · [Module screenshots](#module-gallery)

### Agent and C2

| Area | What the framework includes |
| --- | --- |
| **Decentralized C2** | The [mesh](#mesh-and-discovery) connects peers independently of the console. The [trust model](#trust-model) separates peer identity from operator authority. |
| **Communication modes** | The [transport overview](#transport-and-communication) covers direct connections, relays, network overlays and fallback channels. |
| **Remote execution** | Interactive shell sessions, built-in host and process queries, and separate session histories for multiple peers. |
| **Pivoting and lateral movement** | Network tunnels, proxying, port forwarding, remote administration and a graphical pivot planner called **RaccoonRoute**. |
| **Remote desktop** | RDP and VNC viewers in the console, plus screen capture. |
| **Files and collection** | File transfers, an SMB share browser, clipboard and webcam capture, and analysis of virtual disk contents. |
| **Network reconnaissance** | Host and service discovery, passive network observations, topology mapping and latency measurements. |

### Identity and infrastructure

| Area | What the framework includes |
| --- | --- |
| **Active Directory** | [AD Breaker](docs/C2_DEMO.md#ad-breaker) combines a directory explorer, domain trusts, permissions, certificate services and posture findings. **BOFHound** provides BloodHound-compatible graph exports. |
| **Credential access** | Credential harvesting, browser session data, Windows DPAPI analysis and cloud credential exposure assessments. |
| **Authentication attacks** | Password spraying, credential validation, NTLM relay and Kerberos-related assessments. |
| **Privilege escalation** | Local privilege assessment, Linux privilege escalation modules and Windows token impersonation capabilities. |
| **Cloud** | Assessment of AWS and Azure workload identities and the secrets available to them. |
| **Kubernetes** | **K8s Attack Paths** maps service accounts, role bindings and workloads into a graph of potential privilege escalation paths. |
| **OSINT and vulnerability intelligence** | **Recon** covers public assets and identity research. **VersionChecker** covers product lifecycle and vulnerability information. **Intel Feeds** tracks advisories and research. |

### Initial access and browsers

| Module | What it covers |
| --- | --- |
| **[Initial Access](docs/C2_DEMO.md#initial-access)** | Document-based initial access scenarios, including the ExcelCoon workbook generator, and payload delivery artifacts. |
| **Social engineering** | **Pretext Designer** provides a scenario library. The framework also covers replica sign-in pages in **Login Clone**, email phishing and **Teams Phishing** scenarios. |
| **Browser Hooks and Session Rider** | Browser instrumentation, session hijacking and session replay scenarios. |
| **Browser tunneling** | Browser-based network tunneling and browser profile research. |
| **Traffic Bender** | Traffic interception, request history, message modification and replay in a web traffic workbench. |

### Payloads and evasion

| Area | What the framework includes |
| --- | --- |
| **Kitgen and loaders** | Agent packaging, selectable capability profiles, staged payloads and native loader variants. |
| **[BOF Designer](docs/C2_DEMO.md#bof-designer)** | A workspace for Beacon Object Files (BOFs) with C templates, an editor, compilation and code checks. [Armory](#armory) tracks the components. |
| **[Evasion Profile Builder](docs/C2_DEMO.md#evasion-profile-builder)** | Payload and network profiles, build customization and a review of profile limitations. |
| **Endpoint evasion** | Process injection, in-memory execution, binary obfuscation, runtime morphing and anti-analysis research. |
| **Network evasion** | Traffic shaping, protocol mimicry and covert communication channels. |
| **Persistence** | A cross-platform catalog of persistence mechanisms with status, verification and removal tracking. |
| **BlueCheck** | Monitoring of flagged agent variants and support for artifact replacement policies. |
| **Crackcoon** | Optional integration with a separate Transportable Detonation Chamber lab for artifact testing. |

### Armory

Which components ship with the project? **Armory** records the source, format
and target platform of each entry. A team can distinguish embedded tools from
local or private collections and external references. The reference catalog
lists 14 entries in eight categories, including a development template.
It distributes metadata only.

The [Armory guide](docs/FEATURES.md#armory) breaks down the catalog and explains
how to tell an inventory entry, a build artifact and an observed event apart.

### Platform and build coverage

| Component | Availability |
| --- | --- |
| **Agents** | The project contains Windows, Linux and macOS code. Feature coverage varies by operating system, CPU architecture, build profile and agent implementation. |
| **BOF support** | The repository includes its own BOF sources and loaders. The Windows loader handles COFF objects. The Linux and macOS loaders depend on cgo and use platform-specific object formats. |
| **Third-party BOF catalog** | [Catalog entries](docs/FEATURES.md#armory) describe external projects. Availability and compatibility depend on the actual artifact. |
| **External services** | Some OSINT, version and reputation features query third-party providers. Data sent to those providers leaves the local engagement environment. |

The [verification record](docs/wiki/Verification-Status.md) distinguishes generated
artifacts, successful builds and observed runtime behavior. The [threat model](docs/THREAT-MODEL.md)
explains why a decentralized design cannot guarantee anonymity or uninterrupted connectivity.

## Quick start

| I want to… | Start here |
| --- | --- |
| Compare capabilities | [Offensive modules](#offensive-capabilities) · [Platform coverage](#platform-and-build-coverage) · [Team features](#collaboration-and-reporting) |
| Watch a video | [Purple Team trailer](docs/img/purple-team-c2.mp4) · [Lab tour](docs/img/lab-tour.mp4) · [Morph, profiles and peers](docs/img/morph-profiles-and-peers.mp4) · [Chapter index](docs/C2_DEMO.md) |
| Understand the design | [Compare topologies](#why-decentralized-c2) · [Process boundaries](#how-it-works) · [Trust model](#trust-model) |
| Review exercise data | [Engagement records](#engagement-data) · [Collaborative editing](#collaborative-editing) · [Report generation](#report-generation) |
| Check a claim | [Threat model](docs/THREAT-MODEL.md) · [Verification status](docs/wiki/Verification-Status.md) · [Detection rules](detection/README.md) |
| Install or run it | [Build from source](docs/wiki/Installation-and-Build.md) · [Released artifacts](docs/wiki/Installation-and-Build.md#released-artifacts) · [Container image](docs/wiki/Installation-and-Build.md#container-image) |
| Read online | Open the [GitHub Pages wiki](https://benjitrapp.github.io/RaccoonsDen/). |
| Read offline | Download the [single-file HTML wiki](docs/wiki/raccoons-den-wiki.html) and open it in a browser. |

## Demo

[**Open the illustrated demo**](docs/C2_DEMO.md) for the full gallery and video chapters.

To run something yourself instead of watching it, [`demos/`](demos/) holds nine
self-standing lab demos — live mesh, multi-operator collaboration, RDP/VNC
pivoting, the SMB browser, the evasion builder, the report engine and more. Each
brings up its own containers and tears them down again; read
[`demos/README.md`](demos/README.md) first for the one exception that leaves the
lab.

| English video | Length | What you’ll see |
| --- | --- | --- |
| [Purple Team C2 Framework](docs/img/purple-team-c2.mp4) | 1:36 | The peer mesh, team workflow, console modules and Armory, followed by a joint review of an example finding. [13 chapters](docs/C2_DEMO.md#purple-team-c2-framework) |
| [Morph, profiles and peers](docs/img/morph-profiles-and-peers.mp4) | 1:30 | Animated explanations of Morph and the Evasion Profile Builder, followed by a close look at an archived Ratatoskr and Yggdrasil network map. |
| [Lab tour](docs/img/lab-tour.mp4) | 1:06 | Eleven captioned screenshots from the exercise planner to the final report. |

| [Network map](docs/C2_DEMO.md#network-map) | [Evidence](docs/C2_DEMO.md#evidence) | [Reporting](docs/C2_DEMO.md#reporting) |
| :---: | :---: | :---: |
| [![Peer network](docs/img/operator-console.png)](docs/C2_DEMO.md#network-map) | [![Audit log](docs/img/audit-log.png)](docs/C2_DEMO.md#evidence) | [![PDF preview](docs/img/report-writer.png)](docs/C2_DEMO.md#reporting) |

The gallery also includes [AD Breaker](docs/C2_DEMO.md#ad-breaker), [BOF Designer](docs/C2_DEMO.md#bof-designer),
[Evasion Profile Builder](docs/C2_DEMO.md#evasion-profile-builder) and
[Initial Access](docs/C2_DEMO.md#initial-access).

## Operator Console

<p align="center">
  <a href="static/ui_demo.png"><img src="static/ui_demo.png" alt="Raccoon’s Den Operator Console with network topology and session panes" width="900"></a>
</p>

The web console places the network graph beside the current session. A tab
retains its own context. The map shows connections known to the controller
at that moment, while the audit log preserves a timeline for later review.

### Console guide

| View | What the screen shows | How to interpret it |
| --- | --- | --- |
| [Topology](docs/img/topology-overlay.png) | Peers, connections and network groupings | A missing peer may be disconnected or outside the current view. |
| [Commands](docs/img/command-palette.png) and Queue | The command palette and pending work | A queued request alone gives no evidence of completion. |
| [Loot and Settings](docs/FEATURES.md#console-header) | Sensitive exercise records and console preferences | Review access and redact screenshots before sharing them. |
| [File browser](docs/img/file-browser.png) | Directory entries and metadata | File names and paths can disclose client information in screenshots. |
| [Team chat](docs/img/operator-chat.png) | Conversation and current presence | A display name alone cannot establish identity. |
| [Planner](docs/img/planner.png) | Approved scope, phases and rules | Planned activity belongs in a separate category from recorded events. |
| [Threat profile](docs/img/threat-profile.png) | Reference intelligence and group associations | A scenario inspired by a group provides no evidence of attribution. |
| [Attack Flow](docs/img/attack-flow.png) | A diagram of related events | Cross-check the illustrated order against timestamps. |
| [ATT&CK matrix](docs/img/attack-matrix.png) | Performed, planned and intelligence-derived techniques | A technique label cannot confirm that a detector fired. |
| [Audit log](docs/img/audit-log.png) | Actor, peer, time and technique context | Correlate with independent endpoint records. |
| [Log Explorer](docs/img/log-explorer.png) | Host records and highlighted indicators | Check source, time zone and collection gaps. |
| Notepad | The exercise journal and its screenshots | Keep observations and follow-up questions together. |
| [Report Writer](docs/img/report-writer.png) | Source, rendered pages and build output | Confirm that the PDF reflects the current draft. |

### Module gallery

| [AD Breaker](docs/C2_DEMO.md#ad-breaker) | [BOF Designer](docs/C2_DEMO.md#bof-designer) |
| :--- | :--- |
| [![Active Directory policy review](docs/img/ad-breaker-posture.png)](docs/img/ad-breaker-posture.png) | [![BOF workspace](docs/img/bof-designer.png)](docs/img/bof-designer.png) |
| **AD Breaker** brings together directory objects, permissions, trusts and domain policy findings. The screenshot shows the Posture tab. | **BOF Designer** provides a template library, C source editor and compiler for Beacon Object Files. |
| **[Evasion Profile Builder](docs/C2_DEMO.md#evasion-profile-builder)** | **[Initial Access](docs/C2_DEMO.md#initial-access)** |
| [![Profile analysis and warnings](docs/img/evasion-builder.png)](docs/img/evasion-builder.png) | [![Workbook scenario and scope notice](docs/img/initial-access.png)](docs/img/initial-access.png) |
| **Evasion Profile Builder** presents payload and network profiles alongside a compatibility and limitations panel. | **Initial Access** covers document and delivery scenarios. The screenshot shows the ExcelCoon workbook view. |

### Multi-operator collaboration

Three forms of shared state appear in the same console. Each has a different
lifetime and a different meaning for reviewers.

```mermaid
flowchart TD
    Team["Two operators"] --> Chat["Chat and presence"]
    Team --> Head["Engagement summary"]
    Team --> Doc["Shared report editor"]
    Chat --> Roster["Conversation and online roster"]
    Head --> Compare["Compare owner, scope and status"]
    Doc --> Draft["Merge edits to the same chapter"]
```

| Scope | Shared information | Boundary |
| --- | --- | --- |
| [Chat](pkg/opchat/) | Signed messages and presence | Presence describes a point in time. |
| [Engagement summary](pkg/engsync/) | Name, status, operator, scope and ownership metadata | Notes, queues and BlueCheck state remain local. The wiki documents an ownership limitation after restart. |
| [Report editing](#collaborative-editing) | Operations on a particular document | Matching engagement names alone do not synchronize file contents. |

## Architecture

[C2 diagrams](#why-decentralized-c2) · [Process boundaries](#how-it-works) · [Components](#components) · [Go and Rust](#go-and-rust-compatibility) · [Engagement data](#engagement-data) · [Collaborative editing](#collaborative-editing) · [Report generation](#report-generation) · [Detection and verification](#detection-and-verification)

### How it works

The controller presents the console. A local Rascal maintains the peer connections.
The two processes exchange messages through inter-process communication (IPC).
The diagram shows one possible network at a single point in time.

```mermaid
flowchart LR
    subgraph Local["Operator workstation"]
        UI["Web console or CLI"] --- C["Controller"]
        C <-->|IPC| R["Local Rascal"]
    end
    subgraph Mesh["Peer network"]
        A["Peer A"] --- B["Peer B"]
        B --- D["Peer C"]
    end
    R --- A
    R --- D
```

### Controller and Rascal communication

The local interface carries requests, delayed responses and independent
events. A topology refresh illustrates why the distinction matters.

```mermaid
sequenceDiagram
    participant UI as Console
    participant C as Controller
    participant R as Local Rascal
    UI->>C: Request current view
    C->>R: Request local peer snapshot
    R-->>C: Return known peers
    C-->>UI: Draw snapshot
    R-->>C: Peer membership changed
    C-->>UI: Update the graph
```

| Message class | Direction | Interpretation |
| --- | --- | --- |
| Request and reply | Controller ↔ Rascal | A snapshot answers a question about local state. |
| Asynchronous result | Rascal → Controller | A correlation identifier ties a later result to its request. |
| Event | Rascal → Controller | A membership change can arrive independently of a request. |

### Network layers and reachability

| Layer | Responsibility | Limit |
| --- | --- | --- |
| Discovery | mDNS and Kademlia describe ways peers learn of other peers. | A known address may be unreachable. |
| Transport | TCP and WebSocket connections carry data between peers. | Network policy and address translation can prevent a connection. |
| Messaging | Direct streams and GossipSub support different communication patterns. | Publishing a message gives no proof of receipt or completion. |
| Presentation | The controller renders a local view of the network. | A stale view can persist until the next update. |

**NAT and partitions.** Two peers can know of one another while a firewall
or address translator prevents communication. The topology alone cannot tell
a reviewer whether the cause was network policy, a process exit or a missed
update. Compare time-aligned observations before assigning a cause.

### Trust model

| Check | What it establishes | What remains uncertain |
| --- | --- | --- |
| Operator signature | A trusted key signed the covered content. | Who physically controlled the signing key? |
| Peer identity | The connection is associated with a peer identity. | Is the endpoint itself trustworthy? |
| Encrypted transport | A protected connection covers the data in transit. | What did either endpoint record? |
| Freshness and duplicate checks | The message meets the receiver's time and replay checks. | Was the underlying activity authorized for this exercise? |
| Engagement scope | The team has recorded its agreed boundaries. | Do the observed events match those boundaries? |

See the [threat model](docs/THREAT-MODEL.md) for the trust assumptions behind
these distinctions. Neither signatures nor network topology prove anonymity.

### Components

| Component | Role |
| --- | --- |
| [Controller](controller/) | Interactive console, web application, Model Context Protocol (MCP) interface and reporting |
| [Rascal](rascal/) | Go agent for peer communication, remote execution and host modules |
| [Kitgen](kitgen/) | Agent builds, capability profiles and packaging |
| [Rust core](core-rs/) | Rust implementation of agent components, including mesh networking, message formats and signature verification |
| [Shared packages](pkg/) | Go libraries used across the project |
| [Detection](detection/) | Rules, test material and coverage notes |

### Go and Rust compatibility

The Go module and the Rust crate have separate build manifests. The
[Go module](go.mod) declares Go 1.27.4. The [Rust manifest](core-rs/Cargo.toml)
selects edition 2021, which describes language semantics rather than a specific
compiler release.

One small example shows why the project keeps shared test data. Two programs
can display the same text and still disagree on whether two strings compare
equal. Unicode tables can change between toolchain versions. The project saves
Go's expected behavior as data so a Rust test can compare against it directly.

```mermaid
flowchart TD
    G["Go reference behavior"] --> F["Case folding vectors"]
    G --> Q["Quoting vectors"]
    F --> FT["Rust comparison tests"]
    Q --> QT["Rust formatting tests"]
    FT --> R{"Do the results agree?"}
    QT --> R
    R -->|Yes| P["Covered behavior agrees"]
    R -->|No| D["Review the changed character or mapping"]
```

| Behavior | Reference data | Rust check |
| --- | --- | --- |
| Case-insensitive string comparison | [Unicode folding map](core-rs/testdata/go-fold-vectors.json) | [Case folding tests](core-rs/tests/go_fold.rs) |
| Quoted strings and printable characters | [Printable ranges](core-rs/testdata/go-quote-vectors.json) | [Quoting tests](core-rs/tests/go_quote.rs) |

These checks cover specific functions. They cannot establish that the two
implementations behave identically across every platform or feature.

## Engagement data

The controller keeps an encrypted SQLite database for each engagement in the
standard build. The [store implementation](pkg/store/store.go) uses a Go
driver, a WebAssembly build of SQLite and an encrypting virtual filesystem.
SQLite uses a write-ahead log. The [alternate build](pkg/store/store_stub.go)
excludes SQLite. The database belongs to the controller, so a peer appearing
on the map does not imply that it holds a copy of the report.

### How to read the records

The diagram groups related tables by purpose. Lines show how a reviewer uses
the data, without implying SQL foreign keys.

```mermaid
flowchart TB
    subgraph Inputs["Engagement records"]
        Plan["Plan and scope"]
        Audit["Audit events"]
        Notes["Notes and screenshots"]
        Findings["Reviewed findings"]
    end
    Plan --> Sync["Report sync"]
    Audit --> Sync
    Notes --> Sync
    Findings --> Sync
    Sync --> Generated["Generated tables and figures"]
    Writer["Report authors"] --> Prose["Authored chapters"]
    Generated --> Project["Report project"]
    Prose --> Project
    Project --> PDF["PDF preview"]
    Project --> ZIP["Source archive"]
```

| Record | What it answers | What still needs review |
| --- | --- | --- |
| `engagement_plan` | What did the team intend to cover? | Which work actually took place? |
| `audit` | What event did the controller record, when and for which peer? | Does the host record corroborate it? |
| `notes` | What context did the reviewer capture? | Is the source identifiable and appropriate to share? |
| `report_findings` | Which findings belong in the report? | Does the evidence support the severity and scope? |
| `report_files` and `report_assets` | Which text and images make up the project? | Are the captions and screenshots current? |
| `report_ops` | Which edits can a reconnecting editor replay? | Has the editor caught up with the current document? |
| `report_build` | Which PDF, renderer, source hash and build log are stored? | Has the source changed since the preview was built? |

See the [database schema](pkg/store/schema.go), [audit writer](pkg/store/audit.go)
and [report storage layer](pkg/store/report_project.go) for the corresponding fields.

## Collaborative editing

Two reviewers can edit the same chapter. The controller maintains a replica
for each open file and exchanges edits with the browsers over WebSockets.
The [text implementation](pkg/rga/rga.go) uses a replicated growable array
(RGA), a data structure that lets editors merge concurrent changes.

```mermaid
sequenceDiagram
    participant A as Reviewer A
    participant C as Controller
    participant S as Engagement store
    participant B as Reviewer B
    A->>C: Edit a chapter
    C->>S: Record the operation
    C-->>B: Forward the edit
    Note over B: Connection interrupted
    A->>C: Add a second edit
    C->>S: Record the new operation
    B->>C: Reconnect with the last seen cursor
    C->>S: Read later operations for this file
    S-->>C: Return missing edits
    C-->>B: Replay edits
    Note over B: Merge with local changes
```

**Why keep both the text and a log?** The renderer needs a readable chapter.
A returning editor needs the changes since it last connected. The controller
uses the stored file body for compilation and the operation log for replay.

**What if two people type at the same position?** Each inserted character
records its predecessor. Concurrent siblings have a deterministic order based
on their identifiers. The database sequence number tells the client where to
resume reading. The character identifiers determine the merged text.

**Where can a human still disagree?** Two edits can converge to identical
text on both screens and still contradict each other. For example, one author
may soften a severity statement while another changes its supporting evidence.
The finding still needs editorial review.

[Live editor implementation](controller/reportlive.go) · [Convergence tests](pkg/rga/rga_test.go) · [Browser tests](controller/reportlive_browser_test.go)

## Report generation

[![Report editor, PDF preview and build log](docs/img/report-writer.png)](docs/img/report-writer.png)

### What changes during sync?

The [report generator](pkg/reportdoc/sync.go) turns structured records into
LaTeX tables and figures. The phase plan, findings register, notes, flow diagram
and audit-derived ATT&CK counts can change after the first draft. Sync refreshes
generated material while leaving authored chapters in place.

| Example change | What to inspect after sync |
| --- | --- |
| A finding changes severity | Compare the summary chart and finding entry with the author's conclusion. |
| A note gains a screenshot | Check the imported image, caption and surrounding text. |
| A diagram references a missing node | Review the warning and check the diagram against its source. |
| A client name contains an ampersand | Check how the escaped name renders in the PDF. |

The [template comparison code](pkg/reportdoc/drift.go) addresses a separate
problem. A stored template may differ from the current skeleton because the
engine changed or because a writer customized the file. Replacing every
difference would risk overwriting the writer's changes.

### Is the PDF current?

```mermaid
flowchart TD
    File["Current source files"] --> Check{"Saved build available?"}
    Check -->|No| Build["Build a preview"]
    Check -->|Yes| Hash{"Source hash matches?"}
    Hash -->|No| Stale["Preview is stale"]
    Stale --> Build
    Hash -->|Yes| Review["Review the rendered pages"]
    Build --> Result{"Build succeeded?"}
    Result -->|Yes| Review
    Result -->|No| Log["Inspect the build log"]
```

This is a review checklist. A matching source hash only answers a freshness
question about the file bodies. The stored engine and version help explain
differences in pagination. Inspect the actual output, especially page breaks,
figures and captions, before handing it over.

### What leaves the encrypted store?

The [exporter](pkg/reportdoc/export.go) can package project sources, assets,
a build README and an optional PDF. A source archive can contain material that
never appears in the rendered pages. Review the archive separately.

- Check the redaction setting for generated content. TeX escaping protects
  document syntax and does not remove sensitive information.
- Read authored prose and inspect images manually. The generator's text
  redaction does not cover everything a writer can put in a report.
- Treat exported files as separate copies. The database's encryption does
  not follow the PDF or ZIP out of the store.

[Sample report page](docs/img/report-pdf.png) · [Sync tests](pkg/reportdoc/sync_test.go) · [Export tests](pkg/reportdoc/export_test.go)

## Detection and verification

### Worked example: reviewing a coverage claim

Suppose a technique appears in the exercise plan and later appears in the
console's ATT&CK matrix. A reviewer wants to know whether the monitoring
system alerted. The matrix alone cannot answer that question.

```mermaid
flowchart TD
    Scope["Planned technique"] --> Event{"Matching audit event?"}
    Event -->|No| Planned["Record as planned only in this evidence set"]
    Event -->|Yes| Telemetry{"Relevant host records available?"}
    Telemetry -->|No| Unknown["Detection outcome unknown"]
    Telemetry -->|Yes| Match{"Correlated alert found?"}
    Match -->|Yes| Observed["Document alert ID and supporting events"]
    Match -->|No| Gap["Record the search window and missing alert"]
```

1. **Identify the event.** Compare the [planner](docs/img/planner.png) with
   the [audit log](docs/img/audit-log.png). Record the timestamp, actor, peer
   and technique identifier where available.
2. **Check the evidence source.** Identify the host, time zone and collection
   interval. A gap in collection limits the conclusion a reviewer can draw.
3. **Separate rule types.** A [Sigma rule](detection/sigma/) describes an
   event pattern. A [YARA rule](detection/yara/) matches content in an artifact.
   A file match cannot establish that a monitoring service received an event.
4. **Write a bounded conclusion.** For example, “The controller recorded the
   event. Host logs were unavailable for that interval. Whether an alert fired
   remains unknown.” Add links to the records a second reviewer can inspect.

### Browser and BOF detection coverage

The [third-party catalog](#platform-and-build-coverage) covers browser attacks,
process injection, Kerberos, surveillance, database attacks, situational
awareness, privilege escalation and development tooling. The table below lists
related Sigma rules. See the [third-party notices](THIRD-PARTY-NOTICES.md) for
licensing information.

| Review area | Rules in this repository |
| --- | --- |
| Browser profile integrity | [Preference changes](detection/sigma/browser_iwa_secure_prefs.yml) |
| Browser data access | [Cookie access](detection/sigma/browser_cookie_theft.yml) · [Process memory access](detection/sigma/browser_process_memory_scan.yml) |
| Process activity | [Process injection](detection/sigma/bof_process_injection.yml) |
| Authentication | [Kerberos activity](detection/sigma/kerberos_abuse_bof.yml) |
| Database activity | [SQL Server events](detection/sigma/mssql_bof_attack.yml) |
| Privacy-sensitive activity | [Screen and camera capture](detection/sigma/screen_webcam_capture.yml) |

For each rule, record the event source, the interval searched, the rule version
and any correlated alerts. A missing event source leaves a coverage question
open. Include benign examples when assessing false positives.

### Reading the test evidence

The [verification record](docs/wiki/Verification-Status.md) distinguishes four
levels. They apply to the specific behavior and platform named in each entry.

| Level | Evidence required | Limit |
| --- | --- | --- |
| Generated | Source or text was produced and checked | Compilation remains unproven. |
| Compiled | A build produced an artifact and its structure was checked | Runtime behavior remains unproven. |
| Executed | A run on the named platform produced an observed effect | Other environments need their own evidence. |
| Not implemented | The capability is explicitly absent | Exclude it from coverage claims. |

A test file describes a check. A dated result tied to a revision and platform
shows whether that check passed. The [threat model](docs/THREAT-MODEL.md)
documents assumptions that still require review.

## Project status

The following table links to the implementation and checks available in this
checkout. Workflow definitions describe what CI is configured to run. The badges
above link to those definitions and make no claim about the latest run.

| Area | Available here | Evidence or open question |
| --- | --- | --- |
| Go and Rust | [CI configuration](.github/workflows/ci.yml) | Check the relevant platform job before claiming runtime support. |
| Collaboration | [Engagement comparison tests](pkg/engsync/engsync_test.go) | [Multi-operator notes](docs/wiki/Multi-Operator.md) describe state that stays local. |
| Reporting | [PDF freshness tests](controller/reportcompile_test.go) | Check the stored build against the current sources. |
| Detection | [Security workflow](.github/workflows/security.yml) | Rule checks and fuzz tests cover different failure modes. Neither measures field false-positive rates. |
| Releases | [Release workflow](.github/workflows/release.yml) · [GoReleaser configuration](.goreleaser.yaml) · [published assets](https://github.com/BenjiTrapp/RaccoonsDen/releases/latest) | A release configuration alone cannot confirm publication — check the assets on the release itself. `v1.2.06` carries the `kitgen` binaries, archives, `.deb`/`.rpm` and `checksums.txt`; `ghcr.io/benjitrapp/raccoons-den:1.2.06` resolves to a `linux/amd64` + `linux/arm64` manifest. `checksums.txt` covers the goreleaser artifacts only, not the `kitgen` binaries. |
| Governance | [Code of conduct](CODE_OF_CONDUCT.md) · [Issue templates](.github/ISSUE_TEMPLATE/) · [Security policy](SECURITY.md) | Report vulnerabilities through the private channel in the security policy. |

### Documentation maintenance

The [wiki index](docs/wiki/Home.md) links to the Markdown sources in
[docs/wiki](docs/wiki/). The [offline edition](docs/wiki/raccoons-den-wiki.html)
bundles the rendered pages and Mermaid library in one HTML file. The same
content is published to GitHub Pages by `.github/workflows/pages.yml` at
<https://benjitrapp.github.io/RaccoonsDen/>.

With Python 3 and Pandoc available, run these commands from the repository root.
The first renders the pages without writing the output. The second updates
the offline edition.

```bash
python3 docs/wiki/build-wiki.py --check
python3 docs/wiki/build-wiki.py
```

## Behind the name

A young raccoon is called a *kit*. That gives `kitgen`, the project's kit
generator, its double meaning. The mesh agent takes its name from *Rascal*,
the raccoon in Sterling North's memoir and the [1969 film adaptation](https://en.wikipedia.org/wiki/Rascal_(film)).

## Contributing and license

- **Contributors** can find the Go version in [go.mod](go.mod), the Rust edition in [Cargo.toml](core-rs/Cargo.toml) and project conventions in the [contribution guide](CONTRIBUTING.md) and [code of conduct](CODE_OF_CONDUCT.md).
- **Security researchers** can report vulnerabilities privately through the [security policy](SECURITY.md).

[GNU GPL v3](LICENSE) · [Third-party notices](THIRD-PARTY-NOTICES.md)
