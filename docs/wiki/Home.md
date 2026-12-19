# Raccoon's Den

![Operator Console feature tour — mesh topology, command palette, engagement planning & threat intel, offensive tooling, and multi-operator chat](../img/tour.gif)

**Raccoon's Den** is a **Purple Team C2 Framework** built with Go and Rust for authorized security exercises. Rascal agents form a peer network without a central team server. The Controller brings the exercise plan, operator activity, ATT&CK matrix and report editor together. Red and Blue can compare the activity record with independent host events and alerts, then document their findings.

**Armory** tracks component sources. Embedded tools and team-managed collections are distinct from the 14 external references in the catalog. A catalog entry describes a project. Establishing what ran and what defenders observed requires evidence from the exercise.

> ⚠️ **For authorized security testing only.** Use exclusively against systems you have written permission to test, within an engagement's rules-of-engagement scope.

*Figure — Classic client–server C2 — one server is the single point of failure.*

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

*Figure — Raccoon's Den — a flat peer mesh with no center to seize or block.*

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

## The honesty contract

This wiki follows the project's honesty contract. Every capability is labelled:

- **Verified** — implemented and exercised in code/tests (runtime claims scoped to the tested host/arch).
- **Compile-only** — builds/cross-compiles clean, but not detonated end-to-end on the dev host.
- **Rest-gap** — a deliberately documented residual gap. **Not** a working feature.
- **Fallback** — a no-PSK / dev-only path.

The project asks contributors to provide paired detection content or explain gaps. Start with [OpSec and Honesty Contract](OpSec-and-Honesty-Contract.md) to calibrate trust in every other page.

## Start here

- **[Getting Started](Getting-Started.md)** — build → key → implant → mesh → console.
- **[Recommendations & Deployment Playbook](Recommendations.md)** — best practices before you point it at anything real.
- **[Installation and Build](Installation-and-Build.md)** — toolchain, garble, signing anchor.
- **[Architecture](Architecture.md)** — the serverless mesh model.

## The three binaries

| Binary | Role | Page |
|---|---|---|
| `rascal` | Implant / mesh node | [Rascal Agent](Rascal-Agent.md) |
| `controller` | Operator console (REPL, web UI, MCP) | [Controller](Controller.md) |
| `kitgen` | Air-gapped implant + engagement factory | [Evasion and Kit Generation](Evasion-and-Kit-Generation.md) |

## Feature map

**Interface** — [Command Reference](Command-Reference.md) · [Web UI](Web-UI.md)

**Delivery** — [Deployment Modes](Deployment-Modes.md) · [Staging and Crypto](Staging-and-Crypto.md) · [Living off Trusted Sites](Living-off-Trusted-Sites.md)

**Networking** — [Transport and Networking](Transport-and-Networking.md) · [Discovery and Bootstrap](Discovery-and-Bootstrap.md)

**Tradecraft** — [Stealth Modules](Stealth-Modules.md) · [BOFs](BOFs.md) · [Persistence](Persistence.md) · [Evasion and Kit Generation](Evasion-and-Kit-Generation.md)

**Analysis** — [Kubernetes Attack Paths](Kubernetes-Attack-Paths.md) · [Web Traffic Analysis](Web-Traffic-Analysis.md)

**Blue team** — [Detection Engineering](Detection-Engineering.md)

**Governance** — [OpSec and Honesty Contract](OpSec-and-Honesty-Contract.md)
