# Raccoon's Den

![Operator Console feature tour — mesh topology, command palette, engagement planning & threat intel, offensive tooling, and multi-operator chat](../img/tour.gif)

Raccoon's Den is a Purple Team C2 framework written in Go and Rust for authorized security exercises. Rascal agents form a peer network with no central team server; the Controller brings the exercise plan, operator activity, ATT&CK matrix and report editor together so Red and Blue can compare the activity record with independent host events and alerts.

> ⚠️ **For authorized security testing only.** Use exclusively against systems you have written permission to test, within an engagement's rules-of-engagement scope.

## Mesh model

Classic client–server C2 concentrates risk in one server:

```mermaid
graph TD
    C2["C2 Server<br/>Single Point of Failure"]
    C2 --> pc1[Computer]
    C2 --> pc2[Computer]
    C2 --> pc3[Computer]
    C2 --> pc4[Computer]
    C2 --> pc5[Computer]
```

Raccoon's Den uses a flat peer mesh with no center to seize or block:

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

## Status labels

Every capability in this wiki carries one of these labels:

| Label | Meaning |
|---|---|
| **Verified** | Implemented and exercised in code/tests (runtime claims scoped to the tested host/arch). |
| **Compile-only** | Builds/cross-compiles clean, not detonated end-to-end on the dev host. |
| **Rest-gap** | A deliberately documented residual gap. **Not** a working feature. |
| **Fallback** | A no-PSK / dev-only path. |

See [OpSec and Honesty Contract](OpSec-and-Honesty-Contract.md) for the ground rules.

## Key pages

- [Getting Started](Getting-Started.md) — build → key → implant → mesh → console.
- [Installation and Build](Installation-and-Build.md) — toolchain, garble, signing anchor.
- [Architecture](Architecture.md) — the serverless mesh model.
- [Recommendations & Deployment Playbook](Recommendations.md) — operating guidance.

## Binaries

| Binary | Role | Page |
|---|---|---|
| `rascal` | Implant / mesh node | [Rascal Agent](Rascal-Agent.md) |
| `controller` | Operator console (REPL, web UI, MCP) | [Controller](Controller.md) |
| `kitgen` | Air-gapped implant + engagement factory | [Evasion and Kit Generation](Evasion-and-Kit-Generation.md) |

## Feature map

| Area | Pages |
|---|---|
| Interface | [Command Reference](Command-Reference.md) · [Web UI](Web-UI.md) |
| Delivery | [Deployment Modes](Deployment-Modes.md) · [Staging and Crypto](Staging-and-Crypto.md) · [Living off Trusted Sites](Living-off-Trusted-Sites.md) |
| Networking | [Transport and Networking](Transport-and-Networking.md) · [Discovery and Bootstrap](Discovery-and-Bootstrap.md) |
| Tradecraft | [Stealth Modules](Stealth-Modules.md) · [BOFs](BOFs.md) · [Persistence](Persistence.md) · [Evasion and Kit Generation](Evasion-and-Kit-Generation.md) |
| Analysis | [Kubernetes Attack Paths](Kubernetes-Attack-Paths.md) · [Web Traffic Analysis](Web-Traffic-Analysis.md) |
| Blue team | [Detection Engineering](Detection-Engineering.md) |
| Governance | [OpSec and Honesty Contract](OpSec-and-Honesty-Contract.md) |

## Armory

Armory tracks component sources. Embedded tools and team-managed collections are distinct from the 14 external references in the catalog; a catalog entry describes a project only. Establishing what ran and what defenders observed requires evidence from the exercise.
