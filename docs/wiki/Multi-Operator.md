# Multi-Operator

Raccoon's Den has no central team server, but several operators can work one mesh together. This page covers the operator-facing collaboration layer; the full design and security review is in [`docs/MULTI_OPERATOR.md`](../MULTI_OPERATOR.md).

Two independent capabilities make up multi-operator:

1. **Operator chat + presence** (`pkg/opchat`) — see and talk to other operators on the mesh.
2. **Engagement sync** (`pkg/engsync`) — keep every controller on the same active engagement ("Engagement Refresh" / `eng-sync` / `eng-adopt`).

Both ride the mesh itself; nothing new is deployed.

## Deployment model

`pkg/signing.publicKeyB64` is a comma-separated set of trusted operator pubkeys (`k1,k2,…`), and every rascal verifies each signed command/BOF against the whole set. Bake all operators' public keys into the rascals; each operator runs their own controller + rascal daemon on the shared `--psk` mesh, signing with their own private key. Authorization is per-operator Ed25519 signing, not a shared login.

```
 operator A ──┐                         ┌── operator B
 (own key)    │                         │   (own key)
  controller  │      libp2p mesh        │   controller
      │       │   (GossipSub relay)     │       │
   IPC│       ▼                         ▼       │IPC
  rascal-daemon ── rascal ── rascal ── rascal-daemon
   (chat pub)     (relay)   (relay)    (chat pub)
```

Relay rascals hold no operator key: they forward collaboration traffic but cannot author it or read group-sealed chat bodies.

## Operator chat + presence

Sign in, then open **Chat** in the operator console header (`graph.gohtml`).

![Operator Chat — two operators online with live presence roster](../img/operator-chat.png)

- **Chat** — a shared scrollback log across all signed-in operators, with an unread badge in the header.
- **Presence roster** — who is online, by display handle.
- **Crowned operators** — in the topology graph, a node mapped to a signed-in operator is crowned with a gold ring and its verified handle, distinguishing "human operator" from "relay rascal". An absent roster simply means no crowns.

### Security posture

- Every chat/presence message is **Ed25519-signed** and bound to the author's KID (`signing.OperatorID`), verified against the specific trusted key, so one operator cannot author under another's identity.
- Chat bodies are **group-sealed to the operator set** (NaCl secretbox content key wrapped to each operator's X25519 key, ephemeral sender ⇒ forward secrecy). A captured rascal PSK cannot decrypt chat.
- An **outer PSK seal** (domain-separated `keyderiv.Key32(psk,"opchat")`) hides presence and framing from an off-mesh observer, and follows a live `rotate-psk`.
- **Fail-closed:** a keyless build cannot sign in, so the channel is effectively disabled.

**Residual (by design):** presence metadata — who is online and when — is relay-rascal-visible (it is not group-sealed, to avoid a key-distribution chicken-and-egg). Only chat content is operator-only. Without a `--psk` (dev mode) presence and framing are in the clear and `opchat` warns.

The chat/presence IPC verbs (`chat-send` / `chat-poll`) are local daemon commands, not peer commands: they carry no ATT&CK mapping and do not touch the peer-command coverage tripwire.

## Engagement sync

Two operators can drift onto different engagements (different scope, ROE, audit routing). Engagement sync keeps each controller's active engagement identity in step.

Only the engagement **head** travels — `Name`, `Status`, `Operator`, `Scope`, an owner KID and a version. The engagement's `keys/` directory and every secret never leave the controller. Transport is a direct PSK-derived libp2p stream (`/rd-engsync/…`), group-sealed to the operator key set and Ed25519-signed per KID — deliberately not GossipSub, to keep the footprint minimal and avoid a new wire `MessageType`.

```mermaid
sequenceDiagram
    participant A as Operator A<br/>(owns the engagement)
    participant B as Operator B

    Note over A,B: direct PSK-derived stream /rd-engsync/…<br/>group-sealed + Ed25519-signed per KID
    A->>B: head (Name, Status, Operator, Scope, owner KID, version)
    B->>B: eng-sync — compare to local head
    Note over B: in-sync / different-engagement /<br/>owner-conflict / no-local-engagement
    B->>A: eng-adopt <engagement-name>
    A->>B: head (same fields, re-sent)
    B->>B: adopt head, inherit owner,<br/>materialise engagement tree if absent,<br/>switch active session
```

### Commands (REPL)

| Command | Args | Description |
|---|---|---|
| `eng-sync` | — | Show the engagement-sync view: your local head plus each peer operator's engagement and its classification. Read-only. |
| `eng-adopt` | `<engagement-name>` | Join the engagement a peer owns: adopt their head (inheriting the owner), materialise the engagement locally (creating the on-disk tree with the adopted scope if absent), and switch to it as the active session. |

### Web UI

**Settings ▸ Engagement** shows the same view: alongside local engagements, an **Operator sync** section lists each peer's engagement (peer / engagement / owner / version / class) with a mismatch or in-sync badge. When a peer is on an engagement you are not, an **Adopt** button (`POST /api/engagement/adopt`) joins it. `GET /api/engagement` folds the daemon's sync view under a `sync` key so a peer's engagement is visible even before it exists locally.

### Classification

| Class | Meaning |
|---|---|
| **in-sync** | Same engagement and same owner as the peer. |
| **different-engagement** | The peer is on another session (disjoint work). |
| **owner-conflict** | Same name, different owner (two operators created it independently); adopt to converge. |
| **no-local-engagement** | You have none active; the peer's head is advertised for adoption. |

**Rest-gap:** engagement ownership is not persisted across a controller restart — after a restart, re-`eng-adopt` to re-inherit the owner. Only Name/Status/Operator/Scope are synced; per-engagement notes/queue/BlueCheck state stay local to each operator.

## Verified handles (optional)

The `--op-name` handle is a self-reported display label. To bind handles to keys, bake a KID→label registry alongside the operator pubkeys (KID = `signing.OperatorID(<pub>)`):

```
-ldflags "-X internal/sync-mesh/pkg/signing.publicKeyB64=<opA_pub>,<opB_pub> \
          -X internal/sync-mesh/pkg/signing.operatorLabels=<opA_kid>:alice,<opB_kid>:bob"
```

A registered operator's label overrides any self-reported name and the UI marks it verified (✓). Unregistered keys keep the free-form, unverified handle.

## Demo — `demos/multi-operator/demo_multiplayer.sh`

The two-operator companion to `docker-live-demo.sh`. On every start it generates a fresh Ed25519 keypair per operator, bakes both pubkeys and the KID→label registry into the binaries, prints both keypairs, and brings up the following on one PSK-private, DHT-bootstrapped mesh:

- **two operators** (`op-alice`, `op-bob`) — each a rascal daemon + graph UI, signed in with its own key (written over stdin, never argv), on its own port (`$PORT_A`=8666 / `$PORT_B`=8667);
- **N relay-only rascals** — on the mesh, not signed in; they relay the chat topic but hold no operator key, so group-sealed chat stays unreadable to them.

```
./demos/multi-operator/demo_multiplayer.sh [start|stop|status|keys]
```

Open both UIs and chat between them (each roster shows the other with a ✓), then set an engagement on one and `eng-adopt` it on the other to converge both to **in-sync**.

_Source: `pkg/opchat/`, `pkg/engsync/`, `controller/engagement.go`, `controller/graph.go`, `rascal/main.go`, `static/graph.gohtml`. Full design and security review: [`docs/MULTI_OPERATOR.md`](../MULTI_OPERATOR.md)._
