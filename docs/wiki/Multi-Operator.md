# Multi-Operator

Raccoon's Den has **no central team server** — yet several operators can work one
mesh together. This page is the operator-facing manual for that collaboration
layer; the full design + adversarial security review lives in
[`docs/MULTI_OPERATOR.md`](../MULTI_OPERATOR.md).

Two independent capabilities make up "multi-operator":

1. **Operator chat + presence** (`pkg/opchat`) — see and talk to the other
   operators on the mesh.
2. **Engagement sync** (`pkg/engsync`) — keep every operator's controller on the
   *same* active engagement ("Engagement Refresh" / `eng-sync` / `eng-adopt`).

Both ride the mesh itself — there is nothing new to stand up.

---

## The model — why it already worked

Multi-operator *deployment* was always possible: `pkg/signing.publicKeyB64` is a
**comma-separated** set of trusted operator pubkeys (`k1,k2,…`), and every rascal
verifies each signed command/BOF against the whole set. So you bake all operators'
public keys into the rascals, and each operator runs **their own** controller +
rascal-daemon on the shared `--psk` mesh, signing with **their own** private key.
Authorization is per-operator Ed25519 signing, not a shared login.

What was missing — and what this layer adds — is operators being able to **see and
talk to each other**, and to **converge on the same engagement**.

```
 operator A ──┐                         ┌── operator B
 (own key)    │                         │   (own key)
  controller  │      libp2p mesh        │   controller
      │       │   (GossipSub relay)     │       │
   IPC│       ▼                         ▼       │IPC
  rascal-daemon ── rascal ── rascal ── rascal-daemon
   (chat pub)     (relay)   (relay)    (chat pub)
```

Relay rascals hold **no** operator key: they forward the collaboration traffic but
cannot author it or read group-sealed chat bodies.

---

## Operator chat + presence

Sign in, then click **💬 Chat** in the operator console header (`graph.gohtml`).

![Operator Chat — two operators online with live presence roster](../img/operator-chat.png)

- **Chat** — a shared scrollback log across all signed-in operators, with an unread
  badge in the header.
- **Presence roster** — who is online, by display handle.
- **Crowned operators** — in the topology graph, any node that maps to a signed-in
  operator is **crowned (👑)** with a gold ring and its verified handle, so "human
  operator vs. relay rascal" reads at a glance. (Purely additive; an absent roster
  just means no crowns.)

**Security posture (summary — full detail in [`docs/MULTI_OPERATOR.md`](../MULTI_OPERATOR.md) §3):**

- Every chat/presence message is **Ed25519-signed** and bound to the author's **KID**
  (`signing.OperatorID`), verified against the *specific* trusted key — one operator
  cannot author under another's identity.
- Chat **bodies are group-sealed to the operator set** (NaCl secretbox content key
  wrapped to each operator's X25519 key, ephemeral sender ⇒ forward secrecy). A
  captured rascal PSK **cannot** decrypt chat.
- An **outer PSK seal** (domain-separated `keyderiv.Key32(psk,"opchat")`) hides even
  presence + framing from an off-mesh observer, and follows a live `rotate-psk`.
- **Fail-closed:** a keyless build cannot sign in, so the channel is effectively
  disabled.

> **Residual (by design):** **presence** metadata — *who is online and when* — is
> relay-rascal-visible (it is not group-sealed, to avoid a key-distribution
> chicken-and-egg). Only chat **content** is operator-only. Without a `--psk`
> (dev mode) presence + framing are in the clear and `opchat` **warns loudly**.

The chat/presence IPC verbs (`chat-send` / `chat-poll`) are **local daemon
commands**, not peer commands — they carry no ATT&CK mapping and do not touch the
peer-command coverage tripwire.

---

## Engagement sync ("Engagement Refresh")

Two operators can drift onto different engagements (different scope, ROE, audit
routing). Engagement sync keeps each controller's **active engagement identity** in
step so the team shares one fixed state.

Only the engagement **head** travels — `Name`, `Status`, `Operator`, `Scope`, an
owner KID and a version. The engagement's `keys/` directory and every secret **never
leave** the controller (OpSec leitplanke). Transport is a **direct PSK-derived
libp2p stream** (`/rd-engsync/…`), group-sealed to the operator key set and
Ed25519-signed per KID — deliberately **not** GossipSub, to keep the footprint
minimal and avoid a new wire `MessageType`.

*Figure — the head-only sync and the one state-changing step (`eng-adopt`); secrets
never leave either controller.*

```mermaid
sequenceDiagram
    participant A as Operator A<br/>(owns the engagement)
    participant B as Operator B

    Note over A,B: direct PSK-derived libp2p stream /rd-engsync/…<br/>group-sealed + Ed25519-signed per KID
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
| `eng-sync` | — | Show the engagement-sync view: your local head plus each peer operator's engagement and how it compares — **in-sync** / **different-engagement** / **owner-conflict** / **no-local-engagement**. Read-only. |
| `eng-adopt` | `<engagement-name>` | **Join** the engagement a peer operator owns: adopt their head (inheriting the owner ⇒ reaching the shared fixed state), materialise the engagement locally (creating the on-disk tree with the adopted scope if absent), and switch to it as your active session. |

### Web UI

**Settings ▸ Engagement** surfaces the same view: alongside your local engagements,
an **Operator sync** section lists each peer's engagement (peer / engagement / owner
/ version / class) with a mismatch or ✓ in-sync badge. When a peer is on an
engagement you are not, an **Adopt** button (`POST /api/engagement/adopt`) joins it.
`GET /api/engagement` folds the daemon's sync view under a `sync` key so a peer's
engagement is visible even before it exists locally.

### Classification

- **in-sync** — same engagement + same owner as the peer (the fixed state).
- **different-engagement** — the peer is on another session (disjoint work).
- **owner-conflict** — same name, different owner (two operators created it
  independently); adopt to converge.
- **no-local-engagement** — you have none active; the peer's head is advertised for
  you to adopt.

> **Rest-gap (honest):** engagement **ownership is not persisted across a controller
> restart** (Tier 2) — after a restart, re-`eng-adopt` to re-inherit the owner. Only
> Name/Status/Operator/Scope are synced; per-engagement notes/queue/BlueCheck state
> stay local to each operator.

---

## Verified handles (optional)

The `--op-name` handle is a **self-reported** display label. To bind handles to keys
so they cannot be spoofed in the roster/chat/attribution, bake a **KID→label
registry** alongside the operator pubkeys (KID = `signing.OperatorID(<pub>)`):

```
-ldflags "-X internal/sync-mesh/pkg/signing.publicKeyB64=<opA_pub>,<opB_pub> \
          -X internal/sync-mesh/pkg/signing.operatorLabels=<opA_kid>:alice,<opB_kid>:bob"
```

A registered operator's label then **overrides** any self-reported name and the UI
marks it verified (✓). Unregistered keys keep the free-form, clearly-unverified
handle.

---

## Try it — `demos/multi-operator/demo_multiplayer.sh`

The two-operator companion to `docker-live-demo.sh`. On every start it generates a
**fresh Ed25519 keypair per operator**, bakes **both** pubkeys + the `KID→label`
registry into the binaries, prints both keypairs, and brings up on one PSK-private,
DHT-bootstrapped mesh:

- **two operators** (`op-alice`, `op-bob`) — each a rascal daemon + graph UI, signed
  in with its own key (written over stdin, never on argv), on its own port
  (`$PORT_A`=8666 / `$PORT_B`=8667);
- **N relay-only rascals** — on the mesh, not signed in; they relay the chat topic
  but hold no operator key, so group-sealed chat stays unreadable to them.

```
./demos/multi-operator/demo_multiplayer.sh [start|stop|status|keys]
```

Open both UIs, chat between them (each roster shows the other with a ✓), then set an
engagement on one and `eng-adopt` it on the other to watch both sides converge to
**in-sync**.

_Source: `pkg/opchat/`, `pkg/engsync/`, `controller/engagement.go`, `controller/graph.go`,
`rascal/main.go`, `static/graph.gohtml`. Full design + security review:
[`docs/MULTI_OPERATOR.md`](../MULTI_OPERATOR.md)._
