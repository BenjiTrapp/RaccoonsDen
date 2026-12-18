# Multi-Operator Support & Operator Chat

Evaluation and implementation of multi-operator collaboration for Raccoon's Den:
a feasibility assessment plus a working operator-to-operator chat + presence
channel, surfaced as a sticky card in the web console.

Branch: `feat/multi-operator-chat`.

---

## 1. Feasibility: was multi-operator already possible?

**Verdict: yes — the trust and transport fundamentals were already in place; only
the collaboration layer (presence + operator-to-operator messaging) was missing.**

What already supported multiple operators before this change:

| Layer | State | Evidence |
|---|---|---|
| **Operator trust** | Multiple operator keypairs can be trusted at once | `pkg/signing`: `publicKeyB64` is comma-separated (`k1,k2,…`); `OperatorCount()`; rascals verify every signed command/BOF against the whole set. |
| **Mesh topology** | Each operator runs their own controller + rascal-daemon node; several can join one mesh | `rascal/main.go` (libp2p node per daemon); `controller` is a thin IPC front-end that owns no identity. |
| **Concurrent UIs** | One daemon already accepts many controller connections and broadcasts events to all | `pkg/ipc` (`connections` map, `broadcast`). Note: that is multi-UI-on-one-node, not multi-operator. |

What was **missing** (and is what this change adds):

- **No operator presence** — no way to see which other operators are online.
- **No operator-to-operator communication** — the only "operator identity" was a
  daemon's own libp2p peer id; there was no op-to-op transport at all.

So genuine multi-operator *deployment* was already possible (bake several operator
pubkeys, each operator signs with their own key). What was absent was operators
being able to **see and talk to each other**. That is now provided.

---

## 2. What was added

A new **operator collaboration plane**: `pkg/opchat`.

- **Operator-to-operator text chat** with a scrollback log.
- **Live presence roster** (who is online, by display handle).
- **Sticky, draggable chat card** in the web console (`static/graph.gohtml`),
  cloned from the notepad archetype, with an unread badge in the header.
- **Crowned operator nodes in the topology graph** (`static/topology.gohtml`) —
  see below.

### Transport choice — why a separate GossipSub topic, not the wire codec

The mesh has two messaging planes:

1. the structured **wire codec** (`pkg/protocol`, `MessageType`-tagged, PSK-sealed) —
   the command/response feed; and
2. a **generic raw-JSON GossipSub** path (as used by `pkg/node.ResilienceGossip`
   on the `mesh-control` topic) that publishes arbitrary bytes to a dedicated
   topic, bypassing the wire codec entirely.

`opchat` uses **(2)**. This keeps operator chatter off the command feed and, more
importantly, avoids adding a new wire `MessageType` — an unknown wire byte decodes
as `MsgTypeCommand` on older peers (silent mis-decode), so extending that table is
a backward-compat hazard best avoided for a side channel.

### Topology

```
 operator A ──┐                         ┌── operator B
 (signs in)   │                         │   (signs in)
  controller  │      libp2p mesh        │   controller
      │       │   (GossipSub relay)     │       │
   IPC│       ▼                         ▼       │IPC
  rascal-daemon ── rascal ── rascal ── rascal-daemon
   (opchat pub)   (relay)   (relay)    (opchat pub)
```

Every node runs `opchat` and **subscribes to the topic so rascals relay it** —
that is what lets two operators who are only *transitively* connected (through
victim rascals) still reach each other. Only a **signed-in operator** actually
publishes chat/presence; a rascal holds no operator private key and can only relay.

#### Crowned operator nodes in the topology graph

The topology graph (`static/topology.gohtml`, `/api/topology`) is a **pure libp2p
peer-connectivity view**: every node is just a peer ID + subnet, and from libp2p's
perspective an operator is *indistinguishable* from a relay rascal — both are rascal
daemons on the mesh. So "which of these nodes is the other human operator?" was not
answerable from the graph alone; operator identity lived only in the chat roster.

The graph now cross-references the two planes on the client: it fetches `/api/chat`
alongside `/api/topology` and matches each topology node's `id` against the opchat
roster/`me` **`op`** field — **the same libp2p peer ID appears in both**. Any node
that maps to a signed-in operator is **crowned (👑)**, gets a gold ring, and shows
its **verified handle (`bob ✓`)** instead of a truncated peer ID (label + tooltip).
Self is crowned too (additionally flagged `is_self`), so "operator vs. rascal" reads
as one consistent visual language. Purely additive and best-effort: an absent or
failed roster fetch just means no crowns, never a broken graph — nothing on the mesh
plane changes.

---

## 3. Security model (honest)

- **Authenticity (with per-operator identity binding)** — every chat/presence
  message is **Ed25519-signed** with the operator's private key and carries a **KID**
  (`signing.OperatorID` — the first 16 hex of SHA-256 of the operator's public key).
  `valid()` verifies the signature against the **one** trusted key whose
  `OperatorID == KID` (`signing.VerifyBy`), not merely "any trusted key". So a holder
  of one operator key **cannot** author under another operator's identity, and the
  roster is keyed by KID (an operator can't squat another's slot). Only an
  authenticated operator can post or appear in the roster; a rascal cannot forge or
  author. Unsigned/invalid/mismatched-KID messages are dropped. A freshness window
  (`+120s / −60m`) plus id-dedup guards against replay.
- **Confidentiality (two layers)** —
  - **Operator-only chat content (H2)** — a chat's **body** is group-sealed to the
    operator set: a fresh content key seals the text (`secretbox`) and is wrapped to
    **each** trusted operator's X25519 key with a NaCl **anonymous sealed box**
    (ephemeral sender ⇒ forward secrecy). The X25519 keys are derived from the baked
    **Ed25519** operator pubkeys (birational map, `signing.GroupRecipients` /
    `OwnX25519`) — same trust anchor, no key distribution. **Rascals hold no operator
    private key, so they relay but cannot decrypt chat.** Presence is **not**
    group-sealed (stays rascal-visible; see residual below).
  - **Outer PSK seal** — the whole message is additionally sealed with **NaCl
    secretbox** under a PSK-derived key (`keyderiv.Key32(psk,"opchat")`,
    domain-separated from the wire envelope's `"envelope"` label), hiding even
    presence and framing from an **off-mesh** observer and keeping the channel
    indistinguishable from the rest of the PSK-private GossipSub traffic.
- **Topic** — PSK-derived (`opchat/<hex>` via `keyderiv.IDHex(psk,"opchat-topic")`),
  computed directly rather than via `node.DeriveTopic` (which ignores its label
  argument under a PSK and would collide with the main feed topic).
- **Fail-closed** — a keyless build cannot sign in, so `signing.Verify` rejects
  everything and the channel is effectively disabled — consistent with the rest of
  the framework's operator-trust posture.

### Residual (post-H2)

Chat **content** is now operator-only (group-sealed; a captured rascal PSK no longer
decrypts it). What a PSK holder / relaying rascal **can** still see is **presence
metadata** — operator handles + KIDs, i.e. *who is online and when* — because
presence is deliberately not group-sealed (it avoids a key-distribution
chicken-and-egg and is far less sensitive than message bodies). Also: chat is
delivered to the trusted-operator key set regardless of liveness, but a node that
receives a chat while **not signed in** cannot read it and does **not** backfill
after signing in. From a defender's wire view the channel remains indistinguishable
from the rest of the PSK-private GossipSub traffic (no new IOC).

---

## 3a. Security review of the multi-operator concept (ranked by criticality)

An adversarial review of the collaboration plane (`pkg/opchat`), the operator
trust model (`pkg/signing`), the attribution wiring, and the IPC surface. Each
item notes whether it is code-confirmed and, where relevant, the test that pins
it. Scale: **High** (breaks a security property attackers can reach) → **Low**
(hardening / defense-in-depth / misconfig).

### HIGH

**H1 — No per-operator identity binding: any trusted operator can impersonate any
other; one leaked operator key impersonates the whole team.** — ✅ **FIXED.**
_Was: any trusted key could author as any operator (`signing.Verify` returned on the
first matching key; `Op`/`Name` were unbound to the signer)._ **Fix shipped:** each
message now carries a **KID** = `signing.OperatorID(pubkey)` (first 16 hex of
SHA-256), included in `signable()`, and `valid()` verifies via `signing.VerifyBy(KID,
…)` against the **specific** trusted key whose `OperatorID == KID` — not "any trusted
key". The presence roster is keyed by KID, so an operator cannot occupy or hijack
another's slot regardless of the `Op`/`Name` they claim. A holder of one operator key
therefore can no longer author under another operator's identity; single-key
compromise no longer yields team-wide impersonation (it impersonates only that one
key). Fail-closed is preserved: a keyless build has no key with any KID, so
`VerifyBy` rejects everything. _Pinned by `pkg/opchat`
`TestSecurity_IdentityBindingRejectsCrossKeyForgery` (cross-key forgery rejected,
honest self-KID accepted) + `TestRosterKeyedByIdentity`._
_Residual:_ non-repudiation is still only as strong as private-key custody. The
handle (`Name`) can now be bound to the key via the M1 label registry (verified ✓);
without a registered label it stays a free-form self-report — but identity/authorship
is cryptographically bound to the key regardless.

**H2 — Operator chat confidentiality rested on the shared mesh PSK; every rascal
could decrypt it.** — ✅ **FIXED (chat content).**
_Was: `sealKey = KDF(PSK)` and every node — incl. rascals on victim hosts — held the
PSK, so capturing any implant decrypted all operator chat._ **Fix shipped:** chat
bodies are now **group-sealed to the operator set**. Each message uses a fresh
content key (secretbox) whose key is wrapped to **every** trusted operator's X25519
public key via a NaCl **anonymous sealed box**; the X25519 keys are derived from the
baked **Ed25519** operator pubkeys (birational map — `signing.GroupRecipients` /
`OwnX25519`), so no key exchange/distribution is needed and the encryption identity
== the signing identity (KID). Rascals hold no operator private key ⇒ they are not in
the wrap map and **cannot decrypt**, though they still relay. The anonymous box uses
an **ephemeral sender key per message ⇒ forward secrecy** (also partially closes M2
for chat). The inner group layer is independent of and nested under the outer PSK
seal, so chat content is protected even in no-PSK dev mode (partially closes L3).
_Pinned by `pkg/opchat` `TestGroupSealOpen_OperatorOnly`,
`TestDecryptBody_RequiresSignedIn`, `pkg/signing`
`TestGroupKeyDerivationCorrespondence`, and the live
`TestLive_TwoOperatorChatOverMesh` (a relaying rascal sees presence but its chat log
stays empty)._
_Residual:_ **presence** metadata (who is online: handles/KIDs) is still
rascal-visible by design — only chat **content** is operator-only. See §3 residual.

### MEDIUM

**M1 — Attribution (audit `Actor` / note `Operator` / `--op-name`) was unverified
self-report.** — ✅ **addressed (verified handle from key)**, with the shared audit
log left as a documented rest-gap.
_Was: the handle came from the free-form `--op-name` flag with no crypto binding to
the signing key, so a malicious operator could display/attribute under a colleague's
handle._ **Fix shipped:** an optional **KID→label registry** (`signing.OperatorLabel`,
baked via `-ldflags -X …signing.operatorLabels=<kid>:alice,<kid>:bob`). When a
signed-in operator's KID has a registered label, that **key-bound** label is the
canonical handle: opchat resolves the DISPLAY handle from the authenticated KID
(`resolveHandle` in `Snapshot`/roster) so a registered label **overrides** the
self-reported `Name` on the wire, and the UI marks it verified (✓). Attribution
follows: the daemon's `op-name` reply (which the controller stamps onto audit
`Actor` / note `Operator`) returns the verified label via `OpChat.ResolvedName()`
when available. Unregistered keys fall back to today's free-form, clearly-unverified
behaviour, so the feature is opt-in and never weakens the fail-closed key trust.
_Pinned by `pkg/signing` `TestOperatorLabel_RegistryLookup` and `pkg/opchat`
`TestResolveHandle_VerifiedFromKey`, `TestResolvedName_FollowsSignIn`,
`TestRosterResolvesVerifiedHandle_DefeatsDisplayImpersonation` (a presence claiming a
colleague's handle still displays under the label bound to its KID)._
**Rest-gap:** the second half of the original fix — a **shared, tamper-evident
append-only audit log** across operators — is a substantial distributed-log subsystem
(transport, ordering, integrity/merge) and is deliberately NOT built; each operator's
audit log stays local. Non-repudiation also remains only as strong as private-key
custody. Both are documented, not silently assumed.

**M2 — The outer PSK seal key was pinned to the boot PSK and survived `rotate-psk`.**
— ✅ **addressed** (seal-key rotation), with a documented topic rest-gap.
Two parts, both now handled honestly:
- **Chat-content forward secrecy** — closed by H2: the inner group layer uses an
  ephemeral sender key per message, so a later operator-key compromise cannot
  retro-decrypt captured chat.
- **Outer seal follows `rotate-psk`** — `pkg/protocol` now fires a `RotationCallback`
  on every applied rotation (both the initiator's `RotateMeshPSK` and an inbound
  notice via `handleRotation` → `applyRotation`), and the rascal wires it to
  `OpChat.RotateSeal` (`proto.SetRotationCallback(opChat.RotateSeal)`). opchat
  re-derives its outer seal key from the new PSK, keeps the outgoing key openable for
  the **same grace window** (mirrors `RotatingEnvelope`; `open()` tries current then
  the grace key), then drops it. So the channel no longer desyncs across a live
  rotation, and the outer layer over presence tracks the current PSK.

**Rest-gap (shared with the wire envelope, per the honesty contract in
`pkg/protocol/rotation.go`):** only the seal KEY rotates. `oc.topic` is PSK-derived
and is **not** re-joined on rotation — the whole mesh stays on its boot-derived
topics/protocol IDs, exactly as the wire does (a true topic hot-swap needs a
coordinated re-Join across every node and is deliberately unbuilt). Presence content
itself is still PSK-visible by design (rascals relay it); M2 was about key *lifecycle*,
not making presence operator-only.

### LOW

**L3 — No-PSK "dev mode" is fail-open for confidentiality.** — ✅ **addressed.**
`psk==""` → `sealed=false` (no outer seal) on the fixed topic `opchat/1.0.0`. Since
H2, chat **content** is still group-sealed to the operator set even without a PSK, so
message bodies are never cleartext; what remains exposed without a PSK is **presence**
metadata and message framing to an on-path observer. `New()` now **warns loudly**
(`logger.Warn`) whenever it starts unsealed, spelling out that presence/framing are in
the clear and that a real deployment must set `--psk` / `$MESH_PSK`. Per framework
posture (warnings, not refusals) it does not hard-refuse — the dev path stays usable,
just never silent.

**L4 — Unbounded `Name`/`Op` fields.** — ✅ **FIXED** (alongside H1). `valid()` now
caps `Name` (`maxNameLen` 64) and `Op` (`maxOpLen` 128) in addition to `Text` (4096);
over-length messages are dropped. (No XSS regardless: the console renders chat via
`textContent`, verified.)

**L5 — Replay window + dedup-set full reset.** — ✅ **addressed (hardened).**
ID-dedup (`seen`) already blocked replay; the two rough edges are now fixed: (a)
`pruneSeenLocked` evicts the **oldest ids down to a low-water mark** (`seenLowWater`,
¾ of cap) instead of the old **full reset**, so it never briefly forgets every recent
id (which was the window in which a just-seen line could re-integrate as a duplicate);
(b) `pastSkew` — the replay/freshness window — is tightened from **60 min → 15 min**,
still generous for real inter-host clock skew but a far smaller replay horizon.
Presence replay stays neutralized by the 45 s roster TTL. _Pinned by
`TestPruneSeenEvictsOldestNotAll`._

**L6 — Topic-flood DoS by a mesh insider.** — ✅ **addressed (hardened).** A PSK
holder could publish correctly-sealed but bad-signature messages, forcing an Ed25519
verify on every node. Now a per-origin **fixed-window rate limiter** (`rateLimiter`,
`rlPerWindow`=40 / `rlWindow`=10 s, keyed by the GossipSub origin peer) drops a
flooder's excess **before** any crypto (secretbox open + verify); each origin has an
independent budget, so one flooder cannot starve honest operators, and the per-origin
table is memory-bounded (`rlMaxOrigins`). This layers under GossipSub peer-scoring
(transport) as a cheap in-process second line. _Pinned by
`TestRateLimiterPerOriginWindow` + `TestRateLimiterNilAllowsAll`._

### Verified NOT vulnerable (good posture)

- **No stored XSS in the operator console** — chat `Name`/`Text` and the new note/audit
  attribution are rendered with `textContent`/`escHtml`, never raw `innerHTML`.
- **Operator private key never logged or sent** — only the detached signature travels;
  `keyFn()` output is used locally to sign and the debug logs carry error strings only.
- **Fail-closed** — a keyless build has no trusted keys, so `signing.Verify` rejects
  everything and the channel is effectively disabled.
- **No secretbox nonce reuse** — each `seal()` draws a fresh 24-byte crypto-random nonce.
- **Topic derivation** avoids the `DeriveTopic` label-collision (own HKDF label).
- **IPC** — `chat-poll`/`chat-send` ride the existing per-user `0600` control socket;
  local access already equals operator control (pre-existing boundary, not opchat-specific).

### Priority order for fixes

1. ~~**H1** identity-binding~~ — ✅ **done** (per-operator KID + `VerifyBy`; roster
   keyed by KID; also closed **L4** length caps).
2. ~~**H2** operator-only group key~~ — ✅ **done** (chat content group-sealed to the
   operator X25519 set; rascals removed from the chat-confidentiality TCB; ephemeral
   sender ⇒ partial **M2** + **L3** for chat content).
3. ~~**M2** outer-layer seal-key rotation~~ — ✅ **done** (protocol `RotationCallback`
   → `OpChat.RotateSeal`; outgoing key openable through the same grace window; topic
   re-Join left as the shared documented rest-gap).
4. ~~**M1** attribution hardening~~ — ✅ **done** (verified handle from key via the
   `signing.operatorLabels` KID→label registry; display + attribution resolve from
   the authenticated KID; shared append-only audit log left as a documented rest-gap).
5. ~~Remaining **Low** items~~ — ✅ **done**: L3 (loud unsealed warning), L5 (oldest-
   first dedup eviction + `pastSkew` 60m→15m), L6 (per-origin rate limit before the
   verify). **All ranked review items are now addressed** (H1, H2, M1, M2, L3–L6);
   remaining residuals are the documented rest-gaps (topic re-Join on rotation;
   shared tamper-evident audit log) and posture notes (presence PSK-visible by
   design; non-repudiation = key custody).

---

## 4. How to run multi-operator + chat

1. Generate one keypair per operator; bake **all** public keys into every rascal
   and each operator's build:
   `-ldflags "-X internal/sync-mesh/pkg/signing.publicKeyB64=<opA_pub>,<opB_pub>"`.
2. Each operator runs their daemon on the same mesh (shared `--psk`, reachable via
   bootstrap/DHT). Give each a handle: `--op-name alice` / `--op-name bob`
   (defaults to a short node id).
3. In each operator's console: sign in with **their own** private key, click
   **💬 Chat** in the header. The roster shows who is online; messages are shared.

Rascals need no flag — they relay the topic automatically once on the mesh.

**Optional — verified handles (M1).** The `--op-name` handle is self-reported. To
bind handles to keys so they cannot be spoofed, bake a KID→label registry alongside
the keys (KID = `signing.OperatorID(<op_pub>)`):
`-ldflags "-X …signing.publicKeyB64=<opA_pub>,<opB_pub> -X …signing.operatorLabels=<opA_kid>:alice,<opB_kid>:bob"`.
A registered operator's label then overrides any self-reported name in the roster,
chat and attribution (audit/notes), and the UI marks it verified (✓). Keys without a
label keep the free-form, unverified handle.

---

## 5. Surfaces touched

| Layer | File | Change |
|---|---|---|
| Collaboration plane | `pkg/opchat/opchat.go` | Chat/presence over a PSK-derived GossipSub topic; sign+outer-seal; **per-operator KID identity binding**; roster keyed by KID; **decrypts group-sealed chat bodies**; **outer seal key rotates with `rotate-psk` (`RotateSeal`, grace window)**; **verified display handle resolved from KID (`resolveHandle`/`ResolvedName`, M1)**; ring-buffer log; snapshot. |
| Verified operator handles | `pkg/signing/labels.go` (new) | Optional baked KID→label registry (`operatorLabels` ldflags); `OperatorLabel`/`AddOperatorLabel` — key-bound handles that override self-reported `--op-name` (M1). |
| Flood guard | `pkg/opchat/ratelimit.go` (new) | Per-origin fixed-window `rateLimiter`, checked in `consume` before secretbox/verify (L6). |
| Live PSK rotation hook | `pkg/protocol/protocol.go`, `rascal/main.go` | `RotationCallback` fired from `applyRotation`; `SetRotationCallback` wires `OpChat.RotateSeal` so opchat's outer seal follows the wire rotation (M2). |
| Operator group crypto | `pkg/opchat/groupcrypto.go` (new) | `groupSeal`/`groupOpen` — H2 operator-only chat encryption (secretbox content key + per-operator anonymous sealed box). |
| Operator identity + group keys | `pkg/signing/signing.go`, `pkg/signing/group.go` (new) | `OperatorID`/`OperatorIDForPrivate` + `VerifyBy(id,…)` (KID binding); `GroupRecipients`/`OwnX25519` (Ed25519→X25519 birational map via `filippo.io/edwards25519`). |
| Tests | `pkg/opchat/*_test.go`, `pkg/signing/{group,labels}_test.go`, `pkg/protocol/rotation_test.go` | signature-verify (tamper/unsigned/stale/**missing+mismatched KID**), **cross-key forgery rejected**, **roster keyed by identity**, **group seal/open operator-only**, **key-derivation correspondence**, **live 3-node mesh (rascal relays, can't read)**, **seal-key rotation grace/expiry + callback fired (M2)**, **verified-handle registry + display-impersonation defeated (M1)**, **oldest-first dedup eviction (L5)**, **per-origin rate limit (L6)**, dedup, TTL, log cap. |
| Operator key access | `pkg/protocol/protocol.go` | `PrivateKeyB64()` getter (read live, never logged/sent). |
| Daemon | `rascal/main.go` | `--op-name` flag; start `opchat` next to `ResilienceGossip`; IPC commands `chat-poll` / `chat-send`; `op-name` returns the key-verified handle (M1). |
| Controller | `controller/graph.go` | `/api/chat` (GET poll, POST send). |
| Web UI | `static/graph.gohtml` | Header **Chat** button + unread badge; sticky/draggable chat card (CSS + markup); poll loop + send. |

`chat-poll` / `chat-send` are **local IPC daemon commands** (like `id`, `sign`,
`auth-status`), not peer commands — they carry no MITRE ATT&CK mapping and do not
touch the peer-command coverage tripwire.

---

## 6. Testing done

- `go test ./pkg/opchat/ ./pkg/signing/` — green: crypto roundtrip, auth, identity
  binding / cross-key forgery rejection, roster-by-KID, **operator-only group
  seal/open**, **Ed25519→X25519 derivation correspondence**, dedup, TTL, ring cap.
- Live E2E (`TestLive_TwoOperatorChatOverMesh`) — **real** 3-node libp2p GossipSub
  mesh: two operators exchange chat both ways with KID attribution, cross-key forgery
  rejected on the wire, and a **relaying rascal sees presence but its chat log stays
  empty** (H2). ~2.6s, non-flaky; skipped under `-short`.
- More live E2E (`pkg/opchat/live_multiplayer_test.go`, all skipped under `-short`):
  - `TestLive_SealRotationFollowsAcrossMesh` — **M2 on the wire**: after a peer applies
    a rotation, an outgoing-key frame still decrypts via the grace key and a new-key
    frame via the current key, **without** the (PSK-derived) topic being re-joined.
  - `TestLive_VerifiedLabelsAcrossMesh` — **M1 on the wire**: a key-bound label
    overrides the self-reported `--op-name` in both the roster and the chat log.
  - `TestLive_SnapshotResolvesAndScrubs` — the poll payload drops sig/ciphertext,
    resolves each author's handle from the authenticated KID, and stamps `me`.
- More unit tests (`-short`-safe): `TestPruneSeenAgePassDropsStale` (L5 age pass),
  `TestRateLimiterMemoryBounded` (L6 `rlMaxOrigins` backstop).
- `go mod vendor` re-run to vendor `filippo.io/edwards25519`.
- `go vet ./controller/ ./rascal/ ./static/` — clean.
- `go test ./controller/` — green, including the ATT&CK coverage tripwire
  (`chat-*` correctly not treated as peer commands).
- `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./rascal/` — cross-compiles for
  the real deploy target.
- Chat JS block brace/paren/bracket balance verified.

---

## 7. Operator attribution (who did what)

With the same operator handle (`--op-name`, or a short node id when blank), work
is now attributed to its author across the surfaces where that is forensically
useful. The controller learns the handle once at startup via a read-only IPC
command (`op-name`, like `id` / `auth-status`) and stamps it going forward.

| Surface | Field | How it's wired |
|---|---|---|
| **Operator journal notes** | `Note.Operator` | Stamped on add in the web + CLI note handlers; preserved across edits. Rendered in the notes card (`&#x1F464; handle`) and in the exported report (Markdown header + HTML). |
| **Audit log** | `audit.Entry.Actor` | Auto-populated inside `Logger.Log` from a package-level `audit.Operator` var (mirrors `TechniqueMapper`) — **one wiring point, every existing call site attributed with no churn**. Rendered in the Operator-Log panel + the report Timeline (new "Operator" column). |

The handle is a **free-form display label, never a secret** — consistent with the
existing "operator label, never a secret" posture. Empty (lone/unnamed operator)
serializes away via `omitempty`, so single-operator output is unchanged.

### Test coverage

- **Unit** — `pkg/audit`: `Actor` auto-stamped from the `Operator` var, omitted
  when unset. `pkg/engagement`: note `Operator` roundtrips add→list, is preserved
  across an edit, and is omitted when absent; the report surfaces it in the notes
  header + a timeline "Operator" column (Markdown/HTML/JSON). `pkg/opchat`:
  `Name()` accessor + short-id fallback.
- **Integration** (`pkg/engagement/attribution_integration_test.go`) — an
  **in-process** run of the whole seam over a real unix-socket IPC roundtrip:
  a rascal `NewRascalServer` answers `op-name` (mirroring the daemon handler) →
  a `NewControllerClient` fetches the handle (the controller's startup step) →
  `audit.Operator` is set → a real audit entry is auto-attributed and a note is
  stamped → the generated report carries the handle in both timeline and notes.
  Only the two controller glue lines are inlined (they live in `package main` and
  can't be imported); every other package runs its production path.

  A *fully* end-to-end run (the real `handleCommand` switch + a live libp2p node
  behind `opchat`) would need the built binaries and a mesh — a heavier black-box
  test left as a follow-up. The transport + attribution seam that matters is
  covered in-process; the socket path is overridden per-test so it never collides
  with a running daemon.

### Deliberately NOT attributed (evaluated, rejected)

- **`pkg/logger` plain logs** — operational stdout/stderr diagnostics that get
  discarded (or shipped to syslog/EDR). An operator prefix there is pure clutter
  with no durable forensic value; the audit log is the record of record.
- **`cmdQueue.Source` (`web` / `repl`)** — this is *dispatch provenance* (which UI
  issued a command), an orthogonal axis to *operator identity*. Left as-is.

---

## 8. Not yet done (honest)

- **Live multi-node E2E** — ✅ **done in-process** (`pkg/opchat`
  `TestLive_TwoOperatorChatOverMesh`): two **real** libp2p nodes over actual
  GossipSub, two distinct trusted operator keys on a shared PSK-derived topic,
  running the full production path (sign → seal → publish → relay → open →
  `VerifyBy(KID)` → integrate). It asserts mutual roster presence keyed by KID,
  bidirectional chat with correct KID attribution, and live rejection of a
  cross-key forgery. The **containerised** run across *relaying rascals* is now
  shipped as `demos/multi-operator/demo_multiplayer.sh` (below).
- **Operator-only group key** — see the rest-gap in §3 (H2, next up).

---

## 9. Try it — `demos/multi-operator/demo_multiplayer.sh`

The two-operator companion to `docker-live-demo.sh`. On every start it generates a
**fresh Ed25519 keypair per operator**, bakes **both** public keys (comma-separated
`publicKeyB64`) **and** a `KID→label` registry (`operatorLabels`, M1) into the
binaries, and prints both keypairs in the same key block as the single-operator demo.

It brings up on one PSK-private, DHT-bootstrapped mesh:

- **two operators** (`op-alice`, `op-bob`) — each a rascal daemon + controller graph
  UI, **signed in with its own operator key** (via `sign -path`, key written over
  stdin so it never lands on a process argv), each on its own graph UI port
  (`$PORT_A`=8666 / `$PORT_B`=8667) so you can watch the shared chat/roster from both
  sides;
- **N relay-only rascals** (`$NODES`, default 3) — on the mesh, **not** signed in;
  they relay the operator-chat topic but hold no operator key, so the group-sealed
  chat bodies (H2) stay unreadable to them.

```
./demos/multi-operator/demo_multiplayer.sh [start|stop|status|keys]
```

Open both UIs and chat between them — each side's roster shows the other operator
with a ✓ (verified handle, bound to the signing key — M1).

### Optional add-ons (env toggles)

Both build a **cgo rascal** (the in-memory VNC-server BOF rides the `linux && cgo`
ELF loader — a static rascal cannot load it) on a glibc/Debian base running a
headless **Xvfb** desktop (xeyes/xclock/xlogo). They need a cgo cross-compiler
(`aarch64-`/`x86_64-linux-gnu-gcc` or `zig`); if none is found the node is skipped
with a warning and the rest of the demo still comes up. arm64 is the clean loader
path (amd64 carries a documented abs-32 relocation rest-gap).

- **`VNC_NODE=1`** — add one extra `vnc-target` **on the same mesh**. Right-click it
  in either operator's graph UI → **🖥 VNC Viewer (in-mem)** → pick the platform →
  **⚡ Open viewer**; the target's desktop streams into the browser, served from the
  rascal's memory (no viewer binary, nothing on disk).

- **`SEGMENT_NODE=1`** — add an **isolated second Docker network** (`$SEGMENT_NETWORK`,
  default `raccoon-segment`) holding its own `vnc-segment` target that has **no direct
  route to the operators**. A dual-homed **`pivot`** rascal sits on *both* networks and
  offers a **circuit relay** (`--relay`); the segment target bootstraps to the pivot and
  uses **`--auto-relay`** to reserve a circuit, so **either** operator can still reach it
  — and drive the in-mem VNC BOF — across the network boundary, entirely over the mesh.
  This exercises the mesh-first pivot / self-healing story (**P1/P3**) against a real
  second network:

  ```
  operators ── raccoon-multiplayer ── [pivot] ── raccoon-segment ── vnc-segment
  ```

  Prove the isolation while the peer is still live in both UIs:
  `docker exec vnc-segment ping -c1 op-alice` **fails** (no route), yet the VNC viewer
  works — the mesh routes it via the pivot's relay. *Honesty:* a sustained VNC stream
  over a circuit-relay hop is subject to the relay's resource limits; if a hole-punched
  direct path is not established the frame rate may drop. Reachability + control are the
  point being demonstrated. `VNC_NODE` and `SEGMENT_NODE` are independent — set either,
  or both.
