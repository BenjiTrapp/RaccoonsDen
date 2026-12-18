# Recommendations & Deployment Playbook

Opinionated best practices for running Raccoon's Den on an authorized engagement. This is the "wie das am besten geht" page: what to choose, in what order, and why. Everything here respects the [OpSec and Honesty Contract](OpSec-and-Honesty-Contract.md) — where a capability is a documented **Rest-gap**, this page tells you to plan around it rather than rely on it.

> **Authorized use only.** These recommendations assume a signed engagement with an explicit scope. Nothing here is a licence to operate outside it.

---

## 0. TL;DR — the golden path

1. **Rotate the key first.** The tree ships fail-closed with no signing key. Generate your own (`kitgen keygen`), bake the public key, guard the private key. See [Signing & Key Rotation](#1-signing-and-key-management).
2. **Pick a strong per-engagement PSK.** It derives the swarm key, GossipSub topic, DHT rendezvous, knock key, dead-drop seal and staging keys. One PSK per engagement, never reused, never on argv (`$MESH_PSK`).
3. **Prefer dead-drop bootstrap over baked multiaddrs** so rotating infra doesn't mean rebuilding implants.
4. **Match the deployment mode to the access.** Stageless for a foothold you control; staged for a size-constrained dropper; Mode-3 shellcode is **not buildable** (Rest-gap) — don't plan around it.
5. **Turn on stealth deliberately, not maximally.** Each module has a cost and some have Rest-gaps. Choose per network posture (below).
6. **Ship the detection pairing.** For every offensive technique you enable, hand the blue team the paired detection from [Detection Engineering](Detection-Engineering.md). That is the contract, not an extra.

---

## 1. Signing and key management

**Rotate before anything else.** `pkg/signing/signing.go` bakes an **empty** default public key and every command verify is fail-closed — an un-keyed build rejects all commands by design.

- Generate a per-engagement operator keypair: `kitgen keygen`.
- Bake the **public** key at build time — `export RD_OPERATOR_PUBKEY=<pub>` then `kitgen generate --key "$RD_OPERATOR_PUBKEY" …` (or `-ldflags -X …signing.publicKeyB64=<pub>`).
- Keep the **private** key off the host and out of the repo. Sign in with `$APP_SYNC_KEY` or `sign -path <keyfile>`; the private key never goes on argv.
- **Multi-operator:** bake a comma-separated list of public keys. Rotate by re-baking; there is no revocation list, so rotation = new implant build.

> **History note.** An earlier default keypair was burned (commit `9d78c50`) but its private key is still recoverable from git history. **Never** ship a binary built against that old default — it is forgeable by anyone with the repo history. Always bake a freshly generated key.

## 2. PSK strategy

The PSK is the single most load-bearing secret. From it the framework derives (all domain-separated):

| Derivation | Label | Protects |
|---|---|---|
| Swarm key (pnet) | `swarm` | Who may join the libp2p private network |
| GossipSub topic / protocol ID | (topic/proto) | Cross-deployment correlation of traffic |
| DHT rendezvous + protocol extension | `rendezvous` / `dhtproto` | Discovery-string attribution |
| Knock key | `knock:` | Pre-auth port-knock HMAC |
| Dead-drop seal | `deaddrop` | Bootstrap blobs published in the open |
| Staging content-key wrap | `staging` | Staged payload + one-time key |

**Recommendations:**
- **One PSK per engagement.** Reuse across engagements collapses all of the above into a shared fingerprint.
- **High-entropy**, passphrase-manager-generated. It is stretched but treat it like a root secret.
- Always via `$MESH_PSK` (env), never argv, never a log line.
- Losing the PSK loses discovery, topic, knock and dead-drop simultaneously — escrow it for the engagement's duration, destroy it after.

## 3. Discovery & bootstrap

| Approach | When | Trade-off |
|---|---|---|
| Baked `-bootstrap` multiaddr | Lab, quick demo | Infra change ⇒ rebuild implant; static IOC |
| **DHT (`-discovery dht`/`both`)** | Self-healing mesh | Rendezvous is PSK-derived (no static `sync/raccoons-den` string) |
| **Dead-drop cascade** *(recommended for real ops)* | Resilient re-find after infra rotation | Requires publishing sealed blobs; some providers are Rest-gaps |

**Recommended:** run `-discovery both` **and** provision at least one dead-drop so a rascal can re-find the mesh if the bootstrap peer dies. Encode a drop with `deaddrop-encode <ttl> <addr…>` and publish the sealed blob (HTTP, DoH-TXT, or a static baked blob).

- **All six providers are real, functional channels** (HTTP, DoH-TXT, Static, Gist, LoTS, Blockchain) — none returns `ErrNotImplemented`. Each carries a **scoped rest-gap** you should plan around: Gist reads a raw URL as-given (no revision-history walk); LoTS is marker-based, not site-schema-aware (you must place the blob where an unauth GET returns it); Blockchain trusts a 3rd-party explorer over HTTPS and caps at ~80-byte OP_RETURN. See [Discovery and Bootstrap](Discovery-and-Bootstrap.md) for the full per-provider table before you rely on one.
- Drops are NaCl-secretbox sealed under `keyderiv.Key32(psk,"deaddrop")` and carry `ts`/`ttl`: stale drops are discarded. Set a TTL that matches your infra rotation cadence.

## 4. Transport selection

| Mode | Blends as | Use when |
|---|---|---|
| TCP (default) | raw libp2p | Permissive egress, lab |
| WebSocket `:443` | HTTPS-ish | Egress allows 443 only |
| **uTLS (`--tls-mimic <SNI>`)** | Chrome (`HelloChrome_133`) | Egress is TLS-inspected / proxied |
| HTTPS polling fallback | web client | P2P egress fully blocked |

**Recommended for inspected networks:** `--tls-mimic <plausible-SNI>` so the JA3/JA4 matches Chrome, with session-ticket resumption on. Pick an SNI that is plausible for the target's outbound profile.

> **Honest fingerprint gaps (Rest-gap):** full HTTP/2 SETTINGS-frame fidelity is not reachable through `x/net/http2` (IOC-R8), and the **DoH resolver uses the stock `net/http` client**, so its TLS fingerprint does *not* match the uTLS transport. If the network fingerprints DoH egress specifically, account for this.

## 5. Deployment mode selection

See [Deployment Modes](Deployment-Modes.md) for the full matrix.

| Mode | Size | Status | Choose when |
|---|---|---|---|
| **Stageless** | ~33 MB | Verified | You control the foothold and size is not gated |
| **Staged Go stub** | ~12 MB | Verified | A dropper fetches + decrypts + runs the rascal in memory |
| **Mode-3 PIC C stub** | ~2–4 KB target | **Rest-gap — not buildable** | *Do not plan around it.* `fetch/decrypt/exec` stages return `-1`; `kitgen --mode shellcode` aborts honestly |

> A Go binary cannot reach KB scale — the runtime + uTLS/http2/crypto stack has a low-double-digit-MB floor. The KB target applies only to the C stub, which is unfinished.

**Fileless execution reality:** Linux `memfd` is **Verified** (arm64/kernel-6.8). Darwin/BSD fall back to a temp-file exec (**Rest-gap** vs true fileless). Windows is a **temp-file spawn — not process ghosting**; ghosting's file-side steps are confirmed but **ghosted execution is unverified** (needs native x64). Plan Windows delivery as temp-file-spawn unless you have separately validated ghosting on your target.

## 6. Stealth module combinations

Enable by network posture, not by maxing every toggle — each module has a cost, and some carry Rest-gaps.

**Permissive / lab:** none needed. Keep it simple; you'll troubleshoot faster.

**Monitored egress (proxy, TLS inspection):**
- `--tls-mimic` (uTLS Chrome) — **Verified**
- AES-CTR wire obfuscation — **Verified**
- Polling hardening + Chrome UA — **Verified**
- Dead-drop bootstrap — **Verified** (HTTP/DoH/Static)

**Active-probing / exposed listener:**
- Gatekeeper knock — **Verified**: 56-byte frame (8B ts + 16B nonce + 32B HMAC over ts‖nonce) with an anti-replay cache, ±30 s window. Front your listener with it so unauthenticated scans get nothing.
- Cover site — **Verified**: serves a plausible page to non-knockers. Note the `Server` header is chosen **once per instance** (stable) — per-request randomisation would itself be a fingerprint.

**Time-boxed / burn-after:**
- Self-destruct / TTL — enable a hard TTL so an abandoned implant removes itself.

**Per-build uniqueness:**
- Runtime morph + `kitgen --mutate` — distinct hash per generated artifact. Requires your baked key (verified against it; fail-closed without).

> Whatever you enable, cross-reference [Stealth Modules](Stealth-Modules.md) for each module's exact status label before you rely on it.

## 7. Engagement hygiene

- **Scope-gate loud commands.** `scan`, `relayscan`, `relay`, `deploy`, `persist` are flagged loud in the UI for a reason — run them only within scope and expect them to generate telemetry.
- **Active attacks (NTLM relay, etc.) only in an authorized lab.**
- **Redacted-by-default logging.** Keep infra and secrets out of logs; the framework is quiet by default — don't add debug logging that leaks endpoints.
- **Persistence is opt-in and reversible.** Record every persistence mechanism you install so you can clean up; see [Persistence](Persistence.md).
- **Decommission:** destroy the PSK and operator private key, tear down dead-drops, and confirm TTL/self-destruct fired or manually remove implants.

## 8. Pair every technique with detection

This is not optional politeness — it's the framework's contract. For each capability you exercise, deliver the paired detection guidance from [Detection Engineering](Detection-Engineering.md):

- uTLS/JA3 blending → JA3/JA4 + the DoH-fingerprint-mismatch tell.
- Knock/gatekeeper → the pre-auth handshake signature and cover-site `Server`-header stability.
- Dead-drops → sealed-blob egress patterns on the provider channels.
- Staged delivery → memfd/temp-file exec artifacts and the one-time-key fetch.
- Persistence → the specific autostart/registry/cron artifacts installed.

A finding is only complete when the blue team can see it.

## Where to go next

- [Getting Started](Getting-Started.md) — the clean-checkout-to-mesh walkthrough.
- [Deployment Modes](Deployment-Modes.md) — full mode matrix.
- [Stealth Modules](Stealth-Modules.md) — per-module status.
- [Detection Engineering](Detection-Engineering.md) — the paired blue-team guidance.
- [OpSec and Honesty Contract](OpSec-and-Honesty-Contract.md) — the ground rules.

_Source: synthesized from `pkg/signing`, `pkg/discovery`, `pkg/transport`, `pkg/stealth`, `pkg/staging`, `cmd/stub`, `kitgen`, and the honesty-contract labels used throughout this wiki._
