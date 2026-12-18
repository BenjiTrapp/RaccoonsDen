# Threat Model

This document states what Raccoon's Den defends, against whom, and — just as
importantly — what it explicitly does **not** defend. It is the reference the
[honesty contract](wiki/OpSec-and-Honesty-Contract.md) points at: a "rest-gap" is
a limitation disclosed here or in the blueprints, not a hidden weakness.

It is written from the operator's / project's point of view. It is **not** a threat
model for the *victim* network — the framework is offensive tooling for
**authorized** engagements only (see [`SECURITY.md`](../SECURITY.md) and the
[Code of Conduct](../CODE_OF_CONDUCT.md)).

## Actors

| Actor | Capability assumed | Trusted? |
|---|---|---|
| **Operator** | Runs the controller; holds the Ed25519 signing key and the mesh PSK | ✅ fully trusted (root of trust) |
| **Rascal (implant)** | Runs on a target host, possibly under EDR/AV, possibly forensically imaged | ⚠️ semi-trusted — treated as compromisable |
| **Network observer** | Passive/active on the wire between peers (blue team, IDS, egress proxy) | ❌ adversary |
| **Host defender** | EDR/AV/DFIR on the rascal host: memory scan, disk image, event logs | ❌ adversary |
| **Target infrastructure** | AD domain controllers, SMB servers, cloud metadata endpoints | ❌ adversary (the objective) |
| **Third party** | Anyone who obtains a released binary or the public repo | ❌ untrusted |

## Assets

1. **Operator Ed25519 private key** (`$APP_SYNC_KEY`) — signs commands. Compromise =
   full mesh command authority. **Never** leaves the controller; there is
   deliberately no `--key` flag and it is never baked into a rascal.
2. **Mesh PSK** (`$MESH_PSK`) — seeds the key schedule (`pkg/keyderiv`): libp2p
   `pnet` isolation, discovery rendezvous/protocol strings, dead-drop and wire
   secrets, the gatekeeper knock. Compromise = an adversary can join/observe the
   mesh and forge dead-drops.
3. **Channel tokens** (`$LOTS_TOKEN`, staging `$RD_STAGE_*`, SMB `$RD_SMB_CRED`,
   spray `$RD_SPRAY_PASSWORD`) — scope-limited operational secrets.
4. **Operational secrecy of the engagement** — the fact and shape of C2 traffic,
   the implant's presence on a host, the operator's infrastructure.

**Hard rule (enforced, tested):** no secret is ever passed on argv or written to a
log. Secrets come from the environment only. See [`CONTRIBUTING.md`](../CONTRIBUTING.md).

## Trust boundaries

- **Operator host ↔ mesh.** The controller is the root of trust. Commands are
  Ed25519-signed on the controller; rascals only verify. A rascal never holds the
  private key and cannot mint commands.
- **Rascal ↔ its host.** The rascal is assumed to run on a hostile host. It aims to
  reduce, not eliminate, host-side forensic signal (metadata scrub, in-memory BOF
  execution, argv/PEB hygiene). Anything on that host — including a memory capture —
  is within the adversary's reach; see rest-gaps.
- **Peer ↔ peer over the network.** Confidentiality/authenticity come from libp2p
  Noise plus the PSK-gated `pnet`, an application-layer NaCl-Secretbox envelope, and
  optional uTLS mimicry / wire obfuscation. A network observer is assumed to see
  timing, volume, and endpoints even when payloads are opaque.

## What the framework defends (design goals)

- **Command integrity/authenticity** — Ed25519 verification is **fail-closed**: a
  keyless build rejects every signature (see the [signing-key rotation note] and
  `ROADMAP.md` Phase 1). A burned default key cannot be used to command a mesh built
  without an operator key.
- **Mesh membership control** — `pnet` PSK isolation + a PSK-authenticated gatekeeper
  knock (HMAC-SHA256, replay-cached) + a ConnectionGater. Unauthenticated probes get
  a decoy cover site, not the C2 stack.
- **Traffic/forensic blending** — TLS fingerprint mimicry, DoH, wire obfuscation,
  constant-rate padding + jittered heartbeats, binary metadata scrubbing, protocol/
  process-name sanitisation. Goal: raise the cost of attribution, not achieve
  unbreakability.
- **Replay resistance** — command de-duplication (LRU + expiry) on GossipSub and
  direct streams.
- **Blast-radius limits** — kill/purge, TTL/self-destruct, per-deployment KDF salt so
  one burned build does not deanonymise others.
- **Blue-team parity** — Contributors should provide paired detection content in
  `detection/` or document why no rule applies. A rule alone does not
  establish coverage in a particular environment.

## Non-goals & documented rest-gaps

These are **disclosed limitations**, not vulnerabilities. A report that a rest-gap is
*materially worse than documented here* **is** in scope for `SECURITY.md`.

- **Compromised operator host / leaked signing key.** Outside the trust boundary. If
  `$APP_SYNC_KEY` leaks, the attacker is the operator. Rotate keys and rebuild.
- **Memory forensics of a running rascal.** In-memory execution reduces on-disk
  artifacts but a live memory capture or a kernel-grade EDR can still recover
  implant state, keys in RAM, and BOF payloads. The paired detection rules
  (`detection/sigma/*`) are written to *fire* on this by design.
- **Traffic-analysis / metadata.** Padding and jitter blunt but do not erase
  volumetric and timing side-channels; a determined network analytic correlating
  peer fan-out and re-bootstrap bursts can still surface the mesh
  (`detection/sigma/mesh_partition_heal.yml` documents exactly this).
- **Full TLS/H2 fidelity.** uTLS pins a Chrome-like ClientHello, but complete HTTP/2
  SETTINGS-frame ordering fidelity is a documented rest-gap (`x/net/http2` limits).
- **Recon SAMR module is UNVERIFIED against a live DC.** The SAMR opnum chain
  (`pkg/recon/samr.go`, `ndr.go`) is spec-implemented and marshaling-tested for
  *internal consistency only* — it has never run against a real domain controller.
  Its output (e.g. the password policy feeding the spray guard) is **advisory** and
  must not be trusted as ground truth. LSARPC/SRVSVC opnums remain unimplemented.
- **Active/loud techniques are loud by contract.** Password spraying, NTLM relay,
  coercion, and WinRM/WMI exec are high-detection (Event 4625/4771 fan-out, etc.),
  are for authorized-lab use only, and are labeled as active — not opsec-quiet.
- **Platform-conditional code.** Some paths compile but are not runtime-verified on
  every OS/arch (e.g. Linux-only `memfd` BOF loading, Windows in-place morph swap).
  These are labeled at the call site; "compiles" is not "works".
- **Git history.** The repository's history contains a burned default signing private
  key; it is invalidated by the fail-closed design, but history rewriting is out of
  scope. Never trust the default key.

## Reporting

Security issues in the framework itself: see [`SECURITY.md`](../SECURITY.md) — private
advisory, never a public issue. Reports of someone *misusing* the tool are explicitly
out of scope; there is no abuse channel.

[signing-key rotation note]: ../ROADMAP.md
