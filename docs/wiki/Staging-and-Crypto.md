# Staging and Crypto

The Mode-2 staged delivery: one-time encrypted payload delivery over a disposable channel. **Architecture constraint:** the channel is used exactly *once*, then discarded — there is no long-lived channel state and no "staging fallback." Once the rascal runs, the mesh is the only transport.

## Channel interface (`pkg/staging/staging.go`)

```go
type Channel interface {
    Upload(ctx, payload, key []byte) error       // operator side
    Fetch(ctx) (payload, key []byte, err error)  // agent side
    DeleteKey(ctx) error                          // one-time-key delete after fetch
    Cleanup(ctx) error                            // remove all artifacts
}
```

Channels deal only in **opaque bytes** — encryption lives in the package, so a channel never sees plaintext.

**`HTTPSChannel`** (`channel_https.go`): two object URLs (`PayloadURL`, `KeyURL`); `GET` fetch / `PUT` upload / `DELETE` remove — the lowest common denominator for gists, S3-style stores, WebDAV, custom endpoints. Uses a Chrome-fingerprinted uTLS client for `https` (`transport.NewHybridRoundTripper`). Responses capped at 64 MiB. `Cleanup` deletes both objects, tolerating already-absent ones.

**OpSec (verified by tests):** a bearer secret goes in `HTTPSChannel.Header`, never on the URL/query string (which lands in proxy/access logs). See `pkg/staging/channel_test.go`.

## Crypto (`pkg/staging/crypto.go`)

- **AES-256-GCM**, framing **`nonce(12) || ciphertext || tag(16)`**.
- **`Seal`:** generate a random 32-byte one-time **content key** → encrypt payload under it → wrap the content key under the PSK-derived key (`keyderiv.Key32(psk, "staging")`). Returns `(payloadEnc, keyEnc)`.
- **Domain separation:** the `"staging"` domain is distinct from `"lots"`, so a leaked staging key can't decrypt LoTS traffic and vice-versa.
- **`Open`:** unwrap content key, then decrypt payload. Any failure returns a single opaque `ErrDecrypt` — it does not distinguish key-unwrap vs payload-decrypt failure, so a probing attacker learns nothing.

The framing (12/16) is a **cross-language contract**: the Mode-3 PIC stub's freestanding `aes256_gcm_open` (a documented rest-gap) must mirror it byte-for-byte. `pkg/staging/crypto_test.go` pins the layout so it can't drift silently.

## One-time-key semantics (`pkg/staging/staging.go`)

`Fetch` retries (3× / 2s), then `Open`. On decrypt **failure it does NOT delete the key** (a corrected retry may still succeed). On success it best-effort deletes `keyEnc` — which makes the still-present `payloadEnc` **permanently undecryptable**. That is the one-time-use guarantee. `Run` = fetch → decrypt → delete key → exec → self-delete.

## Execution paths — honest status

| Platform | Path | Status |
|---|---|---|
| **Linux** | `memfd_create` → write → `unix.Exec` from `/proc/self/fd/N` | ✅ **memfd runtime-verified** (arm64, kernel 6.8): `/proc/self/exe` = `/memfd:jit (deleted)` — anonymous, already-unlinked, not the fallback |
| Linux (fallback) | 0700 tempfile exec (leaks to disk) | ⏳ **Rest-gap** — unverified (kernels <3.17 / memfd-blocking seccomp) |
| **darwin/BSD** | 0700 tempfile + `syscall.Exec` | ⏳ **Rest-gap** — payload leaks to disk (it *is* the exec target, cannot pre-delete) |
| **Windows** | tempfile spawn as child | ⏳ **Rest-gap** — tempfile spawn, **NOT** process-ghosting |

`SelfDelete` succeeds on Unix while running (inode stays live); on Windows a running image cannot be deleted → best-effort (documented gap).

**Windows ghosting rest-gap:** real delete-pending process ghosting lives in `bof-src/ghosting/`, **not** wired into the pure-Go stub. Its **file-side steps are runtime-confirmed** (backing file provably gone), but **ghosted execution remains UNVERIFIED**: on the ARM64 x64-emulation lab host the section-create is accepted (`STATUS_IMAGE_MACHINE_TYPE_MISMATCH`) yet the emulated image never runs, and the `NtCreateUserProcess` by-path fallback hits `STATUS_SHARING_VIOLATION`. Closing it needs a native-x64 host. See [BOFs](BOFs.md).

> **"Working today" = Modes 1 & 2, and Linux memfd is the only runtime-verified *fileless* path.** darwin/BSD leak to a tempfile; Windows is tempfile-spawn; Mode 3 is resolver-only. Stated plainly per the honesty contract.

## Operator side

- **`cmd/stub/main.go`** — the on-target artifact. Bakes `payloadURL`/`keyURL`/`psk`/`argv0`/`fetchTO` via `-ldflags -X main.*`, with env fallbacks (`$RD_STAGE_*`, `$MESH_PSK`, `$LOTS_TOKEN`). **PSK never on argv.** Links only `pkg/staging` + `pkg/transport` (no libp2p) + blank-imports `pkg/buildtag` for per-build hash morphing. Missing config → `os.Exit(2)`, no infra leaked.
- **`kitgen stage upload|cleanup`** — reads payload → `staging.Seal($MESH_PSK)` → `HTTPSChannel.Upload`; cleanup removes artifacts. Secrets from env only. **Rest-gap:** generic `https` channel only; LoTS-API staging adapters are an open follow-up.

## Cryptographic operator model

The operator public key is baked into the rascal binary at build time (kitgen), the private key signs commands at runtime through the controller, and the target rascal verifies each command against its baked-in public key — executing valid commands and rejecting the rest.

*Figure — Operator crypto model: bake pubkey at build, sign at runtime, verify (or reject) on target.*

```mermaid
graph LR
    subgraph "Build Time (kitgen)"
        keygen[kitgen keygen] -->|Ed25519| pubkey[Public Key]
        keygen -->|Ed25519| privkey[Private Key]
        pubkey -->|"-ldflags -X"| binary[Rascal Binary]
    end

    subgraph "Runtime (Operator)"
        privkey -->|"sign command"| controller[Controller]
        controller -->|IPC| agent[Local Rascal]
        agent -->|"SignWithKey()"| signed[Signed Command]
    end

    subgraph "Runtime (Target)"
        signed -->|P2P Mesh| target[Target Rascal]
        target -->|"Verify() against<br/>baked-in public key"| exec{Valid?}
        exec -->|Yes| run[Execute]
        exec -->|No| reject[Reject + Warn]
    end

    style privkey fill:#8B0000,color:#fff
    style pubkey fill:#2d6a4f,color:#fff
    style reject fill:#4a1942,color:#fff
```

## Noise XX handshake

Peer-to-peer sessions are established with the Noise XX pattern — a 3-message handshake in which both sides transmit their static keys encrypted under ephemeral keys, chaining a series of Diffie-Hellman steps into the session keys.

*Figure — The 3-message Noise XX handshake with ephemeral/static DH steps.*

```mermaid
sequenceDiagram
    participant I as Initiator (Rascal A)
    participant R as Responder (Rascal B)

    Note over I: Generate ephemeral key e_I

    I->>R: 1. e_I (initiator's ephemeral public key)
    Note over R: Generate ephemeral key e_R<br/>DH(e_R, e_I) → shared secret

    R->>I: 2. e_R, ENCRYPT(s_R, payload_R)
    Note over I: DH(e_I, e_R) → shared secret<br/>DH(e_I, s_R) → authentication<br/>Decrypt responder's static key

    I->>R: 3. ENCRYPT(s_I, payload_I)
    Note over R: DH(e_R, s_I) → authentication<br/>Decrypt initiator's static key

    Note over I,R: Session keys derived from DH chain<br/>All subsequent traffic encrypted
```

## Ed25519 command signing

The operator's Ed25519 keypair drives command authentication end to end: keygen produces the pair, the public key is injected into rascal binaries at build time, the controller signs commands at runtime, and each target rascal verifies before executing.

*Figure — Ed25519 key lifecycle: keygen → build-time injection → sign → verify.*

```mermaid
graph TD
    subgraph "Key Generation (kitgen keygen)"
        gen["crypto/ed25519.GenerateKey()"]
        gen --> priv["Private Key<br/>64 bytes, base64-encoded<br/>Kept secret by operator"]
        gen --> pub["Public Key<br/>32 bytes, base64-encoded<br/>Baked into rascal binaries"]
    end

    subgraph "Build Time (kitgen generate)"
        pub --> ldflags["-ldflags<br/>-X signing.publicKeyB64=..."]
        ldflags --> binary["Rascal Binary<br/>(public key embedded)"]
    end

    subgraph "Runtime — Signing (Controller)"
        priv --> sign["sign command:<br/>sign(SignableContent, privKey)"]
        sign --> sig["Base64 signature"]
        sig --> msg["Signed Message<br/>{..., signature: '...'}"]
    end

    subgraph "Runtime — Verification (Target Rascal)"
        msg --> verify["ed25519.Verify(<br/>  publicKey,<br/>  SignableContent,<br/>  signature<br/>)"]
        verify -->|Valid| exec["Execute command"]
        verify -->|Invalid| reject["Reject + warn log"]
    end

    style priv fill:#8B0000,color:#fff
    style pub fill:#2d6a4f,color:#fff
    style reject fill:#4a1942,color:#fff
```

The signature covers a deterministic subset of the message fields — `type|source|target|payload|timestamp` — deliberately excluding `Visited` (which changes per hop) and `Signature` (self-referential), so the signature survives multi-hop routing while still binding the payload.

*Figure — What the signature covers — and why Visited/Signature are excluded.*

```mermaid
graph LR
    subgraph "Message Fields"
        type["Type<br/>'command'"]
        source["Source<br/>'12D3KooW...'"]
        target["Target<br/>'12D3KooW...'"]
        payload["Payload<br/>'whoami'"]
        timestamp["Timestamp<br/>1723456789"]
        visited["Visited<br/>[node1, node2, ...]"]
        signature["Signature<br/>'base64...'"]
    end

    subgraph "SignableContent()"
        content["type|source|target|payload|timestamp"]
    end

    type --> content
    source --> content
    target --> content
    payload --> content
    timestamp --> content

    visited -.->|"EXCLUDED<br/>(changes per hop)"| content
    signature -.->|"EXCLUDED<br/>(self-referential)"| content

    style content fill:#2d6a4f,color:#fff
    style visited fill:#6b3a2a,color:#fff
    style signature fill:#6b3a2a,color:#fff
```

## Shared key schedule (pkg/keyderiv)

The `"staging"` domain key above is one label in a single shared key schedule: one PSK feeds an argon2id master key, and HKDF-Expand derives every per-purpose secret by label, so the PSK itself never appears on the wire.

> **The argon2id salt is per-engagement overridable.** The default `sync-mesh/kdf/v1` is a **public, framework-unique IOC** — the YARA rule `rd_argon2id_salt` keys on exactly that string. Set a deployment-unique salt to defeat precomputed argon2id tables built for the public default: at build time with `kitgen --kdf-salt <salt>` (bakes `-ldflags -X …keyderiv.deploymentSalt=`), or at runtime via `keyderiv.SetSalt`. **Invariant:** every peer in one mesh **must** derive under the same salt, or they compute different keys and cannot talk. A custom salt also means your own `rd_argon2id_salt` YARA hunt must be updated to the new value.

*Figure — PSK → argon2id master key → HKDF per-label derivation feeding every stealth secret.*

```mermaid
graph LR
    psk["Operator PSK<br/>(--psk / $MESH_PSK)"] --> argon["argon2id<br/>salt='sync-mesh/kdf/v1'<br/>time=3, mem=32 MiB, threads=2<br/>→ 32-byte master key (cached)"]
    argon --> hkdf["HKDF-Expand(SHA-256,<br/>masterKey, info=label)"]
    hkdf --> k32["Key32(psk,label)<br/>32 bytes"]
    hkdf --> idhex["IDHex(psk,label,n)<br/>hex, truncated to n"]
    hkdf --> marker["Marker(psk,label)<br/>[8hex] wrap [/tag]"]

    k32 -.-> uses1["deaddrop / polling<br/>obfs / knock keys"]
    idhex -.-> uses2["DHT rendezvous<br/>+ protocol ext"]
    marker -.-> uses3["LoTS dead-drop<br/>markers"]

    style psk fill:#8B0000,color:#fff
    style argon fill:#1b4332,color:#fff
    style hkdf fill:#2d6a4f,color:#fff
```

