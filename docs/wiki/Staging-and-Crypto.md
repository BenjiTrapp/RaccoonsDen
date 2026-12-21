# Staging and Crypto

Mode-2 staged delivery: one-time encrypted payload delivery over a disposable channel. The channel is used exactly once, then discarded — there is no long-lived channel state and no "staging fallback". Once the rascal runs, the mesh is the only transport.

## Channel interface (`pkg/staging/staging.go`)

```go
type Channel interface {
    Upload(ctx, payload, key []byte) error       // operator side
    Fetch(ctx) (payload, key []byte, err error)  // agent side
    DeleteKey(ctx) error                          // one-time-key delete after fetch
    Cleanup(ctx) error                            // remove all artifacts
}
```

Channels deal only in opaque bytes — encryption lives in the package, so a channel never sees plaintext.

**`HTTPSChannel`** (`channel_https.go`): two object URLs (`PayloadURL`, `KeyURL`); `GET` fetch / `PUT` upload / `DELETE` remove — the lowest common denominator for gists, S3-style stores, WebDAV, custom endpoints. Uses a Chrome-fingerprinted uTLS client for `https` (`transport.NewHybridRoundTripper`). Responses are capped at 64 MiB. `Cleanup` deletes both objects, tolerating already-absent ones.

OpSec: a bearer secret goes in `HTTPSChannel.Header`, never on the URL/query string (which lands in proxy/access logs). See `pkg/staging/channel_test.go`.

## Crypto (`pkg/staging/crypto.go`)

- **AES-256-GCM**, framing `nonce(12) || ciphertext || tag(16)`.
- **`Seal`:** generate a random 32-byte one-time content key → encrypt payload under it → wrap the content key under the PSK-derived key (`keyderiv.Key32(psk, "staging")`). Returns `(payloadEnc, keyEnc)`.
- **Domain separation:** the `"staging"` domain is distinct from `"lots"`, so a leaked staging key cannot decrypt LoTS traffic and vice versa.
- **`Open`:** unwrap content key, then decrypt payload. Any failure returns a single opaque `ErrDecrypt`, so a probing attacker cannot distinguish key-unwrap from payload-decrypt failure.

The 12/16 framing is a cross-language contract: the Mode-3 PIC stub's freestanding `aes256_gcm_open` (a documented rest-gap) must mirror it byte-for-byte. `pkg/staging/crypto_test.go` pins the layout.

## One-time-key semantics (`pkg/staging/staging.go`)

`Fetch` retries (3× / 2s), then `Open`. On decrypt failure it does **not** delete the key (a corrected retry may still succeed). On success it best-effort deletes `keyEnc`, which makes the still-present `payloadEnc` permanently undecryptable — that is the one-time-use guarantee. `Run` = fetch → decrypt → delete key → exec → self-delete.

## Execution paths

| Platform | Path | Status |
|---|---|---|
| **Linux** | `memfd_create` → write → `unix.Exec` from `/proc/self/fd/N` | **Verified** (memfd, arm64, kernel 6.8): `/proc/self/exe` = `/memfd:jit (deleted)` — anonymous, already-unlinked |
| Linux (fallback) | 0700 tempfile exec (leaks to disk) | **Rest-gap** — unverified (kernels <3.17 / memfd-blocking seccomp) |
| **darwin/BSD** | 0700 tempfile + `syscall.Exec` | **Rest-gap** — payload leaks to disk (it is the exec target, cannot pre-delete) |
| **Windows** | tempfile spawn as child | **Rest-gap** — tempfile spawn, **not** process ghosting |

`SelfDelete` succeeds on Unix while running (inode stays live); on Windows a running image cannot be deleted, so it is best-effort (documented gap).

**Windows ghosting rest-gap:** delete-pending process ghosting lives in `bof-src/ghosting/`, not wired into the pure-Go stub. Its file-side steps are runtime-confirmed (backing file provably gone), but ghosted execution remains unverified: on the ARM64 x64-emulation lab host the section-create is accepted (`STATUS_IMAGE_MACHINE_TYPE_MISMATCH`) yet the emulated image never runs, and the `NtCreateUserProcess` by-path fallback hits `STATUS_SHARING_VIOLATION`. Closing it needs a native-x64 host. See [BOFs](BOFs.md).

**Working today:** Modes 1 and 2. Linux memfd is the only runtime-verified fileless path; darwin/BSD leak to a tempfile; Windows is tempfile-spawn; Mode 3 is resolver-only.

## Operator side

- **`cmd/stub/main.go`** — the on-target artifact. Bakes `payloadURL`/`keyURL`/`psk`/`argv0`/`fetchTO` via `-ldflags -X main.*`, with env fallbacks (`$RD_STAGE_*`, `$MESH_PSK`, `$LOTS_TOKEN`). The PSK never goes on argv. Links only `pkg/staging` + `pkg/transport` (no libp2p) and blank-imports `pkg/buildtag` for per-build hash morphing. Missing config → `os.Exit(2)`, no infra leaked.
- **`kitgen stage upload|cleanup`** — reads payload → `staging.Seal($MESH_PSK)` → `HTTPSChannel.Upload`; cleanup removes artifacts. Secrets from env only. **Rest-gap:** generic `https` channel only; LoTS-API staging adapters are an open follow-up.

## Cryptographic operator model

The operator public key is baked into the rascal at build time (kitgen), the private key signs commands at runtime through the controller, and the target rascal verifies each command against its baked-in public key.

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
```

### Noise XX handshake

Peer-to-peer sessions use the Noise XX pattern — a 3-message handshake in which both sides transmit their static keys encrypted under ephemeral keys, chaining Diffie-Hellman steps into the session keys.

```mermaid
sequenceDiagram
    participant I as Initiator (Rascal A)
    participant R as Responder (Rascal B)

    Note over I: Generate ephemeral key e_I
    I->>R: 1. e_I
    Note over R: Generate e_R<br/>DH(e_R, e_I) → shared secret

    R->>I: 2. e_R, ENCRYPT(s_R, payload_R)
    Note over I: DH(e_I, e_R) → shared secret<br/>DH(e_I, s_R) → authentication<br/>Decrypt responder static key

    I->>R: 3. ENCRYPT(s_I, payload_I)
    Note over R: DH(e_R, s_I) → authentication<br/>Decrypt initiator static key

    Note over I,R: Session keys derived from DH chain
```

### Ed25519 command signing

`kitgen keygen` produces the keypair; the public key is injected into rascal binaries at build time (`-X signing.publicKeyB64=…`); the controller signs commands at runtime; each target rascal verifies before executing.

The signature covers a deterministic subset of message fields — `type|source|target|payload|timestamp` — deliberately excluding `Visited` (changes per hop) and `Signature` (self-referential), so the signature survives multi-hop routing while binding the payload.

```mermaid
graph LR
    subgraph "Message Fields"
        type["Type"]
        source["Source"]
        target["Target"]
        payload["Payload"]
        timestamp["Timestamp"]
        visited["Visited"]
        signature["Signature"]
    end

    subgraph "SignableContent()"
        content["type|source|target|payload|timestamp"]
    end

    type --> content
    source --> content
    target --> content
    payload --> content
    timestamp --> content
    visited -.->|"EXCLUDED (per-hop)"| content
    signature -.->|"EXCLUDED (self-referential)"| content
```

## Shared key schedule (`pkg/keyderiv`)

The `"staging"` domain key is one label in a single shared key schedule: one PSK feeds an argon2id master key, and HKDF-Expand derives every per-purpose secret by label, so the PSK itself never appears on the wire.

```mermaid
graph LR
    psk["Operator PSK<br/>(--psk / $MESH_PSK)"] --> argon["argon2id<br/>salt='sync-mesh/kdf/v1'<br/>time=3, mem=32 MiB, threads=2<br/>→ 32-byte master key (cached)"]
    argon --> hkdf["HKDF-Expand(SHA-256,<br/>masterKey, info=label)"]
    hkdf --> k32["Key32(psk,label)"]
    hkdf --> idhex["IDHex(psk,label,n)"]
    hkdf --> marker["Marker(psk,label)"]

    k32 -.-> uses1["deaddrop / polling<br/>obfs / knock keys"]
    idhex -.-> uses2["DHT rendezvous<br/>+ protocol ext"]
    marker -.-> uses3["LoTS dead-drop<br/>markers"]
```

The argon2id salt is per-engagement overridable. The default `sync-mesh/kdf/v1` is a public, framework-unique IOC — the YARA rule `rd_argon2id_salt` keys on exactly that string. Set a deployment-unique salt to defeat precomputed argon2id tables built for the public default: at build time with `kitgen --kdf-salt <salt>` (bakes `-ldflags -X …keyderiv.deploymentSalt=`), or at runtime via `keyderiv.SetSalt`. **Invariant:** every peer in one mesh must derive under the same salt, or they compute different keys and cannot talk. A custom salt also means your own `rd_argon2id_salt` YARA hunt must be updated.
