# The capability module contract

A capability **module** is a separately built, signed executable that an agent
fetches at runtime and runs as a short-lived child process to serve one group of
commands. This document is the contract between the two halves. It exists so a
second implementation — in another language, as plan 2 intends — can be built
against a specification rather than against a reading of the Go source.

**The normative artefact is not this document.** It is
`pkg/capmod/testdata/vectors.json`. An implementation is correct when it
reproduces every vector in that file. This document explains the vectors and
records the things a reader cannot derive from them; where the two disagree, the
vectors win and this file is the bug.

Regenerate the vectors (Go only):

```
go test ./pkg/capmod/ -run TestVectorsFileIsCurrent -update
```

---

## 1. What the module never has

Stated first, because the rest of the contract follows from it.

A module has **no mesh identity**. It does not link libp2p, it holds no node, it
opens no sockets of its own, and it cannot reach the network except by asking
the agent (§5.3). This is enforced, not merely intended:
`pkg/capmod/importguard_test.go` asserts that `pkg/capmod`'s dependency graph
contains no libp2p and no `pkg/node`, and pins a stand-in module at 155
transitive packages so a future import cannot quietly re-inflate it. The reason
is arithmetic: when the delivery client briefly lived in `pkg/capmod`, the
stand-in module went from 140 to **599** packages, which would have made each
module roughly as large as the binary it was carved out of.

A module also has **no inherited token**, no window station, no session and no
file descriptors beyond the three in §6. That is why some commands cannot be
delivered at all (§4).

---

## 2. Key schedule

Everything PSK-derived in this plane uses the framework's one key schedule
(`pkg/keyderiv`), which the vectors can only *check* and not describe:

```
master   = argon2id(password = psk, salt = S, time = 3, memory = 32768 KiB,
                    threads = 2, keyLen = 32)
Key32(psk, label) = HKDF-Expand(SHA-256, master, info = label)[0:32]
```

- `S` is `appSalt = "sync-mesh/kdf/v1"` unless a build overrides it
  (`-ldflags -X internal/sync-mesh/pkg/keyderiv.deploymentSalt=…`, i.e. `kitgen
  --kdf-salt`). **Every peer in one mesh must derive under the same salt** or
  nothing interoperates; a deployment salt is per engagement, not per host.
- argon2id runs **once** per PSK and is cached; the per-label expansion is
  cheap. An offline attacker still pays the full argon2id cost per guess.
- The module seal uses `label = "capmod"` (`constants.seal_key_label`).

`constants.key_hex` in the vectors is a **check value**, not a derivation: it
lets an implementation confirm it computed the same key, and it cannot be used
to work backwards to the parameters. The parameters are above because they are
otherwise unobtainable from the file.

**Signer key ids.** A KID is `hex(sha256(ed25519_public_key)[0:8])` — 16 hex
characters (`signing.OperatorID`). It identifies which operator key a module
must be signed by (§3, §4). It is not a secret and not an authenticator; it
selects a key, and the signature is what authorises.

---

## 3. The envelope

A module image is signed and then sealed. Wire layout:

```
inner = "RDCAPMOD1\n" || payload || Ed25519_sign(priv, payload)      (64 bytes)
outer = nonce(12)    || AES-256-GCM(inner, key = Key32(psk,"capmod"), nonce)
```

With `psk == ""` the outer layer is skipped and the blob is the bare inner form.

- The magic is the ten bytes `52 44 43 41 50 4d 4f 44 31 0a`
  (`constants.module_magic_hex`).
- The signature is **raw Ed25519 over the payload alone** — no pre-hash, no
  domain-separation prefix (matching `signing.SignWithKey`).
- The GCM seal carries **no additional data**.
- A signed **empty** payload is validly signed and the envelope layer accepts
  it. Rejecting a zero-byte module is the cache's job, not the envelope's.

### The signature is the authority, and the seal is not

The PSK is shared by every agent in a mesh. A plane authorised by the PSK alone
would mean that a PSK leak is remote code execution on every agent sharing it.
Because the signature is checked **after** the seal opens, holding the PSK lets
an attacker produce a blob that unseals and nothing more — it still has to
verify.

### Signer pinning is mandatory above this layer

`signing.VerifyRaw` accepts **any** trusted operator key, and this framework
runs multi-operator engagements (`publicKeyB64` is comma-separated;
`OperatorCount()`, `VerifyBy`). Without pinning, a module signed by *any*
trusted operator is accepted — one operator could push a capability onto
another's agents. So a fetch must pin the expected signer
(`GroupPlan.SignerKID`), and an empty KID must **fail closed** rather than
degrade to "any trusted key".

### Rest gap, recorded rather than fixed

The magic is a fixed, framework-attributing string and is not PSK-derived, so
the inner form is self-describing. Whenever a PSK is set the seal hides it; with
`psk == ""` a blob at rest is attributable by it. **A deployment that treats
on-disk artefacts as a threat must run with a PSK** — measured:
`detection/yara/capmod_module_envelope.yar` fires on an unsealed envelope and
cannot fire on a sealed one.

### What this layer does NOT provide

**No rollback or replay protection.** A superseded module verifies forever:
there is no version, no counter and no expiry in the envelope, so an operator
who signed a module once cannot un-sign it. An attacker holding an older signed
module can present it indefinitely. This is a gap in the design and not only in
the implementation — the design's STRIDE table has no row for module rollback —
and it is recorded here so a second implementation does not assume a protection
that is absent.

---

## 4. The verdict table

Every capability group has exactly one verdict
(`pkg/capmod/plan/manifest.go`, pinned bidirectionally against the command
registry by a test in that package):

| Verdict | Meaning | Groups |
|---|---|---|
| `deliverable` | may be fetched and run as a module | `recon`, `lateral`, `creds`, `cloud`, `vmloot`, `mail` |
| `baked-only` | must **never** consult the module plane | `media`, `tap`, `relay`, `netintel`, `ioring`, `privesc` |
| `class-i-plane` | the in-process object loader; part of the core, not delivered | `bof` |

`class-i-plane` is the one people misread. `bof` is not "a module that has not
been written yet". The manifest's own reason: *"the Class I loader is the module
plane itself; it is what delivery runs on."* It runs object code inside the
agent's own process, so it stays compiled in. The module core keeps `bof` and therefore keeps
the embedded object files, whose symbol tables still match third-party
COFFLoader and CobaltStrike rules.

### Why each `baked-only` group is baked-only

Each group carries its reason in the manifest, and a `baked-only` entry without
one fails validation. Quoted, because paraphrasing them is how a contract
document starts contradicting the code — three of these were paraphrased wrongly
in the first draft of this file:

- **`media`** (`screen`, `clipboard`) — *"a separate process is in the wrong
  session for screen and clipboard capture"* (`BUILD_PROFILES_BLUEPRINT.md`
  §9.5). A child in a different session captures the wrong desktop, or nothing,
  and reports success.
- **`tap`** (`intercept`, `logtap`, `proxy`) — *"the TLS1 relay plane and need
  the core's handles and stream"* (§9.7). A handle does not survive a process
  boundary.
- **`relay`** — *"an active listener, not an invocation: it has to outlive the
  call that started it."*
- **`netintel`** — *"continuous passive sniffing, not an invocation."*
- **`ioring`** and **`privesc`** — *"about 0.3 MB; delivering it costs more than
  carrying it saves."*

Note that `ioring`/`privesc` are a **cost judgement, not an impossibility**: they
could be delivered and it would not be worth it. The others are facts about what
a child process does not have. A second implementation must honour the verdict
either way, but only `media`, `tap`, `relay` and `netintel` would misbehave if
the verdict were ignored.

### Whole commands inside a deliverable group that still cannot be delivered

Three, with the reasons `pkg/command`'s `moduleExcluded` records:

- **`smb`** (in `lateral`) — *"a stateful smbclient session; a session does not
  survive a process."*
- **`rly`** (in `lateral`) — *"configures a long-lived transport on the core's
  own libp2p identity, which a child process does not have."*
- **`bloodhound`** (in `recon`) — *"streams its collection to the operator
  through the core's FileHandler instead of making discrete calls; no host
  service carries a stream."* This one is the clearest statement of what the
  four host services are *not*: there is no streaming service, only
  request/response and the dial sub-protocol.

They are excluded from `GroupPlan.Commands` and keep their stubs. The exclusion
list lives in `pkg/command` (the baked form deliberately carries no command
names, so `GroupPlan.Commands` is empty by the time an implant reads it) and a
test in `pkg/capmod/plan` compares it against the manifest **in both
directions**, so drift fails the build.

### Subcommands a delivered module must refuse

`GroupPlan.BakedOnlySubcommands` — for `creds`/`harvest`: `sam`, `lsa`, `dcc2`,
`secrets`. These need an **impersonated access token**, and a child process
inherits the primary token instead. Enforcement is the **module's** job: nothing
above it can do this, because they are subcommands of one command name. The
mechanism is `pkg/capmod/modkit`, pinned to the manifest.

---

## 5. Host services

A module may ask the agent to do exactly four things. Request and response
travel as framed JSON (§6) on the same stream as everything else.

```
request   {"svc": <name>, "arg": <value>}
response  {"ok": <bool>, "err": <string?>, "val": <value?>}
```

`services` in the vectors is the authoritative list. Anything not positively
recognised is an error — **there is no default-allow branch**, and an unknown
service answers with the fixed text `unknown host service`.

| `svc` | `arg` | `val` on success |
|---|---|---|
| `scope.check` | a non-empty JSON string (the target) | `true` or `false` |
| `loot.write` | `{"kind": string, "data": base64}` | absent |
| `mesh.dial` | `{"hops": [string], "addr": string}` | a dial id (`uint32`) |
| `progress` | a JSON string | absent |

Validation that is part of the contract:

- `scope.check` — an empty string is an error, not a denial.
- `loot.write` — `kind` is **required**; `data` is **required and distinct from
  absent**. Send `""` for an empty collection. A missing `data` key is an error
  precisely so "I collected nothing" cannot be confused with "I forgot the
  field".
- `mesh.dial` — see §5.3.
- `err` is present when `ok` is `false` **and the host supplied a message**. A
  host error with an empty message yields `{"ok":false}` with no `err`, so a
  consumer must not treat `err` as mandatory on failure.

### 5.1 `scope.check` is default-deny, and the dial is bound to it

The allowlist is mandatory default-deny. In the shipping agent today
`ScopeCheck` returns `false` unconditionally, because there is no ambient target
allowlist: the guards are built per command from an operator-supplied `--scope`.

**`mesh.dial` is gated on the same answer**, which means it currently always
refuses. That is deliberate. A module that simply never asked would otherwise
reach any address through any peers, which makes the deny-all cooperative —
theatre. Binding the two means a later change cannot ship an ungated dial by
*forgetting* to wire a guard: the guard has to exist for `--via` to work at all.
The refusal happens **before** the hop chain is decoded, so a module cannot
probe which hop ids parse by watching the error change.

### 5.2 `loot.write`

Collected bytes go to the agent's ledger, so a module leaves nothing on disk of
its own. `data` is JSON base64 (Go `[]byte`). Nil and empty are both sent as an
empty string.

### 5.3 `mesh.dial` — an ordered hop chain

```
{"hops": ["<peer-id>", "<peer-id>", …], "addr": "host:port"}
```

`hops` is the `--via` chain **in order**: the connection is opened at `hops[0]`,
each hop passes it to the next, and the last hop makes the real connection to
`addr`. The cap is `max_dial_hops` = 8.

An **empty `hops` list is refused**. It does *not* mean "dial directly" — a
module has no mesh identity and no direct dial exists for it to fall back to.

This was a single peer in an earlier draft of the contract and that was wrong:
`pkg/via.Dial` takes `[]peer.ID` and `ParseHops` splits a comma-separated list,
so a one-peer argument could not express `--via` at all and five commands were
left unservable by it.

After a successful `mesh.dial` the answer is a **dial id**. Subsequent frames
carrying that id are the connection's bytes:

```
{"dial": <id>, "data": base64}      either direction, payload
{"dial": <id>, "close": true}       either direction, half-close
{"dial": <id>, "err": "<text>"}     agent -> module, the dial failed
```

Rules a second implementation needs and the vectors only partly show:

- **A host-service call must not be issued while a dial is open on the same
  stream.** The restriction is enforced on the **module** side: the reference
  client refuses to send one at all (*"a mesh.dial is open and the pipe is
  carrying its traffic; close the connection first"*) and sends nothing, rather
  than letting a reply interleave with dial bytes that no reader is separating.
  Symmetrically, a module that receives a **non-dial** frame while its dial is
  open treats the conversation as broken. This is sufficient for `--via`, which
  opens one connection at a time, and it is a real restriction a non-Go
  implementation must respect rather than discover.
- **Only one dial may be open at a time** — `activeDial` is singular on the
  agent side, and the package says why: *"One is all `--via` needs; a general
  multiplexer is not built because nothing needs it."* A **second dial after a
  close gets a NEW id** (the counter only increments); ids are never reused.
- A frame carrying **both `data` and `close`** delivers the data and then closes.
- A **malformed dial frame ends the conversation**, like any other malformed
  frame. It is not skipped.
- Dial payloads may be **chunked arbitrarily**; no framing is implied inside
  `data`. The agent writes in `dialChunk` (32 KiB) pieces, but a conformant peer
  must not depend on that size.
- `{"svc": null}` is treated as **absent**, not as a service named null — see
  the caveat in §6 about explicit nulls.

### 5.4 `progress`

A status line, so a long-running capability is not silent.

**Sanitising it is the HOST's obligation, not something the plane guarantees.**
The text comes from an untrusted module and goes into a log, so the reference
host (`rascal/capmodules.go`) drops every control character
(`unicode.IsControl`) and caps the result at 200 runes before logging it. A
second implementation must do the same: `pkg/capmod` passes the string through
unchanged, so a host that forwards it raw gives a module control of its log
format.

---

## 6. Frames, channels and the task/result exchange

### Frames

```
4-byte big-endian unsigned body length, then the body
```

`max_frame` = 2 097 152 (2 MiB), the same cap as `pkg/protocol`'s
`maxStreamMessage` — deliberately one number rather than two to keep in step.
A body length of **0 is a valid frame**, because the envelope layer accepts an
operator-signed empty payload and the transport must be able to carry one.

The length is untrusted input: it is compared to the cap before anything else
happens, and a header that passes the check is still never turned into an
allocation. A peer that sends only headers claiming 2 MiB costs a few hundred
bytes each.

**The envelope blob is not framed anywhere in this contract.** The `envelopes`
vectors are raw bytes: a module image is handed to the operating system, not to
this codec. The delivery stream (§7) frames what it carries; the runner does not.

### Channels

Every frame travels on the module's **standard input** (agent → module) or its
**standard output** (module → agent). **Standard error is not part of the
protocol**: it is free-form diagnostics, never parsed, retained by the agent
only to explain a failure (64 KiB kept, 2 KiB shown in an error). There is no
other channel — no extra descriptor, no socket — so the same rule holds on every
operating system.

The PSK, when a module needs one, arrives in the environment variable named by
`constants.psk_env` (`CAPMOD_PSK`), **never in argv**.

### Task and result

```
task     {"command": "<name>", "args": "<raw argument string>"}
result   {"output": "<text>", "err": "<text>"?}
```

`args` is the raw argument string, not a parsed list: the module parses it, so
the agent does not need a per-capability parser.

### Telling a result from host-service traffic

Both share one stream. The agent sorts each module → agent frame **before**
applying the service discrimination rule: a JSON object with **no `svc` key, no
`dial` key, and an `output` key or an `err` key** is the result. Every other
frame goes to the host-service rule unchanged, so `{"hello":1}` and `{}` are
malformed.

The test is on **key presence**, which is why `{"err":"boom"}` alone is a valid
result.

**Caveat for a non-Go implementation.** The Go reference probes presence with
pointer fields, which treat an explicit JSON `null` as an **absent** key. So
`{"output":null}` is *not* a result to the Go agent, and an implementation that
distinguishes null-present from absent would disagree with it. **Do not send
explicit nulls for these keys; omit them.**

---

## 7. Delivery

Delivery is **operator → agent only**. A peer must not be able to pull a module
from another peer: a delivery channel that lingers becomes a second control
plane, which the design forbids. Concretely, a plain agent registers **no stream
handler** for the delivery protocol, and that is asserted against the real
agent host rather than only against the package.

- The protocol id is **derived from the PSK**
  (`node.DeriveProtocolID(psk, "capmod", …)`), with the literal only as a
  no-key fallback — exactly as `pkg/command/filehandler.go` does it. A literal
  id would be one fixed string shared by every deployment.
- It is a **stream protocol, not a new message type.** A new message type has to
  be added to two separate switch tables in this tree or it silently
  deserialises as something else; a stream handler avoids that entirely.
- The client half (`pkg/capmod/stream`) is a leaf package. The serving half
  lives in `pkg/capmod/plan`, which the agent never imports and a guard test
  enforces — anything in `pkg/capmod` is linked into the agent even when never
  called.
- A client refuses a module served by any peer other than the one it was
  configured to trust.

### The cache

In **memory only**. The agent leaves no disk artefact of a module, which is also
why nothing on the agent side is scannable at rest.

It **re-verifies on every `Get`** and never trusts a blob because it arrived
once. It is keyed by module id, so the caller supplies the expected signer KID;
a pin mismatch is reported as a wrong signer rather than as corruption, and the
cached blob is **not** evicted for it, because a caller or configuration error
is not tampering. A failed fetch is never cached — it must be retried, not
remembered.

### The error taxonomy stops at every boundary

`pkg/capmod` deliberately distinguishes `ErrSealOpen`, `ErrBadSignature`,
`ErrNotEnveloped`, `ErrWrongSigner` and `ErrEmptyModule`, because a bad
signature is a locally useful alarm — it says someone is feeding this agent
blobs.

**But the distinction between them is a pre-shared-key correctness oracle.**
Whether a blob unsealed tells the sender whether it holds the right PSK. So
anything written onto a stream, surfaced to a remote caller, or returned as a
command result **must not distinguish them**: one cause token outward, the
detail kept local. `ErrWrongSigner` is included — it reveals that a blob
verifies under *some* trusted key.

Timing is **not** equalised: a seal failure and a signature failure may still
differ in latency. A timing channel is weaker than a text one and closing it
would cost real complexity; it is recorded, not fixed.

---

## 8. Running a module

The runner (`pkg/capmod/run*.go`) differs by platform, and the difference is
operationally significant rather than cosmetic:

- **Linux** — the image goes into an anonymous in-memory file
  (`memfd_create`) and is executed as `/proc/self/fd/3`, handed over through
  `ExtraFiles`. Nothing touches the filesystem. There is deliberately **no
  fallback to a temp file** when `memfd_create` fails: a quiet fallback would
  turn "left nothing on disk" into "left nothing on disk, usually". The caller
  gets an error naming the module.
- **Windows** — there is no `memfd` equivalent, so the image **is written to
  disk**: `%TEMP%\capmod-<random>\module.exe`, executed, then removed after the
  child is reaped. Removal can fail (a descendant still running, a scanner
  holding the file) and that failure is **reported** as `ErrArtifactLeft` with
  the path, not swallowed. No explicit DACL is set, so "only the current user
  can read it" is not claimed.
- **Anywhere else** — unsupported, and that is an error rather than a quiet
  no-op, because a no-op reads as "the module ran and found nothing".

The module runs with its own process group on Linux, so a kill reaches whatever
it started. Windows has no equivalent here: a descendant a module leaves running
can outlive the invocation. A Job Object would fix it; it is not fixed.

`argv[0]` is `RunOptions.Argv0`, which is also the memfd name on Linux. The
shipping agent uses the deliberately generic `worker`. **It is therefore not a
detection anchor for anybody**, including us — see
`detection/sigma/capmod_memfd_exec_linux.yml`, which says so and keys on
recurrence instead.

---

## 9. The vectors file

Sections, and what each pins:

| Section | Pins |
|---|---|
| `wire_shapes` | field-by-field prose for each message, and where it occurs |
| `constants` | the caps, labels, magic, service list, verdicts, test keys |
| `frames` | the frame codec, including error cases |
| `svc` | each host-service request/response pair |
| `dial` | the dial sub-protocol, step by step |
| `baked` | parsing the baked manifest form |
| `tasks` | task and result encoding |
| `invocations` | whole module runs, as seen on stdin/stdout |
| `envelopes` | sign-then-seal, including every rejection |

All `*_hex` fields are lowercase hex. All frame bodies are the UTF-8 JSON text
shown. **A consumer must accept any equivalent JSON** (key order, whitespace,
`\u` escapes); a producer need only emit JSON that decodes to the same value,
but the `json` of a vector not marked `decode_only` or `raw` is the exact text
the Go reference emits and is what a Go-compatible producer should match.

The signer keys in `constants` are **published test keys**. No real build may
trust them.

### Record fields a reader cannot guess

These exist only in the emitter's Go comments otherwise, which is the gap this
section closes:

- `frames[].op` — what the vector exercises: `write` (encode a body),
  `read` (decode a wire form), `write-fail` (the body is over the cap, and
  **zero bytes reach the wire** — the size is checked before the header is
  written), `read-fail` (the wire form is rejected), `at-cap-ok` (a body exactly
  at `max_frame`; its bytes are zero-filled rather than listed).
- `frames[].bodies_hex` — present instead of `body_hex` when one wire form
  carries several frames back to back.
- `svc[].host` — how the **stub host** is scripted for that vector (what
  `ScopeCheck` returns, whether `LootWrite` fails, and so on). It is test
  scaffolding made explicit so another implementation can reproduce the answer.
- `svc[].host_call` — the call the host is expected to receive, so a vector
  pins the *effect* and not only the reply.
- `svc[].module_outcome` / `module_val` — what the module side observes.
- `svc[].agent_ends` — the agent closes the conversation after this frame
  (a malformed frame, for instance). Distinguishes "answered with an error" from
  "stopped talking".
- `svc[].raw` — the `request_json` is a byte sequence to send verbatim rather
  than a JSON value to re-encode, because the vector is about malformed input.
- `tasks[].decode_only` — the `json` is input to a decoder only; a producer is
  not expected to emit that exact text.
- `baked[].emit` — the vector also pins the **encoder** direction, not just the
  parser.
- `invocations[].steps` — ordered `{dir, kind, json}`, where `kind` is one of
  `task`, `svc_request`, `svc_response`, `result`, `unrecognised`.
- `invocations[].outcome` — the invocation's verdict as the agent reports it.
- `invocations[].module_exit` — the child's exit status after the last step.
- `invocations[].host_calls` — the full ordered list of host calls the run must
  make.

### What the vectors do not and cannot check

- The key schedule's **parameters** (§2) — `key_hex` is a check value.
- How a **signer KID maps to a trusted key** — that is build configuration.
- The **prose** in `wire_shapes`. A freshness test pins the file to the
  emitter's text, so the prose and the vectors cannot drift apart silently — but
  nothing checks that the prose matches the codec's *behaviour*. Every
  inaccuracy found in it so far was found by a person reading the source
  alongside it.

---

## 10. Where things live

| Package | Role | Linked into the agent? |
|---|---|---|
| `pkg/capmod` | the contract: types, envelope, frames, host services, runner, cache | yes |
| `pkg/capmod/modkit` | the module side: command table, refusals, scope helper | no — modules only |
| `pkg/capmod/stream` | the delivery **client** (pull) | yes |
| `pkg/capmod/plan` | build-host only: manifest, baked form, delivery **server** | **no**, and a guard test enforces it |
| `pkg/command` | the executor; replaces stubs with module-backed commands | yes |
| `cmd/capmod-<group>` | one module executable per deliverable group | no |

`pkg/capmod` must not import `pkg/capset` or `pkg/capmod/plan`, and a guard
test fails the build if it does.

---

## 11. The command tier table

Milestone 4 (the Rust core) needs an answer to a question §4's verdict table
does not give: §4 classifies **gated** commands only (recon, lateral, creds,
cloud, vmloot, mail, bof, media, tap, relay, netintel, ioring, privesc — the 13
`nocap_*` groups). The other 27 commands `NewHandler` registers directly
(`pwd`, `socks`, `persist`, `exfil`, …) are never gated and so have no capset
verdict at all — yet the Rust core still has to decide, per command, whether to
carry it, fetch it, or neither. This section is that decision, for all 67
registered command names, and `pkg/command/tiers.go` is the same decision as a
`map[string]Tier` a test checks against the live registry in both directions.

> **The governing design's own words:** *"'Tier A / B / C' and the counts
> 24 / 10 / 33 came out of the analysis done for this design, not out of the
> tree — nothing in `pkg/command` carries them. Milestone 4 begins by
> committing that classification as a table in the contract document, derived
> from each command's imports and reviewed, with a test that every registered
> command name has a tier."*
> (`docs/superpowers/specs/2026-11-11-dual-core-capability-modules-design.md`
> §9)

**Ruled 2026-11-17: the measured table below (20/20/27) is the one in force.**
The spec's 24/10/33 was pre-tree analysis; it is kept in §9, additively,
beside this measurement — see the closing subsection of this section for the
ruling and why the gap is smaller news than it sounds. (Fix round 1, same
day, moved `bootstage` from A to C — see R7 in the closing subsection — which
is why this is 20/20/27 and not the 21/20/26 first committed.)

### The deriving rule

Classification is **derived from each command's imports**, never from taste,
so a later reader can re-apply it to a command added after this table was
written:

| Tier | Definition |
|---|---|
| **A** | A thin wrapper: imports only the Go standard library, `golang.org/x/sys/{unix,windows}` (the Go team's own syscall-extension package — treated as extended stdlib, not a capability, because it *is* the standard library's own answer to syscalls stdlib doesn't expose), a *trivial repo helper* (a package whose entire job is a narrow OS/crypto wrapper — `pkg/logger`, `pkg/signing`, `pkg/morph`, `pkg/persistwire`, `pkg/appbundle`'s quarantine-xattr half — and carries no capability identity of its own anywhere else in this table), **and/or a thin use of a facility the core carries anyway, as a dumb conduit rather than an implementation of that facility.** This last clause is the rule's one genuine distinction between a wrapper and the facility itself (see Tier C's last clause) — without it, a command like `download` (which merely opens one PSK-derived libp2p stream through `pkg/node` and copies framed bytes) is indistinguishable from `socks` (which implements a SOCKS proxy *on top of* that same package) by import list alone, yet the two belong in different tiers. This is the Rust core's command surface for milestone 4 (design §9: "the Tier A commands — the thin OS/stdlib wrappers"). |
| **B** | Needs a repo package that **is** deliverable as a Class II capability module — i.e. §4's `VerdictDeliverable`, **minus** that verdict's own named exclusions (`smb`, `rly`, `bloodhound`) and minus subcommands (`harvest`'s `sam`/`lsa`/`dcc2`/`secrets`), which are not separate registered names. Not carried by the Rust core directly; reached through the module loader. |
| **C** | Needs a repo package that is **not** deliverable: a `VerdictBakedOnly` group, the `VerdictPlane` group (`bof` — the module loader IS the plane, resident for a different reason than Tier A; design §9 lists "the module loader, both classes" as a *separate* scope item from "the Tier A commands"), one of Tier B's own named exclusions, a core (ungated) command whose dependency is neither thin nor part of the module system at all (a library-heavy OS integration with no capset group of its own), **or a command whose job IS a facility the core carries, rather than a thin use of one** — `socks`/`forward` are the pivoting logic built on `pkg/node`, `exfil` is a whole alternate exfiltration channel (`pkg/lots`) built on it; neither is a conduit *through* the mesh the way `download`/`upload` are, they extend it. |

A command that genuinely straddles the line is recorded as a **named
exception** rather than forced into a tier that fits it only partly — a forced
row is a worse error than a documented disagreement.

### Named exceptions

Two commands do not fit the rule cleanly, and each is classified on its
dominant shape with the disagreement stated rather than hidden inside the
`tiers.go` map. (A third kind of disagreement — `bootstage`, below — is not a
named exception: it was a plain misclassification, corrected outright.)

- **`persist` → Tier A, with an exception.** Nine of its ten verbs
  (install/remove/status/probe/apply/revert/verify/probe-locator/scan/facts)
  and two of its three platforms touch nothing but the OS
  (`os/exec`/`os`/`path/filepath`) plus `pkg/persistwire`, a trivial wire
  codec for the `--wire` probe reply. But `persist_apply_dllproxy_windows.go`
  additionally imports `pkg/dllhunt` and `pkg/pegraph` — Tier B commands
  elsewhere in this table — to locate a DLL-hijack candidate on Windows.
  Classified A on the dominant shape; the one Windows-only sub-technique that
  disagrees is named here rather than sinking the whole command to C for it.
- **`info` → Tier C**, the least clean-cut call in this table on imports
  alone: `pkg/evasion.DomainName()` and `pkg/buildtag.ProfileName()`/`Caps`
  are each, in isolation, as thin as the quarantine-xattr call `gatekeeper`
  makes (classified A). What tips `info` to C is that both packages carry a
  capability identity of their own well beyond that one call —
  `pkg/buildtag` is the whole capability-profile identity system,
  `pkg/evasion` is a multi-purpose toolkit (JA4 fingerprinting, launch
  mitigations, domain detection) — unlike `pkg/appbundle`'s quarantine half,
  which has no other consumer in the path `gatekeeper` exercises.
  **Independently corroborated**: the milestone-4 implementation plan
  (`docs/superpowers/plans/2026-11-17-rust-core-milestone-4.md`, Task 12,
  "`info` and `MsgTypeRotate`") describes `info` as *"not in §9's list"* and
  gives it a dedicated task rather than folding it into Task 10's Tier A
  command loop — written by the same planning pass that produced the
  24/10/33 estimate below, so two independent derivations agree on this one
  even though neither was checking the other.

`runrefl`'s Linux/Windows straddle is still real (stdlib +
`golang.org/x/sys/unix` on Linux, stdlib + `pkg/bof` on Windows) but is no
longer framed as a named exception here: the deriving rule above now states
the `x/sys`-is-extended-stdlib point directly, so classifying `runrefl` C is
a plain application of the rule's Tier C clause (needs `pkg/bof`, the
`VerdictPlane` group's own package) rather than a judgement call that needed
its own bullet.

### The table

**Tier A — 20.** Core commands only; a gated command can never qualify (its
very existence behind a capset tag means it needs a repo package with a capset
verdict, which disqualifies it from "stdlib plus trivial helpers").

| Command | Why |
|---|---|
| `download`, `upload` | **A thin conduit, not stdlib alone:** `pkg/command/filehandler.go` imports `pkg/logger`, `pkg/node` and `libp2p/core/{network,protocol}`; `fileProtocolID` derives the stream id from `node.DeriveProtocolID(n.Config().PSK, "file", …)`. One PSK-derived libp2p stream, framed read/write of file bytes — a USE of the mesh the core carries anyway, not an implementation of pivoting or a second transport the way `socks`/`forward`/`exfil` are. A Rust core still has to port this conduit over its own mesh stack, not just stdlib file I/O. |
| `pwd`, `cd`, `ls`, `hash`, `env`, `ps`, `lsjson`, `peek`, `mkdir`, `scan`, `retime`, `reident` | stdlib only |
| `kill`, `purge` | stdlib + `pkg/logger` (trivial) |
| `run` | stdlib; delegates to the same-package `ShellCommand` |
| `gatekeeper` | stdlib + `pkg/appbundle`'s two-function quarantine-xattr helper (the package's *other* half builds `.app` bundles for kitgen/`pkg/smbserve`; `gatekeeper` never reaches that half) |
| `morph` | stdlib + `pkg/morph` (sha256 digest + verify + self-replace-exec) + its own dependency `pkg/signing` (stdlib `crypto/ed25519` against a baked key) |
| `persist` | stdlib (`os/exec`, `os`, `path/filepath`) + `pkg/persistwire` (a trivial wire codec for the `--wire` probe reply), across install/remove/status/probe/apply/revert/verify/probe-locator/scan/facts on linux/darwin/windows via systemctl/schtasks/launchctl/registry. **Named exception:** the Windows DLL-proxying `persist apply` technique additionally imports `pkg/dllhunt` and `pkg/pegraph` — Tier B packages elsewhere in this table — to find a hijack-candidate DLL. Classified A on the dominant shape (nine of ten verbs, two of three platforms touch nothing but the OS); the one sub-technique that disagrees is named rather than forcing the whole command to C. |

**Tier B — 20.** Every one is read directly off `pkg/capmod/plan/manifest.go`
(§4), not re-derived from prose:

| Group | Commands |
|---|---|
| `recon` | `spray`, `recon`, `ldap`, `winrm`, `wql`, `security`, `tcc`, `dylibscan`, `relayscan`, `pegraph`, `weblogs`, `dllhunt` |
| `lateral` | `netshare-search`, `deploy`, `validate`, `discover` |
| `creds` | `harvest` (the `sam`/`lsa`/`dcc2`/`secrets` subcommands stay baked-only *inside* this one name — §4's `BakedOnlySubcommands`, enforced by `pkg/capmod/modkit`, not a tier of their own) |
| `cloud` | `cloud` |
| `vmloot` | `vmloot` |
| `mail` | `spearphish` |

**Tier C — 27.**

| Source | Commands | Why |
|---|---|---|
| core | `info` | **Named exception:** `pkg/evasion.DomainName` + `pkg/buildtag.ProfileName`/`Caps` — both packages carry a capability identity beyond the one call `info` makes, unlike this table's Tier A helpers. **Corroborated independently**: the milestone-4 implementation plan's Task 12 ("`info` and `MsgTypeRotate`") describes `info` as *"not in §9's list"* and gives it its own dedicated task rather than folding it into Task 10's Tier A command loop — written by the same planning pass that produced the 24/10/33 estimate, which is why this is evidence about that estimate and not only about `info`. |
| core | `tunnel` | `pkg/tunnel` — ligolo-IWA Chrome-extension deploy, profile patching, SWBN handling; library-heavy, ungated, no capset group |
| core | `runrefl` | stdlib + `golang.org/x/sys/unix` (extended stdlib, not the reason this is C) on Linux; stdlib + `pkg/bof` (the `VerdictPlane` group's own package, gated out to a stub under `nocap_bof`) on Windows — the Windows half is the primary reason the command exists at all (Linux already has a fileless path through `run --bof`) |
| core | `bootstage` | **Corrected 2026-11-17, fix round 1 (R7) — was misclassified Tier A at first.** `bootstage_linux.go` calls `bofCache.Fetch`/`bofCache.IsVerified` (`bofcache.go`, a `!nocap_bof` file importing `pkg/bof`) to supply the staged payload, and `bootstage_other.go` states the dependency outright: ESP staging "needs Linux/UEFI and the `bof` capability (payload staging)". Same non-deliverable Class I plane as the `bof` group and `runrefl`'s Windows half — needing `pkg/bof` is exactly the evidence that put those in Tier C, and consistency puts `bootstage` there too, whatever its own file's otherwise-stdlib imports suggested in isolation |
| core | `socks`, `forward` | **IS** the pivoting logic (`pkg/socks`) built on `pkg/node` — not a thin conduit through the mesh the way `download`/`upload` are; resident because design §9 keeps the mesh in the core, not part of the module system |
| core | `exfil` | `pkg/lots` + `pkg/node` + `pkg/transport` — a whole alternate exfil/C2 channel (the LoTS/polling plane) built on the mesh, not a use of it; core infrastructure, not deliverable |
| `bof` (`VerdictPlane`) | `bof`, `runbof`, `busybof`, `bof-preload`, `bof-run`, `bof-list`, `bof-flush`, `getsystem` | the Class I loader is the module plane itself |
| `media` (`VerdictBakedOnly`) | `screen`, `clipboard` | wrong session for a separate process |
| `tap` (`VerdictBakedOnly`) | `intercept`, `proxy`, `logtap` | need the core's handles and stream |
| `relay` (`VerdictBakedOnly`) | `relay` | an active listener, not an invocation |
| `netintel` (`VerdictBakedOnly`) | `netintel` | continuous passive sniffing, not an invocation |
| `ioring` (`VerdictBakedOnly`) | `ringreaper` | ~0.3 MB; delivery costs more than it saves |
| `privesc` (`VerdictBakedOnly`) | `privesc` | ~0.3 MB; delivery costs more than it saves |
| `lateral`'s named exclusions | `smb`, `rly` | a stateful session / a long-lived transport on the core's own libp2p identity |
| `recon`'s named exclusion | `bloodhound` | streams loot through the core's `FileHandler`; no host service carries a stream |

20 + 20 + 27 = 67, matching the governing spec's own count of "all 67 command
names" the core registers (`2026-11-11-dual-core-capability-modules-design.md`
§4).

### Keeping the gated split honest: the fourth test

Two of `tiers_test.go`'s tests check command **names** against the live
registry in both directions (every registered name has a tier; no tier names
an unregistered command) — they say nothing about WHICH tier a gated command
carries. If `pkg/capmod/plan/manifest.go` ever moved a command between a
group's deliverable `Commands` list and its baked-only exclusions, no
registered name would change, so those two tests would stay green while
`tierTable` silently kept the stale tier. A third test,
`TestTierTableMatchesTheCapmodManifest`, closes that gap directly: every
manifest `Commands` entry must be `TierB` (or `TierC` for a
`VerdictBakedOnly`/`VerdictPlane` group), and every one of
`ModuleExcludedCommands()`'s named exclusions must be `TierC`. It imports
`pkg/capmod/plan` from a `_test.go` file in `pkg/command`, which does not
reach the rascal binary's dependency graph —
`pkg/capmod/importguard_test.go`'s guard runs `go list -deps` without
`-test`, and `cmd/capmod-recon/main_test.go` already imports the same package
the same way.

### Ruled 2026-11-17: 20/20/27 stands against the spec's pre-tree 24/10/33

**20 Tier A / 20 Tier B / 27 Tier C**, derived above, is not the governing
spec's stated 24/10/33 — and that disagreement has been ruled, not left
open. **The tree wins.** The spec's 24/10/33 came out of pre-tree analysis
(its own §9 says so); 20/20/27 is read off the live registry and, for the
gated split, off `pkg/capmod/plan/manifest.go` — a landed, tested milestone-1
manifest, not a reading of prose. The spec's number was **not** overwritten;
`2026-11-11-dual-core-capability-modules-design.md` §9 now carries both,
additively, with this document as the pointer for the measured membership.

The gap is largest at Tier B — 20 against an estimated 10 — and the
explanation is dated analysis, not a differently-applied rule: `recon` alone
now registers 12 separate command names (`spray` … `dllhunt`), several of
which (`pegraph`, `dllhunt`, `weblogs`, `tcc`, `dylibscan`, `relayscan`) read
as later additions to what was likely a smaller, more monolithic `recon`
surface when "10" was estimated, and `pkg/capmod/plan` — the manifest this
table now defers to — did not exist until milestone 1 shipped, after that
estimate was made.

**Read the headline number correctly, because "20 vs 10" sounds alarming and
is not.** Tier A is the set milestone 4's Rust core must itself implement,
and the measurement makes that **smaller**, not larger: 20, four fewer than
the estimated 24 (three from the original derivation, plus `bootstage`,
corrected to Tier C in fix round 1 — see R7 below). Tier B is the module
plane's load — milestones 1–3's work, already landed, already carrying
exactly these 20 commands by its own tested manifest. This measurement did
not add work to the Rust core; it corrected what milestone 4 was budgeting
against, in the core's favour.

**R7 (fix round 1, 2026-11-17): `bootstage` moved from Tier A to Tier C.**
The first commit of this table called `bootstage` "stdlib only" — true of
`bootstage_linux.go`'s own `import` block, and false of what the command
actually needs: it calls `bofCache.Fetch`/`bofCache.IsVerified` for its
staged payload, and `bofCache` (`bofcache.go`) is itself a `!nocap_bof` file
that imports `pkg/bof`. `bootstage_other.go` says the dependency outright:
ESP staging "needs Linux/UEFI and the `bof` capability (payload staging)".
Needing `pkg/bof` is exactly the evidence that put `runrefl`'s Windows half
and the whole `bof` group in Tier C; consistency decided this one. The
consequence is the reason this task existed in the first place: as first
written, a later task would have been dispatched to implement `bootstage` in
the Rust core — a command whose payload source is a BOF cache the Rust core
does not carry (Class I stays resident, not reimplemented, per the module
loader's own scope item in design §9). Caught before any Rust code existed
to discover it the hard way.
