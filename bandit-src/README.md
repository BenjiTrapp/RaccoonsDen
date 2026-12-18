# Bandit — the mini-implant

> **Read "Honest status" before deploying anything from this directory.** The
> Windows blob has been **run end-to-end on a real Windows 11 host** (see
> `docs/E2E_TESTLOG.md` Test 71). The **Linux blob has never been executed**,
> and Bandit has never been delivered by injection — only by a standalone
> runner.

Bandit is a ~13 KB position-independent implant. It is **not** a Rascal and
cannot become one by accident: it speaks no libp2p, and the mesh begins at its
handler. Its job is to hold a foothold, be taskable, and load what it needs.

| | windows/x64 | linux/x64 | linux/arm64 |
|---|---|---|---|
| blob | **13 380 B** | **13 008 B** | **13 248 B** |
| code | 12 912 B | 12 540 B | 12 780 B |
| config slot | 468 B (patched by the generator) | 468 B | 468 B |
| entry | offset 0 | offset 0 | offset 0 |
| mutable globals | none | none | none |
| build reproducible | yes (same sha256 across runs) | yes | yes |
| executed on a real host | **yes** | no | **yes** |
| planes exercised there | http + named pipe | — | http + AF_UNIX |

## Why 13 KB and not 3

My first estimate for this was 2.5–3.5 KB and it was wrong by 4×. The measured
split, from `x86_64-w64-mingw32-size -A`:

| object | bytes | what is in it |
|---|---|---|
| `crypto.c` | 3 898 | ChaCha20 (666) + Poly1305 (645+199) + AEAD glue (915+157+109) + SHA-256 (498) + `SHA_K` table (256) |
| `win.c` | 3 807 | PEB walk, export resolver, WinHTTP (8 exports + UTF-16), named pipe, `CreateProcess`+pipe exec, 6 keying gates |
| `entry.c` | 3 338 | beacon loop, frame build/parse, chain verify, task dispatch, module reassembly, gates |
| `codec.c` | 822 | base64 both ways, JSON field scanner |
| `common.c` | 330 | mem helpers, two ror13 hashers |

`-Oz` measured **identical** to `-Os` here, so there is no free win left in
flags. The honest comparison is not against a 800-byte CS stager (which only
downloads) but against a full taskable implant: 13 KB with its own AEAD, its own
authority model and two transports is small.

## Authority: the hash chain (no PSK-equals-RCE)

Every other non-mesh plane in this repo (`pkg/polling`, `pkg/lots`,
`pkg/teamsc2`) runs any command that decrypts under a PSK-derived key, so a PSK
leak is RCE on every implant. Bandit does not inherit that.

```
s      = 32 random bytes, operator-side only
T[0]   = s,  T[i+1] = SHA256(T[i])
baked  = T[N]                       <- goes into the implant
task k reveals T[N-k]
```

The implant accepts a task only if `SHA256^j(token) == head` for `j` in `1..64`,
then sets `head = token`.

- A **PSK/reg_key leak** lets an attacker read results and impersonate the agent
  *to the handler*. It does **not** let them run anything on the host.
- A **captured implant** holds a spent head. Forging the next token needs a
  SHA-256 preimage.
- Cost: **~0 bytes** (SHA-256 was needed anyway). Ed25519 verification would
  have been +4–6 KB in freestanding C — CNG has no Ed25519 to borrow.
- Price: tasks are **ordered, finite and single-writer**, and at most
  **63 consecutive lost tasks** are tolerated (`MaxFwd - 1`; the off-by-one is
  pinned by a test).

## Build

```bash
./build.sh            # all three targets
./build.sh windows    # windows/x64
./build.sh linux      # linux/x64 + linux/arm64
./build.sh linux-arm64
./build.sh clean
```

aarch64 is not a cosmetic variant of x86-64 in `core/lin.c`: asm-generic's
syscall table is a completely different numbering, the trap is `svc #0` with the
number in `x8`, and two calls do not exist on aarch64 at all — `fork` and
`dup2`. Both are expressed through primitives that do exist on both
(`clone(SIGCHLD,…)` and `dup3`), so there is **one** code path rather than two.

Needs `zig` and `mingw-w64` on the build host; the target needs neither.

The build is a **gate**, not a compile. Each of the seven was sabotage-checked —
the fault was re-introduced and the build had to go red:

| gate | checks | sabotage result |
|---|---|---|
| G1 | `bandit_entry` at offset 0 | placing another function first → `bandit_entry is at +12` |
| G2 | no `ADDR64`/`R_X86_64_64` | a global function-pointer table → 2 × `IMAGE_REL_AMD64_ADDR64` |
| G3 | no mutable global | `u64 c = 0;` → `B zz_counter`; `static u64 s = 7;` → `d zz_s` |
| G4 | one alloc section | — |
| G5 | no attribution string | `"raccoons-den bandit"` → red |
| G6 | no plaintext API/DLL name | `"VirtualAlloc"` → red |
| G7 | config symbol present, in range | — |

**G3 had a real hole that the sabotage test found.** `pic.ld` originally listed
`*(.bss*)` under `/DISCARD/`, so a mutable global did not fail the build — it
*silently disappeared*, leaving code that writes to an address the linker threw
away. `.bss` is no longer discarded and G3 now reads the object files with `nm`.

## The two faults this directory exists to fix

Both were **measured** on `stub-src/shellcode`, not assumed.

1. **Entry was not at offset 0.** Extracting `.text` with objcopy preserves the
   compiler's function order. In `stub.o` that put `sc_memcpy` at `0x000` and
   `stub_entry` at `0x21b`, so a carrier jumping to the blob's first byte landed
   in a memcpy loop. `pic.ld` places the entry first; G1 asserts it.

2. **`--only-section=.text` silently drops `.rdata`.** Adding one string literal
   to a freestanding file creates a `.rdata` section reached from `.text` by a
   REL32; extracting only `.text` leaves that relocation pointing past the end
   of the blob. No warning, wrong behaviour at runtime. `pic.ld` merges
   everything alloc-able into one section.

A third, found while writing this: `-fno-pic` on the Linux target produced **28
absolute relocations** (`B64A`, `SHA_K`, every XOR literal). G2 caught it;
`-fPIE -fvisibility=hidden` fixed it.

## PIC rules (enforced, not advisory)

See the header of `core/bandit.h`. The load-bearing ones:

- **No global initialised with the address of a symbol** — an absolute
  relocation in a flat blob is a wrong address at runtime.
- **No mutable global at all** — the blob must run when mapped **read-execute**,
  which is the quieter mapping and the one `loader/sc` uses. All state lives on
  `bandit_entry()`'s stack and travels as `ctx`.
- **No `switch` over a dense range** — clang lowers it to a jump table of
  absolute addresses. `if`/`else` ladders. A Go test greps for `switch`.
- **No Win32 API or DLL name as a literal** — ror13 hashes and compile-time XOR
  arrays. G6 greps the blob.
- **String literals are fine** (RIP-relative, and `pic.ld` keeps `.rdata`) but
  not free: every literal is a string in the artifact.

## No RNG, and why that is a design decision

Bandit contains **no CSPRNG**. A tiny implant has no good entropy source, and a
repeated ChaCha20-Poly1305 nonce under a repeated key is a total break. So every
frame derives its **own** key and fixes the nonce at zero:

- up: `key = SHA256(reg_key ‖ ctr_le8 ‖ 'U')`, `ctr` seeded from the wall clock
  (so a restarted implant does not replay counter values) and incremented
- down: `key = SHA256(token ‖ 'T')`, and a token is used once

Jitter is derived from the clock. Nothing keyed comes from it, and that is
stated where it is computed.

## Honest status, per component

| component | status | verified how |
|---|---|---|
| **the blob runs as shellcode** | implemented | **E2E on two OSes** — RW→RX at an arbitrary address, called at offset 0: Win11 ARM64/x64-emu and Ubuntu 26.04 arm64 (kernel 7.0.0) |
| `peb_base` / `find_module` / `find_export` | implemented | **E2E** (every API in the run resolved by ror13 alone) |
| ChaCha20-Poly1305 | implemented | **KAT** — RFC 8439 §2.8.2 + randomised differential vs `x/crypto`, incl. 5 forgery cases |
| SHA-256 | implemented | **KAT** — differential vs `crypto/sha256`, 12 lengths incl. the 55/56/57 block edges |
| base64, JSON scanner | implemented | **KAT** — differential vs Go; the 6 documents the implant can actually see |
| config read | implemented | **static** — the Linux blob's first instructions are `lea 0x3041(%rip)` + `mov $0x1d4`, i.e. the manifest's offset and `sizeof(bandit_cfg_t)` |
| hash-chain verify (C3) | implemented | **E2E, both directions** — forged token dropped, spent token dropped, chain not desynchronised, next legitimate task landed |
| WinHTTP transport | implemented | **E2E** — ~60 beacons, REG + POLL + RESULT |
| AF_UNIX transport (local plane) | implemented | **E2E** — full session, **0 TCP sockets** on the process |
| named pipe transport (windows local plane) | implemented | **E2E** — full session + the complete authority matrix |
| exec `cmd.exe /c` | implemented | **E2E** — output captured through the pipe and returned |
| exec `/bin/sh -c` | implemented | **E2E** (arm64) — and the bug it exposed is below |
| keying gates | implemented | **compile only** |
| beacon loop + jitter + retask + clean exit | implemented | **E2E** — `sleep` retask moved the interval 3s→1.5s, `exit` scrubbed and returned 0 |
| module loader (`BOP_MODLOAD`/`MODRUN`) | implemented | **compile only** |
| **COFF/BOF loader module** | **not written** | — |
| **stage-up module** | **not written** (`BOP_STAGEUP` answers `not implemented`) | — |
| the linux/**x64** blob | **UNVERIFIED** | never executed (arm64 was) |
| delivery by injection (`loader/sc`) | **UNVERIFIED** | only the standalone runner was used |

`kitgen bandit gaps` prints the full ledger; `pkg/bandit/restgaps.go` is its
source. Read it.

### What the E2E run did and did not prove

The host was Windows 11 ARM64 (build 26200) running the x64 blob under
emulation, standalone, with **Defender AV real-time protection ON** (signature
1.459.691.0): no detection during the run and none on a full custom scan of the
artifacts. That is **not** a Defender bypass claim — the machine had **0 ASR
rules**, network protection off, default cloud block level and **no MDE/EDR
onboarding**. It says this artifact and this behaviour did not trip Defender AV
in that configuration, and nothing about an EDR.

### The bug only running it could find

`os_exec` on Linux passed an `i64 fds[2]` to `pipe2`, which writes **two 32-bit
ints**. Both descriptors landed packed into `fds[0]` (low word = read end, high
word = write end) while `fds[1]` kept its `-1`. So the parent's
`close(fds[1])` closed nothing, the write end stayed open in the parent, and
`read()` never saw EOF: the implant registered, beaconed happily, and then
**hung forever on its first `exec`**. Architecture-independent — it was latent in
**both** Linux targets.

All seven build gates passed with it present. Every KAT passed. The Go tests
passed. It took running the thing on a real host and watching the beacons stop.

Two more found the same way, and one found by the Windows pipe test:

- **The REG reply was discarded.** `bandit_entry` called `round_trip()` for the
  registration frame and threw the return value away, then entered a
  sleep-first loop. A handler that piggybacks a task on the registration
  reply — the natural thing to do, and what happens whenever a task is queued
  before the agent first calls home — had that task silently dropped while the
  agent kept beaconing. From the console it looked like the implant ignored the
  operator. Latent on every plane and every OS; found the first time a task was
  queued BEFORE startup rather than typed afterwards. The loop is now
  send-then-sleep so the REG reply goes through the same path as any other.


- **The local plane had no frame delimiter.** Over HTTP, Content-Length ends a
  frame; over AF_UNIX nothing did, and the implant keeps the connection open
  waiting for its reply so a handler cannot read to EOF either. It worked only
  because a small frame happens to arrive in one `read()`. Both planes now carry
  a 4-byte little-endian length prefix in each direction.
- **A stale blob reported the wrong architecture.** The arch byte in the
  registration was fixed in `core/entry.c` and the blobs were not rebuilt, so an
  arm64 implant announced `linux/x64`. Pitfall-9 class, and the build gates
  cannot catch it because it is a semantic change, not a structural one.

**Sysmon was running, and the paired Sigma rule did not fire.** It keys on a
LOLBin parent; the parent was the test runner in `%TEMP%`. A third rule was
added for the case the measurement actually produced — and the honest
consequence is that once Bandit is *injected* rather than run standalone, the
parent is a legitimate signed process and none of the process_creation rules
see it. Also measured: Sysmon logged **2** network-connect events for ~60
beacons, because it coalesces by tuple.

## Generating

```bash
./build.sh all

export MESH_PSK='…'           # the outbound key is derived from it, never on argv
kitgen bandit transports      # what each plane is for, and when it is wrong
kitgen bandit generate --os windows --transport http \
    --host cdn.example.com --port 443 --path /api/v1/sync \
    --jitter 35 --gate-debugged --format raw --out bandit.bin
kitgen bandit inspect --in bandit.bin
kitgen bandit gaps
```

`generate` prints the **chain seed** once and writes it nowhere. Without it the
implant can never be tasked; with it, anyone can.

## Layout

```
core/bandit.h    types, the wire contract, the module ABI, the PIC rules
core/entry.c     bandit_entry() — MUST be first in the link
core/common.c    mem helpers, ror13
core/crypto.c    ChaCha20-Poly1305, SHA-256
core/codec.c     base64, JSON scanner
core/win.c       PEB walk, resolver, WinHTTP, named pipe, exec, gates
core/lin.c       raw syscalls, TCP+HTTP, AF_UNIX, exec, gates
core/pic.ld      one section, entry first
build.sh         build + the seven gates
hosttest/        host harness the Go KATs drive (never shipped)
out/             blobs + manifests (gitignored)
```

Operator side: `pkg/bandit` (generator, chain, wire codec), `kitgen/bandit.go`
(CLI). Paired detection: `detection/yara/bandit_pic_implant.yar` +
`detection/sigma/bandit_implant_beacon.yml`.
