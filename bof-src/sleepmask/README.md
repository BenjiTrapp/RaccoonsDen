# sleepmask — ADV-1 sleep-mask (Ekko-style region masking)

Masks a memory region during a sleep window: flip it **RW**, **RC4-encrypt** it in
place (`ADVAPI32!SystemFunction032` — the classic Ekko cipher), sleep, decrypt,
flip it back **RX**. The mask cycle runs on a Windows **timer-queue worker thread**
(`RtlCreateTimerQueue` / `CreateTimerQueueTimer`) while the calling thread is
parked in `ntdll!NtWaitForSingleObject` on an event — so during the sleep **no
thread is executing inside the region** and the region's bytes are ciphertext, not
a scannable payload. This is the region-mask core of the Ekko / Foliage
sleep-obfuscation technique.

## Scope — read this first

This BOF masks **only the region it is pointed at** — the beacon/loader's own
allocated payload region, or (default self-test mode) a region it allocates
itself. It does **not** and **cannot** mask the host process's other memory.

For the **pure-Go Raccoon's Den implant** the honest consequence is blunt: the Go
runtime image, goroutine stacks and heap stay **RX-mapped and unencrypted** — a
pure-Go implant cannot self-encrypt from within its own live runtime (you would be
encrypting the very code and stacks currently executing). Setting
`runtime.sleep_obfuscation` in an evasion profile therefore does **not**
self-encrypt the Go process; it documents that this Windows BOF is the intended
tool for masking a *staged* region, and `RestGaps()` says so. This BOF is the
verifiable primitive, deployed against a region the operator controls — it is not
a whole-process sleep-mask.

The full Ekko `RtlCaptureContext` / `NtContinue` **ROP timer chain** that also
masks the *calling thread's stack* (by queueing a series of timers that build and
resume a CONTEXT) is **not** built here — it depends on precise x64 CONTEXT/stack
layout that cannot be verified on this dev host. This BOF implements the
timer-queue region-mask core (worker-thread mask cycle + event park), which is the
part that generalizes and is self-verifiable. The ROP-stack variant is a
documented rest-gap.

## Usage

```
sleepmask                       # self-verifying demo (masks its OWN allocated region)
sleepmask <base-hex> <size> [ms]  # mask a caller-supplied region, e.g. sleepmask 0x1d0a0000 262144 4000
```

From a rascal the payload is dispatched as an in-memory `bof … go …` command by
`pkg/bof/sleepmaskbof.BuildPayload`; the operator command is `sleepmask` in the
controller REPL (and the Web-UI command palette).

- **Default (no args):** `VirtualAlloc` an RX region, stamp a known pattern, run
  the mask cycle, and confirm (a) the plaintext round-trips, (b) the mid-sleep
  bytes were genuinely ciphertext (the worker records a checksum of the encrypted
  region), and (c) the cycle ran on a **distinct** pool/worker thread while the
  caller parked — proving the mechanism with no external payload.
- **Region mode:** flip `[base,size)` RW → RC4 → sleep → RC4 → RX on the worker
  thread. `base` is a hex string; `size`/`ms` are decimal ints.

Args are packed in the loader's Beacon format in the order `go()` reads them:
`sleepMs(int)`, `size(int)`, `base(string)` — see `sleepmaskbof.BuildPayload` and
its arg-contract test.

## Build

```
./build.sh          # -> sleepmask.coff.x64.o  (zig cc, freestanding, x64 COFF)
                    #    also copies the object to pkg/bof/sleepmaskbof/objs/
```

Verified on the dev host (arm64/darwin) by **compile + symbol hygiene**, NOT by
execution:

- **Symbol hygiene — clean.** Externals are only `__imp_BeaconDataParse/Int/
  Extract/Printf` and documented `__imp_KERNEL32$*` (`VirtualAlloc`, `VirtualFree`,
  `VirtualProtect`, `CreateTimerQueue`, `CreateTimerQueueTimer`,
  `DeleteTimerQueueEx`, `CreateEventA`, `SetEvent`, `WaitForSingleObject`,
  `CloseHandle`, `Sleep`, `GetTickCount`, `GetCurrentThreadId`, `GetLastError`)
  plus `__imp_ADVAPI32$SystemFunction032`. No `memcpy`/`memset`/`__chkstk` CRT
  leakage. Single `T go` entry point. The loader resolves any `LIB$Func` via a
  runtime `LoadLibraryA`, so `ADVAPI32$` resolves exactly like `KERNEL32$`.

## Rest-gaps (honesty contract)

- **Masks its own region only — NOT the Go runtime.** The headline limitation
  above: the Go image/stacks/heap stay RX. This is a per-region mask, not a
  full-process sleep-mask. Mirrored in `pkg/evasion` `RestGaps()` for
  `runtime.sleep_obfuscation`.
- **No calling-thread stack mask.** The `RtlCaptureContext`/`NtContinue` ROP timer
  chain (full Ekko) that also encrypts the sleeping thread's stack is not built
  here (unverifiable x64 CONTEXT layout on this host).
- **RC4, not AES.** `SystemFunction032` is RC4 — the classic Ekko cipher, chosen
  for its zero-dependency in-place symmetry. It is obfuscation of the resting
  bytes, not strong cryptography; a defender who dumps the region *outside* the
  sleep window (or single-steps the un/mask) sees plaintext.
- **Region is RW (not PAGE_NOACCESS) during the mask.** The bytes are ciphertext
  but the page stays readable/writable — a scanner that reads the region mid-sleep
  gets noise, but the allocation itself (private, formerly-RX) remains a tell; see
  the paired rule.
- **Runtime UNVERIFIED on native x64.** Dev host is arm64/darwin; not detonated.
  The APIs are documented and stable, but the round-trip has not been observed on
  Windows — same labelling posture as the rest of the armory.

## Detection

Paired rule:
[`detection/sigma/sleep_mask_page_flip.yml`](../../detection/sigma/sleep_mask_page_flip.yml).

The signal is the **RW↔RX page-protection oscillation** on a private/unbacked
region, driven from a **timer-queue worker** (`ntdll!TppWorkerThread`) rather than
the main thread, correlated with the region briefly holding high-entropy bytes.
As with the other in-memory Windows rules it models an EDR/ETW-TI schema and states
inline that it will **not** fire against stock Sysmon (which has no
`VirtualProtect` telemetry).
