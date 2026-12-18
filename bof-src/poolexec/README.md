# poolexec — ADV-5 thread-pool execution (local PoolParty counterpart)

Runs a payload as a Windows **thread-pool work callback** via the documented
`CreateThreadpoolWork` / `SubmitThreadpoolWork` / `WaitForThreadpoolWorkCallbacks`
APIs. The payload therefore executes on an ntdll-owned pool worker thread whose
start address is `ntdll!TppWorkerThread` — **not** on a thread whose start address
is the payload buffer, as `CreateThread` / `CreateRemoteThread` would produce.
That start-address laundering is precisely the property the remote PoolParty
variants weaponise; here it is done entirely **in-process** with documented APIs.

## Scope — read this first

This BOF implements the **local, verifiable** slice of the PoolParty tradecraft:
executing code on a pool worker instead of a fresh/remote thread. It does **not**
implement **remote** thread-pool injection — writing another process's worker
factory or `TP_IO` / `TP_ALPC` / `TP_JOB` / `TP_DIRECT` / `TP_TIMER` queues. Those
variants depend on undocumented, version-sensitive internals (the `FULL_TP_POOL` /
worker-factory layout changes across builds) and cannot be verified on this dev
host, so they remain a **reference-only catalog pointer**
(`pkg/bof/armory/catalog.go` → `poolparty`, upstream `0xEr3bus/PoolPartyBof`),
consistent with the repo's policy of not vendoring unverifiable third-party
binaries. See rest-gaps.

## Usage

```
bof poolexec.coff.x64.o go                 # self-verifying demo (internal callback)
bof poolexec.coff.x64.o go -- <shellcode>  # stage RWX + run shellcode as a pool work item
```

(`run --bof` is a *different* path — direct native-program exec via `execbof`,
not the COFF loader; it takes an on-target program path, not a `.o` file.)

- **Default (no args):** submits an internal callback that records the pool worker
  thread id; `go()` then confirms it ran on a thread distinct from the caller —
  proving the mechanism with no external payload.
- **Shellcode arg:** `VirtualAlloc` RWX, copy the bytes, and submit the buffer
  directly as the `PTP_WORK_CALLBACK` so the shellcode runs on a pool worker.

## Build

```
./build.sh          # -> poolexec.coff.x64.o  (zig cc, freestanding, x64 COFF)
```

Verified on the dev host (arm64/darwin) by **compile + symbol hygiene**, NOT by
execution:

- **Symbol hygiene — clean.** Externals are only `__imp_BeaconDataParse/Extract/
  Printf` and the documented `__imp_KERNEL32$*` thread-pool APIs
  (`CreateThreadpoolWork`, `SubmitThreadpoolWork`,
  `WaitForThreadpoolWorkCallbacks`, `CloseThreadpoolWork`, `VirtualAlloc`,
  `GetCurrentThreadId`, `GetLastError`). No `memcpy`/`memset`/`__chkstk` CRT
  leakage (`byte_copy` inline). `g_worker_tid` lands in **`.data`**.

## Rest-gaps (honesty contract)

- **Runtime UNVERIFIED on native x64.** Dev host is arm64/darwin; not detonated.
  The APIs are documented and stable (lower risk than the undocumented-offset
  BOFs), but the round-trip has not been observed. Same labelling posture as the
  rest of the armory.
- **Local execution, not remote injection.** This is the in-process thread-pool
  primitive. The headline PoolParty capability — injecting into a *remote*
  process via its worker factory / IO-completion / ALPC queues — is **not** built
  here and stays a catalog pointer (unverifiable undocumented internals).
- **Shellcode buffer is RWX and unbacked.** The shellcode mode uses a classic
  `VirtualAlloc(PAGE_EXECUTE_READWRITE)` region — the private-RX callback is the
  exact tell the paired rule keys on. Start-address laundering hides the thread
  origin, not the payload's memory backing.
- **Callback-signature mismatch tolerated by convention.** Raw shellcode submitted
  as a `PTP_WORK_CALLBACK` is entered with the callback's 3 register args, which
  position-independent payloads ignore; a payload that reads its arguments would
  need a shim (not provided).

## Detection

Paired rule: [`detection/sigma/poolparty_injection.yml`](../../detection/sigma/poolparty_injection.yml)
(complements the existing `bof_process_injection.yml` worker-factory blind-spot
marker).

`CreateRemoteThread` / `QueueUserAPC` rules are blind to this by design. The rule
keys on the shared tell — a pool worker (`ntdll!TppWorkerThread`) executing a
callback in **private/unbacked RWX** memory — plus, for the remote variants, the
worker-factory-handle / `NtSetInformationWorkerFactory` path. As with the other
in-memory Windows rules it models an EDR schema and states inline it will **not**
fire against stock Sysmon.
