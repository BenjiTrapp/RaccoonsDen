# dllparty — remote shellcode-less DLL injection via thread-pool TP_DIRECT

The **remote** slice of the PoolParty tradecraft that
[`bof-src/poolexec`](../poolexec/README.md) deliberately leaves as a catalog
pointer. It makes an **existing thread-pool worker in another process call
`LoadLibraryA`** on an attacker-supplied DLL path — **no shellcode, no
`CreateRemoteThread` / `QueueUserAPC` / `SetThreadContext`**.

The injected code runs on a legitimate `ntdll!TppWorkerThread`, so the thread
origin is laundered the same way `poolexec` launders it in-process — but here the
payload is a *module load* in a *remote* target.

## How it works

1. `NtQuerySystemInformation(SystemHandleInformation)` + `NtQueryObject(
   ObjectTypesInformation)` → the `TpWorkerFactory` object-type index (read from
   the `TypeIndex` field, not a loop-counter guess).
2. Find a handle **owned by the target PID** whose type matches → `DuplicateHandle`
   it into our process.
3. `NtQueryInformationWorkerFactory(WorkerFactoryBasicInformation)` →
   `StartParameter` = the remote `TP_POOL` pointer.
4. `ReadProcessMemory` the `TP_POOL` prefix → the IO-completion port
   (`CompletionPort`). The prefix offsets are **version-bucketed** (see below).
5. `VirtualAllocEx` + `WriteProcessMemory` the DLL path and a crafted `TP_DIRECT`
   whose `.Callback = LoadLibraryA`.
6. `DuplicateHandle` the completion port locally, then
   `NtSetIoCompletion(port, KeyContext = remote TP_DIRECT, ApcContext = remote
   path, …)` — a pool worker dequeues the packet, treats it as a direct task, and
   invokes `LoadLibraryA(dllPath)`.

## Usage

```
bof dllparty.coff.x64.o go -- <pid> <dllPath> [buildOverride]
armory exec dllparty -- <pid> <dllPath> [buildOverride]
```

(`run --bof` is a *different* path — direct native-program exec via `execbof`,
not the COFF loader; it takes an on-target program path, not a `.o` file. Use
`bof`/`armory exec` here, as `gporoll`'s README already notes for itself.)

- `pid` — target process (must host a live thread pool; most GUI/service procs do).
- `dllPath` — full path (local disk or UNC) to the DLL to load.
- `buildOverride` — force the TP_POOL offset bucket by OS build number when the
  live build is not in the table (`0` / omitted = auto-detect via
  `RtlGetNtVersionNumbers`).

## Version-bucketed offsets (Extension E3)

`CompletionPort` / `WorkerListHead` inside `FULL_TP_POOL` move across builds, so
the offsets are selected from `g_pool_layouts` keyed by OS build (like the
`bof-src/wsl` version-bucketed vtables). The **19041-series** rows
(`CompletionPort @ 0x40`, `WorkerListHead @ 0x60`) are the ones derived from the
public reference and flagged *verified*; the **Win11** rows carry the same prefix
offsets but are flagged *assumed/VERIFY* and emit a warning at runtime. An
**unknown build with no override → the BOF refuses** rather than guess.

## Build

```
./build.sh          # -> dllparty.coff.x64.o  (zig cc, freestanding, x64 COFF)
```

Verified on the dev host (arm64/darwin) by **compile + symbol hygiene**, NOT by
execution:

- Externals are only `__imp_BeaconDataParse/Int/Extract/Printf` and the documented
  `__imp_KERNEL32$*` / `__imp_NTDLL$*` imports. No `memcpy`/`memset`/`__chkstk` CRT
  leakage (`zero()` inline). `g_pool_layouts` lands in `.rdata`.
- `strings` carries no `raccoon`/attribution/`zig` markers (there is no OPSEC gate
  in this build.sh — checked by hand).

## Rest-gaps (honesty contract)

- **Runtime UNVERIFIED — compile/symbol-verified only.** Dev host is arm64/darwin;
  this is **not detonated**. The TP_POOL / `TP_DIRECT` field offsets and, in
  particular, the **worker-side argument marshalling** (which register the DLL path
  lands in when the pool worker enters `TP_DIRECT.Callback`) are **undocumented and
  version-sensitive**, reconstructed from the public technique description. Treat
  the dispatch glue as unproven on any build you have not confirmed.
- **Not fileless.** `LoadLibraryA` takes a *path*; the DLL must be reachable on
  local disk or UNC. (A reflective-DLL payload reduces, but does not remove, the
  on-disk footprint — out of scope here.)
- **Needs handle-duplication rights** to the target (`PROCESS_DUP_HANDLE` +
  VM/query). Cross-session / higher-integrity targets will fail `OpenProcess`.
- **Truncated-PID enumeration.** `SystemHandleInformation` (class 16) reports a
  16-bit PID; a target PID > 65535 can collide. The faithful classic path is kept;
  a `SystemExtendedHandleInformation` upgrade is a noted follow-up.
- **Clean-room.** Written from the published description; no DLLParty source copied
  (its slot-walk implementation is not public). GPLv3 like the rest of the tree.

## Detection

Paired rule:
[`detection/sigma/poolparty_injection.yml`](../../detection/sigma/poolparty_injection.yml)
— extended with the remote-`TP_DIRECT` correlation: a cross-process
`NtQueryInformationWorkerFactory` + `DuplicateHandle` of a `TpWorkerFactory` /
IO-completion object followed by `NtSetIoCompletion`, with the resulting module
load issuing from a pool worker. As with the other in-memory Windows rules it
models an EDR schema and states inline it will **not** fire against stock Sysmon.
