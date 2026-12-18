# hwbp-guard — ADV-4 hardware-breakpoint AMSI/ETW bypass

A **no-patch** AMSI + ETW bypass. It arms an *execute* hardware breakpoint on
`amsi.dll!AmsiScanBuffer` and `ntdll.dll!EtwEventWrite` via the thread debug
registers (`Dr0`/`Dr1` + `Dr7`) and installs a vectored exception handler (VEH).
When a guarded function is entered the CPU raises `STATUS_SINGLE_STEP` **before
its first instruction runs**; the VEH forces the bypass return value and emulates
the function's `ret`, so the real body never executes.

This is the stealthy upgrade over [`bof-src/telemetry`](../telemetry) — the
prologue byte-patch approach (`amsi-patch.c` writes `B8 57 00 07 80 C3`,
`etw-blind.c` writes `0xC3`). **The bypass semantics are identical; the method is
what differs:**

| | `bof-src/telemetry` (prologue patch) | `hwbp-guard` (this BOF) |
|---|---|---|
| Modifies `amsi.dll`/`ntdll` bytes | **yes** (loud) | **no** — bytes stay pristine |
| Makes a module page writable | yes (`VirtualProtect RWX`) | no |
| Beaten by `.text` hash / memory-integrity scan | **yes** | no |
| Scope | whole process | **current thread only** (see rest-gaps) |
| AMSI result | `RAX = E_INVALIDARG` → "allow" | `RAX = E_INVALIDARG` → "allow" |
| ETW result | `RAX = 0` | `RAX = 0` |

## Usage

```
bof hwbp-guard.coff.x64.o go               # guard both AMSI + ETW (default)
bof hwbp-guard.coff.x64.o go -- 1          # AMSI only  (int arg: 1)
bof hwbp-guard.coff.x64.o go -- 2          # ETW only   (int arg: 2)
```

(`run --bof` is a *different* path — direct native-program exec via `execbof`,
not the COFF loader; it takes an on-target program path, not a `.o` file.)

The guard **persists after the BOF returns**: the VEH stays registered and the
debug registers stay armed, so subsequent in-process scans issued from the same
thread are neutralised. That is the intended lifetime (e.g. arm, then
`execute-assembly` in the same thread).

## Build

```
./build.sh          # -> hwbp-guard.coff.x64.o  (zig cc, freestanding, x64 COFF)
```

Verified on the dev host (arm64/darwin) by **compile + symbol hygiene + disasm**,
NOT by execution:

- **Symbol hygiene — clean.** Only externals are `__imp_BeaconDataParse/DataInt/
  Printf` and `__imp_KERNEL32$*` (`GetModuleHandleA`, `LoadLibraryA`,
  `GetProcAddress`, `GetCurrentThread`, `Get/SetThreadContext`,
  `AddVectoredExceptionHandler`, `GetLastError`). No `memcpy`/`memset`/`__chkstk`
  CRT leakage (`arm_hwbp`/`zero` inline). `g_amsi`/`g_etw` land in **`.data`**,
  not `.bss`.
- **CONTEXT offsets disassembly-verified.** `objdump` of `veh_guard` confirms the
  hand-coded x64 `CONTEXT` layout is byte-exact: `Rip@0xf8`, `Rax@0x78`,
  `Rsp@0x98`, `Dr6@0x68`; `ExceptionCode@[rec+0]`, `ContextRecord@[info+8]`; and
  the `cmovne` selects `RAX = (rip==amsi) ? 0x80070057 : 0` — the documented
  bypass values, exactly.
- **Loader parity.** Section set (`.text/.data/.pdata/.xdata/.rdata`) and reloc
  types (`REL32` intra-object + import; `ADDR32NB` only in `.pdata`) match the
  ADV-2 `callstack` object the Windows loader already handles.

## Rest-gaps (honesty contract)

- **Runtime UNVERIFIED on native x64.** The dev host is arm64/darwin; this has
  never been detonated. Same posture as `ghosting`/`callstack`. The correctness
  argument is static (disasm + offset audit), not a live AMSI-scan test.
- **Per-thread, not per-process.** Debug registers are thread-local, and this
  arms only the **calling thread**. AMSI/ETW calls on *other* threads (or threads
  spawned later) are **not** intercepted. The prologue-patch BOF is process-wide;
  this trades that reach for byte-level stealth. To cover a worker thread you must
  run the arming path on that thread (not wired here).
- **`SetThreadContext(GetCurrentThread(), …)` fragility.** Arming debug registers
  on the *running* current thread via the pseudo-handle is the documented
  technique but is version-sensitive and can be undone by anything that later
  rewrites the thread context (another `SetThreadContext`, some sleep-obfuscation
  frameworks, a debugger). Not re-armed automatically.
- **The debug registers + VEH are themselves observable.** `Dr7`/`Dr0`/`Dr1` are
  readable via `GetThreadContext`, and EDRs increasingly hook
  `Nt(Get|Set)ContextThread` / `RtlAddVectoredExceptionHandler` and scan the VEH
  chain. This defeats *memory-integrity* detection, not *debug-register* or
  *VEH-registration* detection — see `detection/sigma/hwbp_veh_evasion.yml`.
- **Only 4 execute breakpoints exist** (`Dr0`–`Dr3`); this uses 2. Guarding more
  functions or coexisting with other HWBP tooling contends for the same 4 slots.
- **BOF body is still unbacked RWX** (loader limitation shared by the whole
  armory) and the VEH runs from that region — orthogonal to this technique but a
  standing tell.
- **`.pdata` unwind info is not registered** (`RtlAddFunctionTable` is not
  called). Harmless here because a VEH is dispatched before frame-based unwinding
  and we `CONTINUE_EXECUTION` rather than unwind — but it means a genuine
  fault *inside* `go`/`veh_guard` would not unwind cleanly.

## Detection

Paired rule: [`detection/sigma/hwbp_veh_evasion.yml`](../../detection/sigma/hwbp_veh_evasion.yml).

Because no module byte changes, `amsi_patch.yml`/`etw_patch.yml` and hash-based
integrity checks will **not** fire. The rule instead targets the tells this
technique *cannot* hide: a thread whose `Dr7` is non-zero with `Dr0`/`Dr1`
pointing into `amsi.dll`/`ntdll` executable ranges, and VEH registration
(`RtlAddVectoredExceptionHandler`) correlated with debug-register writes from a
non-debugger process. As with the other in-memory Windows rules it models an
**EDR/ETW-Threat-Intelligence schema** and states inline that it will **not**
fire against stock Sysmon (which has no debug-register or VEH telemetry).
