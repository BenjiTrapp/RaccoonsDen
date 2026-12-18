# loader/sc — in-tree shellcode loader (DLL / XLL / CPL / EXE)

Build-host-only Nim that wraps **bring-your-own shellcode** into an evasive native
Windows x64 loader, delivered as a benign-looking **DLL**, Excel **XLL** add-in, or
Control-Panel **CPL** applet — or, from `build.sh` only, a standalone **EXE**. It is
the in-tree replacement for the former arm's-length ZigStrike integration: no
external clone, no `$RD_*` checkout dir, and the environmental-keying gates are now
driven natively instead of refused.

Like `loader/nim` and `payloads/tlscapture`, this directory is **never** part of
`go build ./rascal` and is never imported by `rascal/` or `pkg/command`. It is
driven by the controller's Evasion Builder (`controller/buildengine.go`,
`runShellcodeLoader`) or run standalone via `build.sh`.

## Layout

| File | Role |
|------|------|
| `entry.nim`  | Export surface + orchestration (`-d:format:<dll\|xll\|cpl\|exe>`): camouflage → gates → recover → inject. (Its own module header still says three formats; the `exe` branch is at `entry.nim:81`.) |
| `gates.nim`  | Environmental-keying gates (`-d:gate*`), fail-closed-vs-**skipped** semantics ported 1:1 from `pkg/evasion/keying.go`. |
| `inject.nim` | Seven shellcode-injection primitives (`-d:technique:<name>`), clean-room from public descriptions. |
| `proxyload.nim` | Clean-stack proxied call via a thread-pool `jmp`-trampoline (`-d:proxyLoad`), ETW-TI stack hiding — sibling of `bof-src/proxyload`. |
| `build.sh`   | mingw cross-compile (`--app:lib`) + export verification + OPSEC `strings` gate. |

It reuses, by relative import, the already-verified `loader/nim/` modules:
`payload.nim` (the `pkg/loaderpack` decode contract), `rc4.nim`, `strobf.nim`
(`obf()`), and `camouflage.nim` (`installCamouflage()`).

## Build

```bash
# One format × technique, shellcode packed into a loaderpack blob by the driver:
./build.sh --embed blob.raw --format xll --technique remote_thread \
    --proc-name 'C:\Windows\System32\RuntimeBroker.exe' \
    --gate-domain --gate-min-cpus 4 --gate-hostname WIN-DC01 \
    --out loader.xll

./build.sh host        # darwin/linux decode-path smoke build (no execution)
```

Formats pick the host-called export: **dll** → `DllRegisterServer` (+ a
rundll32-style `Start`), **xll** → `xlAutoOpen` (+ `xlAutoClose` /
`xlAddInManagerInfo`), **cpl** → `CPlApplet`, **exe** → `main()`, detonating
immediately. `build.sh` accepts all four (`VALID_FMT`); the controller's Evasion
Builder offers only the three library formats, and that divergence is
**unresolved rather than intended** — see the note above `validSCFormats` in
`controller/buildengine.go`.

Techniques: `local_mapping` (double-mapped RW/RX section, in-process),
`hijack_thread` (suspended-thread `SetThreadContext` RIP), `remote_thread`
(`VirtualAllocEx`+`WriteProcessMemory`+`CreateRemoteThread`), `remote_mapping`
(section mapped RX into a spawned proc), `early_cascade` (see honesty note),
`pool_direct` (in-process thread-pool work callback — see below),
`callback_enum` (in-process, called by a kernel32 enumeration callback — see
below).

## `pool_direct` — thread-pool work-callback execution

The clean-room adaptation of the **DLLParty** thread-pool-dispatch tradecraft to
the loader's `seq[byte]` shellcode contract: the shellcode is staged RW→RX
in-process and posted as a `TpAllocWork`/`TpPostWork` **TP_WORK callback**, so it
runs on an `ntdll!TppWorkerThread` and its start address launders to ntdll — no
`CreateThread`/`CreateRemoteThread` carrying a private start address, no suspended
host process. (The *remote*, DLL-path variant — worker-factory enumeration + a
remote `TP_DIRECT` posted via `NtSetIoCompletion` — lives in the standalone
`bof-src/dllparty` BOF; it needs a path on disk/UNC and handle-dup rights, so it is
not the right fit for the stageless loader.)

## `--proxy-load` — clean-stack RX flip (ETW-TI stack hiding)

`proxyload.nim` runs a sensitive call through a thread-pool work item entered via
an asm **`jmp` (not `call`) trampoline**, so the call issues from
`ntdll!TppWorkerThread` with no return frame into the caller. With
`--proxy-load`, `pool_direct`'s RW→RX protection change (the #1 ETW-TI trigger) is
routed through it, for a fully thread-pool-native, clean-stack in-process path.

- `--proxy-callback module!func` **(E1)** overrides the proxied protect thunk
  (default `kernel32!VirtualProtect`; `kernelbase!VirtualProtect` is a drop-in). It
  must be a 4-argument `(addr,size,newProt,&old)` call — the register-only
  trampoline marshals four args, and the tail-`jmp` discards the return value, so
  the result is verified out-of-band.
- `--proxy-load` affects **only** `pool_direct`'s flip; `build.sh` warns (does not
  fail) if combined with another technique. That scoping is what every
  operator-facing mention of the flag says — this file, `build.sh`'s usage text
  and its no-op warning, the Evasion Builder's own clean-stack-proxy note
  (`static/evasion.gohtml`: *"Only applies to pool_direct … No-op for other
  techniques"*), `docs/wiki/Web-UI.md`, `docs/wiki/BOFs.md`,
  `detection/README.md` and `pkg/evasion/profiles.go` — so `callback_enum`, whose
  in-process RW→RX flip has the same shape and is the one place a reader might
  expect the proxy to apply, deliberately does **not** read the `proxyLoad`
  define and keeps the plain `VirtualProtect` call. Extending the clean-stack
  proxy to a second technique is a separate change, not an oversight.

**Honest scope.** This loader ships as an **on-disk PE** (XLL/DLL/CPL/EXE), so its own
`.text` is already image-backed — the ETW-TI "return address into unbacked private
RX" signal that the trampoline hides mainly bites BOFs/reflective loaders running
from RWX heap. In the loader the payoff is therefore secondary and composes with
`pool_direct`; the high-value, fully parametrizable proxied-call surface
(arbitrary `module!func`, `NtProtect`/`NtAlloc` — Extensions **E1/E2**) lives in
`bof-src/proxyload`.

## `callback_enum` — execution by a kernel32 enumeration callback

The payload's address is handed to `kernel32!EnumUILanguagesW` as its enumeration
callback and the **OS** calls it. Nothing in the loader transfers control into the
executable region, and nothing carries the payload as a thread start address
either: the thread `callbackEnum` creates starts at an image-backed thunk in the
loader's own `.text`, and the RX payload travels as that thread's *parameter*. Of
the other six techniques, four create a thread whose start address IS the
shellcode, one rewrites a thread's RIP to it, one queues it as an APC, and
`pool_direct` launders the start address to `ntdll!TppWorkerThread` — none of them
puts a frame belonging to kernel32 localisation code directly above the payload.
That frame is the only thing this technique adds over `local_mapping`, and it is
**UNMEASURED** (see the honesty contract below).

`EnumUILanguagesW` is resolved **statically, as an import — never through
`GetProcAddress`**. The paired YARA rule keys on the `kernel32!EnumUILanguagesW`
import-table entry, which is its only selector, so resolving the API dynamically
would not be "more evasive": it would delete our own detection half.
`--camouflage` only APPENDS benign imports to the IAT (`loader/nim/camouflage.nim`
pulls extra benign WinAPI functions in; it removes nothing), so the entry survives
it — in the IAT, which is not the same as a build you can ship: `camouflage.nim`
links `-lgdi32` and `-lversion`, neither of which is in `build.sh`'s stock-Windows
import allowlist, so the import gate **refuses a `--camouflage` build for every
technique** (`docs/E2E_TESTLOG.md` Test 176, recorded rather than fixed — widening
an OPSEC allowlist wants its own evidence).

- **`VirtualAlloc`, not `VirtualAllocExNuma` — and do not "fix" that later.** The
  NUMA variant is sometimes presented as "a touch more obscurity". It is in fact
  an enumerated feature of Mandiant capa's `allocate memory` rule — by API name
  AND as a literal string — and a long-standing sandbox-evasion marker. It is a
  static IOC with no compensating benefit at the `Nt*` telemetry layer.
- **The callback fires once per installed UI language**, synchronously on the
  enumeration thread (MSDN): once on a single-language install, and on an MUI
  enterprise image once per language for as long as the payload keeps returning
  TRUE, since a FALSE return is what stops kernel32's enumeration. That is
  documented, not defended — any guard this loader owned would be our own code
  deciding whether to run the payload, i.e. exactly the direct call site the
  technique exists to remove. Pre-wrapping the blob with a run-once guard is the
  operator's packer's job.
- **`--callback-wait-ms N`** bounds how long `run()` waits on the enumeration
  thread; `inject.nim`'s `callbackWaitMs` is the single authority for the default
  and `build.sh` never restates it. It is deliberately not the `INFINITE` that
  `local_mapping`/`pool_direct` use — the operator chose not to block the host, and
  this bounds the stall. `0` detaches, which is meaningful for dll/xll/cpl (the
  host application keeps the process alive after `run()` returns) and means the
  payload **will not run at all** in the **exe** format, because an EXE's whole
  lifetime IS `run()` returning, so the process exits before kernel32 has called
  it. **For the `exe` format the bound is not a stall but the payload's maximum
  lifetime**: the process exits when the wait expires, so the compiled-in default
  kills the payload after `callbackWaitMs` — where the *same* payload in the
  *same* format under `local_mapping`/`pool_direct` waits `INFINITE` and lives
  indefinitely. `build.sh` warns on both `exe` cases — `0` (any number of zeros)
  and any finite wait — and on the flag being a no-op with another technique; it
  **refuses** anything that is not digits-only within `0..4294967295`, because the
  number reaches `WaitForSingleObject`'s uint32 and `-1` would otherwise wrap to
  exactly the `INFINITE` this technique was specified not to use.
- **The RW→RX flip is the plain `VirtualProtect`**, not the clean-stack proxy —
  see the `--proxy-load` scoping bullet above. Never RWX: written while RW,
  flipped to `PAGE_EXECUTE_READ` before the OS calls it.

## Keying gates

Each gate is **opt-in** and threaded through as a `-d:` flag; the default build
enables none (`gatesPass() == true`). Execution proceeds only when every enabled
gate **passes**; a gate that cannot be evaluated on the host is **skipped**, never
failed closed (the `pkg/evasion/keying.go` contract — "absence of evidence is not
evidence of absence"). The shellcode is never touched until the gates pass, so a
sample detonated in the wrong environment just exits quietly.

| Flag | Check | Determinable? |
|------|-------|----------------|
| `--gate-domain`    | AD/enterprise domain join (`NetGetJoinInformation` → `NetSetupDomainName`) | authoritative on Windows; skipped if netapi32 unresolvable |
| `--gate-tpm`       | TPM present (`Tbsi_GetDeviceInfo` via `tbs.dll`) | pass/fail if resolvable; skipped if tbs absent |
| `--gate-min-ram N` | `>= N` MB physical RAM (`GlobalMemoryStatusEx`) | always on Windows |
| `--gate-min-cpus N`| `>= N` logical CPUs (`GetSystemInfo`) | always on Windows |
| `--gate-debugged`  | abort if debugged (`IsDebuggerPresent` + `CheckRemoteDebuggerPresent`) | always on Windows |
| `--gate-hostname`  | short hostname match (case-insensitive) | always on Windows |
| `--gate-username`  | current user match (case-insensitive) | always on Windows |

When any **target-lock** value (`--proc-name`, `--gate-hostname`, `--gate-username`)
is baked, the build auto-enables `-d:strobf` and the loader wraps those literals in
`obf()` so they do **not** appear in `strings` — a plaintext target lock would
otherwise tip off any analyst who recovers the artifact.

## What has run, and where

Per **technique** and per **format**, because that is how they were measured — one
at a time, each with its own number. The Windows runs are on the GOAD lab's
**Windows Server 2019 member server, build 17763** (`docs/E2E_TESTLOG.md` Test 84
and Test 85, both 2026-10-14; consolidated in
[`docs/wiki/Verification-Status.md`](../../docs/wiki/Verification-Status.md)). The
payload throughout is `jmp $`, so the measurement is a CPU number: a spinning
thread proves the bytes were allocated, mapped, copied and **executed**, and
*which* process burns the CPU proves *where*.

| format | measured |
|---|---|
| **exe** | **executed** — run directly, **6.09 s** CPU in the payload thread |
| **dll** | **executed** — `regsvr32 /s`, **5.84 s** |
| **cpl** | **executed** — `rundll32 shell32.dll,Control_RunDLL`, **5.95 s** |
| **xll** | **partly** — the export detonates (`rundll32 file.xll,xlAutoOpen`, **6.1 s**), but **Excel's own loading path is untested**: no Office on the lab host, so add-in trust, the XLL manifest and the click-through prompt are unproven |

| technique | where the shellcode runs | measured |
|---|---|---|
| `local_mapping` | the loader process | **executed** — 6.1 s in the loader |
| `hijack_thread` | spawned `notepad.exe` | **executed** — loader exits 0, 6.9 s in notepad |
| `remote_thread` | spawned `notepad.exe` | **executed** — loader exits 0, 7.1 s in notepad |
| `remote_mapping` | spawned `notepad.exe` | **executed** — loader exits 0, 7.1 s in notepad |
| `early_cascade` | spawned `notepad.exe` | **executed** — loader exits 0, 7.1 s in notepad |
| `pool_direct` | the loader process | **executed** — 7.1 s in the loader, and no spawned process, correctly: it is a local technique |
| `callback_enum` | the loader process | **executed** through the `exe` format — 7.72 s CPU, self-terminated at its 8000 ms bound, exit 0, on Win 11 ARM64 running x64 under emulation (Test 177). `dll`/`cpl`/`xll` **not run**: that host has no x64 `regsvr32`/`rundll32` anywhere and no Office. The kernel32 stack frame that is its only rationale is still **UNMEASURED** |

Those technique runs were driven as standalone loader processes — the `exe`
format, which is how `pkg/scfit/scfit.go`'s `exe` row records them; Test 85's own
table names the loader process and the spawned `notepad.exe` without naming the
format. What none of these numbers says is that a *Windows payload* does anything
useful: `pkg/scgen` has no Windows target, so the bytes are `jmp $`. One Windows
build, no EDR, no Defender posture recorded — "it ran here" is not "it runs".

## Honesty contract

- **What a build on THIS host proves, and what it does not.** The build host is
  darwin/arm64: it cannot run a Windows PE and Wine is unavailable, so every
  format × technique built here is **compile-/export-verified** — it
  cross-compiles, links, exports the correct symbol (`objdump -p`; for the `exe`
  format, which has no export, the PE characteristics instead), imports only
  stock Windows libraries (the import check `build.sh` gained after every
  dll/xll/cpl turned out to import `libgcc_s_seh-1.dll` and could never have
  loaded), and passes the OPSEC `strings` gate. Detonation is a separate
  measurement and it has happened for some of this: see **What has run, and
  where** above — six of the seven techniques and the exe/dll/cpl formats are
  **executed** on Windows Server 2019; `callback_enum` is **executed through the
  `exe` format only** (Test 177, Win 11 ARM64 under x64 emulation) with its
  `dll`/`cpl`/`xll` rows **not run** and its kernel32 frame still **UNMEASURED**;
  and the XLL's Excel path is untested. Claim E2E in
  `docs/E2E_TESTLOG.md` only for what was actually run. The Go↔Nim decode
  contract **is** verified end-to-end on this host (`pkg/loaderpack.Encode` →
  `recoverPayload`).
- **`early_cascade` is an early-bird APC stand-in.** Genuine "EarlyCascade"
  (hijacking ntdll's user-mode shim/`g_pfnSE_…` callback table) is Windows-build-
  version-specific and fragile to reproduce without detonation. What is wired is
  the robust, version-independent early-bird APC: the shellcode is queued as a
  user-mode APC on the spawned process's primary thread **before** it resumes, so
  it runs as the thread initialises. The technique key stays `early_cascade` for
  driver/UI parity.
- **TPM gate is satisfiable by a vTPM.** A modern analyst VM with a virtual TPM
  passes `--gate-tpm`. It raises the bar against thin throwaway sandboxes; it is
  not a VM wall.
- **Indirect syscalls not wired here.** Local section calls use the ntdll `Nt*`
  exports directly (so the syscall issues from inside ntdll); the loader-owned
  Hell's/Halo's-Gate gadget in `loader/nim/syscalls.nim` backs the nim-loader
  sleep path only. Routing these primitives through it is a documented follow-up.
- **x64 only.** `SetThreadContext` RIP-hijack and the section layout assume the
  amd64 build target.
- **RC4 is obfuscation, not confidentiality.** The key ships in the loader (see
  `loader/nim/rc4.nim`). BYO shellcode only — a rascal→PIC stub remains a separate
  rest-gap.
- **GPL-clean / clean-room.** No third-party loader source, structure, or comments
  were copied; the Nim here is original, written from public technique
  descriptions (incl. the DLLParty thread-pool dispatch and the 0xdarkvortex
  proxied-DLL-load / ETW-TI stack-hiding write-ups behind `pool_direct` and
  `--proxy-load`). `loader/sc/` is plain GPLv3 like the rest of the tree.
- **`pool_direct` is executed; `--proxy-load` has no recorded run.**
  `pool_direct` burned 7.1 s in the loader process on the Server 2019 host (table
  above). The `--proxy-load` variant of its RW→RX flip is a different artefact and
  no entry in `docs/E2E_TESTLOG.md` records a `-d:proxyLoad` build being
  detonated — Test 85 does not say which flip path the measured build used — so
  treat the clean-stack path as compile-/export-verified. The thread-pool
  register-marshalling contract behind the trampoline is reconstructed from the
  public description.
- **`callback_enum`'s rationale is argument, not measurement.** By construction the
  bytes are made executable and the OS is the caller — but this technique has not
  run, here or anywhere (table above), so the claim that the frame above the
  payload belongs to kernel32 localisation code — the only reason to prefer this
  over `local_mapping` — has never been observed. No native x64 host **with a
  stack-walk trail** is available to this project: the build host is darwin/arm64,
  the Server 2019 lab box carries no Sysmon/Fibratus trail, and the other Windows
  host is ARM64 running x64 under emulation, where a thread-stack walk sees the
  emulator rather than a native kernel32 frame. An operator picking
  `callback_enum` over `local_mapping` is acting on an argument nobody here has
  verified.

Paired detection: `detection/sigma/office_addin_shellcode_loader_windows.yml`,
`detection/sigma/callback_enum_kernel32_callback_windows.yml` (the `callback_enum`
behavioural arm — written from `inject.nim` and **never fired**) and
`detection/yara/office_addin_loader.yar`.
