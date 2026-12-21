# BOFs (Beacon Object Files)

Raccoon's Den ships a cross-platform BOF armory. Almost every BOF in `bof-src/` has C source, a `build.sh`, a checked-in prebuilt object and a README with a rest-gaps section. Two exceptions: `bof-src/execbof` has only `execbof.c` and `build.sh` (its two ELF objects live in `pkg/bof/execbof/objs/` and are embedded in the rascal), and `bof-src/telemetry` has a README and `build.sh` but builds its two COFF objects on demand. BOFs are transported with AES-GCM in-memory caching, fragmentation, and Ed25519 verify-before-execute when `--require-signed-bofs` is set.

Status labels: **Verified** (live-detonated), **Compile-only** (source and object cross-compile clean; end-to-end execution not confirmed on the dev host), **Partial/Unverified**, **Stub** (non-target-OS branch). A "verified clean" symbol claim refers to symbol hygiene (only `__imp_Beacon*`/`KERNEL32$*`/`NTDLL$*`, no `memcpy`/`__chkstk` leakage), not runtime execution.

```mermaid
graph TD
    subgraph Build
        src[bof-src/*/*.c] -->|build.sh| obj["object (.coff.x64 / .elf.x64 / .macho.arm64)"]
    end

    subgraph Delivery
        obj -->|"kitgen armory add [--sign]"| armory[Private Armory<br/>signed + content-cached]
        armory -->|"armory exec <name> -- args"| rascal
        obj -->|"bof <file>.o go -- args"| rascal[Rascal]
    end

    subgraph "Rascal (format-gated, see Loader caveat)"
        rascal --> loader{Loader for this<br/>object's format present?}
        loader -->|yes| entry["go() entry point<br/>+ Beacon API"]
        loader -->|no — e.g. ELF on a<br/>CGO_ENABLED=0 build| refuse[refused honestly]
        entry --> out[BeaconOutput streamed<br/>back to the console]
    end
```

## The armory

| BOF | Purpose | Object(s) | Status and rest-gaps |
|---|---|---|---|
| **aadprt** | Entra PRT cookie from the signed-in user's own session: calls the documented COM object `IProofOfPossessionCookieInfoManager::GetCookieInfoForUri` for `login.microsoftonline.com` and returns the `x-ms-RefreshTokenCredential` assertion. No injection, sensitive-process handle or memory read; the PRT is not forged (the host must already be Entra-, hybrid- or Workplace-joined) and the nonce must be obtained off-target. Adapted from KingOfTheNOPs/aad_prt_bof. Feeds the [Web UI](Web-UI.md) Entra tab / `pkg/entra` | `aadprt.coff.x64.o` | **Compile-only** (`pkg/bof/aadprt_loadable_test.go` checks the `go` entry, the two symbol rules — no bare `___chkstk_ms` — and <16 KB). Rest-gaps: runs as the calling user, so SYSTEM gets none; pure on-prem hosts return zero cookies; an unregistered COM class is reported distinctly from an empty result |
| **callstack** | Call-stack return-address spoofing: invoke a target through a Win64 trampoline that plants a `jmp [rbx]` kernel32 gadget as the callee's return address (defeats "is the caller module-backed?") | `callstack-spoof.coff.x64.o` | **Compile-only** (symbols and trampoline disasm verified; runtime unverified). Rest-gaps: single-gadget desync, not SilentMoonwalk; BOF body still unbacked RWX; ≤4 register args |
| **dllparty** | Remote shellcode-less DLL injection via thread-pool internals (T1055): `NtQuerySystemInformation`(SystemHandleInformation) + `NtQueryObject` locate the target's `TpWorkerFactory` handle → `DuplicateHandle` → `NtQueryInformationWorkerFactory`(Basic)`.StartParameter` → read the pool prefix (`CompletionPort`@0x40, `WorkerListHead`@0x60) → write the DLL path plus a crafted `TP_DIRECT` (`.Callback`=`LoadLibraryA`) → `NtSetIoCompletion`, so an existing pool worker performs the load. Version-bucketed ntdll offsets via `GetFileVersionInfo`; an unknown build refuses, `--offset-bucket` overrides. Args: target PID + DLL path (+ optional bucket) | `dllparty.coff.x64.o` | **Compile-only** (symbol hygiene; TP_POOL/TP_DIRECT offsets to spec). Rest-gaps: not fileless (the DLL is on disk or a UNC path); needs handle-dup rights on the target (same/lower integrity, `PROCESS_DUP_HANDLE`); version-sensitive undocumented offsets; x64 only. Paired: `detection/sigma/poolparty_injection.yml` |
| **execbof** | Linux direct-exec engine behind `run --bof`: parses an argv vector and `fork()`+`execvp()`s the target, so the tree is `rascal ── target` rather than `rascal ── /bin/sh ── target`. Still spawns a child process; tree-shaping, not a detection bypass. Args packed by `pkg/bof/execbof.PackArgv` | `execbof.elf.{x64,arm64}.o` (embedded from `pkg/bof/execbof/objs/`) | **Execute-verified on Linux (cgo)** (`TestExecBofRunsABinaryAndReturnsItsOutput` in `pkg/bof/other_bofs_e2e_test.go`; ELF objects and argv contract pinned by `pkg/bof/execbof/execbof_test.go`). Rest-gap: Windows COFF; without the ELF loader, `run --bof` degrades to pure-Go direct-exec with the same shell-less tree and labels which path ran. Paired: `detection/sigma/direct_exec_bof.yml` |
| **ghosting** | Process ghosting (delete the backing file before create) plus a delete-on-close fallback | `ghosting.coff.x64.o` | **Partial / mostly unverified** — see [Process ghosting](#process-ghosting) |
| **gporoll** | Group-Policy rollout: apply registry-backed ADMX policies under `HKLM`/`HKCU` with no domain, SYSVOL or `gpupdate`. Preset disables Microsoft Defender (`status` / `rtp-off` / `defender-off` / `all` / `revert`); generic `set`/`get`/`del` apply any DWORD/REG_SZ policy | `gporoll.coff.x64.o` | **Registry engine execute-verified** (generic `set`/`get`/`del` detonated through the real COFF loader on Win11 26200 ARM64 / x64 emulation, with `reg query` cross-check and cleanup); the Defender-disable effect stays **compile-only**. Rest-gaps: Tamper Protection (Win 1909+) is not scriptable from userland — the BOF reads and reports it but cannot disable it; `DisableAntiSpyware` is a no-op on Win10 2004+/Win11 client; needs admin/SYSTEM and a reboot; registry-backed CSEs only. Paired: `detection/sigma/defender_policy_disable_windows.yml` |
| **hell** | Indirect syscalls (Hell's/Halo's Gate) with zero Win32 imports: PEB-walk to ntdll and EAT-parse to resolve `Nt*` stubs, extract the SSN from the stub prologue (neighbour-walk fallback if hooked), issue the syscall through an ntdll-resident `syscall;ret` gadget | `hell.coff.x64.o` | **Compile-only** (only external is `__imp_BeaconPrintf`; trampoline and PEB/EAT/SSN constants disasm-verified). Rest-gaps: classic in-memory SSN numbering (no sorted EAT); weak hook heuristic; not thread-safe; BOF body still unbacked RWX |
| **hwbp** | No-patch AMSI/ETW bypass: hardware breakpoints (`Dr0`/`Dr1`+`Dr7`) on `AmsiScanBuffer`/`EtwEventWrite` plus a VEH that forces the bypass return value and emulates `ret`; module bytes stay pristine | `hwbp-guard.coff.x64.o` | **Compile-only** (symbols and CONTEXT-offset disasm verified). Rest-gaps: per-thread only (arms the calling thread); `SetThreadContext`-on-current-thread fragility; `Dr7`/VEH themselves observable; BOF body still unbacked RWX |
| **httpdrop** | Cross-platform HTTP(S) exfil: read a file on the target and stream it with a single `PUT` to any drop URL (presigned S3/GCS/Azure bucket, or an egress `drop-sink`). Wire mirrors the pure-Go `exfil` command: `Content-Type: application/octet-stream`, `X-Egress-Auth: <secret>`, `X-Drop-Name`. Plaintext buffer scrubbed. Args: URL, secret, drop-name, target-file | `httpdrop.{coff.x64,elf.x64,elf.arm64,macho.arm64}.o` | **Windows COFF compile-only** (WinHTTP, TLS via OS, externals only `__imp_Beacon*` + `WINHTTP$`/`KERNEL32$`). **Linux ELF execution-verified on linux/arm64** (cgo: loads, relocates, runs, and reports a refused connection honestly). **macOS Mach-O arm64 best-effort**, never detonated. Rest-gaps: no PSK seal (raw PUT; success line says `RAW/unsealed` — use the `exfil` command's `--seal` for ciphertext at rest); one-shot PUT, no chunk/resume; POSIX path does not verify the server cert; needs a loadable `libssl`; CGO-only (a static rascal has no object loader). Paired: `detection/sigma/httpdrop_exfil_windows.yml` + `httpdrop_exfil_linux.yml` |
| **krbrelay** | Kerberos-relay capture: the Windows-only half of a Kerberos relay. Stand up a loopback listener, coerce a privileged local principal (typically the machine account) to authenticate via COM/RPC activation, extract the Kerberos AP-REQ from the inbound DCERPC bind verifier, and stream it (KRB1 frame) to the operator's Go relay bridge (`pkg/relay` `KerberosBridge`) over a mesh-forwarded port. The bridge runs the one-shot action (LDAP RBCD/Shadow-Credentials or ADCS ESC8); none of that logic is on target. Args: `<bridge_ip> <bridge_port> <listen_port> <spn>` | `krbrelay.coff.x64.o` | **Execute-verified up to the AD boundary** (COFF loads through the real loader, args parse, listener stands up, a synthetic DCERPC bind carrying a bare AP-REQ is framed KRB1 and forwarded into the real `KerberosBridge`). **Relay leg E2E-verified against real AD** (KDC-issued `castelblack$` AP-REQ accepted by a GOAD DC, landing an RBCD machine self-write and a DC-accepted Shadow-Cred `msDS-KeyCredentialLink`, both read-back-verified and cleaned). Honest finding: KeyCredentialLink self-write is default-denied, RBCD self-write default-permitted; both landed only because LDAP signing was not enforced. ESC8 stays KAT-verified (no CA exercised). Rest-gaps: the COM-activation OBJREF trigger is lab-tuned and not assembled in the BOF (coerce out-of-band if it does not fire); the relay only lands if the DC/CA does not enforce LDAP signing/channel binding (LDAP) or EPA (ADCS). Paired: `detection/sigma/kerberos_relay_capture_windows.yml` |
| **outlook** | Internal spear-phishing (T1534) via the Outlook COM object model: late-binding OLE Automation (`GetIDsOfNames`+`Invoke`) drives the logged-on user's own Outlook — `CreateItem → To/Subject/HTMLBody → Attachments.Add → Send` — so the mail lands in Sent Items with the user's signature and needs no SMTP relay. Run via the `outlook-send` command | `outlook-send.coff.x64.o` | **Compile-only** (externals limited to `__imp_Beacon*` + `OLE32$`/`OLEAUT32$`/`KERNEL32$`; COM ABI implemented to spec, not detonated). Rest-gaps: needs a logged-on Outlook/MAPI profile; does not defeat the programmatic-access guard prompt; a non-Outlook process binding the Outlook COM server is a loud IOC. Fallback: pure-Go SMTP `spearphish`. Paired: `detection/sigma/outlook_com_automation.yml` |
| **p3inject** | Process Parameter Poisoning (P³) execution: stage the payload in a freshly created child's environment block passed to `CreateProcessW`, so the kernel copies it in (no `VirtualAllocEx`/`WriteProcessMemory`); locate it via `NtQueryInformationProcess`→PEB→`ProcessParameters`→`Environment`; then `VirtualProtectEx`→RX and `Get`/`SetThreadContext` RIP-hijack the child's initial thread. No `CreateRemoteThread`, `QueueUserAPC` or `CREATE_SUSPENDED`. Demo mode stages, locates and reads back a marker then terminates the child; shellcode mode does the full hijack. Args: payload bytes + optional target EXE path | `p3inject.coff.x64.o` | **Compile-only** (symbol hygiene; x64 PEB/`CONTEXT` offsets to spec). Rest-gaps: NUL-free payload required (the env value is a C string; upstream `ShellCodeWriter` XOR encoder not ported — encode with `-b '\x00'`); environment vector only; no-suspend timing is racy (faithful to p3-loader); staged RX region private/unbacked; x64 only. Paired: `detection/sigma/process_parameter_poisoning_windows.yml` |
| **poolexec** | Local thread-pool execution: run a payload as a Windows work callback via `CreateThreadpoolWork`/`SubmitThreadpoolWork`, so it executes on an ntdll pool worker (start address `ntdll!TppWorkerThread`) instead of a thread whose start address is the payload | `poolexec.coff.x64.o` | **Compile-only** (only `__imp_BeaconData*`/`__imp_BeaconPrintf` + documented `KERNEL32$` thread-pool APIs). Rest-gaps: local only, not remote worker-factory injection; shellcode buffer still unbacked RWX; callback-arg-signature mismatch |
| **potato** | Windows "Potato" impersonation half (T1134.001 + T1068): own a named pipe, wait (bounded) for a client, then `ImpersonateNamedPipeClient → OpenThreadToken → DuplicateTokenEx(TokenPrimary) → CreateProcessWithTokenW`, streaming the child's stdout/stderr back. No coercer is built in — the spoolss/DCOM/EFSRPC step is operator-supplied. `selftest` proves the four-call primitive with no exploit and no privilege change. Driven by the `getsystem` command (`detect` / `selftest` / `run --pipe`) | `potato.coff.x64.o` | **Compile-only** (externals only `__imp_BeaconData*`/`__imp_BeaconPrintf` + documented `KERNEL32$`/`ADVAPI32$`). Rest-gaps: coercion is external; needs `SeImpersonatePrivilege` (otherwise `ERROR_PRIVILEGE_NOT_HELD`); the client wait is clamped to `[5,300]s`; Windows x64 only. Detection keys on the token, not the binary. Paired: `detection/sigma/windows_potato_impersonation.yml` |
| **ppid** | PPID spoofing via `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` | `ppid-spoof.coff.x64.o` | **Compile-only**. Rest-gaps: needs `PROCESS_CREATE_PROCESS` on a same/lower-integrity parent; the child inherits the parent token |
| **proxyload** | Clean-stack call via a thread-pool `jmp`-trampoline to hide the caller from ETW-Threat-Intelligence stack walks: a `TpAllocWork`/`TpPostWork` work item whose callback is an asm `jmp rax` (not `call`) trampoline, so the proxied function inherits ntdll's return address. `load <dllPath> [module!func]` proxies a module load through any parametrizable callback (~27 kernel32/kernelbase/ntdll candidates, default `kernel32!LoadLibraryA`); `syscheck` proxies the `NtProtectVirtualMemory` RX flip | `proxyload.coff.x64.o` | **Compile-only** (symbol hygiene; trampoline disasm-verified). Rest-gaps: the tail-jmp discards the return value, so it only suits calls verified out-of-band (`VirtualProtect`→`VirtualQuery`) or whose result is unneeded (`NtAllocateVirtualMemory`'s returned base and `NtProtect`'s 5th `&old` stack arg cannot ride the 4-register trampoline); the trampoline stub itself lives in RX; behavioural anomaly if proxying a network-touching DLL; x64 only. Also exposed as the loader/sc `pool_direct -d:proxyLoad` RX-flip path. Paired: `detection/sigma/etwti_proxied_dll_load_windows.yml` |
| **rdpinput** | Batched input injection for the in-browser screen viewer: packs pointer/keyboard events as 8-byte records (up to 64 per call, `MaxBatch`) and delivers them with one `SendInput` from inside the rascal's own process. Screen-pixel coordinates are converted to `SendInput`'s 0..65535 space on target (`GetSystemMetrics` after `SetProcessDPIAware`). Embedded in the controller and pushed once with `bof-preload`, run by id with `bof-run` | `rdpinput.coff.x64.o` | **Compile-only** (COFF x64 magic, `go` entry, resolver-compatible symbols, record layout and `MaxBatch` parity pinned by tests; not detonated against a Windows desktop). Rest-gaps: Windows x64 only; an oversized batch is refused rather than truncated (a dropped key release would leave a modifier stuck); a `-tags nocap_bof` rascal keeps the PowerShell fallback and the viewer says which path is active |
| **sideload** | DLL search-order sideload stager | `stage.coff.x64.o` | **Compile-only**. Rest-gaps: no host/DLL discovery, no export forwarding/proxying; non-Windows is a stub |
| **sleepmask** | Ekko-style sleep mask: flip a region to RW, RC4-encrypt in place (`ADVAPI32!SystemFunction032`), sleep, decrypt, restore RX. The cycle runs on a timer-queue worker (`RtlCreateTimerQueue`/`CreateTimerQueueTimer`) while the caller parks in `ntdll!NtWaitForSingleObject`, so no thread executes in the region during the sleep. Self-test mode masks its own region and proves the round-trip. Run via the `sleepmask` command | `sleepmask.coff.x64.o` | **Compile-only** (only `__imp_BeaconData*`/`Printf` + documented `KERNEL32$`/`ADVAPI32$SystemFunction032`). Rest-gaps: masks only the target region, never the Go runtime image/stacks/heap; no `RtlCaptureContext`/`NtContinue` thread-stack ROP chain; RC4 not AES; the region stays RW (not `PAGE_NOACCESS`) during the mask. Paired: `detection/sigma/sleep_mask_page_flip.yml` |
| **stealth** | argv scrub: in-place PEB `CommandLine`/`ImagePathName` rewrite via `GS:[0x60]` | `argv-scrub.coff.x64.o` | **Compile-only**. Rest-gaps: Linux `/proc/self/cmdline` is not scrubbed (stub branch); the kernel `EPROCESS` copy is untouched, so it defeats user-mode readers only |
| **telemetry** | `amsi-patch.c` (`AmsiScanBuffer`→fail HRESULT) and `etw-blind.c` (`EtwEventWrite`→`ret`); process-local, reverted on exit | build-on-demand (`zig cc`) | **Compile-only**. Not shipped: `threadless-exec`, `unhook-ntdll` |
| **vncserver** | In-memory RFB 3.8 VNC server (X11/GDI capture, XTest/SendInput injection), reverse `connect` (default) or `bind`. Bind mode's viewer wait is bounded — optional 4th argument, default 120s — because a serving BOF holds the implant's only BOF execution slot | `vncserver.{elf.x64,elf.arm64,coff.x64}.o` | **E2E-verified on linux/arm64** against a real Xvfb: the object loads, opens the display, dials back and announces `RFB 003.008`; the session ends when the viewer disconnects and bind mode gives up on schedule (`pkg/bof/vncbof/vncbof_e2e_test.go`, skips without Linux+cgo+X). The COFF/Windows half stays **compile-only**. Paired: `detection/sigma/vnc_bof_{x11_capture_linux,reverse_rfb}.yml` |
| **wsl** | WSL command execution via COM, no `wsl.exe` (T1559.001 + T1202/T1059.004): drive the WSL user-session COM service (`LxssUserSession`) — `CoCreateInstance` → `GetDistributionId(<name>)` → `CreateLxProcess(<guid>, "/bin/bash", {"-c", <cmd>})` → drain the stdout socket. The Linux process is created by `wslservice.exe`, so no `wsl.exe`/`wslhost.exe` appears in the beacon's tree. Version-bucketed vtable dispatch for WSL `2.0.0.0`–`2.7.0.0+`. `armory exec wsl -- list` enumerates distros; `armory exec wsl -- exec <distro> <cmd>` runs one | `wsl.coff.x64.o` | **Compile-only** (externals limited to `__imp_Beacon*` + `WS2_32$`/`OLE32$`/`ADVAPI32$`/`KERNEL32$`/`MSVCRT$`; COM sequence and version bucketing to spec, not detonated). Rest-gaps: current-user context only (reaches the invoking user's own `HKCU\…\Lxss` distros — no privesc or token theft); one-shot bounded output (single non-blocking drain after a settle delay, tail may truncate, 10 s exit timeout); out-of-range versions report "Unsupported WSL version"; RPC-over-SEH runs on a sacrificial thread under a VEH. Adapted from MayerDaniel/the-one-wsl-bof + Biswa96/wslbridge2 (attribution only). Paired: `detection/sigma/wsl_com_execution_windows.yml` |

## Loader caveat

A BOF only runs where the rascal has a loader for its format:

- **Windows COFF** — always.
- **Linux ELF** — CGO-enabled loader only (`pkg/bof/loader_linux.go` is `linux && cgo`; `bof.LoaderActive=true`, both x86_64 and aarch64 relocations). A `CGO_ENABLED=0` static Linux build (the default Docker demo) has no ELF loader — build a cgo rascal (`./scripts/build/build-rascal-cgo.sh`, or the demo with `BUSYBOF=1`).
- **macOS Mach-O (arm64)** — CGO-enabled `darwin` loader (`pkg/bof/loader_darwin.go`; `bof.LoaderActive=true` on `darwin && cgo`). Loads a relocatable Mach-O object into `MAP_JIT` memory and executes it in-process; execute-verified end to end on darwin/arm64. MAP_JIT execution works on any build without hardened runtime; a hardened-runtime build additionally needs the `com.apple.security.cs.allow-jit` entitlement, and when it is absent `jitAvailable()` detects it and `Run` returns a clean error so `run --bof` degrades to DirectExec.

Rest-gaps: x86_64 Mach-O and SUBTRACTOR/scattered relocations are unimplemented (they error honestly); a `CGO_ENABLED=0` macOS build has no loader.

## BOF-PE — full native PE images (reflective, MITRE T1620)

A BOF-PE is a complete native PE image (EXE or DLL) added to the armory and driven through the same operator workflow as a COFF BOF, but executed by the reflective PE loader rather than the COFF object loader.

| | COFF/ELF BOF | BOF-PE |
|---|---|---|
| Artifact | relocatable object (`.o`/`.obj`) | full image (`.exe`/`.dll`, stored as `.pe`) |
| Format tag | `coff` / `elf` | `pe` (auto-detected from the `MZ` magic) |
| Entry | named symbol (`go`) + Beacon API | the image's own entry point — no `--entry` |
| Loader | object loader (`bof.Run`) | reflective loader (`bof.RunPE` → in-process map + relocate + IAT + TLS + exception table) |
| Store / sign / cache / mesh | armory (S.6 signing, S.1 cache) | identical — no protocol or cache change |

A BOF-PE rides the same signed envelope (`RDBOFSIG1`, Module S.6), the same transfer-once AES-GCM in-memory cache (Module S.1, content-addressed by SHA-256), and the same `armory exec`/`push`/`run` verbs. The rascal recovers the kind from the payload's `MZ` magic after the signature is verified and stripped. Because `RunPE` is pure syscall (no cgo), a BOF-PE runs even on a `CGO_ENABLED=0` rascal with no in-memory object loader.

```
kitgen armory add mimikatz --file mimikatz.exe --os windows --arch x64
# format auto-detects as "pe" from the MZ magic; stored as mimikatz_windows_x64.pe
# add --sign <priv-b64> to seal it, like any BOF
```

Run it with `armory exec <name> [args]` (labelled BOF-PE/reflective), or preload then `armory run`. Ad-hoc, a full PE handed to `bof <file>`/`bof-run <id>` is detected the same way — the `[entry]` token becomes `argv[0]` and `[base64_args]` a base64 command line split into the remaining argv.

**Arguments.** `bof`, `armory exec` and `armory run` forward a single args token that the rascal decodes into the BeaconData buffer. Put the logical argument vector after a `--` and the controller packs it (bare token = string; `z:`/`i:`/`s:`/`b64:`/`file:` for typed fields) — see the [`--` Beacon-argument packer](Command-Reference.md#---beacon-argument-packer). A BOF-PE takes its base64 command line positionally instead.

**Runtime status.** `pkg/bof/peloader_windows.go` (exported as `bof.RunPE`) maps, relocates, resolves imports and runs from an unbacked RX region with a fresh thread and `RtlAddFunctionTable` unwind registration; paired with `detection/sigma/reflective_pe_loader_windows.yml`. Caveats: the RX region is private/unbacked (image not on disk), each `RunPE` consumes ~4 non-reclaimable `NewCallback` slots (~2000/process), and on Linux the same verb runs an ELF image via memfd while a PE payload is rejected cleanly. See [Detection Engineering](Detection-Engineering.md).

## BusyBOF — busybox-style ELF BOFs (Linux)

The rascal embeds BusyBOF ([cmprmsd/BusyBOF](https://github.com/cmprmsd/BusyBOF), GPLv3) — 64 busybox-style utilities (`cat`, `ls`, `grep`, `ps`, `netstat`, `wget`, `id`, `base64`, …) compiled to relocatable ELF objects and run in memory via the same `linux && cgo` loader. Invoke as `busybof <tool> [args]` or the `bf-<tool>` shorthands. Living-off-the-BOF: no `execve` of `/bin/*`, no child process.

The `.o` objects are not committed (GPLv3 upstream, rebuildable): `pkg/bof/busybof/bofs/{x64,arm64}/` hold only `.gitkeep`, and a build populates them. `scripts/build/build-busybof.sh` clones upstream and cross-compiles all 64 tools for both arches. busybof requires a `CGO_ENABLED=1` Linux rascal (`bof.LoaderActive=true`); a static rascal returns an honest "unavailable" message, and on macOS it says the embedded tree is ELF-only.

### Toolchains (auto-detected: native → docker → zig)

| Backend | Requirement | Notes |
|---|---|---|
| native | `gcc-x86-64-linux-gnu`, `gcc-aarch64-linux-gnu` | Simplest on a Linux build host; uses upstream GCC CFLAGS as-is |
| docker | a Docker daemon | Default on hosts without cross-gcc; runs GCC in a `debian:bookworm-slim` container |
| zig | `zig` on PATH | `zig cc -target <triple>`; works on macOS with no GNU toolchain. Uses a clang-safe CFLAGS override (drops GCC-only `-Wformat-overflow=2`/`-Wconversion`/`-Wsign-conversion`); generated code unchanged |

Force one with `--native` / `--docker` / `--zig`.

```bash
# BOF objects AND a cgo Linux rascal for both arches (build/rascal-cgo/):
./scripts/build/build-rascal-cgo.sh            # or --amd64 / --arm64

# Objects only:
./scripts/build/build-busybof.sh               # both arches; --x64 / --arm64 / --clean

# Docker live demo with busybof enabled (auto cross-gcc or zig):
BUSYBOF=1 ./demos/live-mesh/docker-live-demo.sh
```

Syntax is `busybof <tool> [args]`, optionally piped: `busybof bf-ls /etc | bf-grep passwd`. There is no `busybof exec`.

### Runtime status

**Execution-verified on linux/arm64 (cgo):** all 64 of 64 embedded tools load, relocate, run and clean up through the real ELF loader (`pkg/bof/loader_regression_test.go`, run natively in a container). **Build-verified on the darwin/arm64 dev host:** all 64 tools cross-compile clean under both GCC and zig/clang; the objects are asserted to be valid ELF relocatables of the correct machine type; the cgo rascals cross-build for linux/amd64 and linux/arm64 with the loader compiled in. End-to-end execution is not exercisable on darwin (the loader there is Mach-O and the objects are ELF); it is verified on Linux and in the [full-live demo](Getting-Started.md)'s `bof_stage`, which asserts that `bf-cat` returns the target's actual `/etc/hostname`.

### Limitations

The Beacon API has one output buffer, one data parser and one format buffer, all process-global, so the loader serializes execution. A BOF sent while another holds the slot is refused within seconds by name — `another BOF is still running: bof go (10528 bytes), started 9s ago` — rather than blocking.

## VNC-server BOF demo

The `vncserver` BOF's Linux/X11 path can be detonated end to end in a container:

```bash
./demos/vnc-bof/vnc-bof-demo.sh            # + start/stop/status; env: ARCH, PORT, VNC_GEOMETRY, CC …
```

The demo hard-builds a cgo/glibc rascal (no static fallback — the ELF loader is `linux && cgo`) via `zig cc` or GNU cross-gcc, runs an operator mesh-bootstrap node plus an Xvfb-backed target (with `xeyes`/`xclock`/`xlogo` so XTest-injected input is visibly reflected), then drives the BOF through the built-in browser VNC viewer (`/ws/vnc`, reverse `connect` mode), with a `bind`-mode CLI alternative. A fresh Ed25519 signing keypair is baked per run and printed (also saved to the gitignored `bin/vnc-bof-demo/demo-key.env`). See `demos/vnc-bof/README.md`.

### Limitations

X11 backend only; it needs a reachable `$DISPLAY` (the container provides Xvfb). The Windows/GDI path stays compile-only.

## Phantom DLL hollowing

`bof-src/phantom` puts payload code in a mapped image instead of private memory. Every other route in this framework ends in `MEM_PRIVATE`, +RX, backed by nothing; that cannot be fixed by changing permissions, because the VAD and section control area are immutable. On a normal Windows host executable memory is almost exclusively `MEM_IMAGE`, so `MEM_PRIVATE +RX` is a statistical outlier.

| Mode | Privilege | Writes to disk | Artifacts |
|---|---|---|---|
| `probe` | none | nothing | none — maps nothing, creates no section |
| `map` | none | nothing | `NtProtect` on image memory plus one private copy-on-write page |
| `txf` | write handle to the host DLL | nothing (the transaction is never committed) | neither |

`map` is classic DLL hollowing: `NtCreateSection(SEC_IMAGE)` from a read handle, map it, `NtProtect` the `.text` page to RW, write, protect back. It leaves a protection change on image memory after mapping and one private page inside a shared image mapping (modifying a shared image page forces copy-on-write of the whole 4 KB page). VMMap and Moneta query that directly.

`txf` opens the DLL inside an NTFS transaction, writes the payload into the file image at `PointerToRawData + delta` (not the RVA — the file is not mapped yet, so sections sit at `FileAlignment` offsets), then creates the section from the transacted handle. The transaction is never committed, so the bytes never reach disk and the mapped view arrives with the payload already resident at +RX.

### Site selection

Site selection fails silently — the section maps, the thread starts, and the payload is quietly corrupted — so it is the tested part. Two PE properties corrupt it:

- **Base relocations.** `NtMapViewOfSection` applies them when mapping a `SEC_IMAGE` section, so a relocation target gets 8 bytes patched in the middle of the payload.
- **Data directories inside `.text`.** Windows DLLs routinely keep exports, the TLS directory and the load-config there; overwriting one makes the PE invalid and `NtCreateSection` fails `0xC0000005`.

`phantom_select.h` is header-only and OS-independent, so the same code compiles into the BOF and into `selftest.c`. The harness covers seven synthetic cases (a `.text` saturated with relocations, `ABSOLUTE` padding entries that must not block, a directory in the only free window, a payload larger than `.text`, a truncated `e_lfanew`, garbage) plus real PEs generated with `zig` at test time. The 32-bit target matters most, because x86 code is full of `HIGHLOW` relocations inside `.text` while x64 keeps almost all of its relocations in `.rdata`/`.data`:

```
real: sample-x86.dll (240128 bytes)     1209 reloc targets in .text, all avoided
       64 bytes -> delta 0x0003e0   276 bytes -> delta 0x000eb0
     1024 bytes -> delta 0x0010d0  4096 bytes -> delta 0x004f90
```

For every file and size the harness re-walks the relocation directory independently and asserts no target lands in the chosen window and that the window fits inside both the raw and the virtual size of `.text`.

### Runtime status

Detonated under emulation: on Windows 11 ARM64 26200 via Prism, all three modes ran, and `VirtualQuery` at the implant address reports `Type=MEM_IMAGE (0x1000000) Protect=0x20` in both `map` and `txf`, the host DLL's on-disk SHA-256 is unchanged after the transacted write, and a thread starts at the implanted address. Detection is paired: `detection/sigma/phantom_dll_hollowing.yml` (3 rules).

Measured against Defender (real-time protection, behaviour monitoring and IOAV on, non-excluded directory): `VirTool:Win64/Bofprocinj.A` fires on one PE containing both an in-memory COFF loader and an embedded BOF object — the shape of a BOF-carrying dropper, which this framework's real path never produces. The BOF object alone survives an explicit scan, a loader binary with no embedded BOF survives, and the combination is quarantined reproducibly. The fileless path raised nothing: object fetched over the network into memory, handed to the loader, `NtCreateSection(SEC_IMAGE)` + transacted write + a thread started in the resulting `MEM_IMAGE` region.

Reached from Go via `pkg/bof/phantombof`; the evasion profile records the intent as `launch.phantom_dll_hollow` + `launch.phantom_dll_mode`.

### Limitations

Not yet run on a native x64 host: `txf` against an ARM64 host DLL fails with `STATUS_CONFLICTING_ADDRESSES` because a transacted section cannot be relocated off its preferred base. No memory scanner has been pointed at the result — `MEM_IMAGE` is proven, "evades Moneta" is not. The mapping is also not linked into the PEB loader lists, and an image region with no matching `LDR_DATA_TABLE_ENTRY` is itself an artifact Moneta flags; fixing it means hand-built loader structures at version-dependent offsets. The paired Sigma rules' own summary is that the real answer is a memory-vs-disk comparison, not a Sigma rule.

## Process ghosting

Live-detonated on Win11 build 26200 ARM64 (x64 emulation) via two harnesses:

- File-side steps 1–5 confirmed: the backing file is provably gone before the process exists, and the fileless `SEC_IMAGE` section survives.
- Process creation gave conflicting results: the COFF-loader path returned `STATUS_NOT_SUPPORTED (0xC00000BB)`; a standalone-PE harness returned `STATUS_IMAGE_MACHINE_TYPE_MISMATCH (0x4000000E)` — success-with-warning — and a thread was created.
- Actual ghosted execution never occurred: the payload sentinel was never dropped under emulation, because the x64-on-ARM64 emulation host does not bootstrap a hand-created, section-mapped x64 image.
- The `NtCreateUserProcess` by-path fallback does not drop in cleanly: it hits `STATUS_SHARING_VIOLATION (0xC0000043)` because the by-path image open collides with the held write handle. That is why the section route is the correct one.

Ghosted execution is unverified and needs a native-x64 host. The Go stub does not use ghosting — it spawns a tempfile (see [Staging and Crypto](Staging-and-Crypto.md)). Detection is paired: `detection/sigma/process_ghosting.yml`.

_Source: `bof-src/{aadprt,ghosting,phantom,ppid,rdpinput,sideload,stealth,telemetry,vncserver}/README.md`, `bof-src/execbof/execbof.c`, `pkg/bof/` (including `pkg/bof/execbof`, `pkg/bof/rdpinputbof`, `pkg/bof/aadprt_loadable_test.go`)._
