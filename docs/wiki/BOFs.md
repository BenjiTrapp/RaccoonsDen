# BOFs (Beacon Object Files)

Raccoon's Den ships a cross-platform BOF armory. Almost every BOF in `bof-src/` ships C source + `build.sh` + a checked-in prebuilt object + a README with a rest-gaps section. Two exceptions: `bof-src/execbof` has only `execbof.c` + `build.sh` (no README, no committed object — its two ELF objects live in `pkg/bof/execbof/objs/` and are embedded in the rascal), and `bof-src/telemetry` has a README and `build.sh` but builds its two COFF objects on demand (none checked in). BOFs are transported with AES-GCM in-memory caching, fragmentation, and **Ed25519 verify-before-execute** when `--require-signed-bofs` is set.

> **Runtime honesty is critical here.** Status labels: **Verified** (live-detonated), **Compile-only** (source + object cross-compile clean; end-to-end execution not confirmed on the dev host), **Partial/Unverified**, **Stub** (non-target-OS branch). Most BOF README "Verified clean" claims refer to **symbol hygiene** (only `__imp_Beacon*`/`KERNEL32$*`/`NTDLL$*`, no `memcpy`/`__chkstk` leakage), *not* runtime execution.

*Figure — from source to `BeaconOutput`: the two ways a BOF reaches a rascal, and the format gate that decides whether it runs at all (see "Loader caveat" below).*

```mermaid
graph TD
    subgraph Build
        src[bof-src/*/*.c] -->|build.sh| obj["object (.coff.x64 / .elf.x64 / .macho.arm64)"]
    end

    subgraph Delivery
        obj -->|"kitgen armory add [--sign]"| armory[Private Armory\nsigned + content-cached]
        armory -->|"armory exec <name> -- args"| rascal
        obj -->|"bof <file>.o go -- args"| rascal[Rascal]
    end

    subgraph "Rascal (format-gated, see Loader caveat)"
        rascal --> loader{Loader for this\nobject's format present?}
        loader -->|yes| entry["go() entry point\n+ Beacon API"]
        loader -->|no — e.g. ELF on a\nCGO_ENABLED=0 build| refuse[refused honestly]
        entry --> out[BeaconOutput streamed\nback to the console]
    end
```

## The armory

| BOF | Purpose | Object(s) | Runtime status |
|---|---|---|---|
| **aadprt** | Entra PRT cookie from the signed-in user's own session — calls the documented COM object `IProofOfPossessionCookieInfoManager::GetCookieInfoForUri` for `login.microsoftonline.com` and returns the `x-ms-RefreshTokenCredential` assertion. **No injection, no sensitive-process handle, no memory read**; the PRT itself is not forged (the host must already be Entra-, hybrid- or Workplace-joined), and the nonce has to be obtained off-target. Adapted from KingOfTheNOPs/aad_prt_bof, after ROADtoken/RequestAADRefreshToken | `aadprt.coff.x64.o` | **Compile-only** (`pkg/bof/aadprt_loadable_test.go` checks the `go` entry, the loader's two symbol rules — no bare `___chkstk_ms` — and stays under 16 KB; **not detonated**). Rest-gaps: runs as the calling user, so SYSTEM gets none; pure on-prem hosts return zero cookies; an unregistered COM class is reported distinctly from an empty result. Feeds the [Web UI](Web-UI.md) Entra tab / `pkg/entra` cookie forging. |
| **callstack** | Call-stack return-address spoofing — invoke a target through a Win64 trampoline that plants a `jmp [rbx]` kernel32 gadget as the callee's return address (defeats "is the caller module-backed?") | `callstack-spoof.coff.x64.o` | **Compile-only** (symbols + trampoline disasm verified; runtime UNVERIFIED on native x64). Rest-gaps: single-gadget desync, not SilentMoonwalk; BOF body still unbacked RWX; ≤4 register args |
| **dllparty** | Remote **shellcode-less** DLL injection via Windows thread-pool internals (DLLParty-style, T1055) — no `CreateRemoteThread`/`QueueUserAPC`/`SetThreadContext`, no shellcode: `NtQuerySystemInformation`(SystemHandleInformation)+`NtQueryObject`(ObjectTypesInformation TypeIndex) locate the target's **`TpWorkerFactory`** handle → `DuplicateHandle` → `NtQueryInformationWorkerFactory`(Basic)`.StartParameter` = the remote `TP_POOL` → `ReadProcessMemory` the pool prefix (`CompletionPort`@0x40, `WorkerListHead`@0x60) → `WriteProcessMemory` the DLL path + a crafted `TP_DIRECT`(`.Callback`=`LoadLibraryA`) → `NtSetIoCompletion`, so an **existing pool worker** performs the load. Version-bucketed offsets auto-detected via `GetFileVersionInfo` on ntdll; unknown build → refuse (don't guess), manual `--offset-bucket` override. Args via the [`--` packer](Command-Reference.md#---beacon-argument-packer): target PID + DLL path (+ optional bucket) | `dllparty.coff.x64.o` | **Compile-only** (symbol hygiene verified — externals only `__imp_Beacon*` + documented `NTDLL$`/`KERNEL32$`, 0 attribution strings; TP_POOL/TP_DIRECT offsets to spec; **runtime UNVERIFIED on native x64**). Rest-gaps: **NOT fileless** (the DLL is on disk / a UNC path — `LoadLibraryA` needs a path); needs **handle-dup rights** on the target (same/lower integrity, `PROCESS_DUP_HANDLE`); **version-sensitive undocumented offsets** (bucketing mitigates but cannot eliminate — a brand-new build refuses rather than corrupt the remote pool); x64 only. Paired: `detection/sigma/poolparty_injection.yml` |
| **execbof** | Linux direct-exec engine behind **`run --bof`** — parses an argv vector and `fork()`+`execvp()`s the target directly, so the process tree is `rascal ── target` instead of `rascal ── /bin/sh ── target` (no shell parent, no `sh -c` command-line artifact). **Still spawns a child process**: execve/EID1/auditd telemetry and the rascal→target parent edge are unchanged — tree-shaping, not a detection bypass. Source `bof-src/execbof/execbof.c`; args packed by `pkg/bof/execbof.PackArgv` (argc decimal string + argv strings) | `execbof.elf.{x64,arm64}.o` (embedded in the rascal from `pkg/bof/execbof/objs/`) | **Execute-verified on Linux (cgo)** — `TestExecBofRunsABinaryAndReturnsItsOutput` in `pkg/bof/other_bofs_e2e_test.go` runs `/bin/echo` through the real ELF loader and checks output + slot cleanup; valid ELF objects and argv contract pinned by `pkg/bof/execbof/execbof_test.go`. **Windows COFF is a rest-gap**: on builds/platforms without the ELF loader, `run --bof` degrades to the pure-Go native direct-exec with the identical shell-less tree and labels which path ran. Paired: `detection/sigma/direct_exec_bof.yml` |
| **ghosting** | Process ghosting (delete backing file before create) + delete-on-close fallback | `ghosting.coff.x64.o` | **Partial / mostly UNVERIFIED — read carefully (below)** |
| **gporoll** | Group-Policy / policy rollout — apply registry-backed administrative-template (ADMX) policies by writing their backing values under `HKLM`/`HKCU` (no domain/SYSVOL/`gpupdate`). First preset: **disable Microsoft Defender**, staged to the documented manual procedure (`status` / `rtp-off` / `defender-off` / `all` / `revert`); generic `set` / `get` / `del` apply any DWORD/REG_SZ policy. Args via the [`--` packer](Command-Reference.md#---beacon-argument-packer) | `gporoll.coff.x64.o` | **Registry engine Execute-verified** (generic `set`/`get`/`del` detonated live via the real COFF loader on Win11 26200 ARM64 / x64-emulation — write, read-back, `reg query` cross-check, delete, confirm-gone against a scratch HKCU key; see E2E Test 8); the **Defender-disable *effect*** stays **Compile-only** (not detonated). Externals only `__imp_Beacon*` + `__imp_ADVAPI32$Reg*`; 0 attribution strings. Rest-gaps: **Tamper Protection (Win 1909+) is NOT scriptable** from userland — the BOF reads/reports it but cannot disable it; `DisableAntiSpyware` is a no-op on Win10 2004+/Win11 *client* builds; requires admin/SYSTEM + reboot; **registry-backed CSEs only** (Security Settings / scripts / firewall / preferences out of scope). Paired: `detection/sigma/defender_policy_disable_windows.yml` |
| **hell** | Indirect syscalls (Hell's/Halo's Gate) — **zero Win32 imports**: PEB-walk to ntdll + EAT-parse to resolve `Nt*` stubs, extract the SSN from the stub prologue (neighbour-walk fallback if hooked), issue the syscall through an ntdll-resident `syscall;ret` gadget so the return frame is module-backed | `hell.coff.x64.o` | **Compile-only** (only external is `__imp_BeaconPrintf`; trampoline + PEB/EAT/SSN constants disasm-verified; runtime UNVERIFIED on native x64). Rest-gaps: classic in-memory SSN numbering (no sorted-EAT); weak hook heuristic; not thread-safe; BOF body still unbacked RWX |
| **hwbp** | No-patch AMSI/ETW bypass — execute hardware breakpoint (`Dr0`/`Dr1`+`Dr7`) on `AmsiScanBuffer`/`EtwEventWrite` + a VEH that forces the bypass return value and emulates `ret`; module bytes stay pristine (defeats the memory-integrity/.text-hash detection the `telemetry` byte-patch trips) | `hwbp-guard.coff.x64.o` | **Compile-only** (symbols + CONTEXT-offset disasm verified; runtime UNVERIFIED on native x64). Rest-gaps: **per-thread only** (arms the calling thread); `SetThreadContext`-on-current-thread fragility; `Dr7`/VEH themselves observable; BOF body still unbacked RWX |
| **httpdrop** | Cross-platform HTTP(S) exfil (T1041 / T1567.002) — reads a file **on the target** and streams its bytes with a single `PUT` to any drop URL (a presigned S3/GCS/Azure bucket URL = zero infrastructure, or an egress `drop-sink`). Wire mirrors the pure-Go `exfil` command: `Content-Type: application/octet-stream`, `X-Egress-Auth: <secret>` gate header, `X-Drop-Name` suggested object name. Plaintext buffer scrubbed before return (P4). Args via the [`--` packer](Command-Reference.md#---beacon-argument-packer): four `z:` strings **URL, secret, drop-name, target-file** (secret/drop-name may be empty). Delivered through the normal armory workflow (`kitgen armory add httpdrop`), runs via `armory exec httpdrop -- …` or ad-hoc `bof` | `httpdrop.{coff.x64,elf.x64,elf.arm64,macho.arm64}.o` | **Windows COFF Compile-only** (WinHTTP `WinHttpOpen`/`Connect`/`OpenRequest`(`WINHTTP_FLAG_SECURE`)/`SendRequest`(`PUT`)/`WriteData`, TLS free via OS, no linked crypto; externals only `__imp_Beacon*` + `WINHTTP$`/`KERNEL32$`, 0 attribution strings, no `__chkstk_ms`/`memcpy`/`memset`; not detonated on the darwin bench). **Linux ELF execution-verified on linux/arm64** (cgo): the object loads, relocates, runs its entry point and reports a refused connection honestly when pointed at a closed port (`pkg/bof/other_bofs_e2e_test.go` — a test that actually exfiltrated would be a worse test). Still **CGO-only** (`dlopen` libssl `TLS_client_method`/`SSL_*` at runtime — a static `CGO_ENABLED=0` rascal has **no object loader**, use the `exfil` command), and **the successful PUT leg is still unverified**: what is proven is the load/relocate/call/cleanup path and the failure branch. **macOS Mach-O arm64 best-effort** (arm64-only, JIT-gated; never detonated). Rest-gaps: **no PSK seal** — the BOF PUTs the file **raw** (TLS in transit, cleartext at rest; success line says `RAW/unsealed`), use the `exfil` command's `--seal` for ciphertext at rest; **one-shot PUT** (whole file into memory, no chunk/resume); POSIX path does **not** pin/verify the server cert; needs a loadable `libssl` on target (fails honestly, no cleartext fallback). Paired: `detection/sigma/httpdrop_exfil_windows.yml` + `httpdrop_exfil_linux.yml` |
| **krbrelay** | Kerberos-relay capture (KrbRelay-style, T1557/T1558/T1649) — the **Windows-only half** of a Kerberos relay: stand up a loopback listener, coerce a privileged local principal (typically the **machine account**) to authenticate via COM/RPC activation, extract the Kerberos **AP-REQ** from the inbound DCERPC bind verifier, and stream it (KRB1 frame) to the operator's Go relay bridge (`pkg/relay` `KerberosBridge`) over a mesh-forwarded port. The bridge runs the one-shot action (LDAP **RBCD**/**Shadow-Credentials** or ADCS **ESC8**) — none of that logic lives on target (P4/P5). Receiving end + result: `relay krb start/stop/result`. Args: `<bridge_ip> <bridge_port> <listen_port> <spn>` | `krbrelay.coff.x64.o` | **Execute-verified up to the AD boundary** (E2E Test 12, Win11 26200 ARM64 / x64-emulation): the COFF loads through the real `pkg/bof` loader (all `WS2_32$`/`OLE32$`/`KERNEL32$` externals resolve), args parse, the loopback listener stands up, and — fed a **synthetic** DCERPC bind carrying a bare AP-REQ — `extract_apreq` pulls the token off a real Windows socket, frames **KRB1**, and forwards it to the real Go `KerberosBridge`, which normalises it into a SASL GSS-SPNEGO bind. On the WORKGROUP test host the relay-into-AD leg fails honestly (no KDC/DC/CA) — but the **relay leg itself is now E2E-verified against real AD**: a KDC-issued `castelblack$` AP-REQ, fed through the genuine KRB1 frame into the real `KerberosBridge`, was **accepted by a real GOAD DC** (winterfell, `north.sevenkingdoms.local`), landing an **RBCD** machine self-write (read-back-verified + cleaned) and a **DC-accepted Shadow-Cred** `msDS-KeyCredentialLink` blob (via a write-capable ticket, verified + cleaned) — bridge-only over SOCKS, E2E Test 12 Nachtrag. Honest finding: KeyCredentialLink self-write is default-DENIED (`INSUFF_ACCESS`), RBCD self-write default-permitted; landed only because LDAP signing was NOT enforced. Externals limited to `__imp_Beacon*` + `WS2_32$`/`OLE32$`/`KERNEL32$`, 0 attribution strings. The Go relay LDAP path is now **E2E-verified against real AD** (`esc8.go`/ESC8 stays **KAT-verified** — no CA exercised). Rest-gaps: the **COM-activation OBJREF trigger is lab-tuned** (not assembled in the BOF — coerce out-of-band if it does not fire; capture+forward is independent of how the auth arrives, as Test 12's synthetic feed shows); the relay only lands if the DC/CA does **not** enforce LDAP signing/channel-binding (LDAP) or EPA (ADCS). Paired: `detection/sigma/kerberos_relay_capture_windows.yml` |
| **outlook** | Internal spear-phishing (T1534) via the **Outlook COM object model** — late-binding OLE Automation (`GetIDsOfNames`+`Invoke`) drives the logged-on user's own Outlook: `CreateItem → To/Subject/HTMLBody → Attachments.Add → Send`, so the mail lands in **Sent Items** with the user's signature and needs no SMTP relay. Run via the `outlook-send` command (embedded in `pkg/bof/outlookbof`) | `outlook-send.coff.x64.o` | **Compile-only** (externals limited to `__imp_Beacon*` + `OLE32$`/`OLEAUT32$`/`KERNEL32$`, 0 attribution strings; COM ABI — vtable layout, 24-byte x64 `VARIANT`, `DISPPARAMS`, property-put named-arg convention — implemented to spec but **not detonated** against a live Outlook profile). Rest-gaps: needs a logged-on Outlook/MAPI profile; does **not** defeat the programmatic-access guard prompt; a non-Outlook process binding the Outlook COM server is a loud IOC. Fallback to the pure-Go SMTP `spearphish`. Paired: `detection/sigma/outlook_com_automation.yml` |
| **p3inject** | Process Parameter Poisoning (P³) execution — adapted from Orange-Cyberdefense/p3-loader. Stage the payload in a **freshly-created child's environment block** passed to `CreateProcessW`, so the **kernel** copies it into the child (no `VirtualAllocEx`/`WriteProcessMemory`); locate it via `NtQueryInformationProcess`→PEB→`ProcessParameters`→`Environment` (read-only walks); then `VirtualProtectEx`→RX + `Get`/`SetThreadContext` **RIP-hijack the child's initial thread** — **no `CreateRemoteThread`, no `QueueUserAPC`, no `CREATE_SUSPENDED`** (defeats the classic remote-injection tells). Demo mode stages+locates+reads-back a marker then terminates the child (no execution redirect); shellcode mode does the full hijack. Args via the [`--` packer](Command-Reference.md#---beacon-argument-packer): payload bytes + optional target EXE path | `p3inject.coff.x64.o` | **Compile-only** (symbol hygiene verified — externals only `__imp_BeaconData*`/`Printf` + documented `KERNEL32$`/`NTDLL$NtQueryInformationProcess`; 0 attribution strings; x64 PEB/`CONTEXT` offsets to spec; **runtime UNVERIFIED on native x64**). Rest-gaps: **NUL-free payload required** — the env value is a C string, upstream `ShellCodeWriter` XOR-encoder NOT ported (encode with `-b '\x00'`); **environment vector only** (`lpCommandLine`/`STARTUPINFO`-reserved vectors not built); **no-suspend timing is racy** (faithful to p3-loader — small window before the child's real entry point runs; a suspended variant would be deterministic but reintroduce the `CREATE_SUSPENDED` tell); staged RX region private/unbacked; x64 only (no WOW64). Paired: `detection/sigma/process_parameter_poisoning_windows.yml` |
| **poolexec** | Thread-pool execution (local PoolParty counterpart) — run a payload as a Windows work callback via documented `CreateThreadpoolWork`/`SubmitThreadpoolWork`, so it executes on an ntdll pool worker (start address `ntdll!TppWorkerThread`) instead of a thread whose start address is the payload (defeats CreateThread/CreateRemoteThread start-address heuristics) | `poolexec.coff.x64.o` | **Compile-only** (symbol hygiene verified — only `__imp_BeaconData*`/`__imp_BeaconPrintf` + documented `KERNEL32$` thread-pool APIs; runtime UNVERIFIED on native x64). Rest-gaps: **local only — NOT remote worker-factory injection** (that stays a catalog pointer, undocumented internals); shellcode buffer still unbacked RWX; callback-arg-signature mismatch |
| **potato** | Windows "Potato" **impersonation half** (T1134.001 token impersonation/theft + T1068) — own a named pipe, wait (bounded) for a client, then `ImpersonateNamedPipeClient → OpenThreadToken → DuplicateTokenEx(TokenPrimary) → CreateProcessWithTokenW`, streaming the child's stdout/stderr back. **No coercer is built in** — the spoolss/DCOM/EFSRPC step that makes a SYSTEM service connect the pipe is operator-supplied (`armory list privilege-escalation`). `selftest` proves the four-call primitive on the host with no exploit and no privilege change; driven by the `getsystem` command (`detect` / `selftest` / `run --pipe`) | `potato.coff.x64.o` | **Compile-only** (symbol hygiene verified — externals only `__imp_BeaconData*`/`__imp_BeaconPrintf` + documented `KERNEL32$`/`ADVAPI32$`; no `__chkstk_ms`/`memcpy`/`memset`; **runtime UNVERIFIED on native x64**). Embedded in the controller (`pkg/bof/potatobof`), run via the `getsystem` command. Rest-gaps: **coercion is external** — the SYSTEM client is produced out-of-band (PrintSpoofer/SweetPotato/GodPotato); **needs `SeImpersonatePrivilege`** to launch (`ERROR_PRIVILEGE_NOT_HELD` reported honestly otherwise); the client wait is clamped to `[5,300]s`; Windows x64 only. Detection keys on the **token**, not the binary. Paired: `detection/sigma/windows_potato_impersonation.yml` |
| **sleepmask** | ADV-1 Ekko-style sleep-mask — flip a region `RW`, RC4-encrypt in place (`ADVAPI32!SystemFunction032`), sleep, decrypt, restore `RX`; the cycle runs on a timer-queue worker (`RtlCreateTimerQueue`/`CreateTimerQueueTimer`) while the caller parks in `ntdll!NtWaitForSingleObject`, so no thread executes in the region during the sleep. Self-test mode masks its OWN region and proves the round-trip | `sleepmask.coff.x64.o` | **Compile-only** (symbol hygiene verified — only `__imp_BeaconData*`/`Printf` + documented `KERNEL32$`/`ADVAPI32$SystemFunction032`; runtime UNVERIFIED on native x64). Embedded in controller (`pkg/bof/sleepmaskbof`), run via the `sleepmask` command. Rest-gaps: **masks only the target region — NOT the Go runtime image/stacks/heap** (a pure-Go implant cannot self-encrypt its own live runtime); no `RtlCaptureContext`/`NtContinue` thread-stack ROP chain; RC4 not AES; region stays RW (not `PAGE_NOACCESS`) during the mask. Paired: `detection/sigma/sleep_mask_page_flip.yml` |
| **ppid** | PPID spoofing via `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` | `ppid-spoof.coff.x64.o` | **Compile-only.** Rest-gaps: needs `PROCESS_CREATE_PROCESS` on same/lower-integrity parent; child inherits parent token |
| **proxyload** | Clean-stack call via a thread-pool `jmp`-trampoline to hide the caller from **ETW-Threat-Intelligence stack walks** (0xdarkvortex proxied-DLL-load, T1055 / T1562.006) — a `TpAllocWork`/`TpPostWork` work item whose callback is an asm **`jmp rax`** (NOT `call`) trampoline, so the proxied function inherits ntdll's return address and an ETW-TI stack trace sees only `…→ntdll!TppWorkerThread→ntdll!RtlUserThreadStart` (all module-backed). `load <dllPath> [module!func]` proxies a module load through any **parametrizable callback** (E1: ~27 `kernel32`/`kernelbase`/`ntdll` candidates, default `kernel32!LoadLibraryA`); `syscheck` proxies the `NtProtectVirtualMemory` RX flip (E2, honest 5-arg caveat). Args via the [`--` packer](Command-Reference.md#---beacon-argument-packer) | `proxyload.coff.x64.o` | **Compile-only** (symbol hygiene verified — externals only `__imp_Beacon*` + `KERNEL32$`/`NTDLL$`, 0 attribution strings, no CRT leakage; trampoline disasm-verified; **runtime UNVERIFIED on native x64**). Rest-gaps: the **tail-jmp discards the return value** → only suits calls verified out-of-band (`VirtualProtect`→`VirtualQuery`) or whose result is unneeded (`NtAllocateVirtualMemory`'s returned base and `NtProtect`'s 5th `&old` stack arg can't ride the 4-register trampoline safely); the **trampoline stub itself lives in RX** (just not on the stack at the detection moment); behavioural anomaly if proxying a network-touching DLL; x64 only. Also exposed as the loader/sc `pool_direct -d:proxyLoad` RX-flip path (Evasion Builder). Paired: `detection/sigma/etwti_proxied_dll_load_windows.yml` |
| **rdpinput** | Batched input injection for the in-browser screen viewer — packs pointer/keyboard events as 8-byte records (up to **64** per call; `MaxBatch`) and delivers them with one `SendInput` call from inside the rascal's own process, replacing the per-event `powershell` + `Add-Type` path. Screen-pixel coordinates are converted to `SendInput`'s 0..65535 space on the target (`GetSystemMetrics` after `SetProcessDPIAware`). Embedded in the controller (`pkg/bof/rdpinputbof`) and pushed once with `bof-preload`/run by id (`bof-run`) — not carried by the rascal | `rdpinput.coff.x64.o` (copied into `pkg/bof/rdpinputbof/objs/`) | **Compile-only** (COFF x64 magic, `go` entry, resolver-compatible symbols, record layout and C-constant/`MaxBatch` parity pinned by `pkg/bof/rdpinputbof` tests; **not detonated** against a Windows desktop). Rest-gaps: Windows x64 only (other platforms refused by name with the reason); an oversized batch is refused rather than truncated (a dropped key release would leave a modifier stuck); a `-tags nocap_bof` rascal keeps the old PowerShell fallback and the viewer says which path is active |
| **sideload** | DLL search-order sideload stager | `stage.coff.x64.o` | **Compile-only.** Rest-gaps: no host/DLL discovery, no export forwarding/proxying; non-Windows = stub |
| **stealth** | argv-scrub — in-place PEB `CommandLine`/`ImagePathName` rewrite via `GS:[0x60]` | `argv-scrub.coff.x64.o` | **Compile-only.** Rest-gaps: Linux `/proc/self/cmdline` NOT scrubbed (stub branch); kernel `EPROCESS` copy untouched → defeats user-mode readers only |
| **telemetry** | `amsi-patch.c` (AmsiScanBuffer→fail HRESULT) + `etw-blind.c` (EtwEventWrite→`ret`); process-local, reverted on exit | build-on-demand (`zig cc`) | **Compile-only.** Not shipped: `threadless-exec`, `unhook-ntdll` |
| **vncserver** | In-memory RFB 3.8 VNC server (X11/GDI capture + XTest/SendInput injection), reverse `connect` (the default) or `bind`. Bind mode's viewer wait is **bounded** — optional 4th argument, default 120s — because a serving BOF holds the implant's only BOF execution slot | `vncserver.{elf.x64,elf.arm64,coff.x64}.o` | **E2E-verified on linux/arm64** against a real Xvfb: the object loads, opens the display, dials back and announces `RFB 003.008`; the session ends when the viewer disconnects and bind mode gives up on schedule (`pkg/bof/vncbof/vncbof_e2e_test.go`, skips without Linux+cgo+X). The **COFF/Windows** half stays **compile-only** — its bind-mode timeout has never been run. Embedded in the controller (`pkg/bof/vncbof`). Paired `detection/sigma/vnc_bof_{x11_capture_linux,reverse_rfb}.yml` |
| **wsl** | WSL command execution via COM, **no `wsl.exe`** (T1559.001 IPC:COM + T1202 / T1059.004) — run a command inside a Windows Subsystem for Linux 2 distribution by driving the WSL user-session COM service (`LxssUserSession`, `CLSID {A9B7A1B9-…}`) directly: `CoCreateInstance` → `GetDistributionId(<name>)` → `CreateLxProcess(<guid>, "/bin/bash", {"-c", <cmd>})` → drain the stdout socket. The Linux process is created by `wslservice.exe`, **not** parented to a `wsl.exe`/`wslhost.exe` in the beacon's tree (the usual WSL-abuse IOC is absent). Version-bucketed vtable dispatch for WSL `2.0.0.0`–`2.7.0.0+`. Delivered through the normal armory workflow (`kitgen armory add wsl`); `armory exec wsl -- list` (enumerate distros, registry-only) / `armory exec wsl -- exec <distro> <cmd>` (args via the [`--` packer](Command-Reference.md#---beacon-argument-packer)) | `wsl.coff.x64.o` | **Compile-only** (externals limited to `__imp_Beacon*` + `WS2_32$`/`OLE32$`/`ADVAPI32$`/`KERNEL32$`/`MSVCRT$`, 0 attribution strings, no `__chkstk_ms`/`memcpy`/`memset`; the COM call sequence + version bucketing implemented to spec but **not detonated** — no WSL host on the build bench). Rest-gaps: **current-user context only** (reaches the invoking user's own `HKCU\…\Lxss` distros — no privesc/token-theft; an admin/SYSTEM beacon does **not** transparently reach another user's WSL); **one-shot bounded output** (single non-blocking drain after a settle delay — interactive/long-running commands not streamed, tail may truncate; process exit waited with a 10 s timeout); **version coverage** buckets `2.0.0.0`–`2.7.0.0+` (out-of-range = honest "Unsupported WSL version", not a guessed vtable slot); RPC-over-SEH runs on a **sacrificial thread under a VEH** (beacon does not crash, failure surfaces as "Exception while running: 0x…"). Adapted from MayerDaniel/the-one-wsl-bof + Biswa96/wslbridge2 (upstream unlicensed → attribution-only). Paired: `detection/sigma/wsl_com_execution_windows.yml` |

### Loader caveat (where BOFs can run at all)

A BOF only runs where the rascal has a loader for its format:
- **Windows COFF** — always.
- **Linux ELF** — **CGO-enabled loader only** (`pkg/bof/loader_linux.go` is `linux && cgo`; `bof.LoaderActive=true`, both x86_64 and aarch64 relocations). A `CGO_ENABLED=0` static Linux build (the default Docker demo) has **no ELF loader** and cannot load any ELF BOF — build a cgo rascal (`./scripts/build/build-rascal-cgo.sh`, or the demo with `BUSYBOF=1`) to enable it.
- **macOS Mach-O (arm64)** — **CGO-enabled `darwin` loader** (mac-9, `pkg/bof/loader_darwin.go`; `bof.LoaderActive=true` on `darwin && cgo`). Loads a relocatable Mach-O object into `MAP_JIT` memory and executes it in-process. **Execute-verified** end-to-end on darwin/arm64 (a clang-built tiny BOF runs and its `BeaconPrintf` output is asserted). Runtime caveat: MAP_JIT execution works on any build **without hardened runtime** (the dev/rascal case); a **hardened-runtime** build additionally needs the `com.apple.security.cs.allow-jit` entitlement — when it's absent `jitAvailable()` detects it and `Run` returns a clean error so `run --bof` degrades to DirectExec. Rest-gaps: **x86_64** Mach-O and **SUBTRACTOR/scattered** relocations are unimplemented (error honestly); a `CGO_ENABLED=0` macOS build has no loader.

## BOF-PE — full native PE images (reflective, MITRE T1620)

A **BOF-PE** is a *complete native PE image* (an EXE or DLL) that you add to the armory and drive through **exactly the same operator workflow as a COFF BOF** — but it is executed by the **reflective PE loader**, not the COFF object loader. It is the bridge between "drop a whole native tool" and the armory's transport/signing/cache machinery.

| | COFF/ELF BOF | **BOF-PE** |
|---|---|---|
| Artifact | relocatable object (`.o`/`.obj`) | full image (`.exe`/`.dll`, stored as `.pe`) |
| Format tag | `coff` / `elf` | `pe` (auto-detected from the `MZ` magic) |
| Entry | named symbol (`go`) + Beacon API | the image's own entry point — **no `--entry`** |
| Loader | object loader (`bof.Run`) | reflective loader (`bof.RunPE` → in-process map + relocate + IAT + TLS + exception table) |
| Store / sign / cache / mesh | armory (S.6 signing, S.1 cache) | **identical** — no protocol or cache change |

**Same guarantees, by construction.** A BOF-PE rides the *same* signed envelope (`RDBOFSIG1`, Module S.6 — `--require-signed-bofs` verifies before execute), the *same* transfer-once AES-GCM in-memory cache (Module S.1, content-addressed by SHA-256), and the *same* `armory exec`/`push`/`run` verbs. The rascal recovers the kind from the payload's `MZ` magic **after** the signature is verified and stripped, so a BOF-PE inherits the COFF signing/caching guarantee with **zero** wire-protocol or cache changes. Because `RunPE` is pure syscall (no cgo), a BOF-PE runs even on a `CGO_ENABLED=0` rascal that has no in-memory *object* loader.

**Add one:**
```
kitgen armory add mimikatz --file mimikatz.exe --os windows --arch x64
# format auto-detects as "pe" from the MZ magic; stored as mimikatz_windows_x64.pe
# add --sign <priv-b64> to seal it, like any BOF
```
Run it from the controller with `armory exec <name> [args]` (labelled *BOF-PE/reflective*), or preload-then-`armory run`. Ad-hoc, a full PE handed to `bof <file>`/`bof-run <id>` is detected the same way — the `[entry]` token becomes `argv[0]` and `[base64_args]` a base64 command line split into the remaining argv.

> **Passing arguments to a COFF/object BOF.** `bof`, `armory exec` and `armory run` forward a single args token that the rascal decodes into the BeaconData buffer. Put the logical argument vector after a `--` and the controller packs it for you (bare token = string, `z:`/`i:`/`s:`/`b64:`/`file:` for typed fields) — see the [`--` Beacon-argument packer](Command-Reference.md#---beacon-argument-packer). A **BOF-PE** takes its base64 command line positionally (not via `--`).

**Runtime status — honest.** The reflective PE loader (`pkg/bof/peloader_windows.go`, exported as `bof.RunPE`) maps → relocates → resolves imports → runs from an **unbacked RX region** with a fresh thread and `RtlAddFunctionTable` unwind registration; it is paired with `detection/sigma/reflective_pe_loader_windows.yml`. Caveats it does **not** hide: the RX region is private/unbacked (image not on disk), each `RunPE` consumes ~4 non-reclaimable `NewCallback` slots (~2000/process), and on **Linux** the same operator verb runs an ELF image via memfd (fileless) while a **PE** payload is rejected cleanly (no cross-format execution). See also **[Evasion and Kit Generation](Evasion-and-Kit-Generation.md)** (`run --reflect`) and **[Detection Engineering](Detection-Engineering.md)**.

## BusyBOF — busybox-style ELF BOFs (Linux)

Beyond the offensive armory above, the rascal embeds **BusyBOF** ([cmprmsd/BusyBOF](https://github.com/cmprmsd/BusyBOF), GPLv3) — 64 busybox-style utilities (`cat`, `ls`, `grep`, `ps`, `netstat`, `wget`, `id`, `base64`, …) compiled to relocatable ELF objects and run in-memory via the same `linux && cgo` loader. Invoke as `busybof <tool> [args]` or the `bf-<tool>` shorthands. Living-off-the-BOF: no `execve` of `/bin/*`, no child process.

**Build-on-demand — the `.o` objects are NOT committed** (GPLv3 upstream, rebuildable). `pkg/bof/busybof/bofs/{x64,arm64}/` hold only `.gitkeep`; a build populates them and they are `.gitignore`d.

Two blockers, both handled by the scripts:
1. **No embedded objects** by default → `scripts/build/build-busybof.sh` clones upstream and cross-compiles all 64 tools for both arches.
2. **cgo loader** → busybof runs only in a `CGO_ENABLED=1` **Linux** rascal (`bof.LoaderActive=true`). A static rascal returns an honest "unavailable" message (unlike `run --bof`, busybof has **no** pure-Go fallback), and on **macOS** it now says the embedded tree is ELF-only — previously the real Mach-O loader refused the objects with "invalid magic number in record at byte 0x0", which reads like a corrupt download rather than a different operating system.

### Toolchains (auto-detected: native → docker → zig)

| Backend | Requirement | Notes |
|---|---|---|
| **native** | `gcc-x86-64-linux-gnu`, `gcc-aarch64-linux-gnu` | Simplest on a Linux build host; uses upstream GCC CFLAGS as-is. |
| **docker** | a Docker daemon | Default on hosts without cross-gcc; runs GCC in a `debian:bookworm-slim` container (installs the cross-toolchains on first run). |
| **zig** | `zig` on PATH | `zig cc -target <triple>` as a drop-in clang cross-compiler — works on macOS with no GNU toolchain. Uses a **clang-safe CFLAGS override** (drops GCC-only `-Wformat-overflow=2`/`-Wconversion`/`-Wsign-conversion`, which clang rejects under `-Werror`; warning-only, generated code unchanged). |

Force one with `--native` / `--docker` / `--zig`.

### One-shot build

```bash
# Builds the BOF objects AND a cgo Linux rascal for both arches (build/rascal-cgo/):
./scripts/build/build-rascal-cgo.sh            # or --amd64 / --arm64

# Objects only:
./scripts/build/build-busybof.sh               # both arches; --x64 / --arm64 / --clean

# Docker live demo with busybof enabled (auto cross-gcc or zig):
BUSYBOF=1 ./demos/live-mesh/docker-live-demo.sh
```

### Runtime status — honest

> **Syntax:** `busybof <tool> [args]`, optionally piped: `busybof bf-ls /etc | bf-grep passwd`.
> There is **no** `busybof exec` — completion used to offer one, and the rascal then took "exec" for a tool name
> and answered `tool 'exec' not available on linux/arm64: BOF 'exec' not found`: an error about a missing object
> for a command that was never implemented.

> **One BOF at a time.** The Beacon API has one output buffer, one data parser and one format buffer, all
> process-global, so the loader serializes execution. A BOF sent while another holds the slot is refused within
> seconds **by name** — `another BOF is still running: bof go (10528 bytes), started 9s ago` — rather than
> blocking. It used to block forever: a bind-mode VNC BOF in `accept()` left every later BOF on that rascal
> hanging with no output and no error.

**Execution-verified on linux/arm64 (cgo):** all **64 of 64** embedded tools load, relocate, run and clean up
through the real ELF loader (`pkg/bof/loader_regression_test.go`, run natively in a container). That number was
**4 of 64** until October 2026 and nothing said so: the loader stripped a leading underscore from every undefined
symbol — a Mach-O convention that ELF does not use — so `__errno_location` became `_errno_location`, `dlsym`
failed, and every tool that checks a failed syscall reported `unresolved symbol`. Worse, that error path cleaned
its memory mappings twice and the second pass wrote into freed pages, so a SIGSEGV killed the whole implant
silently. `busybof list` printed all 64 throughout.

**Build-verified on the darwin/arm64 dev host:** all 64 tools cross-compile clean under both GCC (docker/native) and zig/clang; the produced objects are asserted to be valid ELF **relocatables of the correct machine type** (x86_64 / aarch64) by a package test; the cgo rascals cross-build for linux/amd64 + linux/arm64 and are confirmed to have the loader compiled in (`bof.LoaderActive=true`, the CGO_ENABLED=0 stub string absent). **End-to-end execution** of a busybof tool is still **not** exercisable on darwin (the loader there is Mach-O and the objects are ELF) — it is verified on Linux instead, both by the package test above and live in the [full-live demo](Getting-Started.md)'s `bof_stage`, which asserts that `bf-cat` returns the target's **actual** `/etc/hostname` read independently from the container. Asserting that the command was *accepted* would have passed throughout the whole defect.

## VNC-server BOF — Dockerized end-to-end demo

The `vncserver` BOF (row above) is *compile-only* against a real Windows/GDI or Linux/X11 target, but its **Linux/X11 path can be detonated end-to-end** in a container:

```bash
./demos/vnc-bof/vnc-bof-demo.sh            # + start/stop/status; env: ARCH, PORT, VNC_GEOMETRY, CC …
```

The demo hard-builds a **cgo/glibc rascal** (no static fallback — the ELF loader is `linux && cgo`) via a cross compiler (`zig cc` or GNU cross-gcc), runs an operator mesh-bootstrap node plus an **Xvfb-backed target** (with `xeyes`/`xclock`/`xlogo` so `XTest`-injected input is visibly reflected), then drives the BOF through the built-in **browser VNC viewer** (`/ws/vnc`, reverse `connect` mode) — with a `bind`-mode CLI alternative. A **fresh Ed25519 signing keypair** is baked per run and printed (also saved to the gitignored `bin/vnc-bof-demo/demo-key.env`). See `demos/vnc-bof/README.md`.

**Honest scope:** X11 backend only, and it needs a reachable `$DISPLAY` (the container provides Xvfb); the Windows/GDI path stays compile-only. Full details + prerequisites in `demos/vnc-bof/README.md`.

## Phantom DLL hollowing — where the code lives, not what it is

`bof-src/phantom` puts payload code in a **mapped image** instead of in private
memory. Every other route this framework has ends in `MEM_PRIVATE`, `+RX`,
backed by nothing — the reflective PE loader says so in its own rest-gaps, and
it cannot be fixed by changing permissions, because the VAD and the section
control area are immutable. Forrest Orr's measurement is the reason it matters:
on a normal Windows host executable memory is almost exclusively `MEM_IMAGE`, so
`MEM_PRIVATE +RX` is a statistical outlier whatever is done to the pages.

Three modes, and the operator is expected to run the first one:

| Mode | Privilege | Writes to disk | Artifacts it leaves |
|---|---|---|---|
| `probe` | none | **nothing** | none — it maps nothing and creates no section |
| `map` | none | nothing | `NtProtect` on image memory **+ one private copy-on-write page** |
| `txf` | write handle to the host DLL | nothing *(the transaction is never committed)* | **neither** |

`map` is classic DLL hollowing: `NtCreateSection(SEC_IMAGE)` from a read handle,
map it, `NtProtect` the `.text` page to RW, write, protect back. It leaves the
two artifacts the technique was eventually refined to avoid — a protection
change on **image** memory after mapping, and one **private** page inside a
shared image mapping, because modifying a shared image page forces
copy-on-write and however few bytes are written the whole 4 KB page becomes
private. VMMap and Moneta query that directly, and it is point-in-time rather
than event-driven.

`txf` opens the DLL inside an **NTFS transaction**, writes the payload into the
*file* image at `PointerToRawData + delta` (**not** the RVA — the file is not
mapped yet, so sections sit at `FileAlignment` offsets; using the RVA here is
the classic error and it lands the payload in the wrong section entirely), then
creates the section from the **transacted handle**. The transaction is never
committed, so the bytes never reach disk and the mapped view arrives with the
payload already resident at `+RX`.

### The site selection is the part that can be wrong, so it is the part that is tested

Everything else is NT API plumbing whose failure is loud. The site selection
fails **silently**: the section maps, the thread starts, and the payload has been
quietly corrupted. Two things corrupt it, both properties of the PE:

- **Base relocations.** `NtMapViewOfSection` applies them when it maps a
  `SEC_IMAGE` section. A payload where a relocation points gets 8 bytes patched
  in the middle of it, and the only symptom is a crash at a plausible address.
- **Data directories inside `.text`.** Windows DLLs routinely keep exports, the
  TLS directory and the load-config there. Overwriting one makes the PE invalid,
  and `NtCreateSection` **validates** the image — so it fails `0xC0000005`, an
  "access denied" that has nothing to do with access.

`phantom_select.h` is header-only and OS-independent for exactly this reason, so
the same code compiles into the BOF and into `selftest.c` and runs natively.
Seven synthetic cases (a `.text` saturated with relocations, `ABSOLUTE` padding
entries that must **not** block, a directory in the only free window, a payload
larger than `.text`, a truncated `e_lfanew`, garbage) plus **real PEs generated
with `zig` at test time** — a Windows system DLL is not ours to redistribute,
and a test that needs a download fails offline. The 32-bit target is the one
that matters, because x86 code is full of `HIGHLOW` relocations *inside* `.text`
while x64 keeps almost all of its relocations in `.rdata`/`.data`:

```
real: sample-x86.dll (240128 bytes)     1209 reloc targets in .text, all avoided
       64 bytes -> delta 0x0003e0   276 bytes -> delta 0x000eb0
     1024 bytes -> delta 0x0010d0  4096 bytes -> delta 0x004f90
```

For every file and size the harness **re-walks the relocation directory
independently** — a second implementation of the check — and asserts no target
lands in the chosen window, and that the window fits inside *both* the raw and
the virtual size of `.text`.

> **Conclusion (honesty contract): DETONATED, under emulation.** On Windows 11
> ARM64 26200 via Prism (TDC, 2026-10-13) all three modes ran, and the central
> claim is measured rather than asserted — `VirtualQuery` at the implant address
> reports **`Type=MEM_IMAGE (0x1000000) Protect=0x20`** in both `map` and `txf`,
> the host DLL's on-disk SHA-256 is **unchanged** after the transacted write, and
> a thread starts at the implanted address. The BOF now proves the region type
> itself. **Not yet run on a native x64 host**, and the difference is not
> academic: `txf` against an ARM64 host DLL fails with
> `STATUS_CONFLICTING_ADDRESSES` because a transacted section cannot be
> relocated off its preferred base. **No memory scanner has been pointed at the
> result** — `MEM_IMAGE` is proven, "evades Moneta" is not. The mapping is also
> still **not** linked into the PEB loader lists — an image region with no
> matching `LDR_DATA_TABLE_ENTRY` is itself an artifact Moneta flags, and fixing
> it means hand-built loader structures at version-dependent offsets where a
> wrong offset kills the host process. Detection is paired regardless:
> `detection/sigma/phantom_dll_hollowing.yml` (3 rules), whose own honest
> summary is that **the real answer is a memory-vs-disk comparison**, not a
> Sigma rule.

### Measured against Defender: the FILE is the problem, not the technique

`VirTool:Win64/Bofprocinj.A` fires on **one PE containing both an in-memory COFF
loader and an embedded BOF object** — the shape of a BOF-carrying dropper, and
the one shape this framework's real path never produces. Measured in a
non-excluded directory with real-time protection, behaviour monitoring and IOAV
on: the **BOF object alone survives** an explicit scan (even renamed `.exe`), a
**loader binary with no embedded BOF survives** and stays runnable, and the
**combination is quarantined reproducibly under any name**.

**The fileless path raised nothing.** Object fetched over the network into
memory, handed straight to the loader, `NtCreateSection(SEC_IMAGE)` + a
transacted write + a thread started in the resulting `MEM_IMAGE` region — no
Defender detection, loader binary still present and runnable afterwards.

That is Defender with cloud lookup, **not an EDR**: no kernel telemetry, no
ETW-TI consumer and no call-stack analysis was in the path, which is precisely
the sensor `detection/sigma/phantom_dll_hollowing.yml` is written for. And no
memory scanner was pointed at the mapping, so `MEM_IMAGE` is proven while
"evades Moneta" is not.

Reached from Go via `pkg/bof/phantombof`; the evasion profile records the intent
as `launch.phantom_dll_hollow` + `launch.phantom_dll_mode`.

## Process ghosting — precise runtime status

Live-detonated on Win11 build 26200 **ARM64 (x64 emulation)** on 2026-09-03 via two harnesses:

- **File-side steps 1–5 CONFIRMED** — the backing file is provably gone before the process exists; the fileless `SEC_IMAGE` section survives.
- **Process creation gave conflicting results:** the COFF-loader path returned `STATUS_NOT_SUPPORTED (0xC00000BB)`; a standalone-PE harness returned `STATUS_IMAGE_MACHINE_TYPE_MISMATCH (0x4000000E)` — a *success-with-warning*, and a thread was created.
- **Actual ghosted *execution* never occurred** — the payload sentinel was never dropped under emulation. The x64-on-ARM64 emulation host does not bootstrap a hand-created, section-mapped x64 image (no CRT/loader init reaches the emulated entry).
- The `NtCreateUserProcess` **by-path fallback does NOT drop in cleanly** — it hits `STATUS_SHARING_VIOLATION (0xC0000043)` because the by-path image open collides with the held write handle. This is a genuine finding, not a fixable bug, and is *why* the section route is the correct one.

> **Conclusion (honesty contract): ghosted execution is UNVERIFIED and needs a native-x64 host.** The Go stub does **not** use ghosting — it spawns a tempfile (see [Staging and Crypto](Staging-and-Crypto.md)). Detection is paired regardless: `detection/sigma/process_ghosting.yml`.

_Source: `bof-src/{aadprt,ghosting,phantom,ppid,rdpinput,sideload,stealth,telemetry,vncserver}/README.md`, `bof-src/execbof/execbof.c`, `pkg/bof/` (including `pkg/bof/execbof`, `pkg/bof/rdpinputbof`, `pkg/bof/aadprt_loadable_test.go`)._
