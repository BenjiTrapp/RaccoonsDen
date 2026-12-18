# wsl — WSL command-execution BOF (COM, no `wsl.exe`)

Runs a command **inside a Windows Subsystem for Linux (WSL2) distribution** without
spawning `wsl.exe` (or `wslhost.exe`). Instead of launching the client, it drives the
WSL user-session COM service (`LxssUserSession`, `CLSID {A9B7A1B9-0671-405C-95F1-E0612CB4CE7E}`)
directly:

```
CoCreateInstance(CLSID_LxssUserSession, IID_ILxssUserSession) -> session
session->GetDistributionId(<name>)                            -> distro GUID
session->CreateLxProcess(<guid>, "/bin/bash", {"-c", <cmd>})  -> stdout socket
recv(stdout socket)                                           -> command output
```

**Why this exists** (vs. a plain `run wsl.exe -d <distro> -- <cmd>`): calling the COM
service avoids the `wsl.exe`/`wslhost.exe` child process and its command line — the
load-bearing IOC for WSL abuse. The Linux process is created by the WSL service
(`wslservice.exe`), not by the beacon's process tree.

ATT&CK: **T1559.001** (Inter-Process Communication: Component Object Model) +
**T1202** (Indirect Command Execution) / **T1059.004** (Unix Shell).

## Provenance / attribution

This is an **adapted port, not a verbatim copy**:

- Technique + COM-service approach: **MayerDaniel/the-one-wsl-bof**.
- COM interface research (`ILxssUserSession` vtable layouts): **Biswa96/wslbridge2**.
- `headers/*.h` are MIDL-generated interop descriptions of Microsoft's own
  (undocumented) COM interfaces, vendored as **client vtables only** — the
  `_i.c`/`_p.c`/`dlldata.c` proxy-stub marshalling is **not** included (we are a pure
  client). `wsl.c` is authored for this project's freestanding COFF build.

> Upstream (`the-one-wsl-bof`) ships **no explicit license** → treat as
> all-rights-reserved. Vendored here for red-team engagement use with attribution;
> confirm redistribution terms for your engagement before shipping externally.

## Usage

Delivered through the normal signed armory workflow (`RDBOFSIG1` envelope,
transfer-once AES-GCM cache, `--require-signed-bofs` verified before exec) — same as
`bof-src/httpdrop` / `bof-src/poolexec`:

```
kitgen armory add wsl --file bof-src/wsl/wsl.coff.x64.o --os windows --arch x64 --entry go  [--sign <priv-b64>]
```

Run it (args packed via the controller's `--` typed-arg packer):

```
armory exec wsl -- list                                   # enumerate installed distros (registry only, no COM)
armory exec wsl -- exec Ubuntu z:id;uname -a              # run a command in the "Ubuntu" distro
# or ad-hoc:
bof wsl.coff.x64.o -- exec Ubuntu z:cat /etc/os-release
```

Argument order for `exec`: **action, distro-name (wide), command**. `list` takes no
further arguments. The distro name is packed as a wide string (`Z:` / the packer's
wide form); the command as a narrow string (`z:`).

## Honesty matrix

| Platform | Format | Status |
|----------|--------|--------|
| Windows x64 | COFF | **Compile-verified only.** Drives the real `LxssUserSession` COM service; version-bucketed vtable dispatch for WSL 2.0.0.0 → 2.7.0.0+. Not detonated on the build bench (no WSL host); see `docs/E2E_TESTLOG.md` — **not** claimed E2E. |
| Windows arm64 | — | Not built (the COM interface layouts here are the x64 MIDL output). |
| Linux / macOS | — | **N/A** — WSL is a Windows-only subsystem. |
| any static `CGO=0` | COFF | Windows COFF loader is pure-Go and cgo-free, so this runs under a static rascal (unlike the ELF/Mach-O object loaders). |

## Rest-gaps (honesty contract)

- **Compile-verified, not E2E.** No WSL host on the build platform; the COM call
  sequence, version bucketing, and socket drain are compile-checked and modelled on
  the upstream tool, but never detonated here.
- **Current-user context only.** It reaches the invoking user's own registered WSL
  distros (`HKCU\…\Lxss`). An admin/SYSTEM beacon does **not** transparently reach
  another user's WSL instances — no privesc, no token theft. If no distro is
  registered / WSL1-only / WSL absent, `GetDistributionId` or `CoCreateInstance`
  fails and the BOF reports the HRESULT (no faked success).
- **One-shot, bounded output.** After a fixed settle delay the stdout socket is drained
  once (non-blocking) up to a bounded buffer; interactive or long-running commands are
  **not** streamed and their tail may be truncated. Process exit is waited on with a
  10 s timeout, then reported as "still running".
- **Version coverage.** Vtable slots are bucketed for WSL 2.0.0.0–2.7.0.0+; a version
  outside those buckets is reported as "Unsupported WSL version" rather than guessed
  (would risk calling the wrong vtable slot).
- **SEH on the COFF loader.** RPC raises errors via SEH, which the COFF environment
  cannot unwind; the COM work runs on a **sacrificial thread** under a VEH that turns
  an unhandled RPC exception into a clean thread exit code — the beacon does not crash,
  but such a failure surfaces only as "Exception while running: 0x…".
- Paired detection: `detection/sigma/wsl_com_execution_windows.yml`.

## Build

```
./build.sh   # needs zig on PATH; emits wsl.coff.x64.o
```

Symbol hygiene is enforced: `strings wsl.coff.x64.o | grep -i raccoon` must be empty;
the COFF must not reference `__chkstk_ms`/`memcpy`/`memset` (the loader cannot resolve
them — `build.sh` passes `-mno-stack-arg-probe`, and the code avoids CRT string/mem
helpers by using `KERNEL32$lstrcmp*` and fixed-size stack buffers).
