# stage — DLL search-order sideload stager BOF (Sprint 3.3)

Places a legitimately **signed** host executable side by side with an attacker
DLL in a staging directory, then launches the host from that directory so the
DLL search order sideloads the payload. The implant runs inside a signed,
reputable process image.

## What it does

1. `CreateDirectoryA(stagingDir)` (tolerates `ERROR_ALREADY_EXISTS`).
2. `CopyFileA(dllSrc -> stagingDir\dllName)` — payload DLL **first**, so the
   host can never win a race against a not-yet-present DLL.
3. `CopyFileA(hostSrc -> stagingDir\hostExeName)` — the signed host.
4. `CreateProcessA(host, workingDir=stagingDir)`. The application directory is
   first in the default DLL search order, so the host resolves `dllName` to our
   copy.

The signed host and payload DLL are assumed already on disk (staged by an
earlier upload/download). This BOF does placement + launch only. `dllName` must
be exactly the DLL the host resolves by relative name — that pairing (which
signed EXE sideloads which DLL) is the operator's reconnaissance, not something
this BOF discovers.

## Usage

```
args: <str stagingDir> <str hostExeSrc> <str hostExeName> <str dllSrc> <str dllName>
```

Example: stage `msdtc.exe` (signed) beside a hijack `oci.dll` under
`C:\Users\Public\Docs\`.

## Build

```bash
./build.sh    # -> stage.coff.x64.o
```

Verified clean: externals are only the Beacon API (`__imp_Beacon*`) and the
`__imp_KERNEL32$*` imports the COFF loader resolves
(`CreateDirectoryA`, `CopyFileA`, `CreateProcessA`, `CloseHandle`,
`GetLastError`). No `memset`/`memcpy`/`__chkstk`/`__stack_chk` leakage.

## Rest-gaps (honesty contract)

- **No host/DLL discovery.** The BOF does not enumerate known-vulnerable signed
  binaries or verify that `hostExeName` actually imports `dllName`. Choosing a
  viable signed-host / DLL pair is the operator's job.
- **No proxy/export forwarding.** A real sideload DLL must satisfy the host's
  expected exports (often by forwarding to the genuine DLL) or the host errors
  out on load. That belongs in the payload DLL, not this stager.
- **Non-Windows is a no-op stub.** DLL search-order hijack is a Windows concept;
  the `#else` branch does nothing.

## Detection

- A signed executable loading an **unsigned / hash-unknown** DLL from a
  user-writable directory (image-load ETW, e.g.
  `Microsoft-Windows-Kernel-Process` / Sysmon Event 7).
- A well-known signed binary running from an unusual path
  (`C:\Users\Public\...`) rather than its install location.
- `CopyFile` of a signed system binary into a staging directory immediately
  followed by its launch from there.
