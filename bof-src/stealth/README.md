# argv-scrub — command-line scrubbing BOF (Sprint 3.4)

Overwrites the **current process's** PEB command line (and image path) in place
with a benign decoy, so post-spawn reads of the process command line return the
cover story instead of the real implant arguments.

## What it does

On x64 Windows the true arguments live in
`PEB->ProcessParameters->CommandLine` (a `UNICODE_STRING`). This BOF:

1. Reads the PEB from `GS:[0x60]` (no imports — pure inline asm).
2. Follows `ProcessParameters` (offset `0x20`).
3. Rewrites `CommandLine` (offset `0x70`) **in place**: writes the decoy
   widechars up to the existing `MaximumLength`, zero-pads the tail so no
   fragment of the original survives, and shrinks `Length`. The buffer is never
   grown, so no allocation is touched and the write is allocation-safe.
4. Applies the same decoy to `ImagePathName` (offset `0x60`) — a command
   line / image-name mismatch would itself be an IOC.

## Usage

```
args: <str decoyCommandLine>
```

If no decoy is supplied it defaults to
`C:\Windows\System32\svchost.exe -k netsvcs -p`.

## Build

```bash
./build.sh    # -> argv-scrub.coff.x64.o  (zig cc -target x86_64-windows-gnu)
```

Verified clean: the only external symbols are `__imp_BeaconDataParse`,
`__imp_BeaconDataExtract`, `__imp_BeaconPrintf` (resolved by the COFF loader).
No `KERNEL32$*` imports at all (PEB is reached via GS-relative asm) and no
`memset`/`memcpy`/`__chkstk`/`__stack_chk` leakage (freestanding build).

## Rest-gaps (honesty contract)

- **Linux `/proc/self/cmdline` is not scrubbed.** The COFF loader targets
  Windows, and the ELF loader does not pass a BOF the address of the host's
  `argv`/`environ` block, so overwriting it safely from inside a BOF is out of
  scope here. The `#else` branch is a no-op stub.
- **Kernel-side copy is untouched.** `EPROCESS.SeAuditProcessCreationInfo`
  captures the command line at `CreateProcess` time. An in-process PEB write
  cannot reach it, so a kernel ETW consumer
  (`Microsoft-Windows-Kernel-Process` `ProcessStart`) that recorded the
  original line still holds it. This technique defeats *user-mode* readers
  (WMI `Win32_Process.CommandLine`,
  `NtQueryInformationProcess(ProcessCommandLineInformation)`, most EDR
  user-mode collectors), **not** an EDR that snapshotted argv at creation.
  Pair with PPID-spoofing / a clean spawn if the creation event itself must be
  benign.

## Detection

- ETW `Microsoft-Windows-Kernel-Process:ProcessStart` command line (captured at
  creation) diverging from the live PEB command line read later — the delta is
  the tell.
- A process whose PEB `CommandLine` and `ImagePathName` do not match the on-disk
  image it actually mapped.
- User-mode hooks on writes into the process-parameters region.
