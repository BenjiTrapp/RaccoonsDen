# ppid-spoof — parent-PID spoofing BOF (Sprint 3.2)

Launches a child process whose apparent parent is a chosen, benign process
(e.g. `explorer.exe`) instead of the implant. Parent/child heuristics ("why is
this signed app a child of a random binary?") see the spoofed lineage.

## What it does

1. `OpenProcess(PROCESS_CREATE_PROCESS)` on the target parent PID.
2. `InitializeProcThreadAttributeList` + `UpdateProcThreadAttribute` with
   `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` = the parent handle.
3. `CreateProcessA` with `EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW` and a
   `STARTUPINFOEXA` carrying that attribute list → the new process is reparented
   onto the target.

## Usage

```
args: <int parentPid> <str commandLine>
```

Example: reparent a `cmd.exe /c ...` onto explorer's PID so the child appears to
descend from the user's shell.

## Build

```bash
./build.sh    # -> ppid-spoof.coff.x64.o
```

Verified clean: externals are only the Beacon API (`__imp_Beacon*`) and the
`__imp_KERNEL32$*` imports the COFF loader resolves (`OpenProcess`,
`InitializeProcThreadAttributeList`, `UpdateProcThreadAttribute`,
`DeleteProcThreadAttributeList`, `CreateProcessA`, `CloseHandle`,
`GetLastError`, `GetProcessHeap`, `HeapAlloc`, `HeapFree`). No
`memset`/`memcpy`/`__chkstk`/`__stack_chk` leakage (freestanding build).

## Rest-gaps (honesty contract)

- Requires a handle to the spoofed parent with `PROCESS_CREATE_PROCESS`. If the
  chosen parent runs at higher integrity than the implant, `OpenProcess` fails —
  pick a same- or lower-integrity parent, or elevate first.
- The child inherits the **parent's** token/session by default (that is the
  point), which can shift the environment/desktop; choose the parent
  accordingly.

## Detection

- ETW `Microsoft-Windows-Kernel-Process:ProcessStart` where the recorded parent
  never actually spawned a child (creation-time parent/child attribute anomaly).
- A process-creation attribute list specifying an explicit parent that differs
  from the real creator — the divergence is the tell.
