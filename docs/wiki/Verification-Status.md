# Verification Status

What in this tree has been executed, where, and what has not. A tier is never rounded up; where a row is not *executed*, the reason is given.

## Tiers

| Tier | Meaning |
|---|---|
| **executed** | ran on a real host of that platform and its effect was observed (exit code, file, CPU in the right process) |
| **compiled** | builds and its structure is asserted (exports, PE characteristics, imports), but nothing ran it |
| **generated** | a text or source artefact is produced and linted/parsed; no compiler and no target involved |
| **not implemented** | listed because it does not exist |

## Shellcode generation — `pkg/scgen`

| Target | Payload | Tier | Evidence |
|---|---|---|---|
| `darwin/arm64` | `exec` | **executed** | MAP_JIT page; exec'd `/bin/sh -c`, exit **9** and marker |
| `darwin/arm64` | `reverse-tcp` | **executed** | listener accepted, `echo` + `id` round-tripped; no listener exits 1, never execs |
| `linux/arm64` | `exec` | **executed** | arm64 container; exit **21** and marker |
| `linux/arm64` | `reverse-tcp` | **executed** | shell answered `id` as `uid=0`; uses `dup3` (arm64 has no `dup2`) |
| `linux/amd64` | `reverse-tcp` | **executed, emulated** | 125 bytes match clang; shell over a socket under qemu-user on arm64; native x86_64 kernel not exercised |
| `linux/amd64` | `exec` | **executed** | Debian 12 VM; ELF exit **41**, `.so` exit **43**, generated C via gcc 12.2 exit **47** |
| `darwin/amd64` | — | **not implemented** | needs `0x2000000` syscall class bit and different encoding |
| `windows/*` | — | **not implemented** | no stable syscall numbers; served via `msfvenom`/`donut` and the Bandit PIC blob |

Encodings are computed; known-answer tests take expected bytes from a different implementation (Apple's assembler for AArch64, `zig cc` for x86-64).

Reproduce: `RD_SCGEN_EXEC=1 go test -run ActuallyRuns ./pkg/scgen/`

## Output containers — `pkg/scfit` / `pkg/scwrap` / `loader/sc`

| Container | Platform | Tier | Evidence |
|---|---|---|---|
| **dylib** | darwin/arm64 | **executed** | `DYLD_INSERT_LIBRARIES`, exit **13** |
| **Mach-O exe** | darwin/arm64 | **executed** | run directly, exit **11** |
| **`.so`** | linux/{arm64,amd64} | **executed** | `LD_PRELOAD=… /bin/true`, exit **43** on both |
| **ELF exe** | linux/{arm64,amd64} | **executed** | exit **21** / **41** |
| **EXE** | windows/amd64 | **executed** | Server 2019; 6.09 s CPU in payload thread |
| **DLL** | windows/amd64 | **executed** | `regsvr32 /s`, 5.84 s CPU |
| **CPL** | windows/amd64 | **executed** | `rundll32 shell32.dll,Control_RunDLL`, 5.95 s CPU |
| **XLL** | windows/amd64 | **partly** | export detonates (6.1 s CPU), Excel's loading path untested (no Office) |
| **HTA** | windows | **executed** | `mshta.exe` ran the generated file; carries a command, never shellcode |
| **MSI** | windows | **not implemented** | `WiXSource()` emits WiX source and the `wixl` command; wixl/msibuild/msiinfo/gcab are not installed |

The Windows payload is `jmp $`: a spinning thread proves the container allocated, mapped, copied and executed bytes, not that the payload is useful.

### Injection techniques

| Technique | Loader | Spawned `notepad.exe` |
|---|---|---|
| `local_mapping` | 6.1 s | — |
| `pool_direct` | 7.1 s | none (local) |
| `hijack_thread` | exits 0 | 6.9 s |
| `remote_thread` | exits 0 | 7.1 s |
| `remote_mapping` | exits 0 | 7.1 s |
| `early_cascade` | exits 0 | 7.1 s |
| `callback_enum` | 7.72 s (different host) | — (local by construction) |

`callback_enum` is executed only for `exe` and only on Windows 11 ARM64 under x64 emulation (Test 177, 2026-12-11), self-terminating at its 8000 ms bound. Its `dll`/`cpl`/`xll` rows are not run (no x64 `regsvr32`/`rundll32`, no Office). The six rows above are from Server 2019, so CPU figures are not comparable, though CPU/wall is 0.94–0.98 for all. A four-format run on Server 2019 is still owed.

Its **rationale** is unmeasured: preferring `callback_enum` assumes the frame above the payload belongs to `kernel32` localisation code, which no native x64 host with a stack-walk trail has observed. On the ARM64 host a walk sees the emulator; both Sysmon and Fibratus ran with no call-stack capture configured (Sysmon Events 5, 7, 8, 10, 25 were zero in 40 minutes; `CallTrace` exists only in Events 8 and 10; Fibratus has no callstack enrichment). Both tiers appear in the technique's UI option label. Paired detection: `detection/yara/office_addin_loader.yar`'s `loader_sc_callback_enum_technique` (static) and `detection/sigma/callback_enum_kernel32_callback_windows.yml` (behavioural, never fired).

## The chain

`pkg/scgen` → `pkg/shellcode` → `pkg/packer` → `pkg/scwrap` → execute.

| Chain | Tier | Result |
|---|---|---|
| seal → open → container | **executed** | exit **51**, marker |
| pack → unpack → container | **executed** | exit **53**, marker |
| seal → pack → unpack → open → container | **executed** | exit **57**, marker |
| all five rendered forms parse back | asserted | byte-identical |

Negatives are asserted: opening with a wrong hostname fails, and flipping one byte of the launcher breaks the unpack. Chain tests cover darwin/arm64 only.

## Log Explorer and telemetry

| Source | Tier | Evidence |
|---|---|---|
| macOS Unified Logging | **executed** | signed console against a macOS rascal: 2000 rows (ring cap) in 10 s; `process == "logger"` returns the planted events; `credential/assignment`, `ioc/ipv4`, `ti/cve` found and masked |
| Linux journald | **not executed** | needs a systemd host; demo containers have no journald (`file` fallback exists for this) |
| Windows ETW | **executed** | Server 2019 rascal streaming to a Debian controller: 251 rows from `Microsoft-Windows-Kernel-Process` `{22FB2CD6-…}` in 15 s, with correct provider GUID, pid, event id, task, opcode, keyword |
| file tail | unit-tested | `logtap_file_test.go` |

The card's "Windows ETW is compile-verified only" banner is out of date.

![Log Explorer, rows and findings](../screenshots/logexplorer-macos-uls-findings.png)

- **ETW restriction:** the consumer delivers header fields only, not decoded payload. With no text in a row, `pkg/logmark` finds nothing (`findings=0`); on Windows the Log Explorer is an event counter and correlator, not a log reader.
- **An ETW session cannot be restarted in the same rascal process**; after `stop`, every start gave 0 rows. Restarting the rascal restored it.
- **The controller does not reliably show a peer behind NAT**: `/api/topology` showed one node and `/api/peers` was empty for 200 s while the connection was ESTABLISHED; appeared once after a rascal restart, did not reproduce.
- **Predicate quoting:** `buildLogtapCmd` concatenated values and the implant split with `strings.Fields`, so `process == "logger"` matched 3 events directly but produced 0 rows through Log Explorer. Fixed: controller quotes, implant uses its quote-aware tokeniser (needed even without spaces, since unquoted `process==logger` is rejected by NSPredicate).
- **Scanner precision:** against planted indicators it found exactly the password, IP and CVE. Against unfiltered macOS ULS: 280 findings from 2000 rows, 243 `ioc/domain` matching reverse-DNS bundle identifiers (no TLD validation), plus `ti/actor` matching the word "Play". A filter is not optional.
- **UI:** the browser tab became unresponsive under an unfiltered stream and needed a fresh tab; a newly opened Log Explorer card does not adopt an already-running session.
- The first events-pane row is `log`'s informational header ingested as an event (cosmetic).

## macOS BOF loader

**executed** — `TestRun_EndToEnd_Darwin`: a clang-built Mach-O BOF is mapped into MAP_JIT memory, relocated and called, and its `BeaconPrintf` output is asserted. Embedded BusyBOF objects are ELF and skip on darwin with that reason stated.

## Driven external tools

| Tool | Tier | Note |
|---|---|---|
| **Fritter** | **executed** | verified in an amd64 container: calc.exe 27,648 → 31,488 B, 0 shared leading bytes. Real-tool tests fail on macOS with `exec format error` (musl amd64 binary) |
| **msfvenom**, **donut** | **not installed** | posture is `exec.LookPath`; nothing is vendored |
| **wixl / msitools** | **not installed** | why no MSI is produced |

## Reachability

| Package | Endpoint | UI control |
|---|---|---|
| `pkg/scgen` | `/api/scgen/info`, `/api/scgen/build` | Evasion Builder → Shellcode tab → **Generate** mode |
| `pkg/scfit` | same `/info` | container dropdown filtered by platform |
| `pkg/scwrap` | same `/build` (`container`) | same dropdown; compiler requirement shown before the build |
| `pkg/htaweapon` | `/api/initaccess/hta`, `/api/initaccess/wix` | Initial Access → **HTA** tab |
| `pkg/stego` | `/api/stego/{info,embed,extract,analyse}` | Initial Access → **Stego** tab |
| `pkg/packer` | `/api/evasion/pack` (+ `/api/scgen/build`) | pipeline control and chain |
| `pkg/icoweapon` | `/api/initaccess/ico` | the LNK row |

The verification tier appears in the target label, not a tooltip; the container list is filtered by platform; the stego embed runs the detector on its own output and reports it. `static/reachable_test.go` fails if an endpoint stops being fetched from a page, the generate mode stops being selectable, or the category warnings disappear.

## Gjallarhorn relay transport — `pkg/rlymesh` / `pkg/rlysibling`

| Component | Tier | Evidence |
|---|---|---|
| TURN allocation on the live relay | **executed** | two allocations on `52.114.235.87:59742` and `52.114.237.249:59289`, 2026-11-07, from one macOS host in Germany (region `emea`, partition `emea01`) |
| Two-node libp2p stream across two real allocations | **executed** | `TestTwoNodeStreamOverLiveAllocations` (`rascal/`, `RD_RLY_LIVE=1 -tags relayalt`): stream between the two relay addresses, security `/noise`, byte round-tripped, `RemoteMultiaddr` a relay address; two runs passed |
| Sibling launch, fileless (Linux memfd) | **executed** | `TestLaunchIsFilelessOnLinux` in `golang:1.27`: `memfd_create` → fd-3 pinning → exec `/proc/self/fd/3`; `exe` and `fd/3` resolve to `memfd:a.out (deleted)`, `comm` is `"3"` |
| Sibling launch, tempfile (darwin) | **executed** | `TestLaunchTouchesDiskElsewhereAndSaysSo` — 0700 temp-dir path, reported path, removal on close |
| Sibling launch (windows) | **compiled** | `launch_other.go` cross-compiles and `probe_windows_test.go` asserts its shape; never run on Windows. No graceful stop, so a closed sibling is killed and its allocation lapses on the server's schedule |
| Sibling kit built, delivered, detonated end to end | **not done** | the Linux run exercises the launcher against a real child, not a relay allocation; `rly deliver --from` transfer is compile-and-unit-verified only |
| Relay transport under a TLS-inspecting proxy | **not measured** | no such appliance was in the path of any run |
| Milestone 2 — meeting path (`Signaler` over meeting chat, Teams internal data channel) | **not implemented** | out of scope, with its own spec |

The live test is opt-in and never runs in CI:

```
RD_RLY_LIVE=1 go test -tags relayalt -count=1 -run TestTwoNodeStreamOverLiveAllocations -v -timeout 6m ./rascal/
```

It takes two real allocations per run and releases them in cleanup. The executed rows do not establish that the transport works through TLS inspection, from two distinct egress IPs (both peers shared one), outside region `emea`, its throughput curve (one connection, one run), or that a `persistent` allocation survives to its seven-day ceiling (longest measured: 90 s).

## Standing rest-gaps

- One Windows build, no EDR posture recorded (Server 2019 / 17763).
- Excel, and the XLL's real loading path, untested.
- journald untested; ETW rows carry no payload (marking does nothing there) and an ETW session cannot be restarted in a live rascal.
- `pkg/scgen` has no Windows payload: injection delivers `jmp $`. `callback_enum` is executed for `exe` only; its other formats and its `kernel32` stack frame are unmeasured.
- The Mode 3 PIC stub's runtime is unverified; fetch, crypto and exec are TODO.
- UI reachability for `pkg/scgen`, `pkg/scfit`, `pkg/scwrap`, `pkg/htaweapon` and `pkg/stego` is closed (ten routes).
- Chain tests cover darwin/arm64 only; `darwin/amd64` and `windows/arm64` are not generated.
- The relay transport's proxy-bypass premise is unmeasured, the sibling's Windows launch path has never run, and no sibling kit has been delivered and detonated end to end.
