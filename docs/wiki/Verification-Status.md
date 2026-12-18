# Verification Status

What in this tree has actually been **executed**, where, and what has not. One page,
because the claim "it works" means four different things depending on how far a
thing was taken, and that difference is the only thing that matters when a payload
reaches a machine nobody can attach a debugger to.

## The four tiers, and why they are separate

| tier | what it means |
|---|---|
| **executed** | it ran on a real host of that platform and its effect was observed — an exit code, a file, CPU burned in the right process |
| **compiled** | the artefact builds and its structure is asserted (exports, PE characteristics, imports), but nothing ran it |
| **generated** | a text or source artefact is produced and linted/parsed; no compiler and no target involved |
| **not implemented** | listed here *because* it does not exist, so nobody assumes it does |

A tier is never rounded up. Where a row says *compiled*, the reason it is not
*executed* is given.

## Shellcode generation — `pkg/scgen`

| target | payload | tier | how |
|---|---|---|---|
| `darwin/arm64` | `exec` | **executed** | Apple Silicon host, MAP_JIT page; the stub exec'd `/bin/sh -c`, exit code **9** returned and the marker file appeared |
| `darwin/arm64` | `reverse-tcp` | **executed** | a real listener on `127.0.0.1` accepted the connection, `echo` + `id` went down the socket and their output came back; with **no** listener the payload exits 1 and never execs, which is tested too |
| `linux/arm64` | `exec` | **executed** | `debian:bookworm-slim`, `--platform linux/arm64`; exit **21** and marker |
| `linux/arm64` | `reverse-tcp` | **executed** | native arm64 container: a shell arrived on a real socket and answered `id` with `uid=0`. Uses **`dup3`, because arm64 Linux has no `dup2`** — and the first version left `connect()`'s addrlen in x2, so `dup3` got `flags=16` and returned `EINVAL`: the connection was established and no shell came. Only running it found that |
| `linux/amd64` | `reverse-tcp` | **executed, emulated** | all 125 bytes of code match clang's assembler and it returned a shell over a real socket — but under **qemu-user emulation** in an amd64 container on an arm64 host, not on the x86_64 VM. That proves the encoding and the syscall numbers; it does not prove a native x86_64 kernel. A native run needs the lab VM, whose jump host requires an interactive key |
| `linux/amd64` | `exec` | **executed** | Debian 12 x86_64 VM; ELF exit **41**, `.so` via `LD_PRELOAD` exit **43**, and the generated C recompiled **natively with gcc 12.2** exit **47** |
| `darwin/amd64` | — | **not implemented** | needs the `0x2000000` syscall class bit and a different encoding; not generated and not substituted |
| `windows/*` | — | **not implemented** | no stable syscall numbers; needs a PEB walk and API resolution by hash. Served by driving `msfvenom`/`donut` and by the Bandit PIC blob instead |

Every encoding is **computed**, and every known-answer test takes its expected bytes
from a **different implementation** — Apple's assembler for AArch64, `zig cc` for
x86-64 — because checking an encoder against the same field tables it was written
from proves nothing.

Reproduce: `RD_SCGEN_EXEC=1 go test -run ActuallyRuns ./pkg/scgen/`

## Output containers — `pkg/scfit` / `pkg/scwrap` / `loader/sc`

| container | platform | tier | evidence |
|---|---|---|---|
| **dylib** | darwin/arm64 | **executed** | `DYLD_INSERT_LIBRARIES` into a locally built unsigned host, exit **13** |
| **Mach-O exe** | darwin/arm64 | **executed** | run directly, exit **11** |
| **`.so`** | linux/{arm64,amd64} | **executed** | `LD_PRELOAD=… /bin/true`, exit **43** (arm64 container) and **43** (amd64 VM) |
| **ELF exe** | linux/{arm64,amd64} | **executed** | exit **21** / **41** |
| **EXE** | windows/amd64 | **executed** | Windows Server 2019; **6.09 s** CPU in the payload thread |
| **DLL** | windows/amd64 | **executed** | `regsvr32 /s`, **5.84 s** CPU |
| **CPL** | windows/amd64 | **executed** | `rundll32 shell32.dll,Control_RunDLL`, **5.95 s** CPU |
| **XLL** | windows/amd64 | **partly** | the export detonates — `rundll32 file.xll,xlAutoOpen`, **6.1 s** CPU — but **Excel's own loading path is untested**: no Office on the lab host, so add-in trust, the XLL manifest and the click-through prompt are unproven |
| **HTA** | windows | **executed** | `mshta.exe` ran the generated file, the embedded command wrote its marker, mshta exited on its own. Carries a **command**, never shellcode |
| **MSI** | windows | **not implemented** | `WiXSource()` emits WiX source with the deferred non-impersonating custom action and the `wixl` command; no MSI is produced and none of wixl/msibuild/msiinfo/gcab is installed here |

The Windows payload in all of the above is `jmp $`. A spinning thread proves the
container **allocated, mapped, copied and executed** the bytes. It does not prove a
Windows payload does anything useful — see the `pkg/scgen` table.

### Injection techniques — seven, six of them executed, and which process they reach

The CPU number says *that* it ran; **which** process burns it says *where*:

| technique | loader | spawned `notepad.exe` |
|---|---|---|
| `local_mapping` | 6.1 s | — |
| `pool_direct` | **7.1 s** | none, correctly — it is a local technique |
| `hijack_thread` | exits 0 | **6.9 s** |
| `remote_thread` | exits 0 | **7.1 s** |
| `remote_mapping` | exits 0 | **7.1 s** |
| `early_cascade` | exits 0 | **7.1 s** |
| `callback_enum` | **7.72 s** — but on a *different host*: Win 11 ARM64 under x64 emulation, Test 177, not this Server 2019 box | — (local by construction) |

**`callback_enum` carries two tiers, and they are not the same claim.** The
artefact is **executed**, but only for the `exe` format and only on the *other*
Windows host: 7.72 s of CPU, self-terminating at its 8000 ms bound with exit 0,
on Win 11 **ARM64** running x64 under emulation (**Test 177**, 2026-12-11). Its
`dll`, `cpl` and `xll` rows are **not run** — that host has no x64
`regsvr32`/`rundll32` anywhere (an exhaustive `C:\Windows` walk, WinSxS
included, found only ARM64 and x86 ones) and no Office. So the six rows above
and this one were measured on **different machines**, and their CPU figures are
not comparable: each run had its own window, and what is comparable is CPU/wall,
0.94–0.98 for all of them. A run of all four formats on this Server 2019 host is
still owed.

Its **rationale** carries the UNMEASURED tier, and it stays that way: the only
reason to prefer `callback_enum` over `local_mapping` is that the frame above
the payload belongs to `kernel32` localisation code, and nobody has observed
that frame. No native x64 host **with a stack-walk trail** is available to this
project — the build host is darwin/arm64; `castelblack` (Server 2019) is a
native x64 host and executed the six rows above, but carries no Sysmon/Fibratus
trail in its evidence; and the other Windows host is Win 11 **ARM64** running
x64 under emulation, where a thread-stack walk sees the emulator rather than a
native `kernel32` frame. Test 177 confirmed that second point by measurement
rather than inference, and added a third: **both sensors on that host are
running and neither is configured to carry a call stack** — Sysmon Events 5, 7,
8, 10 and 25 were zero *total* in a 40-minute window, and `CallTrace` exists
only in Events 8 and 10, while Fibratus's config mentions no callstack
enrichment. *Present* is not *configured*. The detonation closed the artefact
tier; the kernel32 frame needs a native x64 host with a debugger attached. Both tiers sit in the
technique's own UI option label rather than a tooltip — the rule the
Reachability section below states for target labels, applied to a technique.
Paired detection: `detection/yara/office_addin_loader.yar`'s
`loader_sc_callback_enum_technique` (static) and
`detection/sigma/callback_enum_kernel32_callback_windows.yml` (behavioural,
written from `inject.nim` and **never fired** — the ETW-TI-capable detonation
that would fire it is the same one that would measure the frame above). Both
rules' tiers are in [`detection/README.md`](../../detection/README.md).

## The chain, not just the stages

`pkg/scgen` → `pkg/shellcode` (seal / render) → `pkg/packer` → `pkg/scwrap` → execute.

Each package had passing tests and nothing asked whether a payload survives all four.
Environmental keying is the stage that makes this worth testing: it prepends a header,
authenticates a recipe as additional data and runs the bytes through
ChaCha20-Poly1305, so a subtly wrong `Open` still decrypts, still passes every unit
test, and simply is not executable any more.

| chain | tier | result |
|---|---|---|
| seal → open → container | **executed** | exit **51**, marker |
| pack → unpack → container | **executed** | exit **53**, marker |
| seal → pack → unpack → open → container | **executed** | exit **57**, marker |
| all five rendered forms parse back | asserted | byte-identical |

With the negatives asserted, which is where the value is: opening with a **wrong
hostname** must fail, and flipping **one byte of the launcher** must break the unpack —
that second one is the only thing separating a launcher-bound key from a blob with a
password in it.

## Log Explorer and the telemetry plane

| source | tier | evidence |
|---|---|---|
| **macOS Unified Logging** | **executed** | a signed operator console against a macOS rascal: 2000 rows (the ring cap) in 10 s unfiltered; with `process == "logger"` exactly the planted events, and the three planted indicators found and masked — `credential/assignment`, `ioc/ipv4`, `ti/cve` |
| **Linux journald** | **not executed** | needs a rascal on a host with systemd; the demo's containers have no journald, which is what the `file` fallback exists for |
| **Windows ETW** | **executed** | a Windows rascal on GOAD's `castelblack` (Server 2019) streaming to a controller on the Ludus Debian VM: **251 rows** from `Microsoft-Windows-Kernel-Process` `{22FB2CD6-…}` in 15 s, with correct provider GUID, pid, event id, task, opcode and keyword. See the caveats below — the card's banner still says *"compile-verified only"* and is now out of date |
| **file tail** | unit-tested | `logtap_file_test.go` |

### Screenshots

Taken with `cmd/uishot` at `deviceScaleFactor 3`, because the earlier captures were
CSS-pixel sized and a screenshot of a table nobody can read documents nothing.

A filtered macOS ULS stream running: 18 rows with the matched spans highlighted, and
the Findings panel showing `credential assignment ×15` masked to `Herb…026! (11)` with
Reveal and Save beside it. The card's banner is visible in full — including the
*"Windows ETW is compile-verified only"* line, which this page now contradicts.

![Log Explorer, rows and findings](../screenshots/logexplorer-macos-uls-findings.png)

The first row in the events pane is `log`'s own informational header — *"Filtering the
log data using …"* — ingested as if it were an event. Cosmetic, and named rather than
quietly cropped.

### Windows ETW: what it delivers, and what it does not

The real-time consumer works. What arrives is **header fields only**, which the source
says in as many words — *"reads header fields only, marshals them, and publishes"*:

```
ETW {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716} id=4 task=4 opcode=2
    keyword=0x8000000000000000 userBytes=76
```

The event payload is **not decoded** into named fields. The consequence had not been
stated anywhere and matters: there is no text in an ETW row, so `pkg/logmark` finds
nothing — `findings=0` on every ETW session, by construction. On Windows the Log
Explorer is an event **counter and correlator**, not a log reader.

Two defects found by running it:

- **An ETW session cannot be restarted inside the same rascal process.** The first
  `logtap start` after a fresh rascal gave 251 rows; every start after a `stop` gave
  **0 rows**, reproduced with two providers and then with one, with no leftover trace
  session on the host (`logman query -ets` clean). Restarting the rascal restored it.
- **The controller does not reliably show a peer that dialled in from behind NAT.**
  The Windows rascal logged `Peer connected` to the Debian rascal's id, and `ss`
  confirmed an ESTABLISHED connection, while `/api/topology` showed one node and
  `/api/peers` was empty — for **200 s** of polling. It appeared once, after a rascal
  restart while the controller was already polling, and did not reproduce.

### What running it found

**The predicate never arrived.** `buildLogtapCmd` concatenated values into one command
string and the implant split that with `strings.Fields`. MEASURED: `process ==
"logger"` matched **3 events** handed straight to `log stream` and produced **0 rows**
through the Log Explorer — no error anywhere, the session started, stayed healthy and
sat at zero. Fixed on both sides: the controller quotes, and the implant now uses the
quote-aware tokeniser that already existed in the same package. After the fix the same
predicate yields rows and findings.

Quoting is needed **even without spaces**: unquoted, the tokeniser treats inner double
quotes as grouping and removes them, so `log` would receive `process==logger` and
NSPredicate rejects an unquoted string literal.

**The finding scanner is precise on controlled input and noisy on a firehose.** Against
planted indicators it found exactly the password, the IP and the CVE. Against
unfiltered macOS ULS it produced **280 findings from 2000 rows**, of which **243 were
`ioc/domain`** matching reverse-DNS bundle identifiers like `com.apple.windowserver` —
`reDomain` has no TLD validation — plus `ti/actor` matches on the bare English word
**"Play"**, which is a real threat-group name matched literally. The detectors work;
their precision against OS-level log text is poor, and a filter is not optional.

**The UI does not survive an unfiltered stream.** Reproduced twice: the browser tab
became unresponsive under the full ULS rate and did not recover after the session was
stopped — only a fresh tab worked. And a freshly opened Log Explorer card does **not
adopt** a session that is already running: it shows "press Start" while rows are
streaming.

## macOS BOF loader

**executed** — `TestRun_EndToEnd_Darwin`: a clang-built Mach-O BOF is mapped into
MAP_JIT memory, relocated and called, and its `BeaconPrintf` output is asserted. The
embedded BusyBOF objects are ELF, so those tests skip on darwin with that reason
stated.

## Driven external tools

| tool | tier | note |
|---|---|---|
| **Fritter** | **executed** | verified against a real Fritter in an amd64 container: calc.exe 27 648 → 31 488 B, 0 shared leading bytes. On macOS the real-tool tests **fail** with `exec format error`, correctly — it is a musl amd64 binary |
| **msfvenom**, **donut** | **not installed** | the driver posture is `exec.LookPath`, the same as Fritter; nothing here vendors them |
| **wixl / msitools** | **not installed** | which is why no MSI is produced |

## Reachability — can an operator actually invoke it?

A capability nobody can press is indistinguishable from one that does not exist.
This column was added after five packages turned out to be reachable only from a
Go test.

| package | endpoint | UI control |
|---|---|---|
| `pkg/scgen` | `/api/scgen/info`, `/api/scgen/build` | Evasion Builder → Shellcode tab → **Generate** mode |
| `pkg/scfit` | same `/info` (the container matrix) | the container dropdown, **filtered by platform** rather than refusing later |
| `pkg/scwrap` | same `/build` (`container` field) | same dropdown; the compiler requirement is shown BEFORE the build |
| `pkg/htaweapon` | `/api/initaccess/hta`, `/api/initaccess/wix` | Initial Access → **HTA** tab |
| `pkg/stego` | `/api/stego/{info,embed,extract,analyse}` | Initial Access → **Stego** tab |
| `pkg/packer` | `/api/evasion/pack` (+ `/api/scgen/build`) | pipeline control, and the chain |
| `pkg/icoweapon` | `/api/initaccess/ico` | the LNK row |

Three things the wiring does rather than just exposing:

- **The verification tier is in the target label**, not a tooltip. `darwin/arm64 —
  executed` and a hypothetical `— assembled, not executed` are different promises
  and the operator picks one knowingly.
- **The container list is filtered by platform**, so a combination the matrix
  would refuse is never offered. The refusal sentence is still the matrix's own
  when it happens.
- **The stego embed runs the detector on its own output** and reports it. An
  operator should see how loud their carrier is before it travels, not read about
  it afterwards.

`static/reachable_test.go` fails if any of those endpoints stops being fetched
from a page, if the generate mode stops being selectable, or if the category
warnings ("an HTA cannot carry shellcode", "a carrier is storage, not execution")
disappear from the panes.

## Gjallarhorn relay transport — `pkg/rlymesh` / `pkg/rlysibling`

| component | tier | evidence |
|---|---|---|
| **TURN allocation on the live relay** | **executed** | two allocations opened on `52.114.235.87:59742` and `52.114.237.249:59289`, 2026-11-07, from one macOS host in Germany (region `emea` / partition `emea01`) |
| **two-node libp2p stream across two real allocations** | **executed** | `TestTwoNodeStreamOverLiveAllocations` (`rascal/`, `RD_RLY_LIVE=1 -tags relayalt`): a stream ran `/ip4/52.114.235.87/udp/59742/…` → `/ip4/52.114.237.249/udp/59289/…`, security `/noise`, byte round-tripped, `RemoteMultiaddr` a relay address. Two runs, both passed |
| **sibling launch, fileless (Linux memfd)** | **executed** | `TestLaunchIsFilelessOnLinux` in a `golang:1.27` container: `memfd_create` → fd-3 pinning → exec `/proc/self/fd/3`; probed on the live child, `exe` and `fd/3` both resolve to `memfd:a.out (deleted)` and `comm` is `"3"` |
| **sibling launch, tempfile (darwin)** | **executed** | `TestLaunchTouchesDiskElsewhereAndSaysSo` on darwin/arm64 — the 0700 temp-dir path, the reported path and its removal on close |
| **sibling launch (windows)** | **compiled** | `launch_other.go` cross-compiles and `probe_windows_test.go` asserts its shape; no Windows host ran it. There is also no graceful stop to send on Windows, so a closed sibling is **killed** and its allocation lapses on the server's schedule instead of being released |
| **a sibling kit built, delivered and detonated end to end** | **not done** | the Linux run exercises the launcher against a real child process; it does **not** exercise a real relay allocation, and `rly deliver --from`'s mesh-file-plane transfer is compile-and-unit-verified only |
| **the relay transport under a TLS-inspecting proxy** | **not measured** | the premise of the whole technique. No such appliance was in the path of any run |
| **milestone 2 — the meeting path** (`Signaler` over a meeting chat, and Teams' internal data channel as a transport) | **not implemented** | listed here *because* it does not exist. Deliberately out of scope with its own spec |

The live test is **opt-in and never runs in CI**: it needs `RD_RLY_LIVE=1`,
because it reaches public relay infrastructure. Reproduce with
`RD_RLY_LIVE=1 go test -tags relayalt -count=1 -run TestTwoNodeStreamOverLiveAllocations -v -timeout 6m ./rascal/`.
It takes **two real allocations from public infrastructure per run** and
releases them in its own cleanup.

**What the executed rows do not establish**, because the distinction is the
whole point of this page: that the transport works through TLS inspection (no
such appliance was present), that it works from two distinct egress IPs (both
peers shared one), that it works outside region `emea`, what its throughput
curve looks like (one connection, one run), or that a `persistent` allocation
survives to its stated seven-day ceiling (**the longest ever measured is 90
seconds**). Full numbers with their limits: .

## Standing rest-gaps

- **One Windows build, no EDR.** Server 2019 / 17763, no Defender posture recorded.
  "It ran here" is not "it runs".
- **Excel** — and therefore the XLL's real path — untested.
- **journald untested.** ETW is executed now, but its rows carry no payload, so the
  marking apparatus does nothing there — and an ETW session cannot be restarted in a
  live rascal.
- **`pkg/scgen` has no Windows payload.** Six of the seven injection techniques
  provably deliver shellcode to the right process; what they deliver is still
  `jmp $`. The seventh, `callback_enum`, is **executed for the `exe` format
  only** (Test 177, a different host), its `dll`/`cpl`/`xll` rows are **not
  run**, and the `kernel32` stack frame that is its only rationale is still
  **UNMEASURED** — see the injection-technique table above.
- **The Mode 3 PIC stub's runtime is unverified** — its own paired rule says fetch,
  crypto and exec are TODO. Nothing to execute yet, rather than something untested.
- ~~`pkg/scgen`, `pkg/scfit`, `pkg/scwrap` and `pkg/htaweapon` have no UI endpoint~~ —
  **closed.** Ten routes now expose all five of the previously unreachable packages,
  with controls in the Evasion Builder (a third `generate` mode in the Shellcode
  tab) and two new Initial Access tabs (HTA/WiX, Stego). `pkg/stego` had been
  complete, proven and unreachable since the day it was written.
- **The chain tests cover darwin/arm64 only.**
- **`darwin/amd64` and `windows/arm64`** are not generated and not substituted.
- **The relay transport's proxy-bypass premise is unmeasured**, the sibling's
  Windows launch path has never run, and no sibling kit has been delivered and
  detonated end to end. See the Gjallarhorn table above.
