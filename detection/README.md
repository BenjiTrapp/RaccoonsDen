# Detection Engineering — paired Blue-Team rules

The Sigma and YARA rules cover selected behaviors and artifacts. A quiet rule does not establish that a technique was absent. Check the required telemetry and test the rule against representative data.

## Layout

```
detection/
  sigma/    behavioural rules (Sysmon / ETW-backed), one or more documents per file
  yara/     static rules for the Go implant and BOF loader artifacts
```

| Rule | Technique it pairs with | Primary signal |
|------|-------------------------|----------------|
| `sigma/process_ghosting.yml`   | `bof-src/ghosting` (Sprint 3.1)      | image runs from a backing file that is deleted / cannot be hashed |
| `sigma/ppid_spoofing.yml`      | `bof-src/ppid` (Sprint 3.2)          | creation-time parent ≠ real creator (attribute anomaly) |
| `sigma/argv_scrubbing.yml`     | `bof-src/stealth` argv-scrub (3.4)   | ProcessStart cmdline ≠ live PEB cmdline |
| `sigma/dll_sideload_stager.yml`| `bof-src/sideload` (Sprint 3.3)      | signed binary from a user-writable dir loads an unsigned DLL |
| `sigma/amsi_patch.yml`         | `bof-src/telemetry` amsi-patch (T)   | in-memory `AmsiScanBuffer` prologue patch |
| `sigma/etw_patch.yml`          | `bof-src/telemetry` etw-blind (T)    | in-memory `EtwEventWrite` → `ret` patch |
| `sigma/bof_loader_linux.yml`   | `pkg/bof` ELF loader (Sprint 2.2/2.3)| memfd-backed RW→RX mapping of BOF sections |
| `sigma/direct_exec_bof.yml`    | `pkg/bof` DirectExec fallback (CGO_ENABLED=0) | pure-Go BOF DirectExec path (no memfd; labeled fallback) |
| `sigma/reflective_memfd_exec.yml` | `run --reflect` Linux (`pkg/command/reflect_linux.go`) | fileless full-ELF exec: `/proc/<pid>/exe` → `memfd:… (deleted)` + `/proc/self/fd` exec + bare-integer comm |
| `sigma/reflective_pe_loader_windows.yml` | `run --reflect` Windows PE (`pkg/bof/peloader_windows.go`) | fileless full-PE exec: thread starts in / code runs from unbacked private RX memory (EDR/ETW-TI + host memory-scan hunt) |
| `sigma/iat_camouflage_ml_evasion.yml` | Nim loader `--loader-iat-camouflage` / `-d:camouflage` (ML-metadata evasion) | benign GUI/versioning import spread that is never exercised while the process allocs private RX + beacons — behavioural pivot, static story is a deliberate lie (low-fidelity, correlate) |
| `sigma/indirect_syscall_stub.yml` | `bof-src/hell` **and** Nim loader `--loader-indirect-syscalls` | ntdll `syscall;ret` gadget reached from an unbacked/private-RX caller frame (Hell's/Halo's Gate; EDR call-stack) |
| `sigma/office_addin_shellcode_loader_windows.yml` | `loader/sc` shellcode loader (Evasion Builder shellcode mode) | DELIVERY: Office/host process loads a foreign `.xll`/`.cpl` from a user-writable path — **those two paths only**, so the `dll` (regsvr32) and `exe` formats match nothing here despite the rule's description naming a loader DLL; CORRELATION: section-mapped RX + remote APC/thread-context from an EXCEL/control/rundll32 host (EDR/ETW-TI), whose selections are the mapping and remote-transfer primitives — which `callback_enum` does not use, so it does **not** fire on that technique; `sigma/callback_enum_kernel32_callback_windows.yml` is the arm scoped to it |
| `sigma/poolparty_injection.yml` | `bof-src/poolexec` (local) + `bof-src/dllparty` (remote, shellcode-less DLL inject) + PoolParty catalog | pool worker running a private/unbacked-RX callback (laundered start address); remote worker-factory handle dup + `NtSetInformationWorkerFactory`/`NtSetIoCompletion` into a remote `TP_DIRECT` (EDR-schema, blind on stock Sysmon) |
| `sigma/etwti_proxied_dll_load_windows.yml` | `bof-src/proxyload` + `loader/sc` `pool_direct -d:proxyLoad` | sensitive call (LoadLibrary / NtProtect RX flip) dispatched via a thread-pool `jmp rax` trampoline → ETW-TI stack walk attributes it to `ntdll!TppWorkerThread` with no caller frame (ETW-TI hunt) |
| `sigma/callback_enum_kernel32_callback_windows.yml` | `loader/sc` `-d:technique:callback_enum` (the seventh injection technique) | the payload's address is handed to `kernel32!EnumUILanguagesW` as its enumeration callback, so the **call initiator** of the executable region is a kernel32 localisation frame and the **callback target** is a `PRIVATE` region at `PAGE_EXECUTE_READ` (never RWX — the loader writes RW and flips). Two selections: the ETW-TI initiator/region shape, and a call-stack variant for a sensor that reports frames. **Deliberately does NOT key on the thread start address**, which holds the loader's own image-backed `callbackEnumThunk` — the payload travels as the thread's *parameter* — and that is also why `poolparty_injection.yml`'s `StartFunction` selection cannot be widened to cover it. **Written from `loader/sc/inject.nim:385-412`; NEVER FIRED, against no telemetry; will not fire on stock Sysmon; false-positive rate UNMEASURED** (no ETW-TI consumer or EDR in this lab) — the claim is "compiles and matches the artefact", not "detected". See the `callback_enum` section below |
| `sigma/ldap_recon.yml`         | `ldap` command (recon module)        | read-only AD enum burst (kerberoast/AS-REP/delegation/LAPS queries) |
| `sigma/winrm_exec.yml`         | `winrm` command                      | NTLMv2 WinRM remote exec (WSMan) |
| `sigma/wql_recon.yml`          | `wql` command (WQL over WinRM)       | WMI/WQL looting via `Get-CimInstance -Query` in PS 4104 script blocks (broad cmdlet rule + sensitive-class rule) |
| `sigma/password_spray.yml`     | `spray` command                      | lockout-aware SMB/auth spray → 4625 burst across accounts |
| `sigma/ntlm_relay.yml`         | `pkg/relay` (Sprint 11/14/15/16)     | rogue capture front-end → same identity authenticating elsewhere |
| `sigma/relay_recon.yml`        | `pkg/relayscan` (Sprint 12)          | relay-target recon sweep (SMB-signing / HTTP-NTLM / coercion probes) |
| `sigma/staged_stub_fetch.yml`  | `pkg/staging` staged delivery (v5 T1)| small binary pulls a >5 MB encrypted blob from a cloud-storage API |
| `sigma/staged_stub_selfdestruct.yml` | `pkg/staging` stub self-delete (v5 T1) | process deletes its own image right after spawning a child |
| `sigma/mesh_partition_heal.yml` | `pkg/node` resilience (Sprint 1) | re-bootstrap burst after peer loss: TXT/DoH lookups + relayed (p2p-circuit) C2 |
| `sigma/lots_saas_beacon.yml`   | `pkg/lots` + `pkg/polling` (LoTS / polling C2) | low-and-slow bidirectional beaconing to a trusted SaaS API host with a Chrome header set that omits `Accept-Encoding` |
| `sigma/obfs_iv_handshake.yml`  | `pkg/stealth/obfs.go` (`--obfs`, Stealth Module D) | inner stream is high-entropy from byte 0 (16+16 cleartext IVs then AES-CTR) with no TLS/multistream preamble — inspection-point / no-TLS only |
| `sigma/gossipsub_heartbeat_beacon.yml` | `pkg/pubsub` + `pkg/protocol/shaper.go` | long-lived encrypted P2P flow with a regular low-volume keepalive (GossipSub ~1s heartbeat + 15-45s shaped cover) — beaconing-analytic, not stateless |
| `sigma/teams_relay_credential_fetch.yml` | `pkg/rlycreds` — the relay transport's credential pair (`-tags relayalt`) | **the PAIR**: POST `/api/authsvc/v1.0/authz/visitor` with a BARE `Bearer` and `Ms-Teams-Auth-Type: ExplicitLogin`, then GET `/trap-exp/tokens` with `X-Skypetoken`, from a process that is neither a browser nor a Teams client — two rules plus a temporal correlation. **The discriminator is a process field many proxies do not log, and the false-positive rate is UNMEASURED** (no proxy-log corpus from an estate with real Teams users exists here) |
| `sigma/teams_relay_sibling_process.yml` | `pkg/rlysibling` — `rly deliver`, the feature's default delivery path | **the loudest artefact the feature produces**: a direct child of the implant with `-transport rly+tcp` + a loopback `-bootstrap`, holding a sustained TLS session to `*.relay.teams.microsoft.com:443` from a non-conferencing process — three rules plus a temporal correlation, with the measured Linux memfd provenance (`memfd:… (deleted)`, `/proc/self/fd/3`, bare-integer `comm`). **"No Teams client is running" is host state Sigma cannot express and ships as a host hunt in the file; false-positive rate UNMEASURED** |
| `sigma/passive_netintel_afpacket.yml` | `pkg/netintel` (Sprint 6.2) | AF_PACKET SOCK_RAW capture socket opened by an unexpected process, plus an optional PACKET_AUXDATA narrowing for tooling that specifically wants 802.1Q tags (host-side; passive collection has no on-wire IOC — including its L2/DTP/802.1X collectors, which only read what the switch already broadcasts) |
| `sigma/cloud_imds_enum.yml`    | `pkg/cloud` (Sprint 6.3)             | instance-role creds calling STS GetCallerIdentity + Secrets Manager (AWS CloudTrail; Azure/K8s equivalents noted inline) |
| `sigma/browser_iwa_secure_prefs.yml` | `pkg/tunnel` Browser Attacks (IWA real-profile install) | non-browser process writes Chrome "Secure Preferences" + dev-mode warning snooze sentinel (file rule); chrome.exe launched with `--install-isolated-web-app-from-file` (process rule) |
| `sigma/browser_cookie_theft.yml` | `cookie-monster` (Browser Attacks catalog, not vendored) | non-browser process opens chrome/msedge with VM_READ/DUP_HANDLE + touches Cookies/Login Data/Local State (ABE key) — cookie/credential theft, offline decrypt |
| `sigma/browser_process_memory_scan.yml` | `edge-dumper` (Browser Attacks catalog, not vendored) | non-browser process opens msedge.exe with PROCESS_VM_READ to scrape plaintext creds from memory (RDS/VDI cross-session risk) |
| `sigma/bof_process_injection.yml` | `threadless-inject` + `poolparty` (Process Injection catalog, not vendored) | cross-process OpenProcess with VM_WRITE (shared observable); + a PoolParty worker-factory blind-spot marker (EDR-schema, will not fire on stock Sysmon) |
| `sigma/kerberos_abuse_bof.yml` | `kerbeus` (Kerberos catalog, not vendored) | KDC 4769 RC4 service-ticket burst (kerberoasting) + 4768 pre-auth-not-required (AS-REP roasting); burst/aggregation caveats inline |
| `sigma/mssql_bof_attack.yml` | `mssqlbof` (Database Attacks catalog, not vendored) | sqlservr.exe spawns cmd/powershell (xp_cmdshell exec); enable-step + query paths need SQL Server audit (noted inline) |
| `sigma/screen_webcam_capture.yml` | `webcam-bof` + `screenshot-bof` (Surveillance catalog, not vendored) | non-media process loads Media Foundation (webcam); screenshot BitBlt has no static IOC — correlation-only, honest low-confidence |
| `sigma/egress_rotator_provisioning.yml` | `pkg/egress` + `egress` command (operator-side rotator) | operator's OWN cloud audit trail: Cloud Run CreateService + SetIamPolicy→allUsers across many regions (Azure Container Apps equivalent inline); multi-region fan-out + churn is correlation-only |
| `sigma/egress_rotator_inbound_cloud_ips.yml` | `pkg/egress` local rotating proxy (victim side) | web/proxy logs: sensitive-endpoint hits whose source IPs fall in published GCP/Azure serverless egress ranges; count-distinct-over-window is correlation-only |
| `sigma/vishing_callback_remote_access.yml` | `pkg/pretext` — the recovered IT-callback vishing playbook (Pretext Designer) | victim-installed RMM/remote-access binary in a user-writable path with a browser/Explorer parent; + that tool as the parent of `whoami`/`net`/`nltest` (second operator on the keyboard). **The phone call itself is not host-observable** — the install is the first log line there is, so a quiet rule is not evidence of absence |
| `sigma/dll_hijack_probe_and_plant.yml` | `dllhunt --verify-load` (`pkg/dllhunt`) + the AppInit/AppCert attack | unsigned DLL created in a user-writable dir then loaded then deleted (behavioural); `*.dllhunt-bak` (a string match for THIS tool, separated out on purpose); AppInit_DLLs/LoadAppInit_DLLs/RequireSignedAppInit_DLLs/AppCertDlls registry writes. **The read-only hunt has NO artifact and the rule says so** — hive reads and DACL queries are what inventory agents do all day |
| `sigma/phantom_dll_hollowing.yml` | `bof-src/phantom` | `map` mode: an `NtProtect` flipping IMAGE memory to RW after mapping, in a region absent from the PEB loader lists (EDR schema, **will not** fire on stock Sysmon). `txf` mode: `NtCreateTransaction` + `CreateFileTransactedW` on a `.dll` (API telemetry). Plus the part a default estate CAN see: a Microsoft-signed DLL appearing in a writable dir. **States that the real answer is a memory-vs-disk comparison, not a Sigma rule** |
| `sigma/process_signature_policy_blockdll.yml` | `launch.block_non_ms_signed_dlls` (`pkg/evasion/blockdll_windows.go`) | `SetProcessMitigationPolicy(ProcessSignaturePolicy)` on self (API telemetry), and — the stronger half — **CodeIntegrity 3033/3034: a process refusing its own security product's DLL**. The policy can also be set at spawn time, in which case only the refusal is visible |
| `yara/rd_implant.yar`          | compiled `rascal`/`operator` binary  | Beacon-API export set + libp2p imports + argon2id salt |
| `yara/mode3_pic_stub.yar`      | `pkg/staging` Mode-3 PIC stub        | position-independent staging-stub byte signature |
| `yara/nim_loader_hardening.yar` | Nim loader hardening (`--loader-indirect-syscalls` / `--loader-iat-camouflage`) | indirect-syscall trampoline byte pattern (verified) + IAT-camouflage benign-DLL spread (heuristic) |
| `yara/office_addin_loader.yar` | `loader/sc` shellcode loader (XLL/DLL/CPL/EXE) | **four rules.** Three key on the *container*: a small unsigned DLL-characteristic PE exporting `xlAutoOpen` / `CPlApplet` / `DllRegisterServer` (format-generic add-in/applet/regsvr32 loader shape; overlaps `nim_loader_hardening.yar`) — so they fire on every library-format artefact this generator emits, whichever of its seven injection techniques was compiled in, and on an `exe` build they fire on nothing. `loader_sc_callback_enum_technique` is the fourth: the only rule here that names a technique, and the only one that matches the `exe` format at all. Its single selector is the static `kernel32!EnumUILanguagesW` import-table entry — the enumeration callback `callback_enum` hands the RX payload to. **Attribution rather than detection:** on a dll/xll/cpl a sibling has already fired; what this adds is *which technique*. **Brittle by construction** — resolving that API through `GetProcAddress` removes the import and deletes the rule's only selector, which is why `loader/sc/inject.nim` keeps the static `importc`; `--camouflage` does **not** do that, because `loader/nim/camouflage.nim:18-24` only *appends* benign imports. **False-positive rate against legitimate localisation-aware PEs: UNMEASURED**, with the reason — see below, beside the behavioural arm (`sigma/callback_enum_kernel32_callback_windows.yml`) and the tier neither rule has |
| `yara/rly_artefact.yar` | a rascal built `-tags relayalt`, and the narrow sibling kit `rly deliver` launches | the relay front end's hostname and the two credential API paths — **measured present in a tagged build and absent from an untagged one**, which is the string-table boundary the build tag exists for. Four rules; the sibling rule is ABSENCE-based (`--capset sleeper` drops the launcher and the Beacon API) and says so. **0 hits over 921 files in /bin + /usr/bin (920 scanned — `/usr/bin/sudo` is unreadable unprivileged) — a corpus that cannot contain a real Teams client, so the rate against conferencing code is UNMEASURED, not low** |
| `sigma/capmod_sidecar_execution.yml` | the capability module plane's **Windows** runner (`pkg/capmod/run_windows.go`) | `%TEMP%\capmod-<rand>\module.exe` staged, executed, then deleted. Windows has no `memfd` equivalent, so this is the one path that **does** put a module on the target's disk. Second selection is the rename-surviving half — a temp-dir image whose whole command line is a bare one-token name, because the task arrives over a pipe and `cmd.Args` has exactly one element. **Sigma cannot compare two fields**, so the exact anomaly (image basename ≠ argv[0]) is given as a backend expression in the file. Written from source: `run_windows.go` has never been executed on a Windows host by this work, so nobody has watched it fire |
| `sigma/capmod_memfd_exec_linux.yml` | the module plane's **Linux** runner (`pkg/capmod/run_linux.go`) | **recurrence, not a single event**: >2 execs from one parent inside a minute whose image is an anonymous inode. The single-event artefact is already `sigma/reflective_memfd_exec.yml`'s — both paths use the same primitive, so a second rule asserting it would only double-alert and drift. What that rule cannot see is that a module plane runs one sidecar *per command invocation* while `run --reflect` is one operator action. **The memfd name and argv[0] are deliberately unused**: they come from `RunOptions.Argv0`, which the agent sets to the generic `worker`, so they are ours to choose and are not anchors. Artefact verified on Linux; the auditd field mapping is not |
| `yara/capmod_module_envelope.yar` | the signed module envelope (`pkg/capmod/envelope.go`) and the module executable itself | three rules. **The envelope rule cannot fire on a sealed module** — with a PSK the magic is inside AES-256-GCM, and `kitgen capmod sign` warns when there is no PSK, so it only catches the configuration the project itself advises against. Layout arithmetic verified to the byte (10 magic + payload + 64 sig; +12 nonce +16 tag when sealed). The module-executable rule rests on **four measured inversions**, chief among them that `RDCAPMOD1` is in the *agent* and not in a module (the code that knows the magic is the code that opens envelopes). **0 hits over the same 921-file corpus**, and the shape-only hunt rule was separately **demonstrated** to fire on a synthetic ten-byte header in front of any PE or ELF, so its false-positive exposure is real rather than hypothetical |
| `yara/vscode_extension_builder.yar` | `pkg/vscodeext` + the Initial-Access card's VS Code Ext tab (`POST /api/initaccess/vscodeext`) | the **activation script on disk** inside an installed extension directory: rule 1 is the builder's byte-identical `spawn(…, { shell: true, detached: true, stdio: "ignore" })` + `child.unref()` template, rule 2 the quote- and order-agnostic "detached shell child from `activate()`" shape for a hand-edited body. **Does not match the `.vsix`** — the script is deflate-compressed in the zip, and the paired test asserts that non-match. **0 hits over the 1,992 .js files in the 29 real extensions on the reference host; that is not a rate.** No Sigma half — see below for why |

### Two parts of the module plane that get NO rule, and why

Playbook 03 is a contract to ship a rule *or the reason there is none*. A
coverage statement that fires on nothing is still the honest entry, and these
two are reasons rather than gaps.

**The four host services** (`scope.check`, `loot.write`, `mesh.dial`,
`progress`). These are calls over an anonymous pipe pair between two of our own
processes — the agent and the module it just started. Nothing crosses a boundary
a defender instruments: no network socket, no named pipe with a name to match,
no file, no registry key. The only observable is that the parent and child
exchange bytes on a pipe, which is what every subprocess in an operating system
does. A rule here would have to match "a process talks to its child", and that
is not a detection, it is a description of processes. What *is* observable is
the child's existence and its image, and that is the two Sigma rules above.

**The Rust core on the wire.** A second-language core is identical on the
network by design: the same key schedule, the same frame format, the same
protocol ids, verified byte-for-byte against the Go implementation's test
vectors. There is therefore no network signal that distinguishes the two, and a
rule claiming to find "the Rust implant" on the wire would be a false claim
dressed as coverage — it would fire on the Go core too, or on neither. The
honest statement is that the existing network rules for this framework cover
both cores equally, and that a core's *language* is not a network-observable
property. Where the two do differ is on the host, in binary size and in what
strings the image carries, and that is a YARA question for whenever such a core
exists — it does not yet.

## Measured against a real Defender (TDC, 2026-10-13)

Two of the rule files above describe techniques that have now been run on a live
Windows 11 host with Defender fully enabled, so the gap between "we wrote a rule"
and "this is what actually happens" is recorded rather than left to the reader.

**`phantom_dll_hollowing.yml` — nothing in it fired, and that is expected.**
Defender's behaviour monitoring was on and did not react to the `SEC_IMAGE`
mapping, the transacted write or the thread started in the resulting `MEM_IMAGE`
region. The rules in that file are **EDR-schema** (memory-protection events,
API telemetry, CodeIntegrity) and that telemetry was **not in the path** — which
is stated in the file itself. What Defender *did* catch was a **file**:
`VirTool:Win64/Bofprocinj.A` on a PE containing both an in-memory COFF loader
and an embedded BOF object. Neither half alone tripped it, and the **fileless**
delivery raised nothing. So the useful blue-team reading is that the third rule
in that file — *a Microsoft-signed DLL appearing in a user-writable directory* —
is the one a default-configured estate can actually act on.

**`dll_hijack_probe_and_plant.yml` — the read-only hunt has no artifact, as the
file says.** 1428 checks across the services hive, 271 scheduled-task XML files,
Run keys, IFEO, AppInit/AppCert and 18 `PATH` directories produced **no**
Defender event, because every one of those is an ordinary read that inventory
software performs constantly. The detectable surface is `--verify-load`, and its
signature is the lifecycle: a DLL created in a non-install directory, resolved by
the loader moments later, and **deleted within seconds** — which is exactly what
rule 1 keys on.

One measurement caveat worth carrying into any detection test: **Defender's
quarantine is asynchronous.** A file-presence check 1.5 s after the write
reported a flagged binary as surviving; it was gone 25 s later. Read
`Get-MpThreatDetection` / `Get-MpThreat`, or force the verdict with
`Start-MpScan -ScanPath <file> -ScanType CustomScan`.

## Honesty about the telemetry schema

Two of these rules — `amsi_patch.yml` and `etw_patch.yml` — describe an **in-memory
code-integrity** event. There is no universal, standardised log schema for "a
module's function prologue was modified in memory." Their field names
(`ModifiedModule`, `ModifiedRegion`, `ModifiedFunction`) are **illustrative of an
EDR memory-scan telemetry shape** and MUST be mapped to whatever your sensor
actually emits (Elastic `api`/`memory_protection`, Defender for Endpoint
`DeviceEvents`, a custom minifilter, etc.). They will not fire against stock
Sysmon as-is. This is called out inline in each rule and mirrors the caveat in
`bof-src/telemetry/README.md`.

The behavioural rules (`process_ghosting`, `ppid_spoofing`, `argv_scrubbing`,
`dll_sideload_stager`, `bof_loader_linux`, `staged_stub_selfdestruct`) are
written against real, emitted fields: **Sysmon** EventID 1 (ProcessCreate),
7 (ImageLoad), 11 (FileCreate), 23/26 (FileDelete), and the Linux
**auditd**/Sysmon-for-Linux equivalents. `staged_stub_fetch` is a **proxy /
network-flow** rule (cs-host / cs-bytes / sc-bytes) — map it to your web-proxy
or Zeek/`conn`+`http` schema. Two caveats stated inline in those two rules:
`staged_stub_fetch` needs an sc-bytes threshold tuned to your baseline, and
`staged_stub_selfdestruct`'s temporal join to the child spawn (self-delete
within N seconds of a same-Image ProcessCreate) must be expressed as a
correlation rule in the SIEM — pure Sigma cannot encode it.

`mesh_partition_heal.yml` is the weakest of the set **by design**, and says so
inline: mesh partition-healing is a resilience feature whose network shape (a
re-bootstrap burst — TXT/DoH lookups, a connection fan-out, then settling onto
relayed p2p-circuit flows) overlaps heavily with legitimate P2P software and
cannot be captured in a single stateless match. The shipped rule fires only on
the one cleanly-loggable leg (TXT/DoH queries, `level: low`); the *actual*
detection is the **correlation** — those lookups arriving right after the host
lost its established long-lived peer connections, and a single remote endpoint
subsequently relaying traffic for multiple internal hosts. That correlation must
live in a Zeek/netflow analytic, not in Sigma. Do not read a quiet rule as
"implant absent" — attribute with the `yara/rd_implant.yar` static anchors and
the endpoint's process inventory.

The three network-pattern rules — `lots_saas_beacon.yml`, `obfs_iv_handshake.yml`
and `gossipsub_heartbeat_beacon.yml` — target on-wire C2 shapes and each carries a
stated vantage-point limit, because the transport is deliberately hard to see:

- **`lots_saas_beacon.yml`** is the strongest of the three: it fires at a
  **web proxy** on traffic to the real SaaS API hosts the LoTS backends use
  (Dropbox / Google Sheets / Slack / MS Graph / Notion / S3) combined with the
  `pkg/polling/mimicry.go` request fingerprint — a full modern-Chrome header set
  that **omits `Accept-Encoding`**. The SaaS host list alone is not a detection
  (those APIs are ubiquitous); the header anomaly plus a beaconing analytic is.
  It is distinct from `staged_stub_fetch.yml`: that rule catches the one-shot
  multi-MB payload pull, this one catches the small, recurring, bidirectional C2.
- **`obfs_iv_handshake.yml`** describes the `--obfs` layer: after any TLS, the
  inner stream is high-entropy from byte 0 (a 16-byte cleartext IV each way, then
  AES-CTR) with no TLS ClientHello / multistream preamble. **Scope caveat, stated
  inline:** `--obfs` requires `--tls-mimic`, so it normally rides *inside* the
  uTLS tunnel — a passive netflow sensor sees only TLS and cannot observe the IV
  exchange. The rule fires only at a TLS-terminating inspection point or against a
  no-TLS deployment, and its confirming leg (first-payload Shannon entropy) must
  live in Zeek/Suricata, not Sigma.
- **`gossipsub_heartbeat_beacon.yml`** is the weakest, and says so: the shaper's
  `0xFF` cover marker and the 15-45s cadence are **inside** the encrypted payload
  and invisible on the wire, and the topic/protocol identifiers are PSK-derived
  (no framework literal on the wire in a real deployment). The shipped match is
  only the coarse "long-lived flow, sustained both ways" envelope — genuine
  detection is a RITA/Zeek **beaconing/periodicity** analytic with known
  long-lived services excluded. Like `mesh_partition_heal.yml`, treat it as
  guidance for a correlation, not a drop-in signature.

### The relay transport's two rules, and the number neither has

`teams_relay_credential_fetch.yml` and `teams_relay_sibling_process.yml` are the
paired detection for the relay transport (`-tags relayalt`), and they are the
clearest case in this directory of a rule shipping **without a measured
false-positive rate**. That is stated in every `falsepositives` block in both
files, and it is restated here because the reason is structural rather than
temporary:

- **There is no proxy-log corpus from an estate with real Teams users in this
  repository**, and the credential rule's whole discriminator is "a process that
  is neither a browser nor a Teams client". Both halves of that pair are
  *ordinary* Teams traffic without the process clause — and **many proxies do not
  log a process at all**, in which case the negation is vacuously true and the
  rule degrades to a destination filter. Confirm what your appliance records
  before trusting it.
- **The sibling rule's strongest half cannot be a Sigma condition.** "A sustained
  TLS session to the relay while *no conferencing client is running on the host*"
  is host state, not an event; so is the loopback peering, which most endpoint
  configurations filter away. Both ship as a **host hunt written out at the
  bottom of the rule file** rather than pretended into a selection.
- **What *was* measured is that the rules fire on the artefact**, and for the
  YARA half, 0 hits over 921 files in `/bin` + `/usr/bin` (920 scanned; one is
  unreadable unprivileged) — a corpus that cannot contain a real Teams client.
  Against conferencing code the rate is **unmeasured, not low**.

A rule with no number beside it is an assertion. These are assertions, and the
only dishonest move available here would be to present them as coverage.

### The VS Code extension builder: a YARA rule, no Sigma rule, and the reason

`yara/vscode_extension_builder.yar` is the whole detection half of the VS Code
extension capability's Initial-Access side (`pkg/vscodeext`, the card's VS Code
Ext tab). There is deliberately **no** `sigma/` file beside it, and the reason
is structural rather than an omission to be fixed later:

- **The artefact is installed by the editor itself.** On the Initial-Access
  path the operator delivers a `.vsix` (or a `vscode://publisher.name` lure)
  and the *victim's own VS Code* unpacks it into the extensions root and writes
  its own `extensions.json` entry. The persistence rule for the other half of
  this capability — `sigma/vscode_extension_persistence.yml`, now in this
  tree — keys its first two arms on *a write to `extensions.json` or a
  `package.json` created under a known root by a process that is **not** the
  editor*, plus a third arm for a non-editor deletion of `extensions.json`
  (D3). All three arms exclude this artefact **by construction for an editor
  whose own image the rule's exclusion selector names** — and that
  qualification is the whole of the claim, not a footnote to it: on this path
  the writer is the editor, so the exclusion is what does the work, and the
  exclusion is a closed list. It holds for VS Code, the only editor whose
  writing process was measured on a real host (`/Code` on macOS 1.133.0; its
  Windows `\Code.exe` shape comes from the vendor's documented install
  layout, and most fork names from their documented binary names, rather
  than from any measurement). For the
  forks it holds as far as those documented names reach, plus exactly one
  measured artefact: **VSCodium's macOS images were measured on 2026-11-20**
  (addendum A8 of the activation-spike evidence, read from the shipped
  `VSCodium-darwin-arm64-1.143.17232.zip`'s own central directory), and they
  found two live misses, both now fixed in the selector — the bundle
  executable is `.../MacOS/VSCodium`, which `endswith '/codium'` does *not*
  match (the entry covered only the `bin/codium` CLI), and the literal
  `Code Helper` appears **zero** times in that artefact, so the macOS helper
  exclusion matched none of `VSCodium Helper*`. The selector now carries
  `/VSCodium` and a second helper `contains` value for them, with VS Code's
  own `Code Helper` value left untouched. Cursor's and Windsurf's macOS
  bundle executables are still verified on no host, and the harder half is
  not a measurement gap at all: **an editor whose process image is the
  unbranded or *shared* `Electron` binary matches no entry in the selector
  and cannot be given one**, since excluding `Electron` by name would
  exclude every Electron application on the host. The rule carries that as
  one of its own named holes and this summary does not round it off. It also
  does **not** hold for
  the OSS build writing into `.vscode-oss/extensions/` — a
  root this rule watches — and the reason is now measured rather than open:
  Arch Linux's `code` 1.138.0-2 ships **both** `usr/bin/code` and
  `usr/bin/code-oss`, carries no native binary of its own under
  `usr/lib/code/`, and depends on `electron42`, so both wrappers exec the
  system Electron and the image is neither basename. The earlier sentence
  here — that nobody had measured whether the basename is `code` (matched)
  or `code-oss` (not) — framed a question with no answer of that shape, and
  adding a `/code-oss` entry would have excluded nothing on that build while
  handing any dropper that named itself `code-oss` a free bypass. It is
  deliberately not added.
  For such a victim, arms 1 and 2 fire on the lure's own install. That is
  stated here rather than rounded off because the sentence this replaced
  claimed the exclusion unconditionally. It also depends on the selector
  carrying BOTH image shapes — POSIX-shaped
  extensionless names *and* Windows-shaped `\Code.exe`-style ones. It did
  not at first: the list shipped POSIX-only, which no Windows editor image
  can match, so on Windows `code --install-extension` and the `vscode://`
  handler would both have tripped arms 1 and 2 while the paragraph you are
  reading claimed they could not. Shipping a Sigma file whose selections
  cannot fire on the thing it is paired with would be rule count presented as
  coverage, which this directory's own standard refuses.
- **The durable signal is the builder's own template.** `pkg/vscodeext` renders
  one fixed activation body with exactly one variable in it, the operator's
  payload command, so every artefact it emits is byte-identical apart from that
  literal. That is a static signature, which is YARA's job, and it is the only
  thing here that is reliably *ours*.
- **What the residual is, stated plainly.** Once an operator edits the
  activation body by hand, rule 1 is defeated; rule 2 is a deliberately weak
  hunt anchor for that case with an unmeasured false-positive rate, and a
  bundled or minified rewrite can walk past it too. At that point **nothing in
  this directory catches this artefact**. The behavioural signal that would —
  an editor's extension host spawning a detached shell child moments after
  startup — is the same arm the persistence design already refuses as an arm,
  for the same reason: `node` / `Code Helper (Plugin)` children under an
  extensions directory are what every language server also looks like, and
  there is no enumerable allowlist. Correlate manually, and read a quiet
  directory as "not seen", never as "absent".

The capability states this from the operator's side too: the last entry in
`pkg/vscodeext/iameta`'s `RestGaps()` names the fixed activation body as a
cross-deployment grep and points at this file.

### `loader/sc`'s `callback_enum`: two paired rules, and the tier neither has

The seventh injection technique (`loader/sc -d:technique:callback_enum`) hands
the payload's address to `kernel32!EnumUILanguagesW` as its enumeration
callback, so the **OS** makes the call into the executable region and the frame
above the payload belongs to kernel32 localisation code. It ships with **both**
halves:

- **static** — `yara/office_addin_loader.yar`'s `loader_sc_callback_enum_technique`,
  keyed on the `kernel32!EnumUILanguagesW` import-table entry;
- **behavioural** — `sigma/callback_enum_kernel32_callback_windows.yml`, keyed on
  the call initiator and the callback target's region.

**Two earlier versions of this section said there was no Sigma arm, and both
reasons were false.** The first claimed Sigma's event sources carry no such
fact — contradicted by `sigma/poolparty_injection.yml`, three hundred lines above
in this file's own table. The second claimed the rule could not be written
without a detonation — contradicted by playbook 03 step 2, which forbids writing
from a *design* when the thing is built, and `callback_enum` **is** built
(`loader/sc/inject.nim:385-412`), and by step 5, which says in as many words that
*"where detonation has not happened, the rule is still worth shipping — but the
claim is 'compiles and matches the artefact', not 'detected'"*. Three rules in
this directory already ship in exactly that state. So the arm exists, and what
is written down is the **tier**, not an excuse.

- **It is a new file, not a document appended to the delivery rule.**
  `sigma/office_addin_shellcode_loader_windows.yml` is the *container* pairing:
  its own title, id and description scope it to how the artefact arrives and to
  the mapping/remote-transfer primitives. Widening it to an in-process kernel32
  callback would make all three wrong, and its row in the table above would
  then carry a `level: high` delivery claim and a never-fired hunt under one
  tier. The house pattern is one file per technique shape in this schema —
  `poolparty_injection.yml` for the thread-pool callback,
  `etwti_proxied_dll_load_windows.yml` for the proxied call,
  `callstack_spoof.yml` for the spoofed stack — so this is the fourth of that
  family and gets its own row, its own tier and its own caveat.
- **What it keys on, read off the implementation rather than off the design.**
  `inject.nim:406-412` is `VirtualAlloc(PAGE_READWRITE)` → `copyMem` →
  `VirtualProtect(PAGE_EXECUTE_READ)` → `CreateThread(callbackEnumThunk, mem)`,
  and `inject.nim:381` is the thunk's only call,
  `EnumUILanguagesW(payload, 0, 0)` — whose BOOL it then returns as the thread's
  exit code (`:383`), the only other thing the thunk does. So the two selections
  are a **`CallInitiatorFunction`** naming the enumeration API with a
  **`CallbackRegionType`** of `PRIVATE` and a **`CallbackRegionProtect`** of
  `EXECUTE_READ`, plus a call-stack variant for a sensor that reports frames
  instead of an initiator. `EXECUTE_READ` is listed first because it is what
  this loader actually produces — it is never RWX — so a rule demanding RWX
  would be blind to it by construction.
- **The field that looks right and is not, which is also why the sibling rule
  cannot be widened.** `poolparty_injection.yml`'s discriminator is
  `StartFunction|contains: 'TppWorkerThread'`, and `StartFunction` is a
  **thread-start** field — the rule's own comment says *"StartAddress resolves
  into ntdll (TppWorkerThread)"*. For `callback_enum` that field holds the
  loader's own image-backed `callbackEnumThunk` (`inject.nim:412`), because the
  payload travels as the thread's **parameter** and is never a start address.
  Keying on the start address would therefore see an ordinary module-backed
  thread, which is half of what this technique buys. The new rule keys on the
  **call initiator** instead — a different field with a different meaning — so
  the two rules are not duplicates, and "widen the PoolParty selection" was
  never available.
- **The tier, stated as playbook 03 step 5 requires it.** The rule is written
  from the implementation and matches the artefact's shape field by field. It
  has **never fired** — not once, against no telemetry. It will **not** fire
  against stock Sysmon, which has no call-initiator, callback-region or
  call-stack field; that is in the file's own SCHEMA CAVEAT, as it is in the
  three neighbours'. Its false-positive rate is **UNMEASURED**: there is no
  ETW-TI consumer and no EDR in this lab, the one Windows host that has run
  this loader (`castelblack`, Server 2019) carries no Sysmon/Fibratus trail
  (`docs/wiki/Verification-Status.md`, *Standing rest-gaps*: one Windows build,
  no EDR, no Defender posture recorded), and the build host is darwin/arm64. The
  claim is *"compiles and matches the artefact"*, never *"detected"*, and a
  quiet rule here is "not seen" rather than "absent from the host".
- **What would close that tier**, stated as a prerequisite rather than an
  intention: a detonation with an ETW-TI or EDR sensor in the path, producing
  the initiator and callback-region fields the rule names. That is the same
  prerequisite as measuring the kernel32 stack frame, so the two close together
  or not at all.
- **The schema is in use here, not merely in a vendor's product**, which is why
  the file borrows its field names rather than inventing a vocabulary.
  `poolparty_injection.yml` supplies `CallbackRegionType` /
  `CallbackRegionProtect`, `etwti_proxied_dll_load_windows.yml` supplies
  `CallInitiatorFunction` (beside `CallerRegionType`, `WorkCallbackRegionType`
  and `StackHasNonPoolCaller`), and `callstack_spoof.yml` supplies `CallTrace` /
  `CallTraceRoot` — its `gadget_return_frame` selection requiring
  `CallTrace|contains: 'kernel32.dll+'` **together with**
  `CallTraceGadget|contains: 'FF23'`, so a kernel32 frame inside a call trace is
  already something this directory expresses.
- **Why this file's own schema policy is followed rather than argued with.**
  *Honesty about the telemetry schema*, above, is the house rule for exactly
  this case: where no standardised log schema exists, ship the rule with
  **illustrative** EDR field names and an inline caveat, as `amsi_patch.yml` and
  `etw_patch.yml` do. The new arm does that, in the same shape, and says so in
  its own header.
- **What the delivery rule does and does not cover — split, because it is two
  documents and they behave differently.**
  `sigma/office_addin_shellcode_loader_windows.yml` carries two Sigma documents:
  - **Document 1, delivery** (`:1-82`, `image_load`) *is* technique-independent:
    Excel loading an untrusted `.xll`, or `control.exe`/`rundll32.exe` loading
    an untrusted `.cpl`. It does not know which technique was compiled in and
    does not need to — so for the **xll** and **cpl** formats the arrival of a
    `callback_enum` artefact is covered exactly as any other technique's is.
    Its condition reaches **only** those two paths, so neither the `dll`
    (regsvr32) format nor the `exe` format matches it, despite the rule's
    description naming a loader DLL.
  - **Document 2, the injection correlation** (`:84-149`,
    `create_remote_thread`) models the **mapping and remote-transfer primitives
    specifically**: `NtMapViewOfSection`/`ZwMapViewOfSection` with an RX
    protection added, or `NtQueueApcThread`/`QueueUserAPC`/`CreateRemoteThread`/
    `SetThreadContext`/`NtSetContextThread`, from an Excel/control/rundll32
    source image. **`callback_enum` uses none of them**, so **document 2 cannot
    fire on it** — which is the gap
    `sigma/callback_enum_kernel32_callback_windows.yml` was written to fill.
  - **For the `exe` format there is still no Sigma delivery arm on either
    side**, and that is the format for which the new YARA rule is the only rule
    in `yara/office_addin_loader.yar` that fires at all. The new behavioural
    rule is format-independent — it describes an in-process primitive — so it is
    the only Sigma coverage an `exe`-format artefact has.
- **ETW-TI call-stack enrichment remains the control to recommend to a
  defender**, and it is the sensor class this new rule needs rather than a
  reason not to have written it. Elastic productised that behaviour family in
  8.11 with `execute_shellcode` and `unbacked_rwx` among its behaviours.
  **Cited, not measured:** the version and the behaviour names come from the
  vendor's published rule set by way of this technique's design document
  (`docs/superpowers/specs/2026-12-10-callback-enum-loader-technique-design.md`,
  §Detection pairing), and no run in this repository has watched either of them
  fire.
- **The YARA rule's false-positive rate is UNMEASURED, and the reason is
  structural rather than temporary.** The lab host has **no Office at all**
  (`docs/wiki/Verification-Status.md:51`), the build host is darwin/arm64, and
  this tree ships **no corpus of legitimate PEs** — so there is nothing here
  against which `pe.imports("kernel32.dll", "EnumUILanguagesW")` could be
  counted, and localisation-aware software legitimately imports that API. What
  *was* measured, on darwin/arm64 with `yara 4.5.8` against 28 artefacts built
  from this checkout (seven techniques × four formats): the rule fires on all
  four formats of a `callback_enum` build, on **none** of the other six
  techniques in any format, and still fires on a `--camouflage` build — the
  `kernel32!EnumUILanguagesW` entry is present in the `callback_enum` import
  table and absent from every other technique's (`objdump -p`). That
  `--camouflage` survival is a property of the IAT, **not a build an operator can
  currently ship**: the same test found that `loader/nim/camouflage.nim` links
  `-lgdi32` and `-lversion`, which `build.sh`'s stock-Windows import allowlist
  does not list, so the import gate refuses a `--camouflage` build for *every*
  technique — the artefact above was scanned because it is produced before the
  gate runs (`docs/E2E_TESTLOG.md` Test 176, recorded rather than fixed: widening
  an OPSEC allowlist wants its own evidence). That makes it a
  **hunt anchor with an unmeasured false-positive rate** — the same honest
  label `yara/vscode_extension_builder.yar`'s hand-edit hunt rule carries — and
  not an alert. The number nobody here can produce is not supplied, and its
  absence is not left unsaid.

### Detection limits carried over from the offensive READMEs

These are the documented rest-gaps — where the technique's own README admits the
signal is weak, the paired rule inherits that weakness. Do not read a quiet rule
as "technique absent":

- **Ghosting (primary path):** the definitive signal is a kernel image-load /
  `SEC_IMAGE`-on-a-delete-pending-handle event (Elastic's original detection).
  Stock Sysmon cannot see the section-vs-delete-pending ordering, so
  `process_ghosting.yml` targets the *observable proxies* — a process whose image
  is gone, and the delete-on-close **fallback** (create-then-vanish backing file +
  PEB `ImagePathName` mismatch), which is the path that actually runs on hosts
  where `NtCreateProcessEx` returns `STATUS_NOT_SUPPORTED`.
- **argv-scrub:** only the user-mode PEB copy is rewritten; `EPROCESS`'s
  creation-time command line is intact. The rule keys on exactly that delta
  (ProcessStart cmdline vs. live PEB) — so it depends on your sensor snapshotting
  argv at creation, which Sysmon EventID 1 does.

## Validating a rule

Run `go run ./kitgen detect validate --dir detection` for a file-level lint report. In kitgen/detect.go, validateSigmaFile reads only the first YAML document in each file. Field checks and duplicate ID checks therefore skip subsequent documents. The YARA checks inspect text without compiling it. Validate the complete files with your target backends before relying on them.

What that command is, exactly: a **schema and house-convention lint**, which
is not the same as "the rule works". It has passed, on three separate
occasions, a rule file no consumer could use — a YARA rule that did not
compile with libyara, a Sigma file using `|notcontains` (not a modifier at
all, so the file did not even parse as Sigma), and a Sigma file that was not
valid YAML. `kitgen/sigma_corpus_test.go` (`go test ./kitgen/`) is the cheap
half of what pySigma would have said about the last two. Beyond those two
checks, validate directly:

```sh
# YARA — scan a built implant (see bof/loader tests for a sample binary)
go build -o /tmp/rascal ./rascal
yara -s detection/yara/rd_implant.yar /tmp/rascal

# Sigma — convert to your backend and test against captured telemetry
sigma convert -t <backend> detection/sigma/bof_loader_linux.yml
```

MITRE ATT&CK mappings are in each rule's `tags`. References point back at the
paired offensive README so the two halves stay in sync when a technique changes.
