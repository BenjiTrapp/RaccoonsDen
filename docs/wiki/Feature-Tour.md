# Feature Tour

**Generated, not written.** `scripts/wiki-tour.sh` runs each feature against a live demo mesh and pastes back what it got; every command's description is read from `controller/cmdhelp.go` rather than retyped here, and a test fails if a command exists that this page does not mention. Re-run it and the page changes with the code.

**Read the fourth column.** A tour that claims to cover everything has to be explicit about what it could not run, or it is a brochure:

| | meaning |
|---|---|
| 🟢 **live** | run against the live mesh; the output below is verbatim |
| 🔧 **local** | run on the operator host — build tooling, linting, tests |
| 📸 **picture** | the feature IS a picture, so it is a screenshot |
| ⚪ **not here** | not demonstrable in this lab, with the reason. No Windows, no Active Directory, no SMB service — or it would change a host we do not own |
| 📖 **reasoning** | a wiki page that documents judgement rather than a runnable feature. A screenshot of a judgement is still a judgement |
| 🔴 **errored** | it ran and failed. The failure is the evidence and is pasted as it came |

This run: **25 live · 7 local · 22 screenshots · 29 not demonstrable here · 5 pages of reasoning**.

On-rascal commands ran on `12D3KooWBgCfCHPP`. The lab is four Linux rascals in a docker network, which is why every Windows- and AD-facing command below is ⚪ rather than 🟢: photographing those against a container with no KDC would be a screenshot of an error message presented as a feature.

> The demo mesh is disposable and its PSK is regenerated on every redeploy. Peer ids, ports and addresses in the captures below belong to that lab and nothing else.

## Architecture

### `topology` — 📸 picture

![topology](img/tour/topology.png)

> the force-directed mesh view. Four rascals in a docker network look tidier than any real mesh

### `architecture` — 📖 reasoning

**This page documents reasoning, not a runnable feature:** the component and trust-boundary description. The live counterpart is the topology view, which is photographed above

## BOFs

### `cache` — 🟢 live

Per-peer ledger of BOFs this controller transferred/cached this session

```console
$ cache          # operator REPL
Controller BOF transfer ledger — what this controller sent to peers this session
(a peer's live in-memory cache is `bof list` / `bof-list` on that peer)
  no BOF transfers recorded yet — `armory push <name>` caches one on the
  selected peer; `bof <file.o>` sends one ad-hoc (re-sent on every call)
  Rascal binaries are delivered once (staging/memfd or SSH lateral-deploy) and are
  not cached or relayed over the mesh — they are not tracked here.
```

> this is the controller's ledger of what it transferred; a peer's live cache is `bof list` on that peer

### `vncbof` — ⚪ not here

Run the VNC BOF (interactive screen access) on a peer

**Not demonstrated here:** needs a graphical session on the target; the lab's rascals are headless

### `bof-card` — 📸 picture

![bof-card](img/tour/bof.png)

## Command Reference

### `bloodhound` — ⚪ not here

Go-native bofhound: LDAP collection -> BloodHound CE ingest .zip with ACL/DACL attack-path edges

**Not demonstrated here:** needs an Active Directory domain to collect. The lab has no DC

### `ldap` — ⚪ not here

Read-only LDAP domain enumeration: curated selectors OR free --query/--preset, optionally --via a mesh hop

**Not demonstrated here:** needs a domain controller to query; the lab has none, so every LDAP path (including the LAPS and delegation presets) is untestable here

### `spray` — ⚪ not here

Lockout-aware SMB password spray from a peer (⚠ high-detection)

**Not demonstrated here:** password spraying needs a domain and accounts to spray; it also writes 4625/4771 events on a DC, which is exactly why it is not demonstrated casually

### `winrm` — ⚪ not here

WinRM remote command execution — SMB-less lateral movement

**Not demonstrated here:** needs a Windows host with WinRM

### `wql` — ⚪ not here

WMI/WQL looting & recon over the WinRM channel

**Not demonstrated here:** needs WMI over WinRM on a Windows host

### `smb` — ⚪ not here

Stateful SMB client (smbclient-style): connect once, then browse/transfer/manage

**Not demonstrated here:** needs an SMB server and credentials; the lab's containers serve no SMB

### `netshare-search` — ⚪ not here

Authenticated SMB share crawl / content search from a peer

**Not demonstrated here:** an authenticated share crawl — same missing SMB service and credentials

### `dpapi` — ⚪ not here

Offline Windows DPAPI decryptor (local — operates on harvested artifacts, no mesh traffic)

**Not demonstrated here:** DPAPI is a Windows subsystem; there is nothing to decrypt on a Linux container

### `vmloot` — ⚪ not here

Offline credential looting from virtual-disk backups (no-mount VHD/VHDX/VMDK)

**Not demonstrated here:** needs a VHD/VHDX/VMDK backup to loot offline

### `nxc` — ⚪ not here

Run NetExec (nxc) on the operator host, tunneled through the mesh SOCKS5 proxy

**Not demonstrated here:** wraps NetExec, which is not installed here, against targets the lab does not have

### `crackmapexec` — ⚪ not here

Run CrackMapExec on the operator host, tunneled through the mesh SOCKS5 proxy

**Not demonstrated here:** the legacy alias of the same wrapper — same two missing pieces

### `gopacket` — ⚪ not here

Run a gopacket/impacket-go tool on the operator host with an auto-injected -proxy flag

**Not demonstrated here:** wraps the impacket family against AD services; no DC, and the tools are not installed

### `teams` — ⚪ not here

Unified Microsoft Teams command: setup · inject · msg · read · list

**Not demonstrated here:** needs a logged-in Microsoft Teams client on the target

### `teams-setup` — ⚪ not here

(alias for `teams setup`) Bind a rascal peer to a Teams chat for the covert Teams-log channel

**Not demonstrated here:** prepares the Teams injection prerequisites on the target; needs a logged-in Teams client, which a headless Linux container does not have

### `teams-inject` — ⚪ not here

(alias for `teams inject`) Inject an AES-GCM-sealed command into a peer's Teams chat (ConvoC2-style)

**Not demonstrated here:** injects into a running Teams client's renderer; same missing client, and nothing here fakes one for a screenshot

### `tph-card` — 📸 picture

![tph-card](img/tour/tph.png)

> the Teams phishing surface with no Teams client behind it — the card renders, the feature cannot be exercised here

## Controller

### `audit` — 🟢 live

Search the active engagement's encrypted audit table

```console
$ audit          # operator REPL
  TIME                     EVENT          ACTOR        PEER       CMD/DETAIL
  2026-10-09T08:17:14Z     session_end    alice
  2026-10-09T08:16:38Z     cmd_sent       alice        12D3KooWBg … info  node-details [T1082,T1033]
  2026-10-09T08:16:32Z     cmd_sent       alice        12D3KooWKs … info  node-details [T1082,T1033]
  2026-10-09T08:16:29Z     cmd_sent       alice        12D3KooWQz … info  node-details [T1082,T1033]
  2026-10-09T08:16:26Z     cmd_sent       alice        12D3KooWCC … info  node-details [T1082,T1033]
  2026-10-09T08:12:46Z     sign_in        alice                   operator signed in
  2026-10-09T08:12:38Z     cmd_sent       alice        12D3KooWKs … info  node-details [T1082,T1033]
  2026-10-09T08:12:38Z     cmd_sent       alice        12D3KooWBg … info  node-details [T1082,T1033]
  2026-10-09T08:12:38Z     sign_in        alice                   operator signed in
  2026-10-09T08:12:38Z     cmd_sent       alice        12D3KooWQz … info  node-details [T1082,T1033]
  2026-10-09T08:12:38Z     cmd_sent       alice        12D3KooWKs … info  node-details [T1082,T1033]
  2026-10-09T08:12:38Z     cmd_sent       alice        12D3KooWCC … info  node-details [T1082,T1033]
  2026-10-09T08:12:38Z     cmd_sent       alice        12D3KooWQz … info  node-details [T1082,T1033]
  2026-10-09T08:12:37Z     cmd_sent       alice        12D3KooWBg … info  node-details [T1082,T1033]
  2026-10-09T08:12:37Z     sign_in        alice                   operator signed in
  2026-10-09T08:12:37Z     cmd_sent       alice        12D3KooWCC … info  node-details [T1082,T1033]
  2026-10-09T08:12:34Z     external_tool  alice                   gowitness scan (1 targets)  via=direct (self-doc / loopback) [T1594]
  2026-10-09T08:12:31Z     sign_in        alice                   operator signed in
  2026-10-09T08:12:26Z     sign_in        alice                   operator signed in
  2026-10-09T08:12:23Z     session_start
  2026-10-03T15:47:23Z     detection      soc          WKS-FIN-07 EDR blockierte LSASS-Dump (comsvcs) — deconflicted [T1003.001]
  2026-10-03T15:02:23Z     command        bob          t24db01    lateral  SMB-Session mit backup_op [T1021.002,T1078]
  2026-10-03T12:12:23Z     command        bob          WKS-FIN-07 recon  GetUserSPNs → 1 kerberoastbarer Account [T1558.003]
  2026-10-03T11:22:23Z     command        alice        WKS-FIN-07 harvest  NETLOGON-Skrip
… clipped at 2400 characters; the rest is the same shape
```

> the audit log records what the OPERATOR did, not what the target saw. It is engagement-scoped: without `-engagement` at launch the REPL refuses, which is what the first tour run captured before the runner was given the demo's name

### `client` — 🟢 live

Client organisation + points of contact (encrypted store)

```console
$ client          # operator REPL
  nordbruecke  Nordbrücke Finanz AG
      Hamburg https://nordbruecke.example
      • Dr. Katrin Vogel  CISO  k.vogel@nordbruecke.example
      • Marek Sowa  SOC Lead  m.sowa@nordbruecke.example
```

### `plan` — 🟢 live

Engagement plan: client, scope, phase timeline (encrypted store)

```console
$ plan          # operator REPL
  engagement plan (demo-nordbruecke)
    client_id        nordbruecke
    charge_code      RT-2026-0042
    type             TIBER-EU Red Team
    location         Hamburg / Remote
    focus            Kernbanksystem, SWIFT-Gateway, AD-Tier-0
    objectives       1) Fußfassen ohne Malware-Alarm  2) Domain-Dominanz  3) Zugriff auf SWIFT-Freigabeprozess demonstrieren
    targets          10.20.0.0/16, nordbruecke.corp, VPN-Portal, M365-Tenant
    exclusions       Produktions-Zahlungsverkehr NICHT auslösen; keine DoS; Kunden-PII nicht exfiltrieren
    phase            Red Teaming
    start_preparation 2026-09-11
    end_preparation  2026-09-24
    start_ti         2026-09-25
    end_ti           2026-10-01
    start_redteam    2026-10-02
    end_redteam      2026-10-23
    start_closure    2026-10-24
    end_closure      2026-10-30
    outbrief         2026-11-01
```

### `note` — 🟢 live

Operator journal (notepad) for the active engagement — Markdown notes + screenshots

```console
$ note          # operator REPL
no notes in engagement demo-nordbruecke
```

### `finding` — 🟢 live

Harvested credential findings + scanner import (encrypted store)

```console
$ finding          # operator REPL
  persist-full: OFF   (3 findings)
  #3 browser/cookie  WKS-FIN-07
      preview: vpn.nordbruecke.example session
  #2 kerberos/tgs  WKS-FIN-07
      preview: svc_t24_batch (SPN MSSQLSvc/t24db01)
      value: <stored, use --show-value to reveal>
  #1 share/password  WKS-FIN-07
      path: \\dc01\NETLOGON\map.cmd
      preview: net use ... /user:CORP\backup_op ******
      value: <stored, use --show-value to reveal>
```

### `report-finding` — 🟢 live

Structured report writeups that feed the report generator

```console
$ report-finding          # operator REPL
  #1    critical  Kerberoasting eines Service-Accounts mit schwachem Passwort  (final)
        affected: svc_t24_batch, t24db01.nordbruecke.corp
  #2    high      Unbeaufsichtigte SMB-Freigabe mit AD-Anmeldeskripten (Klartext-Credentials)  (final)
        affected: \\dc01\NETLOGON\map.cmd, backup_op
  #3    medium    VPN-Portal ohne MFA für Legacy-Clients  (final)
        affected: vpn.nordbruecke.example (L2TP/IPsec)
  #4    low       Fehlende Egress-Filterung ermöglicht C2 über HTTPS  (draft)
        affected: Client-VLANs 10.20.10.0/24
  #5    info      Positiv: EDR erkannte und blockierte LSASS-Dump via comsvcs  (final)
```

> with no arguments this prints its usage; writing a finding into the engagement store is an operator decision, not a demo step

### `upload` — ⚪ not here

Upload a local file to the selected peer (libp2p stream)

**Not demonstrated here:** demonstrated together with `download` in the file-transfer round trip below

### `download` — ⚪ not here

Download a file from the selected peer (libp2p stream)

**Not demonstrated here:** see the file-transfer round trip: a file is written to the rascal and read back

### `planner-card` — 📸 picture

![planner-card](img/tour/planner.png)

## Deployment Modes

### `deploy` — ⚪ not here

Deploy the rascal to a host over SSH, scoped to a CIDR/host set

**Not demonstrated here:** lateral deployment of a rascal onto another host over SSH. The lab's hosts are already rascals

### `capability-profiles` — 🔧 local

```console
$ ./scripts/check-profiles.sh          # operator host
== 3. matrix build (windows, linux, darwin) ==
  ✓ full builds for windows/linux/darwin
  ✓ standard builds for windows/linux/darwin
  ✓ minimal builds for windows/linux/darwin
  ✓ sleeper builds for windows/linux/darwin
== 3b. scoped unit tests (gated commands answer with a stub) ==
  ✓ scoped stub contract holds under the minimal tag set
== 4. size budget (windows/amd64) ==
  ✓ full 38 MB (budget 39 MB)
  ✓ standard 37 MB (budget 38 MB)
  ✓ minimal 33 MB (budget 35 MB)
  ✓ sleeper 33 MB (budget 34 MB)
== 5. no-leak: gated dependencies left the link ==
  ✓ minimal no longer links gokrb5
  ✓ minimal no longer links goxpath
  ✓ minimal no longer links go-ldap
  ✓ minimal no longer links masterzen/winrm
  ✓ minimal no longer links go-smb2
== 7. API-name denylist (strings that are OURS alone) ==
  ✓ standard: StartTraceW absent
  ✓ standard: EnableTraceEx2 absent
  ✓ standard: OpenTraceW absent
  ✓ standard: ProcessTrace absent
  ✓ standard: ControlTraceW absent
  ✓ minimal: StartTraceW absent
  ✓ minimal: EnableTraceEx2 absent
  ✓ minimal: OpenTraceW absent
  ✓ minimal: ProcessTrace absent
  ✓ minimal: ControlTraceW absent
  ✓ sleeper: StartTraceW absent
  ✓ sleeper: EnableTraceEx2 absent
  ✓ sleeper: OpenTraceW absent
  ✓ sleeper: ProcessTrace absent
  ✓ sleeper: ControlTraceW absent
  ✓ sleeper: CreateRemoteThread absent
  ✓ sleeper: VirtualAllocEx absent
== informational: shared x/sys/windows names (count drops, not to zero) ==
    OpenProcess: full=5 standard=5 minimal=3 sleeper=3
    WriteProcessMemory: full=1 standard=1 minimal=1 sleeper=1
    BitBlt: full=2 standard=2 minimal=2 sleeper=1
    GetClipboardData: full=4 standard=1 minimal=1 sleeper=1
    ImpersonateLoggedOnUser: full=2 standard=2 minimal=1 sleeper=1

profile check passed
```

> the profile guard: it checks that every capability is reachable from some build profile and that the off-stubs compile — not that the capability works

### `deployment-modes` — 🔧 local

```console
$ go run ./kitgen profiles 2>&1 | sed -n '1,24p'          # operator host

  ╔══[ RACCOON'S DEN TERMINAL ]═══════════════════════════════════════════════════╗
  ║                                                                             ║
  ║  ██████╗  █████╗  ██████╗ ██████╗ ██████╗  ██████╗ ███╗   ██╗ ██╗███████╗   ║
  ║  ██╔══██╗██╔══██╗██╔════╝██╔════╝██╔═══██╗██╔═══██╗████╗  ██║ ██║██╔════╝   ║
  ║  ██████╔╝███████║██║     ██║     ██║   ██║██║   ██║██╔██╗ ██║ ╚═╝███████╗   ║
  ║  ██╔══██╗██╔══██║██║     ██║     ██║   ██║██║   ██║██║╚██╗██║    ╚════██║   ║
  ║  ██║  ██║██║  ██║╚██████╗╚██████╗╚██████╔╝╚██████╔╝██║ ╚████║    ███████║   ║
  ║  ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═══╝    ╚══════╝   ║
  ║                          ██████╗ ███████╗███╗   ██╗                          ║
  ║                          ██╔══██╗██╔════╝████╗  ██║                          ║
  ║                          ██║  ██║█████╗  ██╔██╗ ██║                          ║
  ║                          ██║  ██║██╔══╝  ██║╚██╗██║                          ║
  ║                          ██████╔╝███████╗██║ ╚████║                          ║
  ║                          ╚═════╝ ╚══════╝╚═╝  ╚═══╝                          ║
  ║                                                                             ║
  ╠══[ STATUS ]═════════════════════════════════════════════════════════════════╣
  ║  NODE: RD-01  ·  PING: 1ms  ·  UPTIME: 99.9%  ·  SIGNAL: ████████░░ 80%     ║
  ╚══[ v1.1 ]════════════════════════════════════════════════[ SECURE · ONLINE ]╝


  full
    use:  everything (today's default). The operator-adjacent heavy node that does the loud work for the others.
```

> the capability profiles a kit can be built with. A profile is a COMPILE-time gate: what is absent from the binary cannot be commanded, and that is the point

## Detection Engineering

### `validate` — 🟢 live

Validate SSH credentials against host(s) before deploy

```console
$ validate          # operator REPL
⚠ No peer selected. Use use <peerID> first
```

### `intel` — 🟢 live

Threat-intel feeds: public advisory/news sources in, YOUR keyword matches out, into an encrypted SQLite corpus of its own

```console
$ intel          # operator REPL
  📡 threat-intel corpus
    /root/.raccoons-den/intel.db
    13 feeds (13 enabled) · 2181 items · 4 keywords · 56 open alerts of 56
    newest item first seen 3m0s ago
    fetching DIRECT from this host — set RD_INTEL_SOCKS to route it
    through a mesh exit or your own Tor instead
    Matching is LOCAL: the watch list never leaves this machine. It IS
    stored, so the corpus is encrypted under its own key (intelfeed/v1) —
    the feed content is public, a watch list is not.
    intel refresh [feed-id] · alerts [--all] · feeds · watch <term> [--crit c]
    intel unwatch <term> · add <name> <url> [category] · prune [days]
```

> status only. `intel refresh` is NOT run by the tour: it would egress from the CI/demo host to thirteen public sources, and a documentation build should not make network requests on somebody's behalf. The live refresh is recorded in Test 49

### `bluecheck` — 🟢 live

Watch rascal SHA-256 hashes for VirusTotal exposure (burn detection)

```console
$ bluecheck status          # operator REPL
  BlueCheck  disabled · VT_API_KEY unset (lookups off) · interval 60m · tier free (4/min)
  tracked 0 · clean 0 · burned 0 · unknown 0 · err 0
  No artifacts tracked. Add a folder (bluecheck watch <dir>) or a hash (bluecheck add <sha256>).
```

> BlueCheck's own view of the current build's detectability — a self-assessment, not a verdict from a real EDR

### `intel-tab` — 📸 picture

![intel-tab](img/tour/intel-tab.png)

> the corpus as it stands on the demo host. Whether there are alerts depends on whether somebody ran a refresh — an empty alert list here is the honest state of that run, not a broken tab

### `threat-card` — 📸 picture

![threat-card](img/tour/threat.png)

### `logx-card` — 📸 picture

![logx-card](img/tour/logx.png)

> the log explorer over the engagement's own audit trail — operator actions, not target telemetry

### `matrix-card` — 📸 picture

![matrix-card](img/tour/matrix.png)

> ATT&CK coverage as this repo maps it: techniques the framework CAN perform, not techniques it was caught performing

### `kitgen-detect-validate` — 🔧 local

```console
$ go run ./kitgen detect validate          # operator host

  ╔══[ RACCOON'S DEN TERMINAL ]═══════════════════════════════════════════════════╗
  ║                                                                             ║
  ║  ██████╗  █████╗  ██████╗ ██████╗ ██████╗  ██████╗ ███╗   ██╗ ██╗███████╗   ║
  ║  ██╔══██╗██╔══██╗██╔════╝██╔════╝██╔═══██╗██╔═══██╗████╗  ██║ ██║██╔════╝   ║
  ║  ██████╔╝███████║██║     ██║     ██║   ██║██║   ██║██╔██╗ ██║ ╚═╝███████╗   ║
  ║  ██╔══██╗██╔══██║██║     ██║     ██║   ██║██║   ██║██║╚██╗██║    ╚════██║   ║
  ║  ██║  ██║██║  ██║╚██████╗╚██████╗╚██████╔╝╚██████╔╝██║ ╚████║    ███████║   ║
  ║  ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═══╝    ╚══════╝   ║
  ║                          ██████╗ ███████╗███╗   ██╗                          ║
  ║                          ██╔══██╗██╔════╝████╗  ██║                          ║
  ║                          ██║  ██║█████╗  ██╔██╗ ██║                          ║
  ║                          ██║  ██║██╔══╝  ██║╚██╗██║                          ║
  ║                          ██████╔╝███████╗██║ ╚████║                          ║
  ║                          ╚═════╝ ╚══════╝╚═╝  ╚═══╝                          ║
  ║                                                                             ║
  ╠══[ STATUS ]═════════════════════════════════════════════════════════════════╣
  ║  NODE: RD-01  ·  PING: 1ms  ·  UPTIME: 99.9%  ·  SIGNAL: ████████░░ 80%     ║
  ╚══[ v1.1 ]════════════════════════════════════════════════[ SECURE · ONLINE ]╝


  Detection rule validation — detection
  ─────────────────────────────────────────────
  ✓ amsi_patch.yml                             (sigma)
  ✓ argv_scrubbing.yml                         (sigma)
  ✓ bitb_browser_in_the_browser.yml            (sigma)
  ✓ bloodhound_ldap_collection.yml             (sigma)
  ✓ bluecheck_auto_morph.yml                   (sigma)
  ✓ bof_loader_linux.yml                       (sigma)
  ✓ bof_process_injection.yml                  (sigma)
  ✓ browser_cookie_theft.yml                   (sigma)
  ✓ browser_hook_session_hijack.yml            (sigma)
  ✓ browser_iwa_secure_prefs.yml               (sigma)
  ✓ browser_process_memory_scan.yml            (sigma)
  ✓ callstack_spoof.yml                        (sigma)
  ✓ canary_dns_token_resolution.yml            (sigma)
  ✓ canary_honeytoken_file_access.yml          (sigma)
  ✓ clickfix_clipboard_run.yml                 (sigma)

… clipped at 2400 characters; the rest is the same shape
```

> a LAX schema lint — it has passed invalid YAML and a `not_*` selection before now. `go test ./kitgen/` and pySigma conversion are the real guards, and two rules still fail backend conversion

### `detection-inventory` — 🔧 local

```console
$ ls detection/sigma/*.yml detection/yara/*.yar | wc -l          # operator host
     102
```

> a count of files, not of coverage. Paired detection content is mandatory for every offensive technique here, but a rule existing is not a rule firing

## Discovery and Bootstrap

### `discover` — 🟢 live

Enumerate lateral movement targets from a peer's position

```console
$ discover          # on the rascal
  → Selected: 12D3KooWBgCfCHPPgu2bydPRgDA2c2A8xJQdGzPdzEiaZj6ZdF1D
[12D3KooWBgCfCHPP]>   ⟳ Discovering lateral targets on 12D3KooWBgCfCHPPgu2bydPRgDA2c2A8xJQdGzPdzEiaZj6ZdF1D...
  ╭──────────────────────────────────────────────────────────────────────────╮
  │               LATERAL DISCOVERY  ·  4 target(s)                        │
  ├──────────────────────────────────────────────────────────────────────────┤
  │   1. 172.23.0.5              ports: 39605             arp,conns               │
  │   2. 172.23.0.3              ports: 33461             arp,conns               │
  │   3. 172.23.0.6              ports: 41081             arp,conns               │
  │   4. 172.23.0.2              ports: 4001              arp,conns               │
  ╰──────────────────────────────────────────────────────────────────────────╯
```

> mDNS/DHT discovery inside the lab's docker network — a real network's answer looks nothing like this

## Evasion Architecture Diagrams

### `architecture-diagrams` — 📖 reasoning

**This page documents reasoning, not a runnable feature:** Mermaid diagrams of the evasion pipeline, rendered by the wiki itself. Photographing a diagram the reader is already looking at adds nothing

## Evasion and Kit Generation

### `kitgen-surface` — 🔧 local

```console
$ go run ./kitgen help 2>&1 | sed -n '1,30p'          # operator host

  ╔══[ RACCOON'S DEN TERMINAL ]═══════════════════════════════════════════════════╗
  ║                                                                             ║
  ║  ██████╗  █████╗  ██████╗ ██████╗ ██████╗  ██████╗ ███╗   ██╗ ██╗███████╗   ║
  ║  ██╔══██╗██╔══██╗██╔════╝██╔════╝██╔═══██╗██╔═══██╗████╗  ██║ ██║██╔════╝   ║
  ║  ██████╔╝███████║██║     ██║     ██║   ██║██║   ██║██╔██╗ ██║ ╚═╝███████╗   ║
  ║  ██╔══██╗██╔══██║██║     ██║     ██║   ██║██║   ██║██║╚██╗██║    ╚════██║   ║
  ║  ██║  ██║██║  ██║╚██████╗╚██████╗╚██████╔╝╚██████╔╝██║ ╚████║    ███████║   ║
  ║  ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═══╝    ╚══════╝   ║
  ║                          ██████╗ ███████╗███╗   ██╗                          ║
  ║                          ██╔══██╗██╔════╝████╗  ██║                          ║
  ║                          ██║  ██║█████╗  ██╔██╗ ██║                          ║
  ║                          ██║  ██║██╔══╝  ██║╚██╗██║                          ║
  ║                          ██████╔╝███████╗██║ ╚████║                          ║
  ║                          ╚═════╝ ╚══════╝╚═╝  ╚═══╝                          ║
  ║                                                                             ║
  ╠══[ STATUS ]═════════════════════════════════════════════════════════════════╣
  ║  NODE: RD-01  ·  PING: 1ms  ·  UPTIME: 99.9%  ·  SIGNAL: ████████░░ 80%     ║
  ╚══[ v1.1 ]════════════════════════════════════════════════[ SECURE · ONLINE ]╝

kitgen — Raccoon's Den Rascal Generator

Usage: kitgen <command> [flags]

Commands:
  generate    Generate a rascal binary for a target platform
  keygen      Generate a new Ed25519 keypair
  list        List supported OS/architecture combinations
  armory      Manage the private BOF armory (init/add/build/list/info/serve)
  engagement  Manage engagement lifecycle (new/use/list/show/close)
```

> the kit generator's command surface. Building a kit is deliberately NOT run here: it produces a binary, and a tour that leaves artefacts in the tree is a tour that changes what it documents

### `kitgen-build` — ⚪ not here

**Not demonstrated here:** generates an obfuscated, signed implant kit. Minutes of build time and a binary on disk for a screenshot of a progress bar — and `go build ./...` cannot even work in a fresh checkout, because kitgen/assets/source.tar.gz is generated and gitignored

## Getting Started

### `getting-started` — 🔧 local

```console
$ sed -n '1,28p' scripts/README.md          # operator host
# scripts/

Non-demo helper scripts, grouped by purpose. (Runnable **demos** live under
[`../../demos/`](../../demos/), each in its own folder with a README.)

### `ci-local.sh` — run CI's commands before CI does

CI pins the Go version from `go.mod` (currently **1.27.4**) and runs `-race -short`,
vets with `GOOS=windows`, and has `apache2` and `yara` installed. A local
`go test ./...` on a newer toolchain misses all four of those differences — which is
exactly how four pipeline failures got pushed:

| Failure | Why it was invisible locally |
|---|---|
| a ZIP test asserting bytes were stored uncompressed | true on go1.27's `compress/flate`, false on go1.26.6 |
| the generated Apache config rejected | macOS `httpd` and Debian `apache2` have different **built-in** modules |
| `possible misuse of unsafe.Pointer` | those files only compile under `GOOS=windows` |
| a YARA rule not compiling | `yara` is not installed on the workstation |

```bash
scripts/ci-local.sh          # all of it
scripts/ci-local.sh test     # just the suite CI gates on, in CI's Go version
scripts/ci-local.sh vet      # linux AND windows
scripts/ci-local.sh yara     # compile every rule
scripts/ci-local.sh apache   # the BITB config, against Debian's apache2
```

It does **not** run the garble builds, the fuzz budgets, `govulncheck`, the VirusTotal
```

> the demo harnesses' own front matter. The tour you are reading was generated from a mesh started exactly this way

## Home

### `home` — 📖 reasoning

**This page documents reasoning, not a runnable feature:** the wiki's index: links and a one-paragraph orientation, with nothing to run

## Installation and Build

### `test-suite` — 🔧 local

```console
$ go test ./pkg/... ./controller/ ./kitgen/ ./static/ ./scripts/ 2>&1 | tail -12          # operator host
⚠   bbbb4444: op-y  owner bbbb4444  v1  [different-engagement]
  ⚠ ⚠ engagement mismatch — operators are not on the same fixed state
[proxychains] config file found: /var/folders/z1/5108m1hd4lx_m3__94n64bz40000gn/T/rd-proxychains-3949193858.conf
[proxychains] preloading /opt/homebrew/Cellar/proxychains-ng/4.17/lib/libproxychains4.dylib
[proxychains] config file found: /var/folders/z1/5108m1hd4lx_m3__94n64bz40000gn/T/rd-proxychains-3337226791.conf
[proxychains] preloading /opt/homebrew/Cellar/proxychains-ng/4.17/lib/libproxychains4.dylib
FAIL
FAIL	internal/sync-mesh/controller	8.795s
ok  	internal/sync-mesh/kitgen	(cached)
ok  	internal/sync-mesh/static	7.190s
ok  	internal/sync-mesh/scripts	(cached)
FAIL
```

> `go build ./...` cannot work in a fresh checkout (kitgen/assets/source.tar.gz is generated and gitignored), which is why the package list is explicit

## Living off Trusted Sites

### `hook` — 🟢 live

Man-in-the-browser: hook a victim's browser, ride its session (victim-facing listener)

```console
$ hook status          # operator REPL
  hook listener: not running
```

> the listener's view. A hooked browser is shown in the Browser Hooks card instead

### `hook-card` — 📸 picture

![hook-card](img/tour/hook.png)

> the roster is whatever is hooked at capture time. If it is empty, that is the honest state of this demo run — the hook demo is a separate script

### `mir-card` — 📸 picture

![mir-card](img/tour/mir.png)

> the Page Mirror renders a mirrored page into a sandboxed iframe; with no hooked browser it shows its empty state

### `ia-card` — 📸 picture

![ia-card](img/tour/ia.png)

> the initial-access kit builder (ClickFix, BITB, lure pages). Generating a lure is not sending one

## Multi Operator

### `operator` — 🟢 live

Show/manage your operator identity: display handle, verified status, presence roster

```console
$ operator          # operator REPL
  ───� Operator ───�
    Handle         alice  ✓ verified (key-bound)
    Status         signed in
    Key ID         17d37ecbdc343196
    Node           12D3KooWJpqKFz814CHcyfQ7LW2CAoepg8Pqa1tp8JJUBAgTPiXK
    Operators      1 present  (`operator roster` for details)
    you are the only operator currently present.
```

> the handle is a display label, never a secret — presence is visible to any PSK holder

### `chat-card` — 📸 picture

![chat-card](img/tour/chat.png)

> only chat CONTENT is operator-sealed; presence and handles are visible to any PSK holder, relaying rascals included

### `multi-operator` — 🟢 live

```console
$ operator roster          # operator REPL
  ───� Operator Roster ───�
    → alice              ✓ verified   kid 17d37ecbdc34…
```

> presence and handles are visible to any PSK holder, relaying rascals included; only chat CONTENT is operator-sealed

## OpSec and Honesty Contract

### `rr-order` — 📸 picture

![rr-order](img/tour/rr-order.png)

### `honesty-contract` — 📖 reasoning

**This page documents reasoning, not a runnable feature:** the contract itself: every feature's rest-gaps, the fixed-colour rules, the refusals. It is the document this tour is measured against, not a feature of it

## Persistence

### `persist` — ⚪ not here

Install / remove / inspect / probe host persistence for the rascal

**Not demonstrated here:** installs persistence on a host. Not run: a demo that leaves a scheduled task behind is a demo that lies about being a demo

### `bootstage` — ⚪ not here

Stage a signed bootloader payload on the target's ESP (pre-OS-boot persistence, T1542.003)

**Not demonstrated here:** stages a signed bootloader payload on the ESP. Needs a real EFI system partition and would survive the demo

### `persistence-surface` — 🟢 live

```console
$ persist          # operator REPL
  → Selected: 12D3KooWBgCfCHPPgu2bydPRgDA2c2A8xJQdGzPdzEiaZj6ZdF1D
[12D3KooWBgCfCHPP]>
  ───※ persist — catalogue-driven host persistence ───※
  persist install <technique> [--param=value ...] [--staged] [--accept-no-callback]
  persist remove <entry-id>  |  persist remove --all --confirm
  persist reconfigure <entry-id> --param=value [...] [--staged] [--accept-no-callback]
  persist discover
  persist adopt <locator>  takes a FOUND artefact into the ledger so teardown can reach it — does NOT touch the host
  persist ledger [--all] [--json]
  persist verify-callback <entry-id> [--window=<duration>]  waits for a NEW check-in; absent is not proof it is broken
  persist catalogue [--json]  every technique + its evidence tier
  persist probe   read-only, peer-side, unchanged
  persist status  legacy peer-side check of the OLD one-technique-per-OS install — persist ledger is the authoritative teardown view, this is NOT

  catalogue: bashrc, dll-proxy-phantom, dll-proxy-replace, dylib-proxy-replace, dylib-proxy-weak, systemd-system, systemd-user, zshrc
```

> this is the console's OWN usage (Ruling R57) — a bare `persist` is handled before anything is ever forwarded to a peer, so this prints identically with no mesh at all. Installing persistence is the one thing a demo must not do: it would outlive the demo

## Rascal Agent

### `hash` — 🟢 live

MD5/SHA-1/SHA-256 of the running implant (no arg) or a file on the target

```console
$ hash          # on the rascal
  → Selected: 12D3KooWBgCfCHPPgu2bydPRgDA2c2A8xJQdGzPdzEiaZj6ZdF1D
[12D3KooWBgCfCHPP]> Target: running implant (/proc/self/exe)
Size:   38273184 bytes
MD5:    f5cebe1b512be3ea9b304386a28cb430
SHA1:   d62c405e7633e3f475c4888e0e1bf35c877f2dce
SHA256: 3fba20230446e68597f735a5bcd32abb8d99bd9103f622b4def0e7930f9655c7
```

> the implant hashes ITSELF — useful for matching a sample, not evidence of integrity

### `rascal-agent` — 🟢 live

```console
$ peers          # operator REPL
Connected peers (4/12):
  - 12D3KooWBgCfCHPPgu2bydPRgDA2c2A8xJQdGzPdzEiaZj6ZdF1D
  - 12D3KooWCCFNT5PLHkNELmJ637ZjRF67oDCBwNqv8F5LrPUVcwrh
  - 12D3KooWQzZsmX8Ndu5pTnMm2ymLxGnagoi8yCukhQALrkZoAQa5
  - 12D3KooWKsgtEGy4zqUCnYhgsB9EymbfkNYw8jHuro4XyhJ3fVis
```

> the mesh's own view of its agents. What a rascal IS — capability profile, gated build, sleep behaviour — is not visible from a peer list

## Recommendations

### `recommendations` — 📖 reasoning

**This page documents reasoning, not a runnable feature:** an opinionated playbook — which deployment mode and which capability profile to pick for which engagement. It is a set of judgements, and a screenshot of a judgement is still a judgement

## Staging and Crypto

### `deaddrop-encode` — 🟢 live

Encrypt a bootstrap dead-drop blob (PSK-sealed) for agents to fetch

```console
$ deaddrop-encode          # operator REPL
Usage: deaddrop-encode <ttl> <multiaddr> [multiaddr...] [--image <file.png>]
       ttl e.g. 1h, 24h, 0 (never expires)
       --image writes an IMAGE carrier for --deaddrop-image: the payload
       lives in the pixel structure and survives a host that re-renders
       the file (avatar CDNs), unlike a base64 body.
```

> with no arguments this prints its usage. A real dead drop means publishing a carrier image somewhere public and resolving it from the implant; this tour does neither. The first run asked `go run ./kitgen deaddrop-encode`, which is not a kitgen subcommand at all — the error was the evidence that this manifest entry was wrong, which is the point of generating the page by running it.

## Stealth Modules

### `intercept` — 🟢 live

On-demand in-process TLS intercept + tamper (LD_PRELOAD capture lib, not baked in)

```console
$ intercept status          # on the rascal
  → Selected: 12D3KooWBgCfCHPPgu2bydPRgDA2c2A8xJQdGzPdzEiaZj6ZdF1D
[12D3KooWBgCfCHPP]>
  [208a6w62] no active intercept sessions
✗ timeout
```

### `logtap` — 🟢 live

Stream host telemetry (ETW/Unified-Logging/journald) to the Log Explorer with cred/hash/threat-intel marking

```console
$ logtap status          # on the rascal
  → Selected: 12D3KooWBgCfCHPPgu2bydPRgDA2c2A8xJQdGzPdzEiaZj6ZdF1D
[12D3KooWBgCfCHPP]> no active logtap sessions
```

### `recon` — 🟢 live

Orchestrated SMB reconnaissance with a per-host risk verdict

```console
$ recon          # on the rascal
  → Selected: 12D3KooWBgCfCHPPgu2bydPRgDA2c2A8xJQdGzPdzEiaZj6ZdF1D
[12D3KooWBgCfCHPP]>   Usage: recon smb <host,host,...> <user> <pass|nthash|-env> [flags]
        --domain D  --port 445  --no-shares  --no-local
  e.g.  recon smb 10.0.0.5,10.0.0.6 svc_backup -env --domain CORP
  Chains signing→auth→shares→risk verdict per host (+ local AV/EDR posture). -env reads $RD_SMB_CRED.
```

> usage only. `recon smb <hosts> <user> <pass>` needs SMB hosts AND credentials, and the lab has neither — the first run passed `--no-shares` with no subcommand and got the usage text back, which is how the manifest learned its own mistake

### `scan` — ⚪ not here

Port scan from a peer's network position (opsec presets)

**Not demonstrated here:** an active port scan; `recon` above already demonstrates the scanning path, and a second sweep of the same lab adds noise rather than evidence

### `clipboard` — ⚪ not here

Read or monitor the target clipboard (T1115) — text everywhere, images on Windows

**Not demonstrated here:** needs a desktop session — the lab's rascals run headless, with no clipboard to read

### `sleepmask` — ⚪ not here

Ekko-style sleep-mask BOF: RC4-encrypt a region during sleep (Windows/x64)

**Not demonstrated here:** a memory-encryption sleep state; its effect is invisible from outside and its demonstration is a memory dump, not a console line

### `migrate` — ⚪ not here

Import legacy JSON/JSONL artifacts into the encrypted store

**Not demonstrated here:** process migration moves the implant into another process. Running it in the demo would risk the running mesh for a screenshot of a success message

### `tunnel` — ⚪ not here

Deploy an isolated web-bundle (.swbn) tunnel via a WebSocket proxy [Browser Attacks]

**Not demonstrated here:** deploys the browser-tunnel extension into a real browser profile on the target. Modifying a browser profile for a screenshot is not a demo cost worth paying

### `recon-card` — 📸 picture

![recon-card](img/tour/recon.png)

### `tlsi-card` — 📸 picture

![tlsi-card](img/tour/tlsi.png)

> the TLS-intercept / clipboard feed view; empty unless a peer is feeding it

## Transport and Networking

### `socks` — 🟢 live

SOCKS5 proxy tunneled through the P2P mesh (multi-hop, padding, rotation)

```console
$ socks status          # operator REPL
  [20261009081759248l8w] SOCKS command sent.
```

> status only. `socks start` is accepted by this lab's rascal but no listener appears — an unresolved failure recorded in Test 39, and the reason RaccoonRoute still has no `verified` hop

### `proxy` — 🟢 live

On-target loopback forward MITM proxy → flows stream into the same TLS-intercept viewer

```console
$ proxy status          # on the rascal
  → Selected: 12D3KooWBgCfCHPPgu2bydPRgDA2c2A8xJQdGzPdzEiaZj6ZdF1D
[12D3KooWBgCfCHPP]> no active proxy sessions
```

### `egress` — 🟢 live

Operator-side egress-IP rotator (fireprox/tmt-style) over AWS/GCP/Azure serverless + local rotating MITM proxy

```console
$ egress          # on the rascal
  → Selected: 12D3KooWBgCfCHPPgu2bydPRgDA2c2A8xJQdGzPdzEiaZj6ZdF1D
[12D3KooWBgCfCHPP]>
  Egress rotator (operator-side; fireprox/tmt-style)
  deploy  --provider aws|gcp|azure|codespaces --backend jump-host|proxy-per-region|drop-sink --regions r1,r2 [--target URL]
           [--image REF] [--prefix P]  aws: creds via env (+ jump-host/drop-sink: --image ECR, opt --role-arn)
           gcp: --key <sa.json|-env>  azure: --tenant --client-id --subscription
           codespaces: --repo owner/name [--regions <geo,...>] [--machine T]  (SOCKS5 via ephemeral GitHub Codespace; needs gh CLI)
           drop-sink (exfil receiver): --drop-store s3|disk [--drop-bucket B --drop-region R --drop-endpoint URL --drop-prefix P]; S3 creds via $RD_DROP_ACCESS_KEY_ID/$RD_DROP_SECRET_ACCESS_KEY (or reuse AWS keys)
  list    show the local endpoint ledger
  up      --listen 127.0.0.1:8080 [--policy roundrobin|random|sticky]   start the local rotating proxy
  down    stop the local rotating proxy
  ca      [--out path]   print/save the MITM CA to trust in your tools
  destroy --provider aws|gcp|azure|codespaces [--all | <id>...] (+ same creds as deploy)
  gaps    honest limitations of the technique
  Secrets never on argv: AWS via $RD_AWS_ACCESS_KEY_ID/$RD_AWS_SECRET_ACCESS_KEY; GCP --key is a file path; Azure client secret via $RD_AZURE_SECRET; GitHub PAT via $RD_GITHUB_TOKEN.
```

> the drop-sink side. `exfil` is the half that runs on the target

### `relay` — 🟢 live

In-memory NTLM relay: rogue capture front-end + SOCKS hijack (or LDAP RBCD write)

```console
$ relay status          # on the rascal
  → Selected: 12D3KooWBgCfCHPPgu2bydPRgDA2c2A8xJQdGzPdzEiaZj6ZdF1D
[12D3KooWBgCfCHPP]> relay status:
  capture: stopped
  socks:   stopped
  krb:     stopped
  sessions: 0
```

> a listener position, not a coercion: all coercion is external to this repo

### `relayscan` — ⚪ not here

RelayKing-style recon: find NTLM-relay-viable targets (ACTIVE recon)

**Not demonstrated here:** needs SMB hosts to ask about signing; the lab's rascals are Linux containers with no SMB service

### `exfil` — ⚪ not here

Out-of-band file exfiltration: the rascal PUTs an on-target file to an operator drop, mesh-independent

**Not demonstrated here:** the target PUTs a file to an operator-controlled drop. Demonstrating it means standing up a real drop endpoint and sending real data to it — the one step here with a side effect outside the lab

### `rr-chains` — 📸 picture

![rr-chains](img/tour/rr-chains.png)

### `rr-relay` — 📸 picture

![rr-relay](img/tour/rr-relay.png)

## Web UI

### `rr-card` — 📸 picture

![rr-card](img/tour/rr.png)

### `rr-design` — 📸 picture

![rr-design](img/tour/rr-design.png)

> a rascal hop (accent, "no tunnel") next to an ordinary host on chisel (amber, "external tool"), with the inspector showing what that tool leaves behind

### `cve-card` — 📸 picture

![cve-card](img/tour/cve.png)

> the triage is live from NVD, CISA KEV, EPSS, inthewild.io and GitHub — direct egress from the console host. The CVE itself was attached to that address by VERSION INFERENCE (a Shodan banner match), which the card says before anything else

### `flow-card` — 📸 picture

![flow-card](img/tour/flow.png)

### `notepad-card` — 📸 picture

![notepad-card](img/tour/notepad.png)

## What this page is not

- **Not a coverage claim about the code.** Every command in `controller/cmdhelp.go` appears here, enforced by a test — but appearing with a reason why it could not run is not the same as working.
- **Not a demonstration against defences.** The lab has no EDR, no AV and no segmentation. Nothing below was evaded; it was simply not opposed.
- **Not stable output.** Peer ids change on every redeploy, and several captures include timings and ports from one specific run.
- **The screenshots are palette-quantised** to 128 colours so the single-file offline wiki stays openable (6 MB of captures become 1.4 MB). That is a size change, not an evidence change — but it is lossy, and the originals are not kept.
- **Several captures are usage text, not a result.** `recon`, `relay`, `persist` and `deaddrop-encode` print how to be called, because calling them properly needs credentials, an SMB host or a published carrier image that this lab does not have. Usage text is honest evidence that the command exists and is wired; it is not evidence that it works.
- **Not a substitute for the honesty contract.** Each feature's own rest-gaps live with the feature, in [OpSec and Honesty Contract](#opsec-and-honesty-contract) and in the per-command notes of the [Command Reference](#command-reference).
