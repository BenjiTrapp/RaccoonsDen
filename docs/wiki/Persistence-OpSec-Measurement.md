# Persistence OpSec Measurement

**What this measures, stated once and held to everywhere below:** whether *our own* Sigma rules (`detection/sigma/linux_systemd_unit_persistence.yml`, `detection/sigma/linux_shell_profile_persistence.yml`), on *this* detection stack (Sysmon-for-Linux), see *our own* catalogue techniques when they are detonated through the real console lifecycle. **It does not say whether a target runs those rules, or any rule at all** — the persistence card's own `paired-rule` tier already says the card does not know that, and this measurement does not change what the card can honestly claim about a host nobody has pointed Sysmon at. A green result here is a statement about this repo's own detection content; it is not a claim about any engagement's target.

This page documents the **method** (Task 15): a committed, reproducible rig that a different builder — not the one who wrote it — can run from the repo alone, with no access to the operator who built it. The **measurement itself** (Task 16) is attended, run once by the operator against the documented lab host, and its result is what raises a technique from `paired-rule` to `measured` in `pkg/persist/opsec_evidence.json`.

**That run has now happened: 2026-11-05, against Sysmon-for-Linux 1.5.3 on the documented lab host.** Its results, and the five things it confirmed that this page previously had to hedge, are in [The attended run](#the-attended-run--2026-11-05) below. Read that section before trusting any sentence on this page that is written in the future tense about Task 16.

## Why this is the condition, not a courtesy

Decision C1, the operator's own: *"Reproducibility for someone else is the condition, not a nice-to-have... A number that exists only on one machine is not a measurement."* It is named against this project's own history: an earlier task reported "358 tests pass, root and non-root, in a Linux container" with **nothing committed that could reproduce the claim** — the reproducibility debt that `scripts/test/live-test-persist-linux.sh` was later built to pay down. This page's rig is the same discipline applied to the *detection* half of the same catalogue: every artefact the attended run depends on is committed, and `--self-check` proves the method is internally consistent before any lab host is ever touched.

## Why Sysmon, not auditd

Both shipped rules select on **Sysmon field names** — `TargetFilename`, `Image`, `CommandLine` — under `logsource: product: linux`. Sysmon-for-Linux emits exactly those fields, so measuring with it tests the rules **as shipped**. auditd's own event model (`syscall`, `path`, `exe`) does not carry those names; measuring with auditd would validate a *re-expression* of the rules, written for this measurement, and leave the shipped rule itself unmeasured. This is a measured choice, not a preference, and it is not re-opened here.

## The five committed artefacts

### 1. The Sysmon config — `detection/lab/sysmon-linux-persistence.xml`

Watches exactly the paths and processes the two shipped rules select on, and nothing more. Every literal string in the config is copied verbatim from the rule files' own `detection:` blocks:

| Config watches (FileCreate/ProcessCreate) | Rule arm that selects on it |
|---|---|
| `TargetFilename` contains `/etc/systemd/system/` | `linux_systemd_unit_persistence.yml`, arm 1 (`systemd_unit_drop`) |
| `TargetFilename` contains `/.config/systemd/user/` | `linux_systemd_unit_persistence.yml`, arm 1 (`systemd_unit_drop`) |
| `TargetFilename` ends with `.service` | `linux_systemd_unit_persistence.yml`, arm 1 (`systemd_unit_drop`) |
| `Image` ends with `/systemctl` | `linux_systemd_unit_persistence.yml`, arm 2 (`systemctl_enable`) |
| `CommandLine` contains `enable --now` | `linux_systemd_unit_persistence.yml`, arm 2 (`systemctl_enable`) |
| `TargetFilename` ends with `/.bashrc` | `linux_shell_profile_persistence.yml`, arm 1 (`shell_profile_write`) |
| `TargetFilename` ends with `/.zshrc` | `linux_shell_profile_persistence.yml`, arm 1 (`shell_profile_write`) |
| `TargetFilename` ends with `/.bash_profile`, `/.bash_login`, `/.profile`, `/.zshenv`, `/.zprofile`, `/etc/bash.bashrc`, `/etc/profile` | `linux_shell_profile_persistence.yml`, arm 1 (the "wider than the family" sibling positions the rule's own tag names — see that file's own prose) |

No `expected_writers` exclusion (vim, nano, an IDE, ...) is encoded in the Sysmon config, on purpose: Sysmon's config decides what gets **logged**, the rule's own `condition:` decides what **fires**. Capturing the exclusion away at the config layer would make it impossible to ever show the exclusion working as written.

### 2. The artefact list — which file, which process

For each catalogue Linux technique: the exact file its install writes, and the process that writes it — so a reader (and `--self-check`'s third condition) can tell a **missing event** apart from an **absent artefact**.

| Technique | File it writes | Writer |
|---|---|---|
| `systemd-user` | `$HOME/.config/systemd/user/<name>.service` | the agent process itself (`pkg/command/persist_apply_linux.go`, `systemdUnitFamily.apply`), via a direct `os.WriteFile` — then `systemctl --user daemon-reload` and `systemctl --user enable --now <name>` |
| `systemd-system` | `/etc/systemd/system/<name>.service` | the agent process itself (same function; needs root), via a direct `os.WriteFile` — then `systemctl --system daemon-reload` and `systemctl --system enable --now <name>` |
| `bashrc` | `$HOME/.bashrc` | the agent process itself (`pkg/command/persist_apply_linux.go`, `shellProfileFamily.apply`), via a direct `os.WriteFile` — no sub-shell, no editor, a single appended line |
| `zshrc` | `$HOME/.zshrc` | the agent process itself (same function), via a direct `os.WriteFile` — no sub-shell, no editor, a single appended line |

`<name>` is the per-engagement randomised unit name (`pkg/persist/technique.go`'s `Randomize: true` on the `name` param) — there is deliberately nothing stable in it for a rule, or this table, to key on.

### 3. The expected events — by Sysmon event ID and field value

| Technique | Sysmon event | Fires on |
|---|---|---|
| `systemd-user` | **11** FileCreate | `TargetFilename` contains `/.config/systemd/user/` and ends with `.service` |
| `systemd-user` | **1** ProcessCreate | `Image` ends with `/systemctl` and `CommandLine` contains `enable --now` |
| `systemd-system` | **11** FileCreate | `TargetFilename` contains `/etc/systemd/system/` and ends with `.service` |
| `systemd-system` | **1** ProcessCreate | `Image` ends with `/systemctl` and `CommandLine` contains `enable --now` |
| `bashrc` | **11** FileCreate | `TargetFilename` ends with `/.bashrc`, and `Image` is **not** one of the `expected_writers` editor images |
| `zshrc` | **11** FileCreate | `TargetFilename` ends with `/.zshrc`, and `Image` is **not** one of the `expected_writers` editor images |

`expected_writers` (`linux_shell_profile_persistence.yml`): `vim`, `vi`, `nvim`, `nano`, `emacs`, `code`, `code-insiders`, `subl`, `gedit`, `gnome-text-editor`, `kate`. The shell-profile family has no "arm 2" of its own — `apply()` writes via a direct `os.WriteFile` from the agent's own process, with no separate activation step a rule could select on (see that rule's own prose for why the obvious candidates do not survive contact with what is actually observable).

**A sample raw line next to the table, review I12's own ask** — the one thing a stranger debugging an empty `Fired` needs and the one thing genuinely unconfirmed by this task (see "What is still unverified" below). `evaluate_events_for` (`scripts/test/measure-persist-opsec-linux.sh`) is built to recognise **either** of these two renderings on the same line, and treats a non-empty collected log that matches **neither** as a named failure (`UNRECOGNISED_RENDERING`, exit 3) rather than a silent empty result. **Two colon samples, deliberately** — a `ProcessCreate` line and a `FileCreate` line — because round 2's own Critical finding was that the committed sample was the `ProcessCreate` shape only, and the `FileCreate` shape (three of the four techniques' *primary* arm) is exactly where the field-value-boundary bug actually broke:

```
# Colon rendering, ProcessCreate (SysmonCommon's own documented field
# order has Image before CommandLine for this event):
RuleName: - UtcTime: 2026-11-05 10:22:01.000 ProcessGuid: {...} ProcessId: 4821 Image: /usr/bin/systemctl CommandLine: systemctl --user enable --now rd-a1b2c3.service

# Colon rendering, FileCreate — TargetFilename followed by the fields
# Sysmon actually puts after it (CreationUtcTime, and often User on the
# Linux port), never last on the line:
RuleName: - UtcTime: 2026-11-05 10:22:01.000 ProcessGuid: {...} ProcessId: 4821 Image: /opt/agent/implant TargetFilename: /home/benji/.bashrc CreationUtcTime: 2026-11-05 10:22:01.000 User: benji

# XML rendering (Sysmon's own classic EventData shape — SysmonCommon /
# Windows Sysmon's own, which is why Sysmon-for-Linux ships sysmonLogView
# specifically to render it human-readably):
<Event><EventData><Data Name="Image">/usr/bin/systemctl</Data><Data Name="CommandLine">systemctl --user enable --now rd-a1b2c3.service</Data></EventData></Event>
```

Both shapes are committed, table-driven fixtures `--self-check`'s fourth condition runs (`EVALUATOR_FIXTURES` in the script, including `colon_bashrc_realistic_filecreate` and `colon_systemd_realistic_filecreate` — the two that pin exactly this FileCreate shape) — a future builder debugging a real empty `Fired` has something concrete to diff the real collected log against instead of guessing at the format from prose alone.

### 4. How credentials are fed in

**Environment variables only — never on argv, never committed.** The precedent is `cmd/tdcwinrm`'s `RD_TDC_PASS`, whose own doc states it exists "because the TDC's OpenSSH service wedged mid-session and the measurements still had to be finished."

This rig is unlike that precedent in one deliberate way: **it defines no password variable at all.** The documented lab host (`ssh benji@192.168.64.5`, Ubuntu, aarch64, systemd 259) already has an SSH key installed, so plain public-key authentication (`-o BatchMode=yes`, the same option `scripts/test/live-test-persist-linux.sh` already uses for its own live-VM arm) is enough for SSH. Stating that plainly here, rather than defining an `RD_..._PASS` variable nothing reads, is itself the point: an unused credential variable invites the next reader to believe one is required when it is not. If a future host needs one, it must be fed the same way — from the environment, named in the script's own usage, never on argv or committed — not invented silently.

> **Corrected by the 2026-11-05 attended run — sudo is no longer free on that host.** This section, and the rig's own file header, both used to end the sentence above with "no password, for SSH or for sudo, is needed on that host today". The SSH half is still true. The **sudo half is not**: `sudo -n true` on `192.168.64.5` now answers `sudo: interactive authentication is required`. The rig needs sudo in exactly one place — `push_sysmon_config`'s `sudo $(command -v sysmon) -accepteula -c <config>`; `install_sysmon`'s own `sudo -n` gate is never reached on a host that already has Sysmon, because it short-circuits on `command -v sysmon` first. The run closed the gap **on the host, not in the rig** — a sudoers drop-in scoped to that one binary, so no reviewed code was edited under time pressure in the function that establishes attribution:
>
> ```
> # /etc/sudoers.d/90-rd-persist-measure   (mode 0440, validated with visudo -cf)
> benji ALL=(ALL) NOPASSWD: /usr/bin/sysmon
> ```
>
> Blanket `NOPASSWD:ALL` would also have worked and is the worse trade on a shared lab VM. Removing the file is a complete revert. **The rig's own header still carries the stale sentence** — it was not on Task 16's declared file list and is recorded as an open item rather than silently patched, so a reader who starts from the script rather than from this page will meet the old claim first.

**Prerequisites, beyond credentials:** the Go toolchain this repo already requires to build (`go.yaml.in/yaml/v2` is already vendored — used to parse the two Sigma rule files with a real YAML parser, the same library `kitgen detect validate` uses), and `python3` (the XML parse and the event evaluator). The script checks for `python3` explicitly at startup and exits 3 — a named **environment limit**, never folded into a content-defect failure — if it is absent.

### 5. A loud failure for every unproven step

`scripts/test/measure-persist-opsec-linux.sh` follows the house pattern named by `scripts/test/live-test-persist-linux.sh`'s own header: a step whose expected evidence never appears fails **by name**, and an environment limit (no systemd, Sysmon unavailable for this host's architecture, no passwordless sudo) skips **loudly** as an environment limit — never silently reported as a measurement. Review round 1 found this had not actually been built into `--host` mode despite the claim; round 2 fixes it concretely:

- **A canary, before the real detonation.** `--host` mode plants a throwaway artefact (a `.service` file under the watched `~/.config/systemd/user/` directory) and confirms Sysmon captured an event naming it, **before** trusting any "nothing fired" result from the real detonation. Without this, a silent sensor, a broken collection command, and a genuine rule miss would all have produced the identical, legal "detonated, nothing fired" outcome — this is what makes that outcome mean what it claims to mean.
- **A record is written only for a technique whose own subtest PASSed.** The detonation runs all four techniques' round trips in one pass (`TestLiveLinuxPersistShellProfileFamily`'s `bashrc`/`zshrc` subtests, `TestLiveLinuxPersistSystemdUnitFamily`'s `systemd-user`/`systemd-system` subtests), but `systemd-system` is the one case the rig explicitly allows to **SKIP**: `controller/persist_live_linux_test.go` itself skips that subtest when not running as root, which the documented lab host (`benji`, not root) always hits. A SKIP there gets **no record at all**, loudly logged as an environment limit — never the empty-`Fired` record a less careful gate would have written for a technique that was never actually proven to detonate.
- **A failed or unparseable event collection is a named failure, not an empty result.** The ssh/journalctl call's own error and exit code are surfaced, never discarded into a silently-empty string.

`--self-check` applies the identical discipline to the method itself: each of its **four** conditions (see below) fails with a message naming exactly what drifted, not a bare exit code.

## `--self-check`: the method, checkable without the lab

```
scripts/test/measure-persist-opsec-linux.sh --self-check
```

With **no host and no credentials**, this verifies:

1. The Sysmon config (`detection/lab/sysmon-linux-persistence.xml`) is well-formed XML.
2. The config and the two shipped rules' own `detection:` blocks (parsed for real, via `go.yaml.in/yaml/v2` — never a whole-file text grep that could match a rule's own prose, such as `linux_shell_profile_persistence.yml`'s HONEST SCOPE bullets naming `/etc/profile.d/` as explicitly **not** covered) name the **same selector values, in both directions**: a watched path with no matching rule selector, and a rule selector the config does not watch, both fail by name. A config (or rule set) that yields zero selector values is itself a named failure — never a vacuous pass.
3. Every catalogue Linux technique (`pkg/persist.Catalogue()`, read live via `go run`, never hand-copied) has exactly one entry in the script's own artefact list.
4. `evaluate_events_for` — the function that decides what "fired" means — matches a committed, table-driven set of fixtures (`EVALUATOR_FIXTURES`) covering both renderings it claims to support, cross-line deduplication, the writer-exclusion's own same-event correlation, and both of its error paths. This step costs no host and no credentials, which is exactly why it is committed rather than left as something the author alone ran by hand once.

This is the step that makes the method checkable **before** any lab host is ever reached, and it is run on every `go test ./...` via `controller/persist_measure_selfcheck_test.go`'s `TestMeasurementRigSelfCheckPasses` — so a rule's selection criteria drifting out of step with the Sysmon config (in either direction), a new catalogue technique shipping with no artefact-list entry, or a regression in the event evaluator all turn the build red rather than waiting for the next attended run to notice.

## How the rig detonates (the judgement call, stated)

"Detonate each Linux technique through the real console lifecycle" is done by reusing the **exact same mechanism** `scripts/test/live-test-persist-linux.sh`'s own live-VM arm already uses: cross-compile the `./controller` test binary for the host's architecture, ship it to a `mktemp`-created remote path (that script's own symlink-race fix, reused rather than re-invented), and run it with `-test.run` scoped to `TestLiveLinuxPersistShellProfileFamily` and `TestLiveLinuxPersistSystemdUnitFamily` under `RD_LIVE=1` — the real `pkg/persist` console lifecycle (Install/Verify/VerifyCallback/Reconfigure/Remove/Discover) against the real `pkg/command` implant families, on the real host.

That is deliberately **not** a re-invocation of the whole three-arm `live-test-persist-linux.sh` script (its Docker and local-race arms would add a hard, unrelated Docker dependency and would blur the Sysmon capture window across an unrelated container run on a different machine), and it is deliberately **not** a second, parallel shell-driven sequence of console verbs that would duplicate logic the live test already owns and already has reviewed. The cost of the choice made: the rig's own `detonate_via_console_lifecycle` duplicates a small amount of the live test's cross-compile/scp/ssh boilerplate rather than calling it as a shared subroutine — accepted because refactoring an already-reviewed script is not this task's job, and because a reviewer can see directly from the repo that Task 16 runs the identical test names this rig runs.

## What this task does not do

This page documents the method. Task 15 itself did not run the measurement: `pkg/persist/opsec_evidence.json` stayed `{"detonations": {}}` until the attended run (Task 16) merged a `Detonation` record per technique into it, in the shape `pkg/persist/opsec.go` already defines —

```go
type Detonation struct {
	Stack string   `json:"stack"`
	RanAt string   `json:"ranAt"` // camelCase — the one field whose tag is not all-lowercase
	Fired []string `json:"fired"`
	Note  string   `json:"note"`
}
```

A `Detonation` with an empty `Fired` is **not** `measured` — it is `paired-rule` with the detonation still attached, so the card can say "detonated, nothing fired" rather than rendering identically to "never detonated" (decision C3). A `Detonation` with `Fired` set but an empty `Stack` or `RanAt` is refused outright (`TestMeasuredTierRequiresANamedStackAndADate`) — an unattributable measurement is exactly the score-nobody-can-check this design exists to refuse.

`Stack` is built from what the install step actually found, not a hardcoded string: `"sysmon-for-linux <version> + sigma linux_systemd_unit_persistence.yml + sigma linux_shell_profile_persistence.yml"`, where `<version>` is read back from the host (`dpkg-query -W -f='${Version}' sysmonforlinux`) at install time — the Detonation records exactly which Sysmon build produced the evidence, not an example string copied from this doc.

## The attended run — 2026-11-05

```
scripts/test/measure-persist-opsec-linux.sh --host benji@192.168.64.5
```

Run once, attended, against Sysmon-for-Linux **1.5.3** (arm64, apt package `sysmonforlinux`) on the documented lab host. `--self-check` was re-run from the same checkout first and passed 4/4; the host was not touched before it did.

### What it recorded

| Technique | Subtest outcome | `fired` | Resulting tier |
|---|---|---|---|
| `systemd-user` | PASS | `systemd_unit_drop`, `systemctl_enable` | `measured` |
| `bashrc` | PASS | `shell_profile_write` | `measured` |
| `zshrc` | PASS | `shell_profile_write` | `measured` |
| `systemd-system` | **SKIP** (needs root; the lab host runs as `benji`) | — no record written — | `paired-rule` |

Three records, not four. `systemd-system`'s skip is the documented environment limit `controller/persist_live_linux_test.go` declares for it, and the gate wrote it **no record at all** rather than the empty-`Fired` record that would have rendered as "detonated, nothing fired" — an environment limit must never become a measurement. It therefore stays at `paired-rule` and a future run as root is what would raise it.

Every `fired` value was then traced back to the raw events **independently of the rig**, by querying the host's own journal and checking the field against the shipped rule's own selector:

- `shell_profile_write` — `TargetFilename` `/tmp/TestLiveLinuxPersistShellProfileFamilybashrc861637375/001/home/.bashrc`, which ends with `/.bashrc`.
- `systemd_unit_drop` — `TargetFilename` `/home/benji/.config/systemd/user/acybt2e8l5.service`, which both contains `/.config/systemd/user/` and ends with `.service`.
- `systemctl_enable` — `CommandLine` `systemctl --user enable --now acybt2e8l5`, containing `enable --now`, under an `Image` ending `/systemctl`.

**The shell-profile detonation wrote into the live test's own temp `HOME`, not a real `~/.bashrc`** — stated here so nobody has to rediscover it from a path in a log. It does not make the measurement unfaithful: `shell_profile_write` carries only `TargetFilename|endswith` conditions with no directory requirement, and the `expected_writers` exclusion selects on `Image` — the writer here was the test binary, not an editor — so the rule as shipped selects this write for exactly the reasons it would select a real one.

### What the run confirmed that this page previously had to hedge

- **`schemaversion="4.70"` with `<RuleGroup>` *and* the nested `<Rule groupRelation="and">` inside `<ProcessCreate>` is accepted.** Sysmon printed `Loading configuration file with schema version 4.70` / `Sysmon schema version: 4.90` / `Configuration file validated.` The config file's own closing paragraph refused to claim that form was verified against SysmonForLinux's C++ parser; it now is, on 1.5.3. (A prediction that went the other way, recorded rather than dropped: a *foreign* session had left a hand-made 4.81 `RuleGroup` config on this host that apparently did not take, and fell back to a flat 4.90 one — which made our strictly-more-demanding shape look likely to fail. It did not.)
- **The log rendering is XML**, Sysmon's classic `<Event>…<Data Name="Field">value</Data>` shape — the branch `evaluate_events_for` was built around after review round 2 argued for it from the existence of `sysmonLogView`. The canary proved the **parse**, not merely the capture: it was filtered down to lines naming this run's own `measure-canary-41716-8779.service` and routed through `evaluate_events_for`, which returned `systemd_unit_drop`.
- **`journalctl -t sysmon` is the right identifier**, and needs no sudo for a user in `adm`.
- **`sysmonforlinux` is the right package name** and Microsoft's repo URL resolves.
- **FileCreate does fire for the shell-profile family's truncating `os.WriteFile`** — the one open question that could have produced a legitimate, honest "detonated, nothing fired". It did not.

### What the card shows now

`bashrc`, `zshrc` and `systemd-user` display `measured`; `systemd-system` displays `paired-rule`. Each badge's hover title names the stack, the date and what fired, e.g. *"detonated 2026-11-05 against sysmon-for-linux 1.5.3 + sigma linux_systemd_unit_persistence.yml + linux_shell_profile_persistence.yml — fired: shell_profile_write"*, while `systemd-system`'s ends *"— not yet detonated"*.

Because no technique in **this** run produced an empty `Fired`, the **"detonated, nothing fired"** rendering had no live data behind it at the time. It was verified by calling the card's own live `pcTierBadge` with a synthetic record, which returned *"detonated 2026-01-01 against SYNTH — nothing fired (not a green light — record it, then investigate the rule)"* — textually distinct from *"not yet detonated"*, with neither reading as `measured`. **The Windows run of 2026-11-07 (below) supplied the real record this was missing**, so the rendering now has live data; what it still has no guarding test for is the card side, in `static/persistcard_test.go`.

## The Windows run — 2026-11-07, attended, `dll-proxy-replace`

A second attended measurement, on a different platform, a different stack and with the opposite outcome. It is reported here in the same shape as the Linux run, including the parts that went wrong.

**Host:** `WIN-T6JBL58QBH8`, Windows 11 Pro 10.0.26200, **ARM64**, reached over WinRM/SSH at `192.168.64.4`.
**Detection stacks — two, not one:** Microsoft Defender with real-time protection **ON**, *and* **Fibratus**, an EDR that runs as a service on this host and which no earlier record in this project mentioned. Every Windows claim this project made before 2026-11-06 was made without knowing it was watching.
**Mesh:** a fresh, engagement-isolated mesh built for this run — its own Ed25519 operator identity, its own rascal on port 4199, its own IPC socket under a private `XDG_RUNTIME_DIR`, and no PSK (the joining rascal carries none, so a private network would have kept it out). None of the running demo consoles was touched.

### What was measured, and how it was proven rather than inferred

The proxy library was built by the repo's own generator through the console verb (`proxylib --mode forward`), forwarding both of the genuine library's exports, and staged to **`C:\Users\tdc\task14\`** — a path covered by **none** of the host's 21 Defender exclusions, checked against the live list rather than against the record.

| Claim | How it was established |
|---|---|
| The proxy reached the host intact | SHA256 on the host matched the SHA256 on the build machine, byte for byte |
| Defender did not take it in real time | Still present and byte-identical **105 s** after the download, over the asynchronous-quarantine window the plan names |
| Defender does not flag it on demand | A forced `Start-MpScan -ScanType CustomScan` on that directory changed nothing; detections stayed at 2, and no detection names the path |
| The install replaced the right file | `real.dll` hashed to the **proxy**, `real.dllbakt14` to the **genuine** — both matching their build-machine hashes |
| The host program still works | `Compute(6)=42 Version()=2`, identical to the pre-install baseline taken before anything was installed |
| Operator code runs on load | The proxy's `DllMain` launched the payload, which wrote its own proof file — read back from the host, not assumed from an exit code |

### What fired: nothing — and why that is a measurement rather than a shrug

Defender: **2 detections before, 2 after.** Fibratus: **11 events before, 11 after**, and no event at all in the ten minutes spanning the install and the detonation.

A silent sensor is worthless as evidence unless you can show it was awake. This run can: during clean-up a few minutes later, Fibratus fired **three times** (11 → 14), rule *".NET assembly loaded by unmanaged process"* (`T1055`), on this operator's own PowerShell verification commands loading `clrjit.dll`. The same host had already killed a test process outright for writing an `HKCU\...\Run` value (`T1547.001`). So Fibratus is neither disabled nor blind in general — it simply does not see DLL search-order proxying (`T1574.001`).

`fired` is therefore recorded **empty**, and `dll-proxy-replace` stays at **`paired-rule`**. That is the honest tier and the code says so in its own words: *"a detonation ran and fired nothing — C3's second fact, which is not a green light."* An expectation recorded a day earlier — that Fibratus would raise this technique to `measured` — was wrong, and is corrected here rather than quietly dropped: firing on one technique says nothing about another.

This run also supplies the live data this page previously had to say it lacked: the **"detonated, nothing fired"** badge now has a real record behind it instead of a synthetic one.

### What the run found that no unit test could

**A successful revert of a slot install can never verify as absent.** Measured, then traced to the line.

Reconfigure refused with *"the old slot could not be confirmed removed, so nothing new was installed"*, and the row went to `unknown`. On the host, the revert had in fact **succeeded perfectly**: the genuine library was back at the position, byte-identical, the backup was consumed, and the host program worked.

The cause is structural, in `dllProxyFamily.verify` (`pkg/command/persist_apply_dllproxy_windows.go`) and, identically, in `dylibProxyFamily.verify` (`…_dylibproxy_darwin.go`). The slot verdict is decided by two `stat` calls and nothing else:

- position present **and** backup present → `present`
- position absent **and** backup absent → `absent`
- anything else → `unknown`

A correct revert produces *position present* (the genuine is restored there) and *backup absent* (it was consumed) — the third case. The verify never reads the marker or the forward target, so it cannot tell "the proxy is at the position" from "the genuine is at the position". The comment at the darwin site shows this was reasoned about and got the wrong answer: *"one half present, the other absent: the host is still modified either way"* — which is untrue of the one state a successful revert leaves behind.

The consequence, in order: the first revert consumes the backup; verify cannot confirm absence, so the row is never closed; a second `remove` then refuses, correctly, with *"backup … is gone; stranding rather than destroying the proxy with nothing to restore it from"* — because deleting what sits at the position would destroy the genuine library. **The host is left clean and the ledger row is left `stranded`.**

The direction is safe: the tool never destroyed anything and never claimed a removal it could not prove. But teardown bookkeeping for both replacement families is currently unclosable, and no unit test caught it because every test either installs or reverts, never asserts the verdict of the state a completed revert produces.

### Leave-no-trace

`C:\Users\tdc\task14` removed in full, the staged rascal deleted from `%TEMP%`, its scheduled task deleted, its process stopped — each confirmed by a query afterwards, not assumed. Defender exclusions **21 before and 21 after** (none added), detections **2 before and 2 after**, real-time protection still on, Fibratus still `Running`. The only irreversible trace is Fibratus's own three `T1055` records of the verification shell, which cannot be unlogged and are stated here instead.

## The search-order trail and the ladder — 2026-11-11, attended

Same host as the 2026-11-07 run: Windows 11 Pro `10.0.26200.0`, **ARM64**, user `tdc` (Administrator), Defender real-time protection on, Fibratus running. Run on the operator's explicit release, which named the host, the writes, the read-backs and the baseline before anything was executed. There is **no CI behind any of this** — no GitHub Action can run on this repository and the `test-windows` job has never executed — so this run is the only execution evidence the search-order work will ever have.

### What was measured by execution

The four build-gated packages, cross-compiled `GOOS=windows GOARCH=arm64 CGO_ENABLED=0` and run on the host, because the host has no Go toolchain:

| Package | This run | 2026-11-07 |
|---|---|---|
| `pkg/dllhunt` | **77 pass / 0 fail / 2 skip** | 19 / 2 / 0 |
| `pkg/persistwire` | **54 / 0 / 0** | 37 / 0 / 0 |
| `pkg/persist` | **236 / 0 / 1** | 208 / 1 / 0 |
| `pkg/command` | **413 pass / 1 fail / 7 skip** | 330 / 6 / — |

Both `pkg/dllhunt` skips are the non-Windows honest-refusal path, correctly skipped *because* this is Windows.

**One result was a method artefact and is recorded as one.** The first `pkg/persist` run reported four failures, all named after detection rules. The message said why, verbatim: `detection/sigma/linux_systemd_unit_persistence.yml ... Das System kann den angegebenen Pfad nicht finden`, resolved against the staging root. Those tests read the rule files relative to the module root, and the staging tree carried `static/`, `docs/wiki/` and `controller/k8sapi.go` but not `detection/`. With the 122 rule files in place the package is 236/0/1. **A missing input is not a defect, and the difference is one line of the failure message.**

**The one real failure is a guard of ours, and it fails for the right reason.** `TestNoCommandPackageTestWritesARealPersistencePositionExceptTheAllowedOne` self-excludes via `runtime.Caller(0)`, which returns the **compile-time** path. On a cross-compiled binary that path belongs to the build machine and cannot be made relative to the runtime module root. The guard reports `this guard is now blind` and goes **red** rather than passing blind. That is the correct failure mode — a guard that cannot do its job must not report a pass — but it is a real limitation this run was the only thing that could expose: **that guard is a build-machine guard, not a host guard.** It is not fixed here; the fix belongs with the guard, not with the measurement.

### The registry leak, proven against its real failure mode

Our own test suite had once left six real `HKCU\…\Run` autostart values on this host, one per attended run, because `t.Cleanup` is a guarantee for a process that survives and this host's EDR kills the test process the instant it writes such a value. The fix replaced a per-run `<unixnano>` name with a fixed, discoverable one. That fix had never been executed against the failure mode it exists for.

With Fibratus **running**, the three `TestDllProxyScan*` tests skip, and the skip message names Application event **12778**, rule *"Script interpreter host or untrusted process persistence"* (T1547.001), the environment variable that forces the run, **and the coverage the skip costs**: `scan`'s real unmocked `runKeyTargets` trigger-directory enumeration and the partial-failure rule are not exercised. **A loud skip that names what it did not test is data.** A silent one would have made a clean Run key afterwards look like proof of a fix that never ran.

Forced with `RD_FORCE_REGISTRY_RUN_KEY_TESTS=1`, in two arms:

- **Fibratus running.** Exit 1, and the output stops after `=== RUN` with **no result line** — the process was killed mid-test. The value `rdtest-dllproxy-scan-primary` was **left in the Run key**, `t.Cleanup` never ran, and Fibratus attributed the kill: event 12778 at 14:50:58. *The leak reproduced, deliberately.*
- **The next run.** The leaked value is **gone**.

So a killed run leaves one value under a **fixed, discoverable** name and the following run removes it. The six-value accumulation the old scheme produced is structurally impossible. The kill also leaves a `%TEMP%\TestDllProxyScan…` directory behind for the same reason — `t.Cleanup` covers both and runs for neither.

Fibratus was stopped only for the arms that required it, restarted immediately, and verified `Running / Automatic` each time.

### The ladder against a real hunt

A real `dllhunt` on this host: **305 findings, 9 gaps, 296 carrying a search trail**, in 9.5 s, read-only — no `--verify-load`, nothing written. Rendered through the shipped renderer, 20 ladder tables (the selector cap), and one of them is this:

```
C:\tools\php\php.exe  →  vcruntime140.dll
20 candidate position(s): 4 takeable, 16 not takeable, 0 could not say
   (4 writable — not necessarily takeable; see the Takeable column)

 #  Directory                        Present    Writable  Takeable      Reason
 0  C:\tools\php                     ○ absent   yes       takeable      application directory — the only position
                                                                        persist apply dll-proxy writes into
                                                                        (drop: C:\tools\php\vcruntime140.dll)
                                                                        (also search-order position 6, 20: the SAME
                                                                        directory as row 0 — not drawn twice, not
                                                                        counted twice)
 1  C:\WINDOWS\System32              ● present  no        not takeable
 2  C:\WINDOWS\System                ○ absent   no        not takeable
 3  C:\WINDOWS                       ○ absent   no        not takeable
 4  C:\ProgramData\chocolatey\…      ○ absent   no        not takeable
 5  C:\tools\Hunt-Sleeping-Beacons   ○ absent   yes       takeable
 7  …
```

That is a genuine hijack position on a real host, not a fixture: a PHP install in a user-writable directory needs a runtime library that is absent beside it and present in System32 one rung later.

Checked over all 20 rendered ladders: **row 0 is the application directory in every one, 0 violations**, and of **6512 presence cells, 0 fell outside the three-state vocabulary.** The census reconciles — 4 + 16 + 0 = 20.

Three things the picture got right on data nobody constructed:

- **The duplicate fold fired, twice in one ladder.** `C:\tools\php` is also search-order positions 6 and 20, and the row says so instead of drawing one directory three times and counting three takeable positions for one. This defect was found by reading the code and had to be constructed to be seen; it is common in the field.
- **The rung numbers skip rather than renumber.** The `#` column runs `5, 7` because 6 folded. A contiguous renumbering would have drawn an order the loader does not follow.
- **The drop path survives in the note** while the Directory column holds a directory, which is what the column header claims.

### What stayed construction-only even here

- **The `unknown` path was not exercised at all.** Of 6512 presence cells, **zero** were `unknown`: every probe on this host succeeded. The three-state machinery did not collapse — there was simply no indeterminacy to report. So the rendering of *"could not say"*, the severity cap on an indeterminate finding, and the `INDETERMINATE` row note remain exercised only by their committed fixtures, **on the one host that could have exercised them.**
- **`--verify-load` was not run.** Nothing asked the real loader to resolve a name, so the trail is an import-table and DACL verdict throughout, exactly as the gaps say.
- **No position was installed.** This run hunted and rendered; it did not place a proxy library. `dll-proxy-phantom` is still undetonated on the host that could measure it.

The hunt reported all nine of its own gaps, including the one that bounds the ladder: the trail covers System32, System, `%WINDIR%` and the machine PATH, and **not** the per-user PATH, `SetDllDirectory`, `.local` redirection, SxS/WinSxS manifests or anything loaded later with `LoadLibrary`.

### What fired

**Defender: nothing.** Exclusions **21 / 1 / 1 before and after** (path / process / extension — none added), detections **2 before and 2 after**, threats **1 before and 1 after**, real-time protection on throughout. Nothing was quarantined, including the six `dllproxy-*.dll|exe` test fixtures and four cross-compiled test binaries that crossed the wire unpacked.

**Fibratus: one record, and it is ours.** Event 12778 at 14:50:58, from the arm that was *supposed* to be killed. Attributing it matters, because a concurrent session was commissioned to read this same log.

The sensors were live, not asleep: the 12778 record is itself the proof that Fibratus was watching the Run key, and the same skip path it triggers is what made the forced arms necessary.

### Leave-no-trace

`C:\Users\tdc\rd12` and `C:\Users\tdc\rd12b` removed in full, the `%TEMP%\TestDllProxyScan…` directory the kill left behind removed, **each confirmed absent by a query afterwards rather than assumed**. The Run key is back to exactly `OneDrive` and `MicrosoftEdgeAutoLaunch_EC3B3DC86C6C8E64B3327437314A385A` — two values, no `rdtest-*`. Fibratus `Running / Automatic`. The irreversible traces are Fibratus's own 12778 record and the Defender scan history of the transferred binaries, neither of which can be unlogged and both of which are stated here instead.

## The required-test gate on Windows — 2026-11-23, attended

The `test-windows` lane has named required tests since this branch's early commits and had never run once. On 2026-11-23 the gate ran on a real Windows host and **all 57 required tests passed** — produced by `scripts/test/run-windows-tests.sh`, not by hand.

Host: **KINGSLANDING** (`kingslanding.sevenkingdoms.local`), Windows Server 2019 Standard Evaluation, **AMD64**, PowerShell 5.1.17763.9020 — the domain controller of a GOAD-Light range. Log: `docs/superpowers/evidence/2026-11-11-windows-run/win-test-20261123T164456Z.log`.

**WHICH CLAIMS BELOW HAVE A COMMITTED ARTEFACT, AND WHICH DO NOT.** The 57 test names and their `--- PASS:` lines are in that log, and so is the earlier 56/57 run (`win-test-20261123T163449Z.log`) kept deliberately beside it. **Everything else on this page from that day — the host identification, the Defender readings, the cleanup confirmations and every timing figure — was read off the runner's LOCAL stdout, which was not committed.** The 2026-11-11 run did commit its runner stdout (`task-2-runner-stdout.log`); this one did not, and that is a gap in the evidence rather than a detail. Those figures are an attended operator's reading, recorded here in good faith, and nobody can re-derive them from the repository. Treat them as such until a run commits its stdout again.

### What had to exist before anything could be measured

Four facts about the lab, each established by a read-only probe before a line of transport code was written:

- All three Windows hosts have **port 22 closed**; only WinRM-HTTPS (5986) is open. The runner spoke SSH only.
- The range is reachable only through a **SOCKS5 proxy on a jump host**.
- That jump host's sshd **refuses port forwarding** ("administratively prohibited"), so the WinRM client cannot run on the operator's machine at all — it runs on the jump host.
- The hosts are `win2019-server-x64`, read out of the range's own configuration: **amd64**, so the runner's hardcoded arm64 build could never have run there.

WinRM cannot carry the payload — a 153600-byte envelope against a 126 MB checkout and 75 MB of test binaries is some 1,800 round trips — so the host **pulls**: the jump host stages two archives over HTTP for the length of the run. Measured: 137 MiB operator→stager in 25 s, stager→host under two seconds, extract 4 s.

### Proven by execution

- **The 57 required Windows-only tests, by name**, from a `-test.v` log, each as its own top-level `--- PASS:` line. The remote run's exit code is not trusted on its own and never was.
- **`cmd/tdcwinrm`'s NTLM path against a real Windows WinRM-HTTPS listener** carrying a self-signed certificate, authenticating a domain account and running PowerShell on it. `Command-Reference` already listed NTLM pass-the-hash as E2E-verified; what this run adds is the password path against a genuine Windows listener rather than a verifying test server.
- **The hand-rolled Windows path rules against the real `path/filepath`** — the comparison that can only exist on Windows. It failed on its first run and found a real defect; see below.
- **Cleanup on both sides, confirmed by query** rather than by the absence of an error: the host's scratch directory by `Test-Path` after `Remove-Item`, the staging directory and its HTTP port by `ss`. The confirmations themselves are in the uncommitted stdout named above.

  **AND ONE THING WAS NOT CLEANED UP: `/tmp/.rd-winrm` on the jump host**, an 11.8 MiB linux/amd64 build of `cmd/tdcwinrm` cross-compiled for that machine and left there. "Cleanup on both sides" meant the Windows host and the staging directory; the WinRM client binary was a third place, and it is still there. The range went unreachable before it could be removed, so this is a known artefact on a lab host and not a claim of a clean exit.

### Construction-only, named rather than implied

- **Defender measured nothing, and that is not a clean reading.** `Get-MpThreatDetection` returned 0 before and 0 after, and `Get-MpComputerStatus` failed outright ("The extrinsic Method could not be executed"), so the host's real-time protection state is **unknown**. The range builder disables Defender on its Windows templates. A zero from a host whose antivirus cannot even be queried says nothing at all, and the runner now prints that state beside the count so an absent antivirus can never pass for a quiet one.
- **Nothing was installed and nothing was detonated.** This run executed a test suite; it did not place a proxy library or touch a Run key. Every detonation gap listed further down is unchanged by it.

### What the run found that no unit test could

The hand-rolled cleaner, given a bare UNC root, returned `\\server\share.` where `filepath.Clean` returns `\\server\share`, and the directory rule returned `\\server\share..`. Go's `filepath` has a case the rules were missing: with nothing after the volume a **drive** grows a `.` (`C:` means "the current directory on C") but a **UNC volume does not**, because `\\server\share` already names a root. The vectors had never caught it because every UNC row carried a component after the share.

**The first fix then got its own follow-up wrong, and the host corrected that too.** Reasoning from remembered Go source, it recorded an asymmetry — that a volume's separators are normalised only in that empty case and copied verbatim otherwise — and the host refuted every answer that guess produced: `filepath.VolumeName` is `FromSlash(path[:volumeNameLen(path)])` and **always** normalises. A test already in the tree, `TestTheWindowsVolumeIsFoundInBothSpellings`, carried the same wrong expectation — hand-written off-platform, and agreeing with the implementation because both were wrong in the same direction.

Reading a dependency from memory is the same error as deriving a platform answer off-platform: the rule this branch has now hit nine times, wearing a dependency's clothes instead of a build tag's.

### What else the gate exposed

Fifteen tests outside the required list fail on Windows. They are three different things, and none of them is a defect in shipped behaviour:

| Group | Tests | Cause |
|---|---|---|
| The vectors files are host-specific | 13 | Two unrelated causes in the same files. They record `host_goos: runtime.GOOS`, so the file is "stale" on any other host; and they record `path/filepath` answers, which are GOOS-dependent — `/usr/lib/x.dylib` cleans to `\usr\lib\x.dylib` where `filepath` speaks Windows. |
| A guard that is blind off its own tree | 1 | `TestNoCommandPackageTestWritesARealPersistencePositionExceptTheAllowedOne`. Its failure here is the intended one, documented below. |
| A measurement that had become possible | 1 | `TestTheDerivedStandInRowsAgreeWithTheMeasuredOne` asked for measured Windows stand-in rows. Partly closed; see *What is still unverified*. |

The registry vectors' `host_goos` half is fixed: it is gone, replaced by a `stub_rows_measured_on` computed from the rows themselves, and measurements from different platforms now **accumulate** instead of overwriting one another — so regenerating on darwin and then on linux produces byte-identical output, and both platforms are now measured rather than only the one that last wrote the file. That it had been failing on **linux** all along was itself found by this work, by running the package in a container for the first time.

**THE LOG CITED ABOVE STILL SHOWS THAT TEST FAILING, and the reason is six minutes.** `win-test-20261123T164456Z.log` was produced at 17:44 CET and the fix landed in `899d1a07` at 17:50 — so a reader who follows the citation sees `TestRegistryVectorsFileIsCurrent` red and this paragraph claiming otherwise. Said plainly rather than left to be discovered.

**AND WHETHER THAT TEST IS NOW GREEN ON WINDOWS IS UNMEASURED.** The `host_goos` cause is removed; the second, `filepath`-shaped cause is not, and the only Windows run predates the fix. Nobody has run the package on Windows since, so the honest state is "one of the two causes is closed", not "the test passes there".

The same `host_goos` change in `persist-install-vectors.json` and its siblings is a **named gap, not an oversight**: those files carry the second, `filepath`-shaped cause as well, and the two want one deliberate change rather than a patch at the end of a branch.

## What is still unverified

- **The colon rendering of `evaluate_events_for` has never met a live capture.** This host emits XML, so the colon branch — the one review rounds 1 and 2 spent the most effort on, including the value-boundary regression — remains exercised only by its committed fixtures. A host or Sysmon build that renders the colon form would be its first real test.
- **`systemd-system` has never been detonated**, so its `paired-rule` tier is the honest ceiling until someone runs the rig on a host where that subtest can run as root.
- **`dll-proxy-phantom` has never been detonated.** Only the replacement row was run on 2026-11-07; the phantom row stays `paired-rule` on the same host that could measure it.
- **Neither macOS technique has ever been detonated** — there is no macOS lab host, so `dylib-proxy-weak` and `dylib-proxy-replace` stay `paired-rule` with the slot-verify defect above inherited unmeasured.
- **The rig's own file header still states no sudo password is needed on the lab host.** It is false as of the Linux run; see the correction under *How credentials are fed in*.
- **The `unknown` branch of the search-order ladder has never been exercised by a real host.** The 2026-11-11 run produced 6512 presence cells and not one of them was `unknown` — every probe succeeded. So *"could not say"*, the indeterminacy severity cap and the `INDETERMINATE` row note are still fixture-only, on the single host that could have proven them. A host with a directory the hunt cannot read — a denied DACL, an offline UNC path, or a directory named like the DLL it is looking for — would be their first real test.
- **`TestNoCommandPackageTestWritesARealPersistencePositionExceptTheAllowedOne` cannot run on a host.** It resolves its own path from `runtime.Caller(0)`, which on a cross-compiled binary names the build machine. It fails loudly rather than passing blind, but it means the structural guard against a test writing real persistence is verified only where the sources live — never in the place the writes actually land.
- **The Windows stand-in rows are still derived.** `stub_rows_measured_on` is `["darwin", "linux"]`. The Windows pair — `dylib-proxy` and `systemd-unit` standing in on windows — needs one regeneration on a Windows host, and the lab went unreachable before it could be taken. Until then `TestTheDerivedStandInRowsAgreeWithTheMeasuredOne` still reds on Windows with *"no measured stand-in row for windows"*, which is the honest state rather than a hidden one. The command is `command.test.exe -test.run TestRegistryVectorsFileIsCurrent -update-registry` run from the checkout's `pkg/command`, and the resulting file read back; the generator preserves darwin's and linux's rows while it does so.
- **Thirteen `*VectorsFileIsCurrent` / `*AreSatisfiedByThisImplementation` tests fail on any non-darwin host**, for the two causes in the table above. Measured on Windows on 2026-11-23 and, for the registry file's half, on linux the same day. A deliberate change to make those files host-independent is scoped and not yet made.
