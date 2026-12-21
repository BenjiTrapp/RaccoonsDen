# Persistence OpSec Measurement

A reproducible rig that measures whether this repository's own Sigma persistence rules, on this repository's own detection stack (Sysmon-for-Linux), fire on this repository's own catalogue techniques when detonated through the real console lifecycle. A green result is a statement about this repo's detection content, not about whether any engagement target runs those rules.

The rig is the **method**; the **measurement** is an attended run whose result raises a technique from `paired-rule` to `measured` in `pkg/persist/opsec_evidence.json`. Every artefact the run depends on is committed, and `--self-check` proves the method is internally consistent before a lab host is touched.

## Why Sysmon

Both shipped rules select on Sysmon field names — `TargetFilename`, `Image`, `CommandLine` — under `logsource: product: linux`. Sysmon-for-Linux emits exactly those fields, so measuring with it tests the rules **as shipped**. auditd's event model (`syscall`, `path`, `exe`) does not carry those names; measuring with it would validate a re-expression of the rules and leave the shipped rule unmeasured.

## Rig artefacts

### 1. Sysmon config — `detection/lab/sysmon-linux-persistence.xml`

Watches exactly the paths and processes the two shipped rules select on. Every literal is copied verbatim from the rules' `detection:` blocks:

| Config watches (FileCreate/ProcessCreate) | Rule arm |
|---|---|
| `TargetFilename` contains `/etc/systemd/system/` | `linux_systemd_unit_persistence.yml`, `systemd_unit_drop` |
| `TargetFilename` contains `/.config/systemd/user/` | `systemd_unit_drop` |
| `TargetFilename` ends with `.service` | `systemd_unit_drop` |
| `Image` ends with `/systemctl` | `systemctl_enable` |
| `CommandLine` contains `enable --now` | `systemctl_enable` |
| `TargetFilename` ends with `/.bashrc` | `linux_shell_profile_persistence.yml`, `shell_profile_write` |
| `TargetFilename` ends with `/.zshrc` | `shell_profile_write` |
| `TargetFilename` ends with `/.bash_profile`, `/.bash_login`, `/.profile`, `/.zshenv`, `/.zprofile`, `/etc/bash.bashrc`, `/etc/profile` | `shell_profile_write` (sibling positions) |

No `expected_writers` exclusion is encoded in the config: Sysmon's config decides what is logged, the rule's `condition:` decides what fires. Excluding at the config layer would make it impossible to show the exclusion working as written.

### 2. Artefact list — which file, which process

| Technique | File it writes | Writer |
|---|---|---|
| `systemd-user` | `$HOME/.config/systemd/user/<name>.service` | the agent process (`pkg/command/persist_apply_linux.go`, `systemdUnitFamily.apply`), direct `os.WriteFile`, then `systemctl --user daemon-reload` and `enable --now` |
| `systemd-system` | `/etc/systemd/system/<name>.service` | same function (needs root), direct `os.WriteFile`, then `systemctl --system daemon-reload` and `enable --now` |
| `bashrc` | `$HOME/.bashrc` | `shellProfileFamily.apply`, direct `os.WriteFile`, single appended line |
| `zshrc` | `$HOME/.zshrc` | same function, direct `os.WriteFile`, single appended line |

`<name>` is the per-engagement randomised unit name (`pkg/persist/technique.go`'s `Randomize: true`); nothing stable exists for a rule or the table to key on.

### 3. Expected events

| Technique | Sysmon event | Fires on |
|---|---|---|
| `systemd-user` | 11 FileCreate | `TargetFilename` contains `/.config/systemd/user/` and ends `.service` |
| `systemd-user` | 1 ProcessCreate | `Image` ends `/systemctl` and `CommandLine` contains `enable --now` |
| `systemd-system` | 11 FileCreate | `TargetFilename` contains `/etc/systemd/system/` and ends `.service` |
| `systemd-system` | 1 ProcessCreate | `Image` ends `/systemctl` and `CommandLine` contains `enable --now` |
| `bashrc` | 11 FileCreate | `TargetFilename` ends `/.bashrc`, `Image` is not an `expected_writers` editor |
| `zshrc` | 11 FileCreate | `TargetFilename` ends `/.zshrc`, `Image` is not an `expected_writers` editor |

`expected_writers`: `vim`, `vi`, `nvim`, `nano`, `emacs`, `code`, `code-insiders`, `subl`, `gedit`, `gnome-text-editor`, `kate`. The shell-profile family has no second arm; `apply()` writes directly from the agent process with no separate activation step.

The evaluator (`evaluate_events_for` in `scripts/test/measure-persist-opsec-linux.sh`) recognises both colon and XML renderings on the same line and treats a non-empty log that matches neither as `UNRECOGNISED_RENDERING` (exit 3). Both shapes are committed table-driven fixtures (`EVALUATOR_FIXTURES`) that `--self-check` runs.

### 4. Credentials

Environment variables only, never argv, never committed. The rig defines **no password variable**: the documented lab host (`ssh benji@192.168.64.5`, Ubuntu, aarch64, systemd 259) has an SSH key installed, so public-key auth (`-o BatchMode=yes`) suffices.

The attended run corrected one claim: **sudo is not free on that host** (`sudo -n true` answers `sudo: interactive authentication is required`). The rig needs sudo only for `push_sysmon_config`'s `sudo $(command -v sysmon) -accepteula -c <config>`. The gap was closed on the host with a sudoers drop-in scoped to that binary (mode 0440, `visudo -cf` validated):

```
benji ALL=(ALL) NOPASSWD: /usr/bin/sysmon
```

The rig's own header still carries the stale "no sudo password" sentence; it is an open item.

Prerequisites: the Go toolchain (uses vendored `go.yaml.in/yaml/v2` to parse the rules, the same library `kitgen detect validate` uses) and `python3` (XML parse and evaluator). Missing `python3` exits 3 as a named environment limit.

### 5. Loud failure for every unproven step

- **Canary before detonation.** `--host` mode plants a throwaway `.service` under `~/.config/systemd/user/` and confirms Sysmon captured it before trusting any "nothing fired" result. Without this, a silent sensor, a broken collection command and a genuine rule miss would all produce the same legal outcome.
- **A record is written only for a technique whose subtest PASSed.** All four round trips run in one pass; `systemd-system` is explicitly allowed to SKIP when not root (the lab host runs as `benji`). A SKIP gets **no record**, logged loudly as an environment limit, never the empty-`Fired` record a less careful gate would write.
- **Failed or unparseable event collection is a named failure**, surfacing the ssh/journalctl error and exit code rather than an empty string.

## `--self-check`

```
scripts/test/measure-persist-opsec-linux.sh --self-check
```

With no host and no credentials, verifies:

1. The Sysmon config is well-formed XML.
2. The config and both rules' `detection:` blocks (parsed with a real YAML parser, never a whole-file grep that could match prose) name the same selector values in both directions. Zero selector values is a named failure, not a vacuous pass.
3. Every catalogue Linux technique (`pkg/persist.Catalogue()`, read live via `go run`) has exactly one artefact-list entry.
4. `evaluate_events_for` matches the committed fixtures covering both renderings, cross-line deduplication, writer-exclusion correlation and both error paths.

`TestMeasurementRigSelfCheckPasses` (`controller/persist_measure_selfcheck_test.go`) runs this on every `go test ./...`, so selector drift, a new catalogue technique with no artefact entry, or an evaluator regression turns the build red.

## Detonation method

The rig reuses the mechanism of `scripts/test/live-test-persist-linux.sh`'s live-VM arm: cross-compile the `./controller` test binary for the host architecture, ship it to a `mktemp` remote path, and run it with `-test.run` scoped to `TestLiveLinuxPersistShellProfileFamily` and `TestLiveLinuxPersistSystemdUnitFamily` under `RD_LIVE=1`. This exercises the real `pkg/persist` lifecycle (Install/Verify/VerifyCallback/Reconfigure/Remove/Discover) against the real `pkg/command` implant families on the host.

It deliberately does not re-invoke the whole three-arm script (the Docker and local-race arms would add an unrelated Docker dependency and blur the capture window) and does not duplicate the console verbs in a second shell sequence. The cost is a small amount of duplicated cross-compile/scp/ssh boilerplate, accepted so an already-reviewed script is not refactored under this task.

## Evidence record

A record per technique is merged into `pkg/persist/opsec_evidence.json` in the shape `pkg/persist/opsec.go` defines:

```go
type Detonation struct {
	Stack string   `json:"stack"`
	RanAt string   `json:"ranAt"` // camelCase — the one field whose tag is not all-lowercase
	Fired []string `json:"fired"`
	Note  string   `json:"note"`
}
```

An empty `Fired` is **not** `measured`; it stays `paired-rule` with the detonation attached, so the card can say "detonated, nothing fired" rather than rendering identically to "never detonated". `Fired` set with an empty `Stack` or `RanAt` is refused (`TestMeasuredTierRequiresANamedStackAndADate`). `Stack` is read from the host at install time (`dpkg-query -W -f='${Version}' sysmonforlinux`), e.g. `sysmon-for-linux <version> + sigma linux_systemd_unit_persistence.yml + sigma linux_shell_profile_persistence.yml`.

## Measured results

### Linux — 2026-11-05

```
scripts/test/measure-persist-opsec-linux.sh --host benji@192.168.64.5
```

Sysmon-for-Linux 1.5.3 (arm64, apt package `sysmonforlinux`); `--self-check` passed 4/4 first.

| Technique | Subtest | `fired` | Tier |
|---|---|---|---|
| `systemd-user` | PASS | `systemd_unit_drop`, `systemctl_enable` | `measured` |
| `bashrc` | PASS | `shell_profile_write` | `measured` |
| `zshrc` | PASS | `shell_profile_write` | `measured` |
| `systemd-system` | SKIP (needs root) | — no record — | `paired-rule` |

Each `fired` value was traced independently against the host journal: `shell_profile_write` on a `TargetFilename` ending `/.bashrc` (inside the test's temp `HOME`, which the rule selects for the same reasons as a real one); `systemd_unit_drop` on `/home/benji/.config/systemd/user/<name>.service`; `systemctl_enable` on `systemctl --user enable --now <name>` under an `Image` ending `/systemctl`.

Confirmed by the run:

- `schemaversion="4.70"` with `<RuleGroup>` and a nested `<Rule groupRelation="and">` inside `<ProcessCreate>` is accepted (`Configuration file validated.`).
- The log rendering is XML (`<Event>…<Data Name="Field">…`); the canary proved the parse, not merely the capture.
- `journalctl -t sysmon` is the right identifier and needs no sudo for a user in `adm`.
- `sysmonforlinux` is the right package name.
- FileCreate does fire for the shell-profile family's truncating `os.WriteFile`.

### Windows — `dll-proxy-replace`

Host `WIN-T6JBL58QBH8`, Windows 11 Pro 10.0.26200 ARM64. Two detection stacks: Defender with real-time protection on, and Fibratus. A fresh engagement-isolated mesh was used.

The proxy library was built with `proxylib --mode forward`, forwarding both genuine exports, and staged to `C:\Users\tdc\task14\`, a path covered by none of the host's 21 Defender exclusions.

| Claim | How established |
|---|---|
| Proxy reached the host intact | SHA256 matched the build machine byte for byte |
| Defender did not take it in real time | present and byte-identical 105 s after download |
| Defender does not flag it on demand | forced `Start-MpScan -ScanType CustomScan` changed nothing; detections stayed at 2 |
| Install replaced the right file | `real.dll` hashed to the proxy, `real.dllbakt14` to the genuine |
| Host program still works | `Compute(6)=42 Version()=2`, identical to baseline |
| Operator code runs on load | the proxy's `DllMain` launched the payload, which wrote a proof file read back from the host |

**Nothing fired.** Defender: 2 detections before, 2 after. Fibratus: 11 events before, 11 after, none during the install and detonation. The sensors were awake: during clean-up Fibratus fired three times (11 → 14) on *".NET assembly loaded by unmanaged process"* (`T1055`) from the operator's own PowerShell commands, and the host had previously killed a test process for writing an `HKCU\...\Run` value (`T1547.001`). Fibratus simply does not see DLL search-order proxying (`T1574.001`). `fired` is recorded empty and `dll-proxy-replace` stays `paired-rule`.

### Windows — search-order run

Same host. Four build-gated packages cross-compiled `GOOS=windows GOARCH=arm64 CGO_ENABLED=0` and run on the host:

| Package | This run | Prior run |
|---|---|---|
| `pkg/dllhunt` | 77 pass / 0 fail / 2 skip | 19 / 2 / 0 |
| `pkg/persistwire` | 54 / 0 / 0 | 37 / 0 / 0 |
| `pkg/persist` | 236 / 0 / 1 | 208 / 1 / 0 |
| `pkg/command` | 413 / 1 / 7 | 330 / 6 / — |

Both `pkg/dllhunt` skips are the non-Windows honest-refusal path. The first `pkg/persist` run reported four failures because the staging tree lacked `detection/`; with the 122 rule files in place it is 236/0/1. The one real failure is `TestNoCommandPackageTestWritesARealPersistencePositionExceptTheAllowedOne`, which self-excludes via `runtime.Caller(0)` (the compile-time path); on a cross-compiled binary it reports "this guard is now blind" and fails loudly rather than passing blind. That guard is a build-machine guard, not a host guard.

**Registry leak.** A killed test run leaves one `HKCU\...\Run` value under a fixed, discoverable name (`rdtest-dllproxy-scan-primary`) and the next run removes it; the old per-run `<unixnano>` scheme accumulated six values. With Fibratus running, `TestDllProxyScan*` skip with a message naming event 12778, rule *"Script interpreter host or untrusted process persistence"* (`T1547.001`), the forcing variable, and the coverage the skip costs. Forced with `RD_FORCE_REGISTRY_RUN_KEY_TESTS=1`, the kill reproduced (event 12778) and the next run removed the value.

**Ladder against a real hunt.** `dllhunt`: 305 findings, 9 gaps, 296 with a search trail, in 9.5 s, read-only. Rendered into 20 ladder tables (the selector cap). Across all 20, row 0 is the application directory in every one (0 violations), and of 6,512 presence cells, 0 fell outside the three-state vocabulary. The duplicate fold fired (e.g. `C:\tools\php` is also positions 6 and 20, drawn once), and rung numbers skip rather than renumber. `--verify-load` was not run and no position was installed.

### Windows required-test gate

`scripts/test/run-windows-tests.sh` on `KINGSLANDING` (Windows Server 2019, AMD64, PowerShell 5.1): **all 57 required tests passed**, each as its own `--- PASS:` line in the committed log (`docs/superpowers/evidence/2026-11-11-windows-run/win-test-20261123T164456Z.log`). The earlier 56/57 run is kept beside it.

The lab required a SOCKS5 jump host (port 22 closed on the targets, only WinRM-HTTPS 5986 open; the jump host refuses port forwarding, so the WinRM client runs there). The host pulls two staged archives over HTTP (137 MiB operator→stager in 25 s; stager→host under 2 s; extract 4 s).

This run also exposed: `cmd/tdcwinrm`'s NTLM password path against a real WinRM-HTTPS listener; a hand-rolled UNC path-cleaner defect (`\\server\share.` and `\\server\share..` where `filepath.Clean` returns `\\server\share`, because a drive grows a `.` with nothing after the volume but a UNC volume does not; the first fix then wrongly assumed `filepath.VolumeName` does not always normalise). One artefact was **not** cleaned up: `/tmp/.rd-winrm` (an 11.8 MiB linux/amd64 `cmd/tdcwinrm` build) on the jump host, left when the range became unreachable.

Defender measured nothing meaningful: `Get-MpThreatDetection` returned 0 before and after, but `Get-MpComputerStatus` failed, so real-time protection state is unknown; the range builder disables Defender on its templates. Nothing was installed or detonated.

Fifteen tests outside the required list fail on Windows, in three groups: 13 host-specific vector files (recording `host_goos` and `filepath` answers), the blind guard above, and one measurement that had become possible. The `host_goos` half is fixed (replaced by `stub_rows_measured_on`, with measurements accumulating across platforms); the `filepath` half is a named gap. The cited log predates the fix by six minutes and still shows the test red.

## Remaining gaps

- **Colon rendering** of `evaluate_events_for` has never met a live capture; the lab host emits XML, so it is fixture-only.
- **`systemd-system` has never been detonated**; its `paired-rule` tier holds until a root run.
- **`dll-proxy-phantom` has never been detonated**; only the replacement row ran.
- **Neither macOS technique has been detonated** (no macOS lab host); `dylib-proxy-weak` and `dylib-proxy-replace` stay `paired-rule`, inheriting the slot-verify defect below unmeasured.
- **Slot verify cannot confirm a successful revert.** In `dllProxyFamily.verify` (`pkg/command/persist_apply_dllproxy_windows.go`) and `dylibProxyFamily.verify`, the verdict is two `stat` calls: position present + backup present → `present`; both absent → `absent`; anything else → `unknown`. A correct revert leaves position present (genuine restored) and backup absent (consumed) — `unknown`. The first revert consumes the backup, so the row is never closed and a second `remove` refuses, leaving the host clean but the ledger row `stranded`. No unit test asserts the verdict of a completed revert.
- **The rig header still states no sudo password is needed**, which is false on the lab host.
- **The `unknown` branch of the search-order ladder has never been exercised by a real host**; 6,512 cells, none `unknown`. "Could not say", the indeterminacy severity cap and the `INDETERMINATE` row note are fixture-only.
- **`TestNoCommandPackageTestWritesARealPersistencePositionExceptTheAllowedOne` cannot run on a host**; it resolves its path from `runtime.Caller(0)`, so the guard against a test writing real persistence is verified only where the sources live.
- **Windows stand-in rows are still derived.** `stub_rows_measured_on` is `["darwin", "linux"]`; the Windows pair needs one regeneration on a Windows host (`command.test.exe -test.run TestRegistryVectorsFileIsCurrent -update-registry` from `pkg/command`).
- **Thirteen `*VectorsFileIsCurrent` / `*AreSatisfiedByThisImplementation` tests fail on any non-darwin host** for the two causes above; a host-independent rewrite is scoped but not made.
- **The registry vectors' `filepath`-shaped cause** and the same `host_goos` change in `persist-install-vectors.json` are named gaps needing one deliberate change.
