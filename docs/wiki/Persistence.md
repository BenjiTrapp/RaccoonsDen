# Persistence

Catalogue-driven host persistence built around a teardown ledger: every technique the console installs on a peer writes an auditable row, and every row is removable later by that same row regardless of operator or console process. The console verb is `persist`, and the `Tools ▾ → 🔒 Persistence` card (see [Web UI](Web-UI.md)) drives the same eight verbs as the terminal: `install`, `remove`, `reconfigure`, `discover`, `adopt`, `ledger`, `catalogue`, `verify-callback`. Full command reference: [Command Reference](Command-Reference.md).

## Catalogue

`persist catalogue [--json]` lists eleven techniques:

- **Linux (5):** `systemd-user`, `systemd-system`, `bashrc`, `zshrc`, `vscode-extension-linux`.
- **Windows (3):** `dll-proxy-phantom`, `dll-proxy-replace`, `vscode-extension-windows`.
- **macOS (3):** `dylib-proxy-weak`, `dylib-proxy-replace`, `vscode-extension-macos`.

Each carries its family, kind (`discrete` — a new file the tool owns, or `slot` — a line edited inside an existing file), required privilege, MITRE ID, and catalogue parameters (payload, name, scope, …).

The evidence tier is derived, never stored:

- **`measured`** — a real detonation produced the paired detection rule's signal on a real host.
- **`paired-rule`** — the rule ships but was not proven against a target.
- **`unrated`** — no paired rule exists.

The tier is computed from the recorded detonation at read time; the on-disk shape carries no `tier` field, so a hand-edited `"tier":"measured"` is dropped by the decoder.

## Lifecycle

- `persist install <technique> [--param=value...] [--staged|--accept-no-callback]` resolves a technique against the selected peer and installs it, writing an intent ledger row before the executor runs (so a crash mid-install leaves something teardown can act on). It refuses unless the payload has a baked pre-shared key to call home with; `--staged` (a `cmd/stub` build) or `--accept-no-callback` bypass that refusal.
- `persist remove <entry-id>` (or `remove --all --confirm` for every entry on the selected peer's host) reverts via that row; a wrong-host check runs before any mutation.
- `persist reconfigure <entry-id> --param=value...` writes a **new** row and removes the old one, never mutating in place, so a partial failure leaves the old artefact installed rather than neither recorded.
- `persist verify-callback <entry-id> [--window=<duration>]` waits for a genuinely new check-in; an absent result is reported as unconfirmed, never as broken.
- `persist discover` sweeps every catalogue family on the selected peer, reporting artefacts as `ours-confirmed` (carries this tool's marker), `ours-likely` (unmarked but matches a technique's install shape), or `unknown-third-party` (never claimable).
- `persist adopt <locator>` re-runs that sweep and takes a matching finding into the ledger without touching the host. A claimed slot artefact (e.g. a `bashrc`/`zshrc` line) is reachable by `remove` afterward but **not** removable by this tool, because the original line content was never recorded; `adopt` says so.
- `persist ledger [--all] [--json]` is the authoritative teardown view, independent of any peer; it reads the engagement's encrypted store (when active) unioned with a cross-engagement file ledger (`~/.raccoons-den`).
- `persist probe` and `persist status` remain legacy read-only, implant-side checks of the old one-technique-per-OS path; `status` reports only on that legacy install.

### Proxy-library mechanism

`dllhunt`/`dylibscan` (the search-order ladder) answers which position is takeable. `pkg/proxylib` builds a Windows DLL or macOS dylib from one pipeline. `position`, `host-binary`, `library` and `payload` are declared by every proxy technique (`proxyDiscreteParams`); `genuine` and `backup-suffix` exist only on `*-replace`/`*-slot` rows (`proxySlotParams`). `apply` refuses a library with a forwarder on a phantom row ("build this one with `--mode stub`") and one with no forwarder on a replace row.

```mermaid
flowchart LR
  A[host-binary asks the loader for a name] --> B[position: search-order slot taken]
  B --> Q{position already occupied?}
  Q -->|no: --mode stub| S[library, forwarded=0]
  Q -->|yes: --mode forward| L[library, forwards every export of genuine]
  S -->|DllMain / constructor| P[payload launched, fire-and-forget]
  L -->|DllMain / constructor| P
  S -.->|.rdmark marker| M[marker read back by persist discover]
  L -.->|.rdmark marker| M
  L --> E[forwarders re-export every export of genuine]
  E --> F[backup-suffix: basename of genuine + suffix]
  F --> G[genuine still reachable through forwarders]
```

- **Phantom** (`dll-proxy-phantom`/`dylib-proxy-weak`): the ladder marks positions takeable when `writable=yes` and measured `absent`; no genuine library exists there, so a correct build has zero forwarders (`ModeStub`: "forwarded == 0 is what a correct build looks like"). The stub still exports the names the host needs, derived from the host's import table; only forwarding is zero.
- **Replace** (`dll-proxy-replace`/`dylib-proxy-replace`): `dll-proxy-slot`/`dylib-proxy-slot`'s install refuses unless every forwarder names exactly `basename(genuine) + backup-suffix`, the backup the install creates by renaming `genuine` aside. On macOS the forward target carries an `@loader_path/` prefix (`pkg/persistwire/marker.go`'s `DarwinForwardPrefix`).
- The **marker** (`.rdmark`) is read back only by console-side `persist discover`; `scan` is the implant-side verb returning raw bytes, and the comparison against `Marker(engagementKey, techniqueID, target)` happens in `pkg/persist/discover.go`.

The diagram generates nothing: `library` is built by the separate `proxylib` console verb before `persist install` runs. `proxylib` is REPL-only today (`/api/exec` has no case for it). Each technique's paired Sigma rule is the catalogue's `Detection` field.

## Legacy read-only probe

`persist probe` checks feasibility at the current privilege level using read-only checks only (`access(2)`, `stat(2)`, PATH lookup, dir-creatable tests): no file writes, no crontab/registry/service mutation, no artefacts. It is useful first but not the authoritative view of what is installed — `persist ledger` is.

Result shape: `ProbeResult{Name, Feasible, Reason, RiskLevel, Detection}`, each with a paired detection hint and MITRE ID. `recommend` picks the least-noisy feasible technique (prefers `RiskLevel == "low"`).

| Platform | Probes |
|---|---|
| **Linux** | crontab-user, bashrc, systemd-user (low), systemd-system (root), xdg-autostart, rc-local (root, high), ssh-authorized |
| **macOS** | launchd-user-agent (low), launchd-global-agent (root), launchd-daemon (root, high), login-items, zshrc, crontab-user |
| **Windows** | registry-run-hkcu, registry-run-hklm, schtasks-onlogon, service, wmi-subscription, bits-job, startup-folder (low) |

**Windows caveat:** the probe does not open the process token to test elevation, so admin-requiring techniques (HKLM Run, service, WMI subscription) are reported not-feasible with an explicit "elevation not probed" reason.

## Legacy implant install verb (macOS)

Kept for backward compatibility with an older controller talking to a current rascal; not what the console's `persist install <technique>` reaches today (the macOS catalogue offers only the two proxy-library techniques, neither a LaunchAgent).

`persist install` on macOS installs a per-user LaunchAgent (no root):

- **Label** `com.softwareupdate.agent`, deliberately not under Apple's reserved `com.apple.*` namespace (a `com.apple.*` agent pointing at a non-Apple-signed binary outside `/System` is a code-signing authority mismatch).
- **Install path** `~/Library/Application Support/SoftwareUpdate/` — user-writable, non-hidden.
- **Activation** uses `launchctl bootstrap gui/<uid>`, falling back to `load -w` on failure; a launchctl rejection is reported honestly.
- Secrets are stripped from persisted `ProgramArguments` (`sanitizeArgs`).

Rest-gaps, warned at install:

- The copied binary keeps its original signature (likely unsigned/ad-hoc), itself an IOC; ad-hoc-sign it.
- The label, install path and binary name are fixed defaults, a cross-deployment correlation IOC; override per engagement.
- A LaunchDaemon (root, boot-time, `/Library/LaunchDaemons`) is the higher-privilege alternative and is not auto-selected. Paired detection: `detection/sigma/macos_launchagent_persistence.yml`.

## Ledger cross-process lock

Every console-side write to the teardown ledger (`pkg/persist/ledger.go`) is wrapped in a cross-process lock, because the ledger is the only record of what a randomised-name technique installed. On unix it is a kernel `flock` (`pkg/persist/filelock_unix.go`); on Windows an `O_CREATE|O_EXCL` sidecar with bounded spin-retry and stale-lock steal (`pkg/persist/filelock_spin.go`).

Two Windows defects were found on Windows 11 ARM64 and fixed:

- `lockFileBySpin` treated only `os.ErrExist` as "held"; Windows also reports `ERROR_ACCESS_DENIED` (delete-pending name during the release race) and `ERROR_SHARING_VIOLATION` (foreign holder with no share mode), both previously fatal. `lockHeld` (`pkg/persist/filelock_retry_{unix,windows,other}.go`) classifies held state narrowly on unix, widely on Windows. Mutual exclusion was never broken.
- The stale-lock-removal test chmods the parent to 0500, which does nothing on Windows; it is now `//go:build unix`, and its Windows sibling (`filelock_spin_windows_test.go`) uses `CreateFileW` with `dwShareMode = 0` and asserts its own premise.

A live Windows holder does not block deletion: Go's `os.OpenFile` passes `FILE_SHARE_READ|WRITE|DELETE`, so `os.Remove` succeeds and the block happens at the next open; only a non-Go holder with no share mode blocks removal itself.

`.github/workflows/ci.yml`'s `test-windows` job runs `./pkg/persist/`, `./pkg/persistwire/`, `./pkg/command/` and `./pkg/dllhunt/` on `windows-latest` and checks each Windows-only test appears as a pass by name, but has never executed (no GitHub Action can run on this repository at present). Windows evidence is one attended hand-run on one ARM64 host: `pkg/persist` 208/1/0, `pkg/persistwire` 37/0/0, `pkg/dllhunt` 19/2/0, `pkg/command` 330/6 fail — a measurement with a stated ceiling, not continuous coverage.

**Remaining confidentiality gap:** `OpenFileLedger` opens the file 0600, which Windows does not honour; the measured mode there was 0666. A path under the user profile inherits an owner-only NTFS ACL, but the code itself does not make the file private. `golang.org/x/sys/windows` is already a dependency, so a real DACL is reachable work; it is not done. `TestLedgerFileModeIsNotPrivateOnWindowsWhichIsAStatedGap` guards the gap in both directions (it goes red when closed).

Usage: `persist` for the live catalogue and verb list, `persist probe` for the legacy read-only check (see [Command Reference](Command-Reference.md)). Installation is a separate, explicit operator action, and the ledger — never the probe — is what a teardown should trust.

_Source: `pkg/persist/` (catalogue, lifecycle, ledger, evidence tier), `controller/persist_ops.go` (console dispatch), `pkg/command/persist_probe*.go` and `pkg/command/persist.go` (implant-side probe and the legacy install)._
