# Persistence

Catalogue-driven host persistence, built around a real teardown ledger: every
technique the console installs on a peer writes an auditable row, and every
row is removable later by that same row — regardless of which operator or
which console process does the removing. The console verb is `persist`, and
the `Tools ▾ → 🔒 Persistence` card (see [Web UI](Web-UI.md)) drives the same
eight console verbs the terminal does: `install`, `remove`, `reconfigure`,
`discover`, `adopt`, `ledger`, `catalogue`, `verify-callback`. Full command
reference: [Command Reference](Command-Reference.md).

## The catalogue

`persist catalogue [--json]` lists what this build knows how to install —
today eleven techniques: five Linux (`systemd-user`, `systemd-system`,
`bashrc`, `zshrc`, `vscode-extension-linux`), three Windows and three macOS
(the proxy-library pair on each platform — a phantom/weak position and a
replace-the-genuine-library slot — plus that platform's `vscode-extension-*`
row).
Each technique carries its family, kind (`discrete` — a new file the tool
owns outright, or `slot` — a line edited inside a file that already belongs
to someone else), the privilege it needs, its MITRE id, and its own
catalogue parameters (payload, name, scope, …).

**The evidence tier is derived, never stored.** `measured` means a real
detonation produced the paired detection rule's signal on a real host;
`paired-rule` means the rule ships but was not (or not yet) proven against a
target; `unrated` means no paired rule exists at all. The tier is computed
from the recorded detonation at read time — the on-disk shape carries no
`tier` field, so a hand-edited `"tier":"measured"` is dropped by the decoder
rather than trusted.

## The lifecycle

`persist install <technique> [--param=value...] [--staged|--accept-no-callback]`
resolves a catalogue technique against the selected peer and installs it,
writing a ledger row before the executor ever runs (an intent row, so a crash
mid-install still leaves something a later teardown can act on) and refusing
outright unless the payload can prove it has a baked pre-shared key to call
home with — `--staged` (a `cmd/stub` build) or `--accept-no-callback` (the
payload is deliberately not a rascal) are the two ways past that refusal.
`persist remove <entry-id>` (or `remove --all --confirm` for every entry
recorded on the selected peer's host) reverts via that same row; a wrong-host
check runs before any mutation, so a row cannot be acted on through the wrong
peer. `persist reconfigure <entry-id> --param=value...` changes a live
entry's parameters by writing a **new** row and removing the old one —
never an in-place mutation — so a failure partway leaves the old artefact
installed rather than neither artefact recorded. `persist verify-callback
<entry-id> [--window=<duration>]` waits for a genuinely new check-in as proof
the mechanism actually works, not merely that the install round-tripped; an
absent result is reported as unconfirmed, never as broken.

`persist discover` sweeps every catalogue family on the selected peer for
artefacts this ledger does not yet know about, reporting each as
`ours-confirmed` (carries this tool's marker), `ours-likely` (unmarked, but
matches a technique's own install shape) or `unknown-third-party` — which is
never claimable. `persist adopt <locator>` re-runs that same sweep and takes
whichever finding's locator matches exactly into the ledger, without
touching the host; a claimed slot artefact (a `bashrc`/`zshrc` line, say) is
reachable by `remove` afterward but **not** removable by this tool, because
the original line content was never recorded — `adopt` says so at the moment
of adoption.

`persist ledger [--all] [--json]` is the authoritative teardown view of what
this console has installed or removed — independent of any peer, and the one
place to check after a `remove --all`. It reads a union of two backends: the
engagement's own encrypted store when one is active, and a cross-engagement
file ledger (`~/.raccoons-den`) otherwise — see the next section for how
writes to that file are kept safe across two console processes.

`persist probe` and `persist status` remain, unchanged, as the **legacy**
read-only, implant-side checks of the old one-technique-per-OS install path
(below). They are not the ledger: `status` in particular reports only on
that fixed legacy install, never on anything the catalogue installed.

### The proxy-library mechanism

The search-order ladder (`dllhunt`/`dylibscan`, rendered in the web
console) answers *which position is takeable* — this diagram answers what
happens once the operator takes it. One diagram, not two: `pkg/proxylib`
builds a Windows DLL or a macOS dylib from the SAME pipeline, and
`position`, `host-binary`, `library` and `payload` are catalogue param
names every proxy technique declares (`pkg/persist/technique.go`'s
`proxyDiscreteParams`) — but **`genuine` and `backup-suffix` are not**:
they exist only on the `*-replace`/`*-slot` rows (`proxySlotParams`), never
on `dll-proxy-phantom`/`dylib-proxy-weak`. That split is not cosmetic —
`apply` actively **refuses** a library carrying a forwarder on a phantom
row ("there is no renamed-aside original to forward to … build this one
with `--mode stub`") exactly as firmly as it refuses one with *no*
forwarder on a replace row. So the diagram branches on the same axis the
code does — `KindDiscrete`/`ModeStub` versus `KindSlot`/`ModeForward` —
rather than drawing one mechanism for both. The one thing that really is
identical either way is the load-time hook (`DllMain` vs a Mach-O
`__attribute__((constructor))`), drawn as the same labelled edge on both
branches rather than as a second diagram.

```mermaid
flowchart LR
  A[host-binary\nasks the loader for a name] --> B[position\nthe search-order slot taken]
  B --> Q{position already occupied?}
  Q -->|no: --mode stub| S[library\nforwarded=0 is correct here]
  Q -->|yes: --mode forward| L[library\nforwards every export of genuine]
  S -->|DllMain / constructor| P[payload\nlaunched, fire-and-forget]
  L -->|DllMain / constructor| P
  S -.->|.rdmark marker| M[marker\nread back by persist discover]
  L -.->|.rdmark marker| M
  L --> E[forwarders\nre-export every export of genuine]
  E --> F[backup-suffix\nbasename of genuine + suffix]
  F --> G[genuine\nstill reachable through forwarders]
```

**The `no` branch (`dll-proxy-phantom`/`dylib-proxy-weak`) is the one the
search-order ladder actually marks takeable** (§7.5a: `writable=yes` *and*
measured `absent`, i.e. a phantom position) — there is no genuine library
at that position for anything to forward to, so a correct build there has
**zero** forwarders (`pkg/proxylib/proxylib.go`'s own `ModeStub` doc:
*"forwarded == 0 is what a correct build looks like, not a failure"*), and
the chain ends at the payload. (One thing "zero forwarders" does not say:
the stub still **exports** the names the host binary needs — derived from
the host's own import table, not from a genuine library — so the host's
loader finds every name it looks up; it is specifically the *forwarding*
that is zero, not the export table.)

**The `yes` branch (`dll-proxy-replace`/`dylib-proxy-replace`)** is where
the **forwarders** matter: `dll-proxy-slot`/`dylib-proxy-slot`'s install
refuses unless every forwarder the staged `library` carries names exactly
`basename(genuine) + backup-suffix` — the **backup name** the install
itself creates by renaming `genuine` aside. Get that name wrong and the
install still "succeeds", and the next thing that loads the hijacked
binary finds a proxy forwarding to a file nothing ever created. (macOS
detail the single diagram elides: the real forward target carries a
`@loader_path/` prefix in front of that basename —
`pkg/persistwire/marker.go`'s `DarwinForwardPrefix` — so dyld resolves it
relative to the directory the proxy itself sits in, not Windows' bare
module-name forwarder.)

The **marker** (`.rdmark`) is read back only by this console's own
`persist discover` — `scan` is the **implant-side** verb that returns the
raw bytes; the comparison against `Marker(engagementKey, techniqueID,
target)` happens console-side in `pkg/persist/discover.go`. The host
program never reads it, which is why it is drawn as a dashed side branch
on both arms rather than part of the chain the loader walks.

This diagram does not generate anything — it is the mechanism `library`
was already built for with the separate, operator-run `proxylib` console
verb before `persist install` ever runs (`proxylib` is REPL-only today;
`/api/exec` has no case for it, so it cannot be driven from the web
console). It carries no detection content of its own: each technique's own
paired Sigma rule is the catalogue's `Detection` field (above), unrelated
to this picture.

## The legacy, read-only probe

Before the catalogue existed, `persist probe` checked which techniques were
feasible at the *current* privilege level — **strictly non-destructive: no
file writes, no crontab/registry/service mutation, no artefacts**. It answers
"would install succeed here?" using read-only checks only
(`access(2)`/`stat(2)`/PATH lookup/dir-creatable tests), and it is unchanged
today: still read-only, still implant-side, still worth running first, but
no longer the authoritative view of what is actually installed — `persist
ledger` is that (above).

### Result shape

`ProbeResult{Name, Feasible, Reason, RiskLevel, Detection}` — each result carries a paired **detection hint + MITRE ID**. `recommend` picks the least-noisy feasible technique (prefers `RiskLevel == "low"`).

### Platform probes

| Platform | Probes |
|---|---|
| **Linux** | crontab-user, bashrc, systemd-user (low), systemd-system (root), xdg-autostart, rc-local (root, high), ssh-authorized |
| **macOS** | launchd-user-agent (low), launchd-global-agent (root), launchd-daemon (root, high), login-items, zshrc, crontab-user |
| **Windows** | registry-run-hkcu, registry-run-hklm, schtasks-onlogon, service, wmi-subscription, bits-job, startup-folder (low) |

### Honesty caveat (Windows)

The Windows probe does **not** open the process token to test elevation, so admin-requiring techniques (HKLM Run, service, WMI subscription) are reported **not-feasible with an explicit "elevation not probed" reason** rather than a confident yes. Status: ✅ Done, tested.

## The implant's own legacy install verb (macOS, mac-6)

This section is about the implant's own `persist install`/`remove` case, kept
for backward compatibility with an older controller talking to a current
rascal rather than deleted outright. **It is not what the
console's `persist install <technique>` reaches today** — that verb is
catalogue-driven (above), and the macOS catalogue currently offers only the
two proxy-library techniques, neither of which is a LaunchAgent. If a
controller does reach this legacy path, here is what it does:

`persist install` on macOS installs a **per-user LaunchAgent** (no root):

- **Label** `com.softwareupdate.agent` — deliberately **NOT** under Apple's reserved `com.apple.*` namespace. A `com.apple.*` LaunchAgent whose `ProgramArguments` point at a non-Apple-signed binary outside `/System` is a trivial code-signing-**authority mismatch** (Apple's own agents live in `/System/Library/…` and are Apple-signed). The pre-mac-6 default (`com.apple.security.sessionagent` → `/usr/local/lib/.security/sessionagentd`) hit that mismatch, *and* needed root for `/usr/local`, *and* hid the binary in a dot-dir — three IOCs, now fixed.
- **Install path** `~/Library/Application Support/SoftwareUpdate/` — user-writable and **non-hidden**, consistent with the user-agent model (no root, no dot-dir tell).
- **Activation** uses the modern `launchctl bootstrap gui/<uid>` API, falling back to legacy `load -w` only if that fails; a launchctl rejection is **reported honestly**, never masked as a successful install.
- Secrets are stripped from the persisted `ProgramArguments` (`sanitizeArgs`).

**Honest rest-gaps (warned at install, not silently ignored):**
- The copied binary keeps its **original code signature** (likely unsigned/ad-hoc). An unsigned LaunchAgent target is itself an IOC on modern macOS and may be blocked/logged when spawned — ad-hoc-sign it.
- The label, install path and binary name are **fixed defaults** → cross-deployment **correlation** IOC (same class as the old broadcast-prefix leak); override per engagement.
- A **LaunchDaemon** (root, boot-time, `/Library/LaunchDaemons`) is the higher-privilege alternative and is **not** auto-selected — the default is the quieter, root-free user agent.

Paired detection: `detection/sigma/macos_launchagent_persistence.yml` (plist drop into a launchd search dir + `launchctl bootstrap`/`load`, plus the `com.apple.*`-in-`~/Library` masquerade residual).

## The ledger's cross-process lock (measured on Windows; one gap left, and it is about confidentiality)

Every console-side write to the teardown ledger (`pkg/persist/ledger.go`) is wrapped in a cross-process lock, because the ledger is the ONLY record of what a randomised-name technique installed — unlike `pkg/egress`'s cloud-infrastructure tracking, there is no provider console to fall back on if a row is lost. On unix that lock is a real kernel `flock` (`pkg/persist/filelock_unix.go`). On every other platform `flock` does not exist, and Windows (the Makefile builds `controller.exe`) is a shipped console platform there, not a hypothetical one — so the lock is instead an `O_CREATE|O_EXCL` sidecar file with a bounded spin-retry and a stale-lock steal (`pkg/persist/filelock_spin.go`).

**It has now been run on Windows, and that run was red.** A green `windows-latest` run on the record was made one of four conditions before this lock could stop being described as unix-only, and the condition was unsatisfiable by the CI as it stood: the `build` and `garble` matrices included `windows-latest`, so Windows *compiled* and *vetted*, but the `test` job was ubuntu-only, so nothing was ever *executed* there. It was closed on a real Windows 11 ARM64 host, and the first run found three red tests, two of them genuine defects that eighteen review seats had not caught:

- **`lockFileBySpin` misclassified "held" on Windows.** It treated only `os.ErrExist` as "another holder has it, wait and retry". Windows has two more ways to say the same thing: `ERROR_ACCESS_DENIED` from a *delete-pending* name (a releasing holder's `os.Remove` leaves the name in that state until its last handle closes — the ordinary release race, hit routinely at eight callers and a 20 ms interval) and `ERROR_SHARING_VIOLATION` from a *foreign* holder that opened the file with no share mode. Both were treated as fatal, so a Windows console **failed a ledger write** where a unix console waits 20 ms and succeeds. Mutual exclusion itself was never broken — `maxObservedInside` never exceeded 1 — only the classification was. Fixed by `lockHeld` (`pkg/persist/filelock_retry_{unix,windows,other}.go`), which is deliberately *narrow* on unix and *wide* on Windows, with each file stating why; a classification that is right on one platform and wrong on its neighbour is worse than a uniformly weak one, because nobody can see the asymmetry.
- **The stale-lock-whose-removal-fails test built a premise Windows does not have.** It chmods the parent directory to 0500, which `os.Remove` on unix genuinely refuses — and which on Windows changes nothing, because Go's `os.Chmod` there only toggles the read-only attribute. So the test ran on Windows with its premise silently absent and failed with a message about the bound, which was not what had broken. It is now `//go:build unix`, and its Windows sibling (`filelock_spin_windows_test.go`) constructs the premise the way that platform makes available: `CreateFileW` with `dwShareMode = 0`, which is what an AV scanner, a backup agent or an indexer looks like. That sibling asserts its own premise first, so it cannot pass for the wrong reason.

This also corrects a claim this page used to make. A *live Windows holder* does **not** structurally block the delete: Go's `os.OpenFile` always passes `FILE_SHARE_READ|WRITE|DELETE`, so our own holders share delete, `os.Remove` succeeds, and the block comes one step later at the next open. Only a non-Go holder with no share mode blocks the removal itself.

The green run is **reproducible without the lab in METHOD, but it has only ever happened by hand**, and the difference matters. `.github/workflows/ci.yml`'s `test-windows` job runs `./pkg/persist/`, `./pkg/persistwire/`, `./pkg/command/` and `./pkg/dllhunt/` on `windows-latest`, and a second step fails the job unless each Windows-only test appears in the log as a pass by name — a build-tag mistake would otherwise compile them out and leave `go test` exiting 0 with nothing to show it. **That job has never executed**, because no GitHub Action can run on this repository at present (Ruling R153). So the whole of this project's Windows evidence is one attended hand-run on one ARM64 host: `pkg/persist` 208 pass / 1 skip / 0 fail, `pkg/persistwire` 37 / 0 / 0, `pkg/dllhunt` 19 / 2 / 0, and `pkg/command` 330 pass / 6 fail, whose failures became rulings R149–R152. By this project's own standard — "a number that exists only on one machine is not a measurement" — that is a measurement with a stated ceiling, not continuous coverage, and anything claiming CI covers Windows is wrong until Actions are available.

**The rest-gap that is left** is narrower than the one this section used to describe, and it is about confidentiality rather than correctness. `OpenFileLedger` opens the file 0600; Windows does not honour a POSIX mode, and the measured result there was **0666**. The row list names every host carrying this engagement's persistence and where it is. In practice a path under the user profile inherits an owner-only NTFS ACL, so the file is probably not readable by other users — but "probably, by inheritance" is not "this code made it private", and only one of those is worth writing down. `golang.org/x/sys/windows` is already a dependency, so setting a real DACL is reachable work; it is not done. `TestLedgerFileModeIsNotPrivateOnWindowsWhichIsAStatedGap` guards the gap in both directions: it passes today and names it, and it goes **red** the day someone closes it, pointing at this paragraph and at `controller/cmdhelp.go`'s `persist` note.

Usage: `persist` for the live catalogue and the full verb list, `persist probe` for the legacy read-only check (see [Command Reference](Command-Reference.md)). Probing is read-only by design; installation of a chosen catalogue technique is a separate, explicit operator action, and the console's own ledger — never the probe — is what a teardown should trust.

_Source: `pkg/persist/` (catalogue, lifecycle, ledger, evidence tier), `controller/persist_ops.go` (console dispatch), `pkg/command/persist_probe*.go` and `pkg/command/persist.go` (implant-side probe and the legacy install)._
