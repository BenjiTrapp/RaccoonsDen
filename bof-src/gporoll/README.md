# gporoll — Group-Policy / policy-rollout BOF

Rolls out machine-policy (administrative-template) settings on a Windows host by
writing the registry values that back them under `HKLM`. `gpedit.msc` and domain
Group Policy both just write these same `HKLM\SOFTWARE\Policies\...` values
(`registry.pol` → registry), so writing them **is** the rollout — no domain,
SYSVOL or `gpupdate` needed.

**First shipped policy set: disable Microsoft Defender Antivirus**, staged to
mirror the documented manual procedure (Tamper Protection → real-time protection
→ Defender), with a read-only status mode and a leave-no-trace revert.

## Usage

```
args: <action>        # default: status
```

| Action | Effect |
|--------|--------|
| `status` | Read-only. Reports Tamper Protection state + current Defender policy values. **Run this first.** |
| `rtp-off` | Stage 1 — *Turn off real-time protection*: `Real-Time Protection\DisableRealtimeMonitoring=1` (+ behavior / on-access / scan-on-enable). Reboot after. |
| `defender-off` | Stage 2 — *Turn off Microsoft Defender Antivirus*: `DisableAntiSpyware=1`. Reboot after. |
| `all` | Write both stages at once. |
| `revert` | Delete all the values again (leave-no-trace). |

### Generic — apply *any* registry-backed policy

The Defender preset above is just one baked-in policy set. The generic actions
roll out **any** administrative-template (ADMX) policy by writing its backing
value, across **HKLM** (machine) and **HKCU** (user), in **DWORD** or **string**
form — same write / verify pattern, no domain needed:

| Action | Args | Effect |
|--------|------|--------|
| `set` | `<HKLM\|HKCU> <subkey> <name> <dword\|sz> <data>` | Create-or-open the key, write the value, then re-read to verify it stuck. `dword` data is decimal or `0x`-hex; `sz` data is a literal string. |
| `get` | `<HKLM\|HKCU> <subkey> <name>` | Read a value (DWORD or REG_SZ), decoded. |
| `del` | `<HKLM\|HKCU> <subkey> <name>` | Remove a value (leave-no-trace; silent if absent). |

Examples — the controller packs the arguments for you (everything after `--`);
quote the subkey so a space like `Windows Defender` stays one token:

```
# Disable Windows Update auto-install (Computer\...\WindowsUpdate\AU!NoAutoUpdate)
armory exec gporoll -- set HKLM "SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" NoAutoUpdate dword 1
armory exec gporoll -- get HKLM "SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" NoAutoUpdate
armory exec gporoll -- del HKLM "SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" NoAutoUpdate

# Same via the ad-hoc object loader (entry `go`, then `--`, then the args)
bof bof-src/gporoll/gporoll.coff.x64.o go -- rtp-off

# A per-user (HKCU) string-valued policy
armory exec gporoll -- set HKCU "SOFTWARE\Policies\Microsoft\Windows\Explorer" NoRun sz "1"
```

> Only **registry-backed** GPO classes (Administrative Templates, under
> `\SOFTWARE\Policies\`) are reachable this way. Security Settings, software
> install, logon/startup scripts, preferences and firewall rules are separate
> client-side extensions (secedit / LSA / etc.) and are **out of scope** — they
> are not registry values. See rest-gaps.

Recommended flow, matching the manual steps:

```
# 0. disable Tamper Protection OUT-OF-BAND first (see rest-gaps — not scriptable)
gporoll status          # confirm TP=disabled before proceeding
gporoll rtp-off         # then reboot the host
gporoll defender-off    # then reboot again
gporoll status          # verify both values stuck
```

Every run prints the Tamper Protection state up front and, after a write,
re-reads the values so you can see whether they actually stuck (if TP is on, the
AV service silently reverts them — the verify line calls that out).

## Build

```bash
./build.sh    # -> gporoll.coff.x64.o
```

Run it like any local COFF through the in-memory object loader:
`bof bof-src/gporoll/gporoll.coff.x64.o go <action …>`, or stage it into the
armory (`kitgen armory add gporoll --file … --os windows --arch x64`) and
`armory exec gporoll <action …>`. (`run --bof` is a *different* path — direct
native-program exec, not the COFF loader — so use `bof`/`armory exec` here.)

Arguments are the logical vector shown above (`<action> [hive subkey name …]`).
Put them after `--` and the controller packs the single BeaconData token for you
(see `controller/bofpack.go`): bare tokens are strings, or prefix with `i:` (int32),
`s:` (int16), `b64:` / `file:` (binary blob). Every gporoll argument is a string,
so no prefixes are needed. Without `--`, the legacy single pre-packed base64 token
still works.

Verified clean: externals are only the Beacon API (`__imp_Beacon*`) and the
`__imp_ADVAPI32$*` registry imports the COFF loader resolves (`RegCreateKeyExA`,
`RegOpenKeyExA`, `RegSetValueExA`, `RegQueryValueExA`, `RegDeleteValueA`,
`RegCloseKey`). No `memset`/`memcpy`/`__chkstk`/`__stack_chk` leakage
(freestanding build). No attribution strings in the object.

## Rest-gaps (honesty contract)

- **Tamper Protection (Windows 1909+) is the gate, and it is NOT scriptable.**
  While TP is on, Defender guards its own settings and these policy writes are
  **ignored / reverted** by the AV service. TP **cannot** be turned off from
  userland — there is no registry / script / PowerShell / GPO path; only the
  Windows Security UI (interactive) or Intune/MDM can. This BOF **reads and
  reports** TP; it deliberately does not pretend to disable it. Disable TP
  out-of-band, then run the stages.
- **`DisableAntiSpyware` is ignored on Win10 2004+/Win11 *client* builds** even
  via GPO (Microsoft removed its effect for client SKUs). It still applies on
  **Server** SKUs / older builds, or with TP off. Stage 2 writes it anyway (it is
  the literal GPO) and prints this caveat.
- **Requires admin/SYSTEM** — `HKLM\SOFTWARE\Policies` is not writable
  unprivileged (`access denied` is surfaced explicitly).
- **Reboot required** for either stage to take full effect. A BOF neither reboots
  the host nor toggles UI; the operator drives those (that is the documented
  procedure).
- **Generic `set`/`get`/`del` cover registry-backed policy only** — Administrative
  Templates under `\SOFTWARE\Policies\` (HKLM/HKCU). The other GPO client-side
  extensions (Security Settings, software install, scripts, preferences, firewall)
  are **not** registry values and are deliberately unreachable here.
- **Value types: DWORD and REG_SZ only.** `get` decodes DWORD / REG_SZ (and
  REG_EXPAND_SZ as a string); other types are reported but not decoded, and a
  REG_SZ longer than 511 bytes is not printed. `set` writes DWORD or REG_SZ —
  no QWORD / MULTI_SZ / binary. This covers the ADMX policy surface (those two
  types back essentially all administrative-template policies).
- **Generic `set`/`get`/`del` are Execute-verified** — detonated live through the
  real COFF loader (`bof.Run`) on Win11 26200 ARM64 / x64-emulation against a
  scratch `HKCU` key: write → read-back → independent `reg query` (0x1000) →
  delete → confirm-gone, all correct (E2E Test 8). The live run also surfaced and
  fixed an LLP64 `%lu` width bug in the loader's BeaconPrintf (commit `caa3b1e`).
- The **Defender-disable *effect*** (the `rtp-off`/`defender-off`/`all` presets
  writing the HKLM policy hive) is **not** detonated — behaviour there is per the
  documented Defender policy contract, not an E2E claim.

## Detection

Paired rule: [`detection/sigma/defender_policy_disable_windows.yml`](../../detection/sigma/defender_policy_disable_windows.yml).

- **Registry (highest fidelity, stock Sysmon EID 13):** a value set on
  `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware` or
  `…\Real-Time Protection\DisableRealtimeMonitoring` (and siblings) → `1`.
  Legitimate rollout comes from a GPO client-side extension / `gpsvc`; a write
  from an arbitrary process is the tell.
- Defender's own `Microsoft-Windows-Windows Defender/Operational` event **5001**
  (real-time protection disabled) / **5010**/**5012** (scanning disabled).
- Tamper-Protection **read** access to `…\Windows Defender\Features` from a
  non-AV process is a weak-but-useful pre-cursor signal.
