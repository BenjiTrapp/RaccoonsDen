# Operator Playbooks

Task-oriented workflows for Raccoon's Den. Each playbook chains together **only
commands that actually exist** (controller REPL + `kitgen`) into an end-to-end
flow. Where a capability is not yet wired up, it is noted as a **rest-gap** —
no playbook describes a feature that does not exist (honesty contract).

## ⚖️ Authorization

These flows are intended **exclusively** for authorized red-team engagements,
CTFs, and lab/training environments. Active and loud steps
(spray, relay, WinRM, `--dump-secrets`, DaemonSet deploy) are marked as such
and belong in a documented scope window. No step targets third parties without
authorization.

## Secrets Hygiene (applies to all playbooks)

Never pass passwords/hashes/tokens as argv cleartext — every credential command
accepts `-env`, which reads the value from an environment variable:

| Variable | Used by |
|---|---|
| `$MESH_PSK` | Wire key for dead-drops, LoTS, `rotate-psk` |
| `$LOTS_TOKEN` | LoTS backend token (Slack/Sheets/Notion/MS-Graph/Dropbox/S3) |
| `$RD_SMB_CRED` | SMB recon / `netshare-search` / `recon smb` |
| `$RD_SPRAY_PASSWORD` | `spray` |
| `$APP_SYNC_KEY` | Operator signing (`sign`) |

## Engagement Bracket (recommended around every playbook)

Run everything inside an isolated engagement, so that the audit log stays
separate and a redacted report falls out at the end:

```sh
kitgen engagement new acme-2026 --scope 10.0.0.0/8,192.168.0.0/16
kitgen engagement use  acme-2026
# … start controller/rascals with  -engagement acme-2026  …
# … run the playbook …
kitgen engagement close acme-2026
kitgen report generate --engagement acme-2026 --format markdown --out acme-2026.md
```

## The Playbooks

| # | Playbook | Purpose |
|---|----------|-------|
| 1 | [initial-access.md](initial-access.md) | Foothold + resilient bootstrap (dead-drop cascade), scope-gated SSH deploy, persistence, morphing |
| 2 | [ad-attack-socks5.md](ad-attack-socks5.md) | AD recon & lateral movement through the mesh SOCKS5 pivot (proxychains + NetExec/impacket, Kerberos-over-TCP) |
| 3 | [lots-exfiltration.md](lots-exfiltration.md) | Stealth exfiltration & asynchronous C2 over Living-off-Trusted-Sites |
| 4 | [cleanup-exit.md](cleanup-exit.md) | Remove persistence, purge binaries, key rotation, close engagement + report |

## Method Playbooks (how the work gets done)

The playbooks above are **engagement** workflows. The working method itself —
how a design is chosen, how a threat model is produced, why no technique ships
without its detection, what makes a test worth having, and which quality gate
actually ran — lives one level down in [`method/`](method/README.md). Each of
those opens with a `PART 0: VERIFIED CURRENT STATE` drift check.

## Detection Awareness

Every offensive command has a paired blue-team rule under `detection/`
(see `detection/README.md`). At the loud steps, the playbooks reference the
rule that fires there — use this in purple-team mode to verify that the
detection triggers.
