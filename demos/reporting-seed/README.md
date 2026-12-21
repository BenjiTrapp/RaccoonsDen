# seed-demo-data.sh — seed an engagement's reporting store with a demo dossier

The **reporting counterpart** to the live/docker demo scripts. Where
`docker-live-demo.sh` seeds a live **mesh** (peers you can task), this seeds an
engagement's **encrypted store** so the graph UI's data-driven tabs —
**Engagement**, **Report**, **Threat Profile** and **Attack Flow** — render a
realistic dossier out of the box, with no target and no detonation.

On a terminal with no explicit choice, the script first **asks** whether to just
seed (headless) or seed **and** open the graph UI (interactive) — skip the prompt
with `--view` / `--seed-only` (`.sh`) or `-View` / `-SeedOnly` (`.ps1`).

```bash
./demos/reporting-seed/seed-demo-data.sh                 # seed "demo-nordbruecke" (asks: seed-only vs open UI)
./demos/reporting-seed/seed-demo-data.sh -n my-engmt     # custom engagement name
./demos/reporting-seed/seed-demo-data.sh --view          # seed, then launch the graph UI (no prompt)
./demos/reporting-seed/seed-demo-data.sh --seed-only     # seed only, no prompt (headless / CI)
```

```powershell
# Windows — a REAL port (the whole flow is `go run` / `go build`, identical on Windows)
.\demos\reporting-seed\seed-demo-data.ps1
.\demos\reporting-seed\seed-demo-data.ps1 -Engagement my-engmt
.\demos\reporting-seed\seed-demo-data.ps1 -View
.\demos\reporting-seed\seed-demo-data.ps1 -SeedOnly
```

## How it works

`cmd/seeddemo` opens `<engagement>/store.db` **directly** and writes through the
store's own upsert methods — no running rascal, controller or HTTP endpoint is
involved. The store is the adiantum-encrypted, per-engagement SQLite DB
(`pkg/store`); its key is derived from `$MESH_PSK`
(`keyderiv.Key32($MESH_PSK, "store/v1")`), exactly as the controller derives it.

Because the seeder uses the store's public API, everything it writes reads back
identically through the controller, the web-UI store API, and the engagement
`report` generator.

## Caveats (read these)

- **Same PSK to read it back.** The store is encrypted with a key derived from
  `$MESH_PSK`. Launch the controller with the **same** PSK or the DB is an
  opaque blob:
  ```bash
  MESH_PSK=<same-psk> controller --graph -engagement demo-nordbruecke
  ```
  The script prints the PSK it used (default `demo-engagement-psk-2026`; override
  by exporting `MESH_PSK` before running).
- **`--view` needs a local rascal, full stop.** The controller connects to a
  running rascal over its PSK-derived IPC socket *before* it starts anything
  else, and exits with `✗ No running rascal found` when there is none — the
  graph server never comes up, so the read-only tabs are not reachable either.
  An earlier version of this note claimed they render "regardless"; they do not.
  Start a rascal with the SAME PSK first:
  ```bash
  MESH_PSK=<same-psk> rascal -doh "" &
  MESH_PSK=<same-psk> controller --graph -engagement demo-nordbruecke
  ```
  Only the live command REPL additionally needs a peer; the tabs themselves read
  the seeded store once the controller is up.
- **Fictional data only.** Every value (client *Nordbrücke Finanz AG*, findings,
  credentials, threat actors) is invented demo content for an authorized-lab
  walkthrough. The seeded "harvest findings" include fake cleartext credentials
  (`SetPersistFull` is enabled) purely so the Findings view has something to show.
- **Idempotent.** Clients / plan / threat group / actors / attack-flow are
  upserts; report findings are rebuilt each run; harvest findings and audit
  events are seeded only when their tables are empty. Re-running is safe.
- **Encrypted at rest.** The DB has no `SQLite format 3` magic and no readable
  strings — verify with `strings store.db | grep Nordbrücke` (returns nothing).

## What gets seeded

A fictional **TIBER-EU red-team engagement** against *Nordbrücke Finanz AG*:

| Surface | Content |
|---|---|
| **Client** | Nordbrücke Finanz AG (Hamburg) + 2 contacts (CISO, SOC Lead) |
| **Plan / timeline** | charge code, type, scope, objectives, and the 4-phase Preparation→TI→Red-Team→Closure schedule |
| **Report findings** | 5 writeups across every severity (Kerberoasting *critical* → EDR-blocked-dump *info/positive*) |
| **Harvest findings** | 3 collected items (NETLOGON script cred, kerberoast hash, VPN cookie) |
| **Threat group** | CTI dossier "Advanced Persistent Racoons" (APR-1), modeled after FIN7/Carbanak — aliases, sectors, tools, CVEs, TTPs |
| **Threat actors** | 2 personas (Intrusion Operator, Initial Access Broker) with Capability/Intent + needs/obstacles |
| **Attack flow** | 6-node / 6-edge graph: Phishing → Valid Account → Kerberoast → Lateral → Tier-0 → SWIFT objective |
| **Audit trail** | 6 events (engagement start, spearphish, harvest, recon, lateral, EDR detection) with ATT&CK TTPs |
