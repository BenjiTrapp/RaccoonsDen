# Demos

Each demo lives in its own folder with a README describing what it shows and how
to run it. Demos are **authorized-lab** and stand up their own Docker containers
or seed a local store, so none of them attack a real target.

**One exception, and it is not self-contained:** `loginclone/`'s E2E test clones
a login page with headless Chrome and runs tenant discovery against it, and the
default `DOMAIN` is **`microsoft.com`**. That is read-only reconnaissance rather
than an attack, but it leaves the public internet — and a request from your IP in
someone else's logs. Point `DOMAIN` at infrastructure you are authorized to probe
before running `loginclone-demo.sh test`.

Most demos ship **both bash and PowerShell**. Where a demo is small and portable
the `.ps1` is a **real port**; where it is a large Linux-container orchestration
the `.ps1` is a **thin wrapper** that forwards to the tested `.sh` via WSL /
Git-Bash (this project never ships untested "native" PowerShell — see each
folder's README). `loginclone/` is bash-only.

| Folder | Demo | What it shows | PowerShell |
|--------|------|---------------|------------|
| [`evasion-builder/`](evasion-builder/) | Evasion Profile Builder pipeline | End-to-end drive of the controller's Evasion Builder web API: profiles → analyze (rest-gaps) → **containerized build** (Docker `kitgen`) → SSE stages → signed artifact + OPSEC string check. | real port |
| [`live-mesh/`](live-mesh/) | Single-operator live mesh | Operator node (rascal + controller graph UI) + *N* peers on a DHT-bootstrapped Docker mesh; fresh baked signing key + `morph verify`. | real twin(s) |
| [`loginclone/`](loginclone/) | Login Clone → BITB → Evilginx | The credential-phishing pipeline on one Docker network (`lc-operator` + `lc-evilginx`): clone a login page with headless Chrome → generate an Evilginx phishlet → wrap it in a Browser-in-the-Browser frame → collect at the loot endpoint. Evilginx loads the phishlet from a loopback config, which proves it is syntactically valid, **not** that the AiTM relay works. Reaches the public internet (see above). | none (`.sh` only) |
| [`multi-operator/`](multi-operator/) | Multi-operator collaboration | Two authenticated operators + relay peers on one PSK-private mesh; op-to-op chat + presence roster (`pkg/opchat`); optional VNC + isolated-segment pivot nodes. | thin wrapper |
| [`rdp-mesh/`](rdp-mesh/) | RDP + VNC through the mesh | A desktop host with **no implant on it**, in a segment the operator cannot route to, reached through a pivot rascal — RDP in the console's viewer (`peer=` opens the `forward` itself) and VNC on the same desktop via `forward` + bind mode. Target is xrdp + x11vnc on Debian, so **no Windows needed**; `smoke` proves both protocols headless. | thin wrapper |
| [`vnc-bof/`](vnc-bof/) | In-memory VNC-server BOF | Watch the in-memory RFB/VNC BOF live in the browser — X11 capture + XTest input from a cgo rascal, nothing on the target's disk. | thin wrapper |
| [`report-engine/`](report-engine/) | Report engine (RaccoonWriter) | The engagement's **deliverable**: a clean-room LaTeX project in the encrypted store, with the findings register, Attack Flow, Threat Box, notepad **and its screenshots**, ATT&CK tally and phase plan injected by one Sync — captured as six stills and a film. No target, no egress. | thin wrapper |
| [`reporting-seed/`](reporting-seed/) | Reporting / dossier seed | Seed an engagement's encrypted store with a realistic fictional dossier so the Engagement / Report / Threat Profile / Attack Flow tabs render with no target. | real port |
| [`smb-browser/`](smb-browser/) | SMB Browser + `smb` command | A Linux **Samba** target (no Windows needed) + operator + optional pivot rascal; drive the `/smb` dual-pane browser and the stateful `smb` REPL session — connect/shares/ls/cat/get/put/mkdir/rm over NTLMv2 + pass-the-hash, from the operator (`__controller__`) or through a peer. | thin wrapper |

## Conventions

- **Docker:** set `DOCKER=/path/to/docker` if `docker` is a `sudo docker` alias.
  On macOS, Docker Desktop only shares `/Users` — the demos account for this.
- **Leave-no-trace:** every demo's `stop` (or the seed's idempotent re-run)
  removes what it created; build artifacts + generated keys land under the
  gitignored `bin/<demo>/`.
- **Keys are generated per run** and printed to the terminal (loopback-only for
  the evasion builder); nothing is baked into source.

Non-demo helper scripts (build / test / start) live under [`../scripts/`](../scripts/).
