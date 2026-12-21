# SMB Browser demo

Test the **SMB Browser** web card (`/smb`) and the stateful **`smb`** command
against a real SMB server — **no Windows required**. SMB is protocol-only, so a
Linux **Samba** container is a fully valid target, and the client speaks
**NTLMv2 / pass-the-hash** (exactly what Samba serves out of the box).

## What it stands up

Three containers on their own Docker network (`smb-demo-net`):

| Container | Role |
|-----------|------|
| `smbtarget` | Samba server. Share **`share`**, user **`demo` / `Passw0rd!`**, seeded with `README.txt`, `loot/passwords.txt` (fake creds), `reports/blob.bin` (256 KiB, for a get→put byte-match). |
| `smb-operator` | rascal + controller graph UI. The SMB Browser is at `http://127.0.0.1:8666/smb`. |
| `smb-pivot` | second rascal on the same net (optional, `PIVOT=1`). Lets you dial SMB **through a peer** instead of from the operator host. |

A fresh Ed25519 operator keypair is generated per run, its public half baked
into the binaries, and the graph UI auto-signed in with the private half (that
same key is your web-UI / REPL login).

## Run

```bash
# macOS with a docker alias → set DOCKER; otherwise just run it:
DOCKER=/opt/homebrew/bin/docker ./demos/smb-browser/smb-demo.sh start
./demos/smb-browser/smb-demo.sh status
./demos/smb-browser/smb-demo.sh creds     # reprint creds + the NT hash (PtH)
./demos/smb-browser/smb-demo.sh stop
```

Windows: `./demos/smb-browser/smb-demo.ps1 start` — a **thin wrapper** that runs
the tested `.sh` via WSL / Git-Bash (this project never ships untested "native"
PowerShell; see [`../README.md`](../README.md)).

Env overrides: `PORT` (default 8666), `PIVOT` (default 1 — set `0` to skip the
pivot rascal), `SMB_USER` / `SMB_PASS`, `ARCH`, `DOCKER`, `MESH_PSK` (shared by
the operator and pivot rascal; defaults to `smb-demo-psk`).

## Auto-fill (one-click prefill)

Don't want to copy fields by hand? `creds` and `prefill` **auto-gather** the
live connection details (host, the pivot's IP + peer ID, user, password, NT
hash) straight from the running containers and print ready-to-click URLs:

```bash
./demos/smb-browser/smb-demo.sh prefill    # just the links
./demos/smb-browser/smb-demo.sh creds      # cred table + the links
```

Each link opens `/smb` with the connect bar **already filled and auto-connected**
— one for the **👑 Controller** path and one for the **smb-pivot** peer path.

**In the floating card** (Tools ▾ → 🗂 SMB Browser) the same presets are one
click away: a **⚡ Prefill** button appears in the card header (👑 Controller /
smb-pivot). It is *dynamic* — the button only shows when the controller has
presets (the demo seeds them at launch via `RD_SMB_PREFILLS`), it re-fetches
every time you open the card, and it applies a preset's node **only if that peer
is currently in the topology** (otherwise it just fills the creds and lets you
pick a live node). A plain build has no presets, so the button stays hidden.
The connection details ride in the URL **`#` fragment**, which the browser never
sends to the server (so the throwaway lab secret stays out of the controller
request log), and the page **wipes the hash from the address bar** the moment it
reads it. For **pass-the-hash**, swap the `secret=` value in the link for the NT
hash `creds` prints. (Real engagements: don't paste real creds into a URL — this
is a lab convenience for throwaway creds.)

## Drive it

1. Open **http://127.0.0.1:8666/smb** (or Tools ▾ → 🗂 SMB Browser).
2. In the **left (SMB) pane**, pick a node:
   - **👑 Controller** — the operator dials SMB directly (`__controller__`;
     egresses the operator's own IP).
   - **smb-pivot** — the rascal dials SMB from *inside* the network (the pivot
     path; the controller relays `send <peer> "smb …"`).
3. Connect bar: **Host** — for **👑 Controller** use `smbtarget`; for the
   **smb-pivot** peer use the **IP** (`smb-demo.sh creds` prints it). A peer
   rascal resolves the SMB host over **DoH cover-DNS** (by design) and therefore
   can't see Docker-internal names — a real engagement has real DNS, so this is
   only a lab quirk. **User** `demo`, **Secret** `Passw0rd!` (or paste the **NT
   hash** from `smb-demo.sh creds` to exercise **pass-the-hash**), **Scope**
   `smbtarget`.
   - The scope field is load-bearing: write/destructive ops (`put`/`mkdir`/`rm`/
     `rmdir`/`mv`) are **default-deny** unless the target is in scope. Leave it
     empty and a write still runs, but with a warning (warnings-not-refusals).
4. Pick the **`share`** share → browse. Try: `cat README.txt`, open
   `loot/passwords.txt`, **get** `reports/blob.bin` into the right FS pane, edit
   it, **put** it back, `mkdir` a folder, `rm` a file.

### REPL alternative (stateful session)

```
docker exec -it smb-operator controller
# then (1st arg is the NODE: __controller__ for a direct operator dial,
#        or a <peer-id> to pivot the SMB dial through that rascal):
smb connect __controller__ smbtarget demo 'Passw0rd!' --scope smbtarget
smb shares
smb use share
smb ls
smb cat README.txt
smb get reports/blob.bin ./blob.bin
smb put ./blob.bin reports/blob-copy.bin
```

## Honest scope

- **NTLMv2 / pass-the-hash only — no Kerberos** (go-smb2's `Initiator` interface
  is unexported; documented rest-gap). Use the krb relay / SOCKS path for
  ticket-based access.
- Write/destructive ops are **E2E-verified against this Samba target**, but a
  hardened **SMB3-signing/-encryption** server may behave differently.
- A **`__controller__`** dial originates from the operator's own IP, not a
  pivot — choose the `smb-pivot` peer to originate from inside the net.

## Leave-no-trace

`stop` removes all three containers and the `smb-demo-net` network. Build
artifacts and the generated keypair live under the gitignored `bin/smb-demo/`.
