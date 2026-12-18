# Multi-operator demo (`demo_multiplayer.sh`)

Brings up **two operators** — each a rascal daemon + controller graph UI, signed
in with its **own** Ed25519 operator key — plus *N* relay-only rascal peers on a
shared, PSK-private mesh (DHT bootstrap discovery). It is the two-operator
companion to [`../live-mesh/docker-live-demo.sh`](../live-mesh/), built to show
the **multi-operator collaboration plane** (`pkg/opchat`): operator-to-operator
chat + a live presence roster, with **both** operators authenticated, verified
handles (M1), and the operator-only sealed chat *relayed but unreadable* by the
rascals.

On every start it generates a **fresh Ed25519 keypair per operator**, bakes both
public keys (comma-separated) + a `KID→label` registry into the binaries, and
prints both keypairs. Each operator gets its own graph UI — **alice** on
`$PORT_A` (8666), **bob** on `$PORT_B` (8667) — so you can watch the shared
chat/roster from both sides at once. It also seeds a demo engagement dossier
(`demo-nordbruecke`) into **both** stores so the ATT&CK Coverage matrix and the
engagement/report cards are populated on first load.

## Files

| File | What |
|------|------|
| `demo_multiplayer.sh` | The demo (bash — the tested reference path). |
| `demo_multiplayer.ps1` | **Thin wrapper**: runs the `.sh` via WSL / Git-Bash on Windows (see honesty note below). |

## Run

```bash
# Linux / macOS
./demos/multi-operator/demo_multiplayer.sh start     # build + mesh + both graph UIs
./demos/multi-operator/demo_multiplayer.sh status    # peers, keys, graph URLs
./demos/multi-operator/demo_multiplayer.sh keys       # re-print both operator keypairs
./demos/multi-operator/demo_multiplayer.sh stop       # teardown
```

```powershell
# Windows (forwards to the bash script through WSL or Git-Bash)
.\demos\multi-operator\demo_multiplayer.ps1 start
```

Then open **http://127.0.0.1:8666** (alice) and **http://127.0.0.1:8667** (bob),
and use the chat / presence roster in each console.

## Env knobs

| Var | Default | Effect |
|-----|---------|--------|
| `DOCKER` | `docker` | docker CLI path (bypass a `docker`→`sudo docker` alias). |
| `NODES` | `3` | number of relay-only rascal peers. |
| `PORT_A` / `PORT_B` | `8666` / `8667` | host ports for the two operator graph UIs. |
| `PSK` | *(generated)* | mesh pre-shared key. |
| `ARCH` | host arch | target arch (`amd64`/`arm64`). |
| `SEED_ENGAGEMENT` | `demo-nordbruecke` | dossier seeded into both stores; set `""` to launch bare. |
| `OPA_PUB`/`OPA_PRIV`, `OPB_PUB`/`OPB_PRIV` | *(generated)* | reuse fixed operator keypairs. |
| `VNC_NODE=1` | off | add a cgo `vnc-target` node with a headless Xvfb desktop so the in-memory VNC-server BOF has a real X session to drive (either operator can task it). Needs a cgo cross-compiler (GNU cross-gcc or `zig`); skipped with a warning if none. |
| `VNC_GEOMETRY` | `1280x800x24` | Xvfb geometry on the VNC target. |
| `SEGMENT_NODE=1` | off | add an **isolated second network** (`raccoon-segment`) with its own VNC target that has **no direct route** to the operators — reachable only through a dual-homed `pivot` rascal (`--relay`) + `--auto-relay` circuit. Demonstrates the mesh-first pivot / self-healing story (P1/P3) across a real network boundary. Same cgo requirement; independent of `VNC_NODE`. |
| `SEGMENT_NETWORK` | `raccoon-segment` | name of the isolated segment network. |

## Recon ▸ Screenshots (gowitness)

The demo image now bakes in **gowitness** (SensePost, GPL-3.0 — cross-built from
upstream at image-build time, *not* vendored) plus **Chromium**, so the controller's
**Recon ▸ Screenshots** pipeline is usable straight out of the box. Because the
controllers run as root inside the containers, Chromium's sandbox is disabled via a
thin `/usr/local/bin/chromium-nosandbox` wrapper (`--no-sandbox --disable-dev-shm-usage`),
and the controller is pointed at both via image `ENV`:

| Var | Value in-image | Effect |
|-----|----------------|--------|
| `RD_WITNESS_BIN` | `/usr/local/bin/gowitness` | gowitness path the controller shells out to (else resolved on `PATH`). |
| `RD_WITNESS_CHROME` | `/usr/local/bin/chromium-nosandbox` | Chrome/Chromium binary gowitness drives (the root-safe wrapper). |

Both are **controller-only** hooks (`controller/witnessapi.go`); the rascal never
reads them. The build is **best-effort, fail-honest** like the `zig` layer: if the
gowitness cross-build or the `apk add chromium` fails, the image still comes up and
Screenshots just reports *"gowitness not found"* / no browser instead of breaking.
The start banner prints which state you're in. Rendering a page is **active probing**
(it runs the target's JS and shows up in its logs) — see the card's honesty caveats.

## Honesty note — the `.ps1` is a wrapper, not a native port

`demo_multiplayer.sh` is a large Docker + buildx + multi-arch orchestration
script. A hand-written native PowerShell reimplementation could not be tested on
the reference host (darwin/arm64), and this project does **not** ship untested
"native" PowerShell. So on Windows the `.ps1` runs the **same** battle-tested
bash script through **WSL** or **Git-Bash** (Docker Desktop is shared, so
containers come up identically). Install one of: `wsl --install`, or Git for
Windows. All args and the env vars above pass straight through.

## Leave-no-trace

`stop` removes every container + the demo network(s). Build artifacts and the
generated keypairs live under the gitignored `bin/multiplayer-demo/`.
