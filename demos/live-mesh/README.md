# Live-mesh demo (`docker-live-demo.sh`)

The single-operator end-to-end demo: an **operator node** (rascal + controller
graph UI + socat bridge) plus *N* rascal peers on a shared Docker network, using
**DHT bootstrap** discovery (mDNS multicast is unreliable inside Docker). This is
the fastest way to see the console + mesh without touching real targets.

On every start it generates a **fresh Ed25519 operator signing keypair**, bakes
the **public** key into the rascal/controller binaries (so runtime morphing +
`morph verify` work without any key baked into source), and prints the keypair +
a ready-to-paste `morph verify` command.

**Web-UI login is automatic.** That same private key *is* the operator login key
(its public half is the baked `signing.publicKeyB64`). The demo writes it to
`/op.key` inside the operator container (mode `600`, off the process argv) and
auto-runs the controller's `sign` command, so the graph UI comes up **already
signed in** — OpSec-gated actions are unlocked without any manual step. The
private key is also printed to the terminal, so you can paste it into the UI's
sign-in (or `sign <b64>` in the REPL) from another controller if you want.

## Files

| File | What |
|------|------|
| `docker-live-demo.sh` | The demo (bash — Linux/macOS). |
| `docker-live-demo.ps1` | **Real PowerShell twin** (Docker Desktop on Windows). |
| `docker-live-demo-windows.ps1` | Windows-native variant that auto-detects a free graph-UI port (Hyper-V reserves large port ranges) — see [`WIN11-HYPERV.md`](WIN11-HYPERV.md) for the full manual Hyper-V VM walkthrough (bare rascal, no Docker). |

## Run

```bash
# Linux / macOS
./demos/live-mesh/docker-live-demo.sh start     # build + mesh + graph UI
./demos/live-mesh/docker-live-demo.sh status
./demos/live-mesh/docker-live-demo.sh sign      # print the morph-verify helper
./demos/live-mesh/docker-live-demo.sh stop
```

```powershell
# Windows (Docker Desktop)
.\demos\live-mesh\docker-live-demo.ps1 -Action start
# or, for auto-port-detection on Hyper-V hosts:
.\demos\live-mesh\docker-live-demo-windows.ps1 -Action start
```

Then open **http://127.0.0.1:8666**.

## Env knobs (same names in the bash + PowerShell twins)

| Var | Default | Effect |
|-----|---------|--------|
| `DOCKER` | `docker` | docker CLI path. |
| `NODES` | `4` | number of rascal peers. |
| `AMD64_NODES` | `2` | how many of `NODES` run `linux/amd64` (test native amd64 BOFs on an ARM host; falls back to all-native if emulation is unhealthy). |
| `PORT` | `8666` | host port for the graph UI. |
| `MESH_PSK` | `demo-mesh-psk-for-store-encryption-32b` | PSK shared by **every** container in the mesh (libp2p pnet key, PSK-derived topics/rendezvous, encrypted controller store). Must be identical on operator + peers. |
| `MORPH_PUB` / `MORPH_PRIV` | *(generated)* | reuse a fixed keypair. |
| `BUSYBOF=1` | off | build the rascal **with cgo** + embed the BusyBOF `.o` objects (so `busybof` works). Auto-picks a cgo cross-compiler (GNU cross-gcc / plain gcc / `zig`); glibc/debian base image. Falls back to the static build with a warning if none. |
| `VNC_NODE=1` | off | add a cgo `vnc-target` node with a headless Xvfb desktop — the in-mesh analogue of the standalone [`../vnc-bof/`](../vnc-bof/) demo. |

## Honesty note

The default (non-`BUSYBOF`) build is **static / CGO_ENABLED=0**, which has **no
ELF BOF loader** (`pkg/bof/loader_linux.go` is `linux && cgo`). Use `BUSYBOF=1`
(or the standalone VNC demo) to get a rascal with the loader compiled in.

## Leave-no-trace

`stop` removes the containers + network. Build artifacts and the generated
keypair live under the gitignored `bin/docker-demo/`.
