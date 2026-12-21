# VNC-server BOF demo (`vnc-bof-demo.sh`)

Spins up a Docker mesh that lets you **watch the in-memory VNC-server BOF live in
your browser**: the BOF opens a full RFB/VNC server *inside the target rascal's
memory* (no `vncserver`/`x11vnc` binary on the target, nothing written to disk),
serving a real X desktop back to the controller's built-in viewer.

See also: `bof-src/vncserver/README.md` (the BOF itself) and
`pkg/vncview/handler.go` (the controller-side RFB client / browser bridge).

## Why a dedicated demo (and the `VNC_NODE=1` shortcut in the live demo)

The stock live demo builds a **static** (`CGO_ENABLED=0`) rascal by default. The
in-memory ELF BOF loader is `//go:build linux && cgo` (`pkg/bof/loader_linux.go`),
so a static rascal has **`bof.LoaderActive == false`** and cannot load *any* ELF
BOF. This script builds the target rascal with **cgo on a glibc/debian base** on
purpose, so the loader is compiled in.

The main live demo can now also stand up a single VNC-capable node inline —
`VNC_NODE=1 ./demos/live-mesh/docker-live-demo.sh start` adds one extra **`vnc-target`**
container (cgo rascal + Xvfb desktop, native host arch) alongside the normal
mesh, using the same recipe as this script. Use that when you want the VNC test
*plus* the full multi-rascal mesh in one shot; use this dedicated script for the
minimal operator + target pair.

## Prerequisites

- **Docker** (Desktop or engine). Set `DOCKER=/path/to/docker` if `docker` is a
  `sudo docker` alias in your shell.
- A **cgo cross-compiler** for the target arch — one of:
  - `zig` (`brew install zig`) — used automatically, no GNU toolchain needed, **or**
  - `aarch64-linux-gnu-gcc` / `x86_64-linux-gnu-gcc`.
- `docker buildx` only if you cross-build a **foreign** arch (`ARCH` ≠ host).

## Run

```sh
./demos/vnc-bof/vnc-bof-demo.sh start     # build images, bring up operator + target
./demos/vnc-bof/vnc-bof-demo.sh status
./demos/vnc-bof/vnc-bof-demo.sh stop
```

On **Windows**, `vnc-bof-demo.ps1` is a *thin wrapper* that forwards to the same
bash script via WSL / Git-Bash — the demo is ~340 lines of Docker + cgo
cross-compilation + Xvfb orchestration that is Linux-container specific, so a
native PowerShell port would be untestable (and this project does not ship
untested "native" PowerShell). Install `wsl --install` or Git for Windows, then:

```powershell
.\demos\vnc-bof\vnc-bof-demo.ps1 start
```

Then, in a browser:

1. Open **http://127.0.0.1:8666**.
2. Right-click the **`vnc-target`** peer → **🖥 VNC Viewer (in-mem)**.
3. Pick platform **`linux-arm64`** (or `linux` on amd64) → **⚡ Open viewer**.

The controller reverse-listens, deploys the BOF in **connect mode**, the target
dials back over the shared `raccoon-vnc` network, and its Xvfb desktop
(xeyes / xclock / xlogo) streams into the browser. **Move the mouse over the
viewer** — `xeyes` follows the XTest-injected pointer, proving both framebuffer
capture *and* input injection are going through the BOF.

CLI alternative (bind mode) from the operator REPL:

```sh
docker exec -it operator controller
use <target-peer-id>            # from `peers`
vncbof linux-arm64 bind 0.0.0.0 5900
# then attach any VNC viewer reachable on the raccoon-vnc network
```

## Env overrides

| Var | Default | Meaning |
|-----|---------|---------|
| `ARCH` | host arch | `arm64` (reference) or `amd64` |
| `PORT` | `8666` | host port for the graph UI |
| `VNC_GEOMETRY` | `1280x800x24` | Xvfb screen geometry on the target |
| `CC` | auto | force the cgo cross-compiler |
| `DOCKER` | `docker` | docker binary/path |
| `MESH_PSK` | `vnc-bof-demo-psk` | PSK shared by the operator and target rascal |
| `MORPH_PUB` / `MORPH_PRIV` | fresh | reuse a fixed signing keypair |

## Honesty / rest-gaps

- **CGO requirement.** The ELF loader is `linux && cgo`; a static/alpine rascal
  (the stock demo) has no loader and cannot load this BOF. macOS rascals have no
  ELF loader. This is why the target image is glibc/debian + cgo.
- **X display requirement.** The BOF captures/injects through X11
  (`XGetImage` / XTest) and `dlopen`s `libX11.so.6` + `libXtst.so.6` at runtime.
  It needs a reachable `$DISPLAY`; this demo supplies Xvfb + apps. With no X
  session the BOF prints `X11 unavailable` and exits cleanly. Wayland-only hosts
  are out of scope.
- **arm64 is the reference arch.** The amd64 ELF object carries a documented
  abs-32 relocation rest-gap in the loader; prefer `ARCH=arm64`.
- **Reverse (connect) mode** dials the controller's outbound container IP; it
  works because target and operator share the `raccoon-vnc` network (no host
  port publishing needed for the RFB channel).
- **RFB security is type `None`** (unauthenticated) and Raw-encoded — lab only.

## Generated artifacts

Build outputs and the fresh signing key land under `bin/vnc-bof-demo/`
(gitignored). `stop` removes the containers and network but leaves the built
images and `bin/vnc-bof-demo/` in place for a fast restart.
