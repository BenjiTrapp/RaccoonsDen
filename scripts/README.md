# scripts/

Non-demo helper scripts, grouped by purpose. (Runnable **demos** live under
[`../demos/`](../demos/), each in its own folder with a README.)

### `init.sh` / `init.ps1` — `make init` OS bootstrap

Prepares a fresh workstation for the controller, rascal/kitgen builds and local
demos. Linux/macOS/Git Bash use `init.sh`; Windows uses `init.ps1`. They install
missing build tools via the native package manager (apt/dnf/pacman/zypper/apk,
Homebrew, or winget/choco/scoop), download the Go toolchain pinned in `go.mod`
when missing, run `go mod download`, install optional `garble`, check/install
Docker, create `detection/.venv` with PyYAML + yara-python, and generate an
operator keypair + `MESH_PSK` in the gitignored `bin/operator-key.env` when none
exists. Individual steps can be skipped with `INIT_SKIP_PACKAGES`,
`INIT_SKIP_MODULES`, `INIT_SKIP_DETECTION`, `INIT_SKIP_GARBLE`,
`INIT_SKIP_DOCKER`, `INIT_SKIP_KEYS`, or `INIT_NO_PATH_EDIT`.

### `ci-local.sh` — run CI's commands before CI does

CI pins the Go version from `go.mod` (currently **1.27.4**) and runs `-race -short`,
vets with `GOOS=windows`, and has `apache2` and `yara` installed. A local
`go test ./...` on a newer toolchain misses all four of those differences — which is
exactly how four pipeline failures got pushed:

| Failure | Why it was invisible locally |
|---|---|
| a ZIP test asserting bytes were stored uncompressed | true on go1.27's `compress/flate`, false on go1.26.6 |
| the generated Apache config rejected | macOS `httpd` and Debian `apache2` have different **built-in** modules |
| `possible misuse of unsafe.Pointer` | those files only compile under `GOOS=windows` |
| a YARA rule not compiling | `yara` is not installed on the workstation |

```bash
scripts/ci-local.sh          # all of it
scripts/ci-local.sh test     # just the suite CI gates on, in CI's Go version
scripts/ci-local.sh vet      # linux AND windows
scripts/ci-local.sh yara     # compile every rule
scripts/ci-local.sh apache   # the BITB config, against Debian's apache2
```

It does **not** run the garble builds, the fuzz budgets, `govulncheck`, the VirusTotal
burn-gate, or the macOS/Windows runtime legs — a clean run here is narrower than a
green pipeline.

## `full-live-demo.sh` — the "everything on" live demo

| Script | Purpose |
|--------|---------|
| `full-live-demo.sh [start\|stop\|status\|keys]` | Stands up **two PSK-isolated meshes** (separate Docker network **and** PSK each — they genuinely can't see one another), each with its own operator + 2-3 victims, and wires up **four capabilities** end-to-end: ① in-memory **VNC-server BOF** (cgo rascal + Xvfb desktop per mesh), ② **GoWitness** (Recon ▸ Screenshots — gowitness + chromium baked in), ③ **Zig / BOF Designer** (zig baked in → in-UI Compile/Verify), ④ the **Evasion build pipeline** (a host-side build station drives a real `loader/sc` XLL build via `POST /api/evasion/build` + verifies the OPSEC strings gate). Both operators are **auto-signed-in** (open the printed URL, no sign-in prompt). Auto-picks free host ports so it coexists with the `live-mesh` / `multi-operator` / `smb-browser` demos; never touches `mesh-bridge`. `DOCKER=/opt/homebrew/bin/docker` to bypass a `docker`→`sudo` alias. The script header documents every env override. |

## `build/` — compile & package

| Script | Purpose |
|--------|---------|
| `build-all.sh` / `build-all.ps1` | Build all three binaries (rascal, controller, kitgen) for the host. |
| `garble-build.sh` | One-line garble wrapper (`exec garble -tiny -seed=random "$@"`). Used as goreleaser's build `tool`. `-literals` is intentionally absent — on the full tree it outlives the release job's 30-minute timeout. |
| `build-rascal-cgo.sh` | Cross-build cgo-enabled rascals (linux amd64/arm64) so the ELF BOF loader is compiled in (`bof.LoaderActive`). |
| `build-busybof.sh` | Clone the upstream BusyBOF repo and cross-compile all 64 tools for x64 + arm64 into the embed dirs. |

## `docshots/` — re-capture the documentation screenshots

| Script | Purpose |
|--------|---------|
| `shoot.sh` + `manifest.txt` | Re-take the `docs/img/` console screenshots from a **running** console over CDP (`cmd/uishot`), one manifest line per image: viewport, the JS that opens the card, and the selector to verify. Before this, 44 PNGs sat in `docs/img/` with no generator at all, so a picture could not be re-taken when the UI moved. Refuses to write a card that closed itself again or that shows its empty state ("no active engagement"), because such a shot replaces a committed one that had real content. Run it against `demos/live-mesh`, never a host-run mesh — a rascal reports the OS hostname and has no override, so host peers draw the operator's own machine name and LAN subnet into a published picture. |

## `test/` — integration & detonation harnesses

| Script | Purpose |
|--------|---------|
| `live-test-sprint6.sh` | Live netintel test in a container with `CAP_NET_RAW`. |
| `live-test-vlan-trunk.sh` | A **real 802.1Q trunk** in containers: a peer with three tagged VLAN legs, and the netintel tap that must inventory them and attribute hosts per VLAN. Replaces a hand-built fixture with the kernel — it is what established that Linux delivers the VLAN tag **out of band** (`PACKET_AUXDATA`) and the frame carries no `Dot1Q` layer at all. `--leak-test` reproduces the measurement that bringing a VLAN subinterface up leaks **7 frames** (MLDv2 / IPv6 DAD / Router Solicitation) into an otherwise silent VLAN, versus **0** with `disable_ipv6=1` set first. |
| `nxc_test.sh` | Verify the external-tool runner routes `nxc`/CME through proxychains (raw-socket tools ignore proxy env vars). |
| `smb-integration-test.sh` | SMB shares integration test against a throwaway samba container. |
| `bof-detonate.py` | Build the throwaway `cmd/ghostrunner` loader, stage a COFF BOF over HTTP, and detonate it via WinRM. |

## `start/` — quick launchers

| Script | Purpose |
|--------|---------|
| `start-agent.sh` / `start-agent.ps1` | Launch a rascal locally. |
| `start-controller.sh` / `start-controller.ps1` | Launch the controller locally. |

Most scripts locate the repo root via `$SCRIPT_DIR` (or `dirname`), so they can
be invoked from anywhere.
