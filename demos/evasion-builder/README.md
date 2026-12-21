# Evasion Profile Builder — pipeline demo

Drives the controller's **live payload-build pipeline** end-to-end, headlessly
(no browser), and verifies the result. This is the automated twin of clicking
**Execute** in the Evasion Builder web UI.

By default the actual payload compile runs **inside an isolated Docker container**
(`rd-kitgen-builder`, `--network none`, repo mounted read-only) so the build
host's own toolchain is never touched.

## What it exercises

| Step | Endpoint / action | What it proves |
|------|-------------------|----------------|
| 1 | build + start a throwaway `rascal` and `controller --graph` | the loopback-only web server comes up on `127.0.0.1:<random>` |
| 2 | `GET /api/evasion/profiles` | the built-in preset list is served from `pkg/evasion` |
| 3 | `POST /api/evasion/analyze` | the honest **rest-gaps** for the target OS are surfaced |
| 4 | `POST /api/evasion/build` | a real build job is accepted (returns a job id) |
| 5 | `GET /api/evasion/build/stream` (SSE) | pipeline stages stream live (kitgen → toolchain → compile …); the auto-generated Ed25519 signing key is emitted **once** over loopback and saved `0600` (never logged) |
| 6 | `GET /api/evasion/build/artifact` | a real **ELF** is downloaded, sized, and hashed |
| 7 | `strings` scan | **OPSEC gate**: no attribution/name strings leaked (the enforced CI tripwire) |

## Files

| File | Purpose |
|------|---------|
| `evasion-builder-demo.sh`  | Bash driver (Linux/macOS). **Live-verified.** |
| `evasion-builder-demo.ps1` | PowerShell 7+ twin (same flow, same env knobs). |

## Run it

On a terminal with **no** `INTERACTIVE` env set, the script first **asks** whether
to run *headless* (automated one-shot, then scrub) or *interactive* (keep the UI up
to experiment). Skip the prompt with an argument or the env var — see below.

```bash
# Default: docker build strategy, linux/amd64, stageless, non-garbled.
# On a TTY this ASKS headless vs interactive first.
./evasion-builder-demo.sh

# Skip the prompt explicitly (also CI-safe):
./evasion-builder-demo.sh headless
./evasion-builder-demo.sh interactive
INTERACTIVE=1 ./evasion-builder-demo.sh    # env var — never prompts

# Hardened, production-style build (garble -tiny -seed=random inside the container)
# WHICH FLAGS, from the code rather than from memory: the demo posts
# {"garble": true} and never sets "garbleLiterals", so buildengine.go takes the
# `--garble` branch and runs `garble -tiny -seed=random`. It does NOT pass
# -literals; that needs "garbleLiterals": true, which only the Evasion Builder UI
# sends. This block used to claim `-literals -tiny` and warn about ~10-20+ min —
# that warning belonged to the -literals path the demo does not take, so treat it
# as an upper bound rather than an expectation. The demo's SSE follow still waits
# up to 20 min (--max-time 1200); a very slow host may time out with "stream ended
# without a 'done' event" even though the build is fine.
# Leave GARBLE=0 (default) for a quick end-to-end smoke test.
GARBLE=1 ./evasion-builder-demo.sh

# Keep the built artifact + generated key to inspect them
KEEP=1 ./evasion-builder-demo.sh

# Interactive: run the automated pipeline, THEN keep the UI up so you can experiment
# yourself — open the printed graph URL, tweak the profile, hit Execute again. The
# run's generated signing key is printed for you. Ctrl-C tears it all down (add
# KEEP=1 to retain the artifact afterwards).
./evasion-builder-demo.sh interactive
```

```powershell
pwsh ./evasion-builder-demo.ps1                 # asks headless vs interactive on a TTY
pwsh ./evasion-builder-demo.ps1 -Run interactive
$env:GARBLE = '1'; pwsh ./evasion-builder-demo.ps1
```

### Env knobs

| Var | Default | Meaning |
|-----|---------|---------|
| `STRATEGY` | `docker` | `docker` \| `host-kitgen` \| `raw-host` \| `release-download` |
| `TARGET_OS` / `TARGET_ARCH` | `linux` / `amd64` | cross-compile target |
| `MODE` | `stageless` | `stageless` \| `staged` \| `nim-loader` |
| `GARBLE` | `0` | `1` = obfuscate (`garble -tiny -seed=random`; the demo does not post `garbleLiterals`, so `-literals` is NOT used) — still slow and silent (see the note above) |
| `KEEP` | `0` | `1` = keep the work dir (artifact + key) on exit |
| `INTERACTIVE` | *(asks on a TTY)* | `1` = after the automated run, keep the rascal + graph UI running so you can experiment in the browser (and the run's signing key is printed); Ctrl-C tears down (combine with `KEEP=1` to retain the artifact). Unset on a TTY → the script prompts; also settable via the `headless`/`interactive` arg (`.sh`) or `-Run` (`.ps1`) |
| `DOCKER` | autodetected | path to the docker CLI |
| `MESH_PSK` | demo PSK | pre-shared key for the throwaway rascal↔controller IPC |

## Requirements

- `go` (host toolchain, to build the controller/rascal that drive the demo)
- `curl`, `jq` (bash) — `pwsh` 7+ uses `Invoke-RestMethod` instead of jq
- **Docker** for the default `docker` strategy. If Docker is unavailable, run
  with `STRATEGY=host-kitgen` (uses the in-repo kitgen) or `STRATEGY=raw-host`
  (a direct host `go build`).
- `strings` for the OPSEC scan (skipped with a warning if absent).

## OPSEC notes (honest)

- **Attribution/name strings** (`raccoon*`, `BenjiTrapp`) must NEVER appear in a
  payload — the module path is deliberately generic (`internal/sync-mesh`) so
  they don't. The demo **hard-fails** if any are found. This is the enforced CI
  tripwire.
- **`internal/sync-mesh` import paths** ARE present in a **non-garbled** build:
  the Go linker bakes module import paths in regardless of `-trimpath`. Only the
  garbled build (`GARBLE=1`, `garble -tiny -seed=random`) strips them. The demo
  reports this honestly rather than pretending a plain build is production-grade.
- The auto-generated signing private key is shown **once**, over loopback only,
  and written `0600` into the work dir — never to a log or to `argv`.
- The controller web UI is loopback-only and unauthenticated **by design** (it
  binds `127.0.0.1:0`); do not expose it.
- Leave-no-trace: the work dir (binaries, artifact, key, logs) is scrubbed on
  exit unless `KEEP=1`.

## The Docker build image

The `docker` strategy builds `rd-kitgen-builder` from
[`build/Dockerfile.kitgen`](../../build/Dockerfile.kitgen) on first use
(`golang:1.27-alpine` + garble + zig). The image is layer-cached, so only the
first run pays the build cost. It is **not** the off-limits `mesh-bridge`
container and never joins the `raccoon-mesh` network.

> **Authorized red-team / lab use only.**
