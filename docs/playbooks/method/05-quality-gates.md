# Playbook 05 — Quality gates

> **The rule:** before asking for a push, know **which gate ran, where, and what
> ran nowhere.** "CI is green" is a claim about the jobs that executed, not about
> the tree.

**Use it before:** asking for the word to push · opening a PR · cutting a tag ·
claiming anything is verified.

---

## PART 0: VERIFIED CURRENT STATE (drift check first)

### What CI runs, and when

| workflow / job | trigger | what it does |
|---|---|---|
| `ci.yml` → **build** (ubuntu + windows) | every push to `main`/`master`, every PR, tags | `go vet` (excluding `/bof`, `/kitgen`), plain builds of controller/rascal/demo |
| `ci.yml` → **test** | same | `go test -race -short ./pkg/...` **plus** `-short ./static/ ./controller/ ./kitgen/` — no `-cover` since run 44757076361, which put the job 0.6 min from its cap; the report's coverage column is the price |
| `ci.yml` → **build-kitgen** | same | kitgen builds |
| `ci.yml` → **garble** (ubuntu + windows) | **only** schedule (Mondays 04:17), dispatch, or a tag | default `-tiny` path + `--help` smoke; `-literals` opt-in on windows only |
| `security.yml` → attribution · yara-detection · fuzz · vuln | every push, every PR, dispatch | attribution strings, every YARA rule compiles, fuzz budgets, `govulncheck` |
| `release.yml` | tags | kitgen artefacts; VirusTotal burn-gate |

### ⚠️ The trigger detail that misleads

```yaml
on:
  push:
    branches: [main, master]
```

**A push to a feature branch does not run `ci.yml` at all.** Only `main`,
`master` and tags. So on a working branch the only CI signal available is
`gh workflow run ci.yml --ref <branch>` — and `security.yml` *does* run on every
push, which makes a half-green picture easy to mistake for a whole one.

### What `ci-local` runs

| leg | what it catches |
|---|---|
| `vet` linux | the host toolchain |
| `vet` GOOS=windows | files no other platform compiles |
| `vet` GOARCH=amd64 | **filenames Go reads as build constraints** — `*_arm64.go` silently excludes a file |
| `pkg` suite (`-race -short`) in the pinned container | exactly CI's command, on CI's Go |
| `static` + `controller` + `kitgen` (`-short`) | 480 tests, 39 s — the UI, endpoint and corpus guards |
| YARA | every rule compiles under libyara |
| Apache | the generated BITB config parses on Debian's `apache2` |

And `ci-local` says out loud what it does **not** run: the garble builds, the
fuzz budgets, `govulncheck`, the VirusTotal burn-gate, and the macOS/Windows
runtime legs.

### What runs nowhere automatically

| | why it matters |
|---|---|
| **pySigma conversion** (113/113 documents at last measurement, predates the current 201-document corpus) | a rule that stops converting fails in front of a human |
| **Execution tests** behind `RD_SCGEN_EXEC`, `RD_SCWRAP_EXEC`, `RD_FRITTER`, … | the *executed* tier is produced by hand, deliberately |
| **Real-browser tests** (skipped under `-short`) | CI has no Chrome |
| **The nim+mingw loader cross-compile** | CI has no nim toolchain |
| **The live demo** (`full-live-demo.sh`) | needs Docker and ~14 containers |

**This section used to be much longer.** Until 2026-10-15 it also contained
`./static/`, `./controller/` and `./kitgen/` — CI's gate was `./pkg/...` and
`ci-local` mirrored it character for character, so every UI guard, every
controller endpoint test and the detection corpus ran in neither place. A broken
Sigma correlation assertion sat red on `main` for two days.

---

## The gate, in order

```bash
# 1. shape — before anything else, because it is instant
gofmt -l .            # must be empty
go vet ./...          # and the cross-arch legs below

# 2. the full local gate, on CI's pinned Go, in a container
./scripts/ci-local.sh all

# 3. the packages ci-local now covers, if you want them without the container
go test -count=1 -short ./static/ ./controller/ ./kitgen/

# 4. documentation in lock-step — NOT optional
#    wiki pages, then rebuild; plus CLAUDE.md
cd docs/wiki && python3 build-wiki.py

# 5. the CI signal a feature branch does not produce on its own
gh workflow run ci.yml --ref <branch>
```

### Gate 4 has its own enforcement

A new `docs/wiki/*.md` page must be registered **twice** or a test fails:

- in `PAGES` in `docs/wiki/build-wiki.py`;
- as an entry in `scripts/wiki-tour/manifest.go` — `proseEntries` when the page
  is reasoning rather than a runnable feature.

`docs/playbooks/` sits outside that mechanism. It is reachable from
`docs/wiki/Playbooks.md`, which **is** registered — but the playbook files
themselves have no coverage test. Stated here because PART 0 is the place for it.

### Gate 5, and what the garble job actually proves

It runs only on a schedule, a dispatch or a tag, and it is slow and variable:

```
run 38584823104   windows  controller 36.2 min   ubuntu  controller  9.7 min
run 38577655261   windows  controller 10.4 min   ubuntu  controller  6.9 min
```

Same command, same OS, **10.4 → 36.2 min** 48 minutes apart. Runner variance
alone is ~3.5×, which is why its budget is a measured number with headroom
rather than a tight fit — and why a single slow run is not evidence of a
regression.

---

## Before asking for the word

A push needs an explicit word each time, and it is consumed per batch. What goes
in the request, so the decision can be made in one round trip:

1. **What ran and what did not** — the honest version. `ci-local all` green is
   not `ci` green.
2. **The measurements**, with their units. Not "faster": `1177 ms → 10.8 ms per
   simulated second`.
3. **The rest-gaps**, including the ones found and not fixed.
4. **The paired detection** for anything offensive, or the statement of why there
   is none ([playbook 03](03-paired-detection.md)).
5. **The live demo running, with its perimeter printed** — every console URL with
   its port, read from the live system rather than quoted from memory, because
   ports move between runs. A reviewer who has to discover the perimeter first
   cannot grant the word in one round trip.
6. **Which files are yours.** A parallel session can share this worktree. Stage
   explicitly; never `git add -A`.

## When a gate goes red

Reproduce before theorising. The garble failure was recorded as "garble renames
things" and the real cause was a cross-package `go:linkname` in a dependency —
found by reproducing the failure in a `golang:1.26.6` container, because garble
v0.17.0 refused Go 1.27 and `GOTOOLCHAIN` puts the toolchain in a read-only
module cache where garble cannot apply its linker overlay.

Half of that reason has since moved and half has not, which is worth separating
rather than letting the whole note rot: the pin is now garble v0.18.0, which
*accepts* Go 1.27 and refuses 1.26, so the version objection is gone — but the
module-cache objection was re-measured on 2026-11-23 against go1.27.4 and holds
verbatim (`overlay contains a replacement for …/toolchain@v0.0.1-go1.27.4…/src/
cmd/link/internal/ld/pcln.go. Files beneath GOMODCACHE must not be replaced`).
A container is therefore still the only way to exercise the garble path on a
host whose toolchain is fetched from `go.mod`, and the four CI garble builds
were verified that way rather than asserted.

A written-down cause becomes a fact nobody re-checks. The same note also claimed
the garble job blocked the release; measured, `kitgen` has **zero** sqlite
dependencies and the release had failed on `Artifact storage quota has been hit`.

---

## Rest-gaps of this playbook

- **`ci.yml` does not run on feature branches.** Every working branch needs a
  manual dispatch, and nothing reminds you.
- **The garble job is excluded from `ci-local` entirely** — its container needs
  more memory than colima's default 7 GiB, where the full-tree `-literals` build
  was OOM-killed.
- **No gate checks that documentation was updated**, except the two wiki
  registrations. `CLAUDE.md` is discipline.
- **`docs/playbooks/` has no coverage test**, unlike `docs/wiki/`.

---

## Related

- [playbook 04](04-tests-that-can-fail.md) — a guard not wired into a runner does not exist
- [playbook 03](03-paired-detection.md) — the YARA leg, and what it does not check
- `scripts/ci-local.sh` — the local gate, which prints its own exclusions
- [`docs/wiki/Verification-Status.md`](../../wiki/Verification-Status.md) — what has actually run
