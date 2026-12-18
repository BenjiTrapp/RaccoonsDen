# Playbook 04 — Tests that can fail

> **The rule:** a guard is worth exactly as much as its demonstrated ability to
> fail. Write the test, **break the thing it protects, watch it go red**, then put
> the thing back. A test that has never been red is a test that has never been
> tested.

**Use it for:** every new guard, without exception. Especially the cheap ones —
string assertions on prose, presence checks, shape checks. Those are the ones
that silently pass forever.

---

## PART 0: VERIFIED CURRENT STATE (drift check first)

| Practice | Verified state | Evidence |
|---|---|---|
| Verification tiers named and never rounded up | ✅ four tiers: **executed / compiled / generated / not implemented** | `docs/wiki/Verification-Status.md` |
| Tiers encoded in code, not only in prose | ✅ `VerifiedExecuted`, `VerifiedAssembled`, `VerifiedDriven` | `pkg/scgen/scgen.go` |
| Execution tests gated behind an opt-in variable | ✅ `RD_SCGEN_EXEC`, `RD_SCWRAP_EXEC`, `RD_FRITTER`, … | `*_test.go` |
| Known-answer tests from an **independent** implementation | ✅ AArch64 against Apple's `as`; x86-64 against `zig cc` | `pkg/scgen/*_test.go` |
| Falsification of new guards | ⚠️ **practised, not enforced.** It is a habit with a written-down method and no mechanism |
| `./static/`, `./controller/`, `./kitgen/` run automatically | ✅ since 2026-10-15 — in CI **and** `ci-local` | `.github/workflows/ci.yml`, `scripts/ci-local.sh` |
| …before that | ❌ they ran **nowhere**, and a red corpus test sat on `main` for two days |

**The lesson in that last row** is the reason this playbook exists at the level
of method rather than tooling: the guards were good, the measurement was real,
and none of it ran. **Writing a guard and never wiring it into a runner is the
same as not writing it** — see [playbook 05](05-quality-gates.md).

---

## Step 1 — Name the seam

The **seam** is the public boundary you observe behaviour at, without reaching
inside. One line: what it catches, what it misses.

```
Seam:    static/evasion.gohtml as bytes, parsed as HTML
Catches  a control that is missing, unstyled, or unread by its handler
Misses   anything about what the control DOES at runtime — that needs a browser
```

That second line is why `static/` has both kinds of test: parser-level guards
that run everywhere, and real-browser tests gated behind `-short` because CI has
no Chrome. Naming the miss is how you know which you need.

## Step 2 — Write the assertion so its failure names the cause

```go
// Bad: tells you nothing when it goes red.
if !strings.Contains(page, "sealKinds") { t.Error("missing") }

// Good: the message is the diagnosis.
if !strings.Contains(gen, want) {
    t.Errorf("scGenBuild does not use %q, so that control is on screen and unread", want)
}
```

A guard's error text is read exactly once — at 2 a.m. by someone who did not
write it.

## Step 3 — FALSIFY IT. This is the step, not a formality

Three ways this was done in this tree, in descending order of preference:

**Mutate the real thing, then restore from a copy you made yourself.**

```bash
cp static/evasion.gohtml "$TMP/evasion.safe"      # YOUR backup, not git's
python3 - <<'PY'
# remove the whole block the guard protects
PY
go test -count=1 -run TheGuard ./static/          # must be RED
cp "$TMP/evasion.safe" static/evasion.gohtml      # restore
shasum -a 256 static/evasion.gohtml               # and PROVE the restore
```

Not `git checkout`. In this tree a `git checkout <file>` once deleted an
uncommitted, already-measured fix.

**Feed it a value that must fail** — a flag name that does not exist, a hash that
cannot match.

**Break the dependency** — remove `rules:` from a real Sigma correlation and
confirm the corpus test names it.

### Three ways a falsification silently does nothing

All three happened in a single session. Each time the test *looked* falsified.

**1. The mutation did not match.** Replacing `executed on a real Server 2019
target` in an HTML file changed nothing, because the phrase is **line-wrapped in
the source**. Normalise whitespace before matching prose — and before mutating
it.

**2. `$?` came from the wrong command.**

```bash
./binary --help | head -3; echo "Exit: $?"   # WRONG — that is head's status
./binary --help >/dev/null 2>&1; echo "Exit: $?"   # right
```

Twice in one session a falsification reported `Exit: 0` because a `sed` sat
between the test and the `echo`. Read the status **before the pipe**, or use
`PIPESTATUS`.

**3. The guard fired on its own fix.** A check for the word "encrypt" near
"literal" flagged the *corrected* sentence "**not** encryption", and then the
comment that **quotes** the old wrong wording to explain it. Scope the guard to
what actually reaches the reader — `fmt.Print*` lines — and skip negations.

## Step 4 — Get the expected value from somewhere else

An assertion that recomputes the expected value the way the code does passes by
construction.

> **Checking an encoder against its own field tables proves nothing.** The
> AArch64 encoder's KATs come from Apple's `as`; the x86-64 ones from `zig cc`.
> A different implementation, or it is not a known-answer test.

Independent sources, in order: a real assembler or compiler · a worked example
from a specification · a known-good literal recorded with its provenance · a
second tool's output.

## Step 5 — Claim the tier you reached, and no higher

| tier | you may say | you may **not** say |
|---|---|---|
| **generated** | the artefact is produced and parses | that it would load |
| **compiled** | it builds; exports/imports/characteristics asserted | that it runs |
| **executed** | it ran on that platform and the effect was observed | that it evades anything |
| **detected / undetected** | an engine produced a verdict | anything, unless an engine actually ran |

"CPU burned in the right process" is an executed claim. `jmp $` as the Windows
test payload exists for exactly this reason: a spinning thread proves execution,
and **which** process spins proves the injection destination.

The tier difference is not pedantry. `-literals` was believed to buy
confidentiality for years; measured, it bought **3.3%** on the controller. The
belief survived because nobody had taken the claim past "the flag is set".

## Step 6 — Wire it into a runner, or it does not exist

```bash
go test -count=1 -short ./static/ ./controller/ ./kitgen/   # 480 tests, 39 s
./scripts/ci-local.sh all                                   # the full local gate
```

Both now run in CI as well. If a guard needs a tool CI does not have, gate it on
an environment variable and **say so in its skip message**:

```go
if testing.Short() {
    t.Skip("needs a real browser; skipped under -short (CI runs -race -short)")
}
```

A skip that explains itself is a documented gap. A silent skip is a lie with a
green tick next to it.

---

## Rest-gaps of this playbook

- **Falsification is not enforced.** Nothing records whether a guard was ever
  seen red. It is a habit.
- **`-short` hides three tests** in these packages: two real-browser tests and
  one nim+mingw cross-compile. All three are tool-gated, all three print why.
- **`-race` does not run on `./static/`, `./controller/`, `./kitgen/`** — a
  deliberate trade for 39 s instead of minutes, on packages that are parsers and
  string assertions. The concurrent code keeps `-race` under `./pkg/...`.
- **pySigma conversion is local only.** A rule that stops converting fails in
  front of a human, not a pipeline.

---

## Related

- [`docs/wiki/Verification-Status.md`](../../wiki/Verification-Status.md) — the tier ledger
- [playbook 05](05-quality-gates.md) — where guards actually run
- [playbook 03](03-paired-detection.md) — a rule must fire on the real artefact, and its FP rate is a measurement
- `CLAUDE.md` — the pitfall list; most entries are a falsification that failed to falsify
