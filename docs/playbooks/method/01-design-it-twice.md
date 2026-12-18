# Playbook 01 — Design it twice

> **The rule:** before building anything that touches more than a handful of
> files, produce **at least two** designs that could actually work — and give
> each one its **rest-gaps**, not just its drawbacks.

**Use it for:** a new package · a new transport or protocol · anything touching
the operator key, the mesh PSK or the key schedule · a UI surface an operator
will make decisions from · any choice between "write it ourselves" and "drive an
existing tool".

---

## PART 0: VERIFIED CURRENT STATE (drift check first)

| Practice | Verified state | Evidence |
|---|---|---|
| Designs recorded before implementation | ✅ documented implementation plans | Active architecture and feature documents |
| Plans reconcile against real code before being adopted | ✅ **"PART 0: VERIFIED CURRENT STATE (drift check first)"** with ✅/⚠️/❌ per design point | Source and test suites |
| "Solved differently" recorded as its own verdict | ✅ e.g. section **nulling** instead of renaming, with the note that nulled names are themselves an anomaly | `pkg/mutate/pe.go` |
| Alternatives compared **side by side** before a choice | ⚠️ **inconsistent.** Several decisions are recorded as a chosen approach with reasons; few record the option that lost |
| Rejected options kept on the record | ⚠️ sometimes, in `CLAUDE.md` pitfalls, usually only after the rejection was *forced* by a measurement |
| Mechanical enforcement | ❌ none |

**What that means:** this tree is already good at recording *what it did* and
*what drifted*. It is weaker at recording *what it did not do and why* — and that
is the gap this playbook addresses. The decisions that caused the most rework in
this project were the ones where only one option was ever written down.

---

## Step 1 — Two designs that could both ship

Not a straw man and a favourite. If the second option is obviously worse, it is
not an alternative — it is decoration, and the exercise has already failed.

A useful test: **could a competent person reasonably prefer option 2?** If not,
find a different second option.

## Step 2 — For each: pros, cons, and rest-gaps

The third column is the one this house adds, and it is not the same as "cons".

- A **con** is a cost you pay knowingly: slower, larger, more code.
- A **rest-gap** is something the option **will not do at all**, which a reader
  must be told about even after the option wins.

```
Alternative 1 — hand-write the Windows stub in Go, like the Linux/macOS ones
  Pros       one code path; no external dependency; bytes we control entirely
  Cons       PEB walk + hash-resolved imports is a much larger job than a syscall stub
  REST-GAPS  cannot be EXECUTED from the host this is written on, so it would ship
             as "assembled, not executed" — a tier we have deliberately separated

Alternative 2 — drive msfvenom / donut / Fritter via exec.LookPath
  Pros       real, maintained, battle-tested output; no reimplementation to keep current
  Cons       the operator must have the tool; output varies between tool versions
  REST-GAPS  the bytes are NOT ours, so no paired YARA rule can honestly claim
             coverage of them; and the Fritter binary is musl amd64, so real-tool
             tests only run in an amd64 container and correctly FAIL on macOS
```

## Step 3 — Evaluate on the axes that matter here

Generic lists ("maintainability, performance") produce generic answers. The axes
that have actually decided things in this tree:

| axis | the question it really asks |
|---|---|
| **Verifiability** | can the result be *executed* and observed, or only inspected? A design that can only ever reach "compiled" loses to one that reaches "executed" |
| **Honesty cost** | how many rest-gaps does the operator have to be told about? A design needing three caveats in the UI is worse than one needing none |
| **Detection pairing** | can a defender-visible signal be named? A technique nobody can write a rule for carries an extra obligation (playbook 03, step 4) |
| **OpSec** | how loud is it on the target? A shell child is one of the loudest things a process can do |
| **Blast radius on the operator** | does it touch the signing key, the PSK or the key schedule? Those raise the bar for *both* options |
| **Reversibility** | if it turns out wrong, is it a flag or a rewrite? |

## Step 4 — Decide, and record the loser

Four lines, in the blueprint or the package comment:

```
Decision    Alternative 2 — drive the external tool
Why         Windows has no stable syscall numbers; a hand-written stub could not be
            executed even once from this host, so it would ship unverified
Accepting   a dependency the operator must supply, and no paired rule for those bytes
Rejected    Alternative 1, and the reason is not "too hard": it is that it could not
            have been MEASURED here, and unmeasured bytes are the thing we refuse to ship
```

**Record the loser.** Six weeks later the question "why don't we just write it
ourselves?" comes back, and without that line it gets re-litigated from scratch.

## Step 5 — Revisit when the premise moves

A design decision rests on facts, and facts expire. Re-open the comparison when:

- a measurement changes — `-literals` was kept for years on the assumption it was
  worth its cost; measured on the controller it bought **3.3% fewer readable
  strings for +85% size and 5.8× the build time**, and the decision flipped;
- a dependency changes what is possible — the `go:linkname` in `go-sqlite3`
  removed "obfuscate the whole tree" from the controller's option set entirely;
- the verifiability axis changes — if a Windows host becomes routinely available,
  alternative 1 above stops being unverifiable and deserves a fresh hearing.

---

## Worked example — the shellcode container matrix

```
Problem: an operator needs the generated bytes inside something a target will load.

Alt 1 — one builder per container, written where it is needed
  Pros      direct; each builder owns its own quirks
  Cons      the UI, the wiki table and the build logic drift apart
  REST-GAPS nothing stops the UI offering a combination no builder supports

Alt 2 — the matrix as code, one source of truth (pkg/scfit)
  Pros      UI, build path and wiki table all read the same rows; a guard asserts
            every declared Impl path exists
  Cons      one more package; unimplemented rows must be listed explicitly
  REST-GAPS an undeclared payload platform is ALLOWED with a warning — refusing
            would block every bring-your-own payload, which is most of them

Decision   Alt 2
Why        the failure mode of Alt 1 is a UI that offers what the build refuses —
           the single worst outcome for an operator mid-engagement
Accepting  a visible list of rows that do not exist, BECAUSE they do not exist
Rejected   Alt 1; not for elegance, but because drift between three surfaces is
           not catchable by review
```

The `msi` row in that matrix is listed and marked unimplemented. That is the
design working as intended: an absence with its reason beside it.

---

## Rest-gaps of this playbook

- **Nothing enforces it.** No test asks whether a feature had two designs.
- **It costs time up front**, and for genuinely small changes that cost is not
  repaid. The trigger list at the top is the whole guard against ceremony.
- **Two designs can both be wrong.** The exercise reduces tunnel vision; it does
  not substitute for a measurement. When both options rest on an assumption,
  measure the assumption first — that is [playbook 04](04-tests-that-can-fail.md).

---

## Related

- [playbook 02](02-threat-modeling.md) — run STRIDE on the **winning** design before building it
- [playbook 04](04-tests-that-can-fail.md) — the verifiability axis, in detail
