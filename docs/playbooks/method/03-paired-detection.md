# Playbook 03 — Paired detection

> **The rule:** every offensive technique added to this tree ships with the
> detection that would catch it — **or with a written statement of why it gets
> none.** There is no third option, and "later" is not one of them.

This is not local practice. [TrashPandaPaws](https://benjitrapp.github.io/trashpandapaws-network-implant/)
ends with a *Detection and Defense* table naming MACsec as the control that
reduces the implant to a dumb cable. Shipping the counter-measure next to the
capability is the house position across these projects.

---

## PART 0: VERIFIED CURRENT STATE (drift check first)

| Practice | Verified state | Evidence |
|---|---|---|
| Rule corpus | ✅ **145 files** — 128 Sigma (201 rule documents), 17 YARA (54 rules) | `detection/sigma/`, `detection/yara/` |
| Every YARA rule compiles | ✅ enforced, in CI **and** locally | Security workflow; `ci-local.sh` leg "all YARA rules compile" |
| Every Sigma rule converts | ✅ 113/113 via pySigma at last measurement (predates the current 201-document corpus) | local venv, not in CI |
| Sigma corpus is valid YAML + correct shape | ✅ enforced — **and it was red on `main` for two days** because nothing ran the test | `kitgen/sigma_corpus_test.go`; CI's gate was `./pkg/...` only |
| Correlation rules supported | ✅ `correlation:` documents, with `type` and `rules` asserted | same test, since 2026-10-15 |
| Measured false-positive rates | ⚠️ **some** rules, not all. Where measured, the number is in the rule or the test log |
| A test that fails when a technique has no rule | ❌ **does not exist.** This obligation is prose and is enforced by review |
| Documentation coverage of the corpus | ✅ `docs/wiki/Detection-Engineering.md` names **145 of 145** rule files (all 128 Sigma files and all 17 YARA files) — measured, not estimated |

**The honest summary:** the *rules* are mechanically checked — they compile, they
convert, they parse. The *pairing* is not. Nothing in this tree fails a build
because a capability shipped without its detection.

**And one claim needs reconciling.** The operator playbooks' index
([`../README.md`](../README.md)) states that *"every offensive command has a
paired blue-team rule under `detection/`"*. That is the **intent**, and it is
largely true — but it is an unverified claim, because no test maps commands to
rules. Read it as the obligation this playbook describes, not as a measurement.
If the two ever disagree, the drift check above is the one with evidence beside
it.

---

## Step 1 — Decide which kind of pairing the technique needs

| technique leaves behind | pair with | why |
|---|---|---|
| bytes on disk or in memory with a stable shape | **YARA** | a scanner can match it; a behavioural rule cannot see a file at rest |
| a process, a registry write, a network flow, an API call | **Sigma** | the artefact may be unique per build; the behaviour is not |
| two events that are only suspicious **together** | **Sigma correlation** | `correlation:` with a `timespan` and a `group-by` — e.g. VEH registration *plus* a self-directed context write |
| nothing observable by a defender | **a written statement** | see step 4 |

A technique often needs two. The macOS shellcode stub got both: a YARA rule for
the byte pattern and a Sigma rule for the `/bin/sh -c` child it spawns.

## Step 2 — Write the rule against the real artefact, not against the idea

Build the thing, then write the rule against **that file**. Rules written from
the design match the design and miss the implementation.

```bash
# produce the artefact the way an operator would
curl -s -XPOST localhost:8676/api/scgen/build -d '{"os":"darwin","arch":"arm64","command":"id"}'

# then write the rule against the bytes that came back, and compile it
yara detection/yara/scgen_darwin_arm64_exec.yar /path/to/artefact
```

## Step 3 — Measure two numbers, and report both

A rule with no numbers beside it is an assertion.

**1. Does it fire on the real thing?** Not "does it look like it would".

**2. What is its false-positive rate, over a corpus you name?**

```
detection/yara/scgen_darwin_arm64_exec.yar
  fires on the generated stub:           yes
  false positives, strict rule:          0 over 964 files (/bin and /usr/bin)
  survives a 4-bit change to the stub:   NO — misses it
```

That last line is the one most often left out, and it is the most useful: it
states the rule's **brittleness**, so nobody mistakes a byte-pattern rule for
coverage of the technique. Both numbers go in the rule's own comment.

### The third number: the one the measurement did not produce

The same rule file carries a correction worth more than either figure above. Its
companion *hunt* rule was expected to flood `/bin` and `/usr/bin` with false
positives and produced **0 hits** — which looked like good news and was not:

> on current macOS libc lives in the **dyld shared cache** rather than in those
> files, so the false-positive rate of the hunt rule against real libc code is
> **UNMEASURED here, not low**.

A corpus that cannot contain the thing you fear is not evidence about it. Write
down what the measurement could not see, next to what it saw — otherwise the next
reader treats a 0 as coverage.

**And do not tune the FP rate silently.** If a rule fires on 4 files out of 964,
the honest move is to report 4 and say what they were — not to add a condition
until the number reads 0 and the rule no longer catches a variant.

## Step 4 — When there deliberately is no rule, say so and say why

This is the half of the obligation people drop, and it is the half that keeps the
corpus honest. Three legitimate reasons, each with a real example:

**The technique has no defender-visible signal.**
> Environmental keying (T1480.001) under a key derived from facts that only exist
> on the target: there is no branch to flip and no constant to match. A rule would
> have to match the *loader*, not the keying — so that is what the paired rule
> does, and the keying itself gets no rule. Said, not omitted.

**The signal belongs to a product we do not emulate.**
> MACsec defeats an inline Layer 2 implant entirely. That is not a Sigma rule; it
> is a control recommendation, and it belongs in prose.

**The artefact is third-party and signature-matching it would be dishonest.**
> A payload produced by a *driven* msfvenom or donut is not ours. Writing a rule
> for its stub would claim coverage of a tool whose output we do not control
> between versions.

What is **not** a legitimate reason: "the rule would be noisy", "we did not have
time", "it is obvious". Those are the three that turn a corpus into theatre.

## Step 5 — Detonate, if you can

[The Transportable Detonation Chamber](https://github.com/BenjiTrapp/transportable-detonation-chamber)
is the right instrument for the question "would a real engine see this?", and it
answers something a rule-compile check never can: a Windows 11 VM with Sysmon,
Fibratus kernel ETW, Rustinel (Sigma + YARA + IOC), and LitterBox static/dynamic
analysis, all reading the same detonation.

```
submit the artefact → Agent executes it → Fibratus captures kernel ETW
                   → Rustinel matches Sigma/YARA → read the verdict
```

Two disciplines carry over from it into this tree:

- **Snapshot before each detonation.** The TDC's own security note is "treat this
  VM as compromised".
- **A verdict from an engine outranks an assertion about an artefact.** The
  difference is exactly the tier difference in [playbook 04](04-tests-that-can-fail.md)
  and in [`Verification-Status.md`](../../wiki/Verification-Status.md).

Where detonation has not happened, the rule is still worth shipping — but the
claim is "compiles and matches the artefact", not "detected".

## Step 6 — Register it so it cannot rot

```bash
# every YARA rule must compile — this leg is in ci-local AND in CI
./scripts/ci-local.sh yara

# the Sigma corpus must be valid YAML with the right keys (incl. correlations)
go test -run SigmaCorpus ./kitgen/

# and the whole local gate
./scripts/ci-local.sh all
```

Then the documentation, in lock-step: the rule is referenced from
`docs/wiki/Detection-Engineering.md`, the measurement goes in
`docs/E2E_TESTLOG.md`, and the wiki is rebuilt (`cd docs/wiki && python3 build-wiki.py`).

---

## Rest-gaps of this playbook

- **Nothing fails a build when a capability ships without its detection.** This
  is prose enforced by review, and PART 0 says so. A mechanical check would need
  a registry mapping capability → rule, which does not exist.
- **`docs/wiki/Detection-Engineering.md` now names all 145 rule files** (128 Sigma
  files / 201 documents, 17 YARA files / 54 rules). Keeping that coverage complete as
  the corpus grows is still manual, enforced by review rather than by a test.
- **pySigma conversion runs locally, not in CI.** A rule that stops converting
  would be caught by a human, not by a pipeline.
- **Most rules have no measured FP rate.** Where a number exists it is real;
  where none exists, none should be inferred.

---

## Related

- [playbook 02](02-threat-modeling.md) — produces the ATT&CK mapping this pairs against
- [playbook 04](04-tests-that-can-fail.md) — the tier vocabulary, and why a rule that was never run against the artefact proves nothing
- [`docs/wiki/Detection-Engineering.md`](../../wiki/Detection-Engineering.md) — the corpus
- [TDC](https://github.com/BenjiTrapp/transportable-detonation-chamber) — detonation against real engines
- [TrashPandaPaws](https://benjitrapp.github.io/trashpandapaws-network-implant/) — a capability shipped with its counter-measures
