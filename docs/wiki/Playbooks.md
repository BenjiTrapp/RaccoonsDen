# Playbooks

The working method of this project, written down: how a design gets chosen, how a
threat model gets made, why no offensive technique ships without its detection,
what makes a test worth having, and which gate actually ran.

These are **method** playbooks and live in
[`docs/playbooks/method/`](../playbooks/method/README.md) rather than in this
wiki, because they are method rather than capability. This page is the index, so
the method is discoverable from the same place as everything else.

**They are not the operator playbooks.** [`docs/playbooks/`](../playbooks/README.md)
indexes the *engagement* workflows — initial access, AD pivoting through the mesh
SOCKS5 pivot, LoTS exfiltration, cleanup and exit — which chain commands that
actually exist into an end-to-end flow, inside an engagement bracket. Those are
what to run. These are how the running gets built.

## The five

| # | playbook | the rule, in one line |
|---|---|---|
| **01** | [Design it twice](../playbooks/method/01-design-it-twice.md) | at least two designs that could both ship, each with its **rest-gaps**, and the loser recorded |
| **02** | [Threat modeling](../playbooks/method/02-threat-modeling.md) | STRIDE with a verdict per letter, mapped to ATT&CK, written **where the decision is made** |
| **03** | [Paired detection](../playbooks/method/03-paired-detection.md) | every technique ships with the rule that catches it — or with the reason it gets none |
| **04** | [Tests that can fail](../playbooks/method/04-tests-that-can-fail.md) | break the thing, watch the guard go red, put it back. Claim the tier you reached and no higher |
| **05** | [Quality gates](../playbooks/method/05-quality-gates.md) | know which gate ran, where, and **what runs nowhere** |

## Why each one begins with a drift check

Every playbook opens with a **PART 0: VERIFIED CURRENT STATE** table — a shape
with ✅ / ⚠️ / ❌ per practice and
the evidence beside it. A playbook that describes a practice this tree does not
follow reads as a guarantee, and that is the one thing the
[honesty contract](OpSec-and-Honesty-Contract.md) forbids.

Some of those tables are uncomfortable on purpose. Playbook 03's says that the
rule corpus is mechanically checked while the *pairing* is not: nothing fails a
build because a capability shipped without its detection. Playbook 05's records
that `./static/`, `./controller/` and `./kitgen/` ran in **neither** CI nor
`ci-local` until 2026-10-15, and that a broken detection-corpus test sat on
`main` for two days as a result.

## Where this sits

| document | what it is |
|---|---|
| [`docs/THREAT-MODEL.md`](../THREAT-MODEL.md) | the **project's** threat model: actors, assets, adversaries, rest-gaps |
| [OpSec and Honesty Contract](OpSec-and-Honesty-Contract.md) | the contract the playbooks are the method for meeting |
| [Verification Status](Verification-Status.md) | the ledger of what has actually been executed, and where |
| [Detection Engineering](Detection-Engineering.md) | the rule corpus playbook 03 fills |

## What they were adapted from

The method came from a set of generic engineering skills and from four of this
author's own projects. **The method travelled; the tooling did not** — the
sources described Jest, the React Profiler, Lighthouse and `npm run skill:*`,
while this tree is Go, `scripts/ci-local.sh`, `cmd/uishot` and `pprof`.

| source | what it contributed |
|---|---|
| [PurpleSkjaldborg](https://github.com/BenjiTrapp/PurpleSkjaldborg) | STRIDE **and** ATT&CK on one canvas; OpSec levels 1–5; bust likelihood as *coverage × dampener* |
| [Transportable Detonation Chamber](https://github.com/BenjiTrapp/transportable-detonation-chamber) | a verdict from a real engine outranks an assertion about an artefact |
| [TrashPandaPaws](https://benjitrapp.github.io/trashpandapaws-network-implant/) | its *Detection and Defense* section — paired detection is not local to this repo |
| [Threat Modeling — Culture & Practice](https://benjitrapp.github.io/cultures/2022-06-11-threat-modeling/) | threat modeling as a workflow step rather than a document |

One thing was borrowed and then **not** used: PurpleSkjaldborg computes a red-team
node's bust likelihood from **D3FEND** coverage, and the string `D3FEND` does not
occur anywhere in this repository. Playbook 02 says so in its drift check instead
of printing a percentage with no measurement behind it.

## Rest-gap

**These are prose and nothing enforces them.** Where a rule *is* mechanically
enforced the playbook names the test; where it is not, it says so. Unlike the
pages of this wiki, the playbook files themselves have no coverage test — this
index page does.
