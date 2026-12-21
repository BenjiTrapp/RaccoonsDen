# Playbooks

Method playbooks: how a design gets chosen, how a threat model gets made, why no offensive technique ships without its detection, what makes a test worth having, and which gate actually ran. They live in [`docs/playbooks/method/`](../playbooks/method/README.md) because they describe method rather than capability; this page is the index.

These are **not** the operator playbooks. [`docs/playbooks/`](../playbooks/README.md) indexes the engagement workflows — initial access, AD pivoting through the mesh SOCKS5 pivot, LoTS exfiltration, cleanup and exit — which chain existing commands into an end-to-end flow inside an engagement bracket. Those are what to run; these are how the running gets built.

## The five

| # | Playbook | Rule |
|---|---|---|
| **01** | [Design it twice](../playbooks/method/01-design-it-twice.md) | At least two designs that could both ship, each with its rest-gaps, and the loser recorded. |
| **02** | [Threat modeling](../playbooks/method/02-threat-modeling.md) | STRIDE with a verdict per letter, mapped to ATT&CK, written where the decision is made. |
| **03** | [Paired detection](../playbooks/method/03-paired-detection.md) | Every technique ships with the rule that catches it — or with the reason it gets none. |
| **04** | [Tests that can fail](../playbooks/method/04-tests-that-can-fail.md) | Break the thing, watch the guard go red, put it back. Claim the tier you reached and no higher. |
| **05** | [Quality gates](../playbooks/method/05-quality-gates.md) | Know which gate ran, where, and what runs nowhere. |

## Drift checks

Every playbook opens with a **PART 0: VERIFIED CURRENT STATE** table — a shape with ✅ / ⚠️ / ❌ per practice and the evidence beside it. A playbook that describes a practice the tree does not follow would read as a guarantee, which the [honesty contract](OpSec-and-Honesty-Contract.md) forbids.

Some of those tables record uncomfortable facts. Playbook 03 notes that the rule corpus is mechanically checked while the pairing is not: nothing fails a build because a capability shipped without its detection. Playbook 05 records that `./static/`, `./controller/` and `./kitgen/` ran in neither CI nor `ci-local` until 2026-10-15, and that a broken detection-corpus test sat on `main` for two days as a result.

## Related documents

| Document | Contents |
|---|---|
| [`docs/THREAT-MODEL.md`](../THREAT-MODEL.md) | The project's threat model: actors, assets, adversaries, rest-gaps. |
| [OpSec and Honesty Contract](OpSec-and-Honesty-Contract.md) | The contract the playbooks are the method for meeting. |
| [Verification Status](Verification-Status.md) | Ledger of what has actually been executed, and where. |
| [Detection Engineering](Detection-Engineering.md) | The rule corpus playbook 03 fills. |

## Rest-gap

The playbooks are prose and nothing enforces them. Where a rule is mechanically enforced the playbook names the test; where it is not, it says so. Unlike the other wiki pages, the playbook files themselves have no coverage test — this index page does.
