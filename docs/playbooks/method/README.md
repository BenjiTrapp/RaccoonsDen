# Method Playbooks

> **Not the operator playbooks.** [`../README.md`](../README.md) indexes the
> *engagement* workflows — initial access, AD pivoting, LoTS exfiltration,
> cleanup — which chain real commands into an end-to-end flow. This directory is
> the layer underneath: **how work gets done here**, regardless of which
> engagement it serves.


Working method, written down. Each playbook states what the repository **actually
does today** before it states what to do — the `PART 0: VERIFIED CURRENT STATE`
table used for repository drift checks, because a playbook that describes a
practice the tree does not follow is worse than no playbook: it reads as a
guarantee.

These are adapted from a set of generic engineering skills and from four of this
author's own projects. **The method travelled; the tooling did not.** The sources
described Jest, the React Profiler, Lighthouse, `webpack-bundle-analyzer` and
`npm run skill:*`. This tree is Go, `scripts/ci-local.sh`, `cmd/uishot` and
`pprof`. Copying the commands across would have produced documents naming tools
that do not exist here.

## The five

| # | playbook | when |
|---|---|---|
| [01](01-design-it-twice.md) | **Design it twice** | any feature touching more than a handful of files, any architecture or crypto decision |
| [02](02-threat-modeling.md) | **Threat modeling** — STRIDE + ATT&CK | a new capability, a new transport, anything handling the operator key or the PSK |
| [03](03-paired-detection.md) | **Paired detection** | every offensive technique, without exception — including the ones that get no rule |
| [04](04-tests-that-can-fail.md) | **Tests that can fail** | before writing any guard; the falsification step is the test of the test |
| [05](05-quality-gates.md) | **Quality gates** | before asking for a push; what runs where, and what runs nowhere |

## Where this sits relative to the rest

- [`docs/THREAT-MODEL.md`](../../THREAT-MODEL.md) is the **project's** threat model —
  actors, assets, and the rest-gaps the honesty contract points at. Playbook 02
  is the *procedure* for producing a per-feature model; it does not restate the
  project one.
- [`docs/wiki/OpSec-and-Honesty-Contract.md`](../../wiki/OpSec-and-Honesty-Contract.md)
  is the contract. The playbooks are how it gets met.
- [`docs/wiki/Verification-Status.md`](../../wiki/Verification-Status.md) is the
  ledger of what has actually run. Playbook 04 is why its tiers are separate.
- [`docs/wiki/Detection-Engineering.md`](../../wiki/Detection-Engineering.md) is the
  rule corpus. Playbook 03 is the obligation that fills it.

## Related projects this draws on

| project | what it contributed here |
|---|---|
| [PurpleSkjaldborg](https://github.com/BenjiTrapp/PurpleSkjaldborg) | STRIDE **and** ATT&CK on one canvas; OpSec levels 1–5; bust likelihood as *coverage × dampener* (playbook 02) |
| [Transportable Detonation Chamber](https://github.com/BenjiTrapp/transportable-detonation-chamber) | detonate against real engines and read the verdict, rather than asserting the artefact's shape (playbooks 03, 04) |
| [TrashPandaPaws](https://benjitrapp.github.io/trashpandapaws-network-implant/) | its **Detection and Defense** section — the paired-detection rule is not local to this repo (playbook 03) |
| [Threat Modeling — Culture & Practice](https://benjitrapp.github.io/cultures/2022-06-11-threat-modeling/) | threat modeling as an engineering-workflow step, not a one-off document (playbook 02) |

## Standing rest-gap for this directory

**These playbooks are prose and nothing enforces them.** `static/`, `controller/`
and `kitgen/` have guards that fail a build; a playbook has a reader. Where a rule
*is* mechanically enforced, the playbook says so and names the test. Where it is
not, it says that too — see each playbook's PART 0.
