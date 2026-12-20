# Playbook 02 — Threat modeling: STRIDE and ATT&CK on one page

> **Scope:** per-feature threat modeling. The **project's** threat model — actors,
> assets, trust boundaries — lives in [`docs/THREAT-MODEL.md`](../../THREAT-MODEL.md)
> and is not restated here. This playbook produces the per-feature model that
> hangs off it.

**Use it for:** a new transport or protocol · anything handling the operator
Ed25519 key or the mesh PSK · a new capability that reaches a target host · any
endpoint added to the controller · initial-access material an operator hands to a
human.

---

## PART 0: VERIFIED CURRENT STATE (drift check first)

| Practice | Verified state | Evidence |
|---|---|---|
| Project-level threat model exists | ✅ actors, assets, adversaries, rest-gaps | `docs/THREAT-MODEL.md` |
| ATT&CK technique IDs on offensive features | ✅ **233 unique technique IDs** across Go, Sigma, YARA and the UI templates | `grep -rhoE "T1[0-9]{3}(\.[0-9]{3})?"` |
| Detection rule corpus | ✅ **145 rule files** — 128 Sigma (201 rule documents), 17 YARA (54 rules) | `detection/sigma/`, `detection/yara/` |
| **D3FEND countermeasure mapping** | ❌ **absent** — the string does not occur anywhere in the tree | `grep -rl D3FEND` → no hits |
| Per-feature STRIDE write-ups | ⚠️ **inconsistent** — present in several blueprints as prose, with no fixed shape and no index |
| Mechanical enforcement of any of this | ❌ none. No test asserts a feature has a threat model |

**What that table means for this playbook.** The ATT&CK half is real and dense.
The D3FEND half is borrowed from [PurpleSkjaldborg](https://github.com/BenjiTrapp/PurpleSkjaldborg)
and **is not in this repository** — so where this playbook asks for a defensive
mapping, that mapping is new work each time, not a lookup. Do not write "D3FEND:
D3-PM" into a document here and imply the tree knows what that is.

---

## Step 1 — Name the seam, the asset, and who is on the other side

One line each. If any of the three is vague the model will be too.

```
Seam:   /api/scgen/build — operator's browser → controller → pkg/scgen → pkg/scwrap
Asset:  the generated payload, and the keying facts the operator typed
Other:  an operator's own workstation (trusted), a blue team on the TARGET (adversary),
        and anyone who later holds the artefact (untrusted)
```

The third line is the one people skip, and it is where this framework's unusual
shape matters: **an artefact leaves the trust boundary by design.** That is the
whole point of the tool. So "it is only ever on the operator's machine" is never
a valid answer for a payload path.

## Step 2 — STRIDE, one row per letter, with a verdict

Six rows. No row may be blank, and `n/a` needs a reason beside it.

| | question | verdict |
|---|---|---|
| **S**poofing | can someone impersonate the operator, a peer, or the controller? | ✅ Ed25519 command signing (`pkg/signing`); the key never reaches argv |
| **T**ampering | can the artefact or a command be modified in flight or at rest? | ⚠️ the container carries the payload in a **plain data section** unless keying or packing was asked for — stated in the pane |
| **R**epudiation | is the action attributable afterwards? | ✅ audit log; secrets never in it |
| **I**nformation disclosure | what leaks, to whom, and for how long? | ❌ `GOGARBLE` leaves **3227 libp2p dependency paths** readable in the controller — an attribution surface, measured |
| **D**enial of service | can a peer or a request exhaust the controller? | ⚠️ unbounded in places; stated rather than claimed |
| **E**levation of privilege | does any path grant more than it should on error? | → playbook 06 territory: **fail closed**. An `err != nil` must never return access |

Two rules about this table:

1. **A ✅ names the mechanism.** "Handled" is not a verdict.
2. **A ❌ or ⚠️ is a rest-gap, and goes into the feature's documentation**, not
   into a backlog item nobody reads. The honesty contract is the reason this
   table has teeth: an undisclosed ❌ is the thing it forbids.

## Step 3 — Map the offensive side to ATT&CK, the defensive side to a rule

The tree already carries technique IDs on its capabilities, so this step is
mostly *finding the right one* rather than inventing a scheme:

```
T1480.001  Environmental Keying      → pkg/shellcode seal, UI "facts" controls
T1055      Process Injection         → loader/sc/inject.nim, seven techniques
T1218.011  Signed Binary Proxy: rundll32 → the dll/xll/cpl containers
```

Then the obligation that makes this a purple exercise rather than a red one:
**every technique gets its paired detection, or an explicit statement of why
not.** That is [playbook 03](03-paired-detection.md), and it is not optional.

**Where D3FEND would go, and why it does not yet.** PurpleSkjaldborg computes a
red-team node's *bust likelihood* as `D3FEND coverage × OpSec dampener`, with the
dampener `[1.0, 0.82, 0.65, 0.50, 0.40]` for OpSec levels 1–5. That is a genuinely
useful number and this tree cannot compute it, because it has no D3FEND mapping
(PART 0). What this tree can do instead, honestly:

- state the **intrinsic loudness** of a technique in prose where the operator
  picks it — the Evasion Builder already does this ("a shell child is one of the
  loudest things a process can do, and the whole command line is visible to
  anything watching process creation");
- state the **measured** false-positive rate of the paired rule, because that is
  the number we do have.

Do not write a bust percentage here. It would be a number with no measurement
behind it, which is the specific failure this whole method exists to prevent.

## Step 4 — Write it where the decision is made

A threat model in a document nobody opens has the same value as no threat model.
Three placements, in order of preference:

1. **In the UI, next to the control** — the operator reads it at the moment of
   choosing. This is why the Evasion Builder's panes carry prose and rest-gap
   notes, and why `static/reachable_test.go` asserts some of those sentences are
   present.
2. **In the package comment**, for anything an engineer picks up. `pkg/scgen`'s
   comment states what it does *not* cover, first, before what it does.
3. **In the blueprint**, as a PART 0 row, when the feature is still a plan.

A lesson paid for in this tree: `pkg/scgen`'s package comment explained for weeks
why there is no Windows target, and a user still had to ask — because an operator
does not read package comments. The reason now sits in the pane. **Placement is
part of the model, not an afterthought.**

## Step 5 — Re-run it when the shape changes

Threat modeling is a workflow step, not an artefact ([Threat Modeling — Culture &
Practice](https://benjitrapp.github.io/cultures/2022-06-11-threat-modeling/)).
Re-run the six rows when:

- a new transport or egress path appears (the **I** row changes);
- an artefact gains a new consumer (the **T** row changes);
- an endpoint changes who may call it (the **E** row changes);
- a dependency changes what is readable in the binary — the `GOGARBLE` finding
  came out of a *build* change, not a feature change.

---

## Worked example — `/api/scgen/build`

```
Seam:   operator browser → controller route → pkg/scgen → pkg/shellcode (seal)
        → pkg/packer (pack) → pkg/scwrap (container)
Asset:  the payload; the keying facts; the launcher bytes if packing was asked for
Other:  blue team on the target; anyone holding the artefact afterwards

S  ✅ route is behind operator auth; the payload is not signed — it is not a command
T  ⚠️ plain .data section unless keying/packing was requested — SAID IN THE PANE
R  ✅ the build is audited; the command string is not a secret but is logged as content
I  ❌ a container built without keying carries the command line in cleartext.
      Stated in the pane's rest-gaps, not hidden.
D  ✅ bounded: one build per request, compiler invoked with a timeout
E  ✅ no privilege path; the endpoint cannot run the artefact it produces

ATT&CK:    T1480.001 (keying) · T1027 (obfuscated payload) · T1218.011 (container exec)
Detection: detection/yara/scgen_darwin_arm64_exec.yar  — 0 FPs over 964 files, MEASURED
           detection/sigma/macos_shellcode_shell_exec.yml
Rest-gaps: no Windows first stage (no stable syscall numbers); bad bytes are REPORTED,
           never avoided; the Windows containers are not reachable from this endpoint.
```

Every line of that block is either a mechanism or a measurement. There is no row
that says "secure".

---

## Related

- [`docs/THREAT-MODEL.md`](../../THREAT-MODEL.md) — the project model this hangs off
- [playbook 03](03-paired-detection.md) — the detection obligation
- [playbook 01](01-design-it-twice.md) — when the **S**/**E** rows disagree with the design, you need alternatives, not a patch
- [PurpleSkjaldborg](https://github.com/BenjiTrapp/PurpleSkjaldborg) — STRIDE/PASTA/ATT&CK/D3FEND on one canvas; the source of the purple framing
- [MITRE ATT&CK](https://attack.mitre.org/) · [MITRE D3FEND](https://d3fend.mitre.org/)
