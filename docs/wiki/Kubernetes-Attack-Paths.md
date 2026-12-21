# Kubernetes Attack Paths

With an implant inside a compromised Kubernetes pod, return the least-effort routes from that pod to cluster-admin, node root, cluster secrets, and the cloud account behind it — every step traceable to an object you can read.

## Packages

| Package | Runs | Does |
|---|---|---|
| `pkg/k8srecon` | on the implant, in the pod | enumerates identity, effective permissions, objects, cloud bridges |
| `pkg/k8sgraph` | in the operator console | builds the weighted graph, finds paths, runs 46 inference rules |

The graph engine and rule set are the large half, and the implant pays for every byte it carries; the console already renders force-directed graphs. Because the analysis is pure — computed entirely from a report — a capture taken earlier, on another network, from a pod that no longer exists still analyses. It cannot confirm that any path still works today; responses state both facts.

No `client-go`: the Kubernetes API is plain REST/JSON over TLS and the in-pod ServiceAccount supplies the bearer token and CA.

## Collecting (on the target)

```
cloud k8s --deep --json                 full enumeration
cloud k8s --deep --recon                identity + permissions only, no object listing
cloud k8s --deep --reviewer             whole-cluster audit (needs a read-only SA)
cloud k8s --deep --brute-ns             find namespaces this identity cannot list
cloud k8s --deep --stealth              skip SSRR/SSAR entirely
cloud k8s --deep --namespace a,b        restrict the scope
```

`--deep` is opt-in: the plain `cloud k8s` path sends a handful of requests, the deep one sends hundreds and each access review is an audit-log entry. The report states how many were sent. Outside a pod it refuses immediately (local file check, no packets).

A rascal built without the demo's baked operator public keys cannot verify a signed command and discards it silently: the peer still appears in the operator list and no response arrives. Build the pod's rascal with the same `-X signing.publicKeyB64=…` flags the full-live demo uses.

## What it reads

Namespace, pod name and uid, node name and uid, and the ServiceAccount come from the projected token's own claims — no API call, no permission required (deliberately not `TokenReview` + downward API, which need `create tokenreviews` or an explicit pod-spec field). The token's audience list comes from the same place; a non-cluster audience (`sts.amazonaws.com` and friends) signals that the credential is also meant for something outside the cluster.

Enumeration covers: SSRR per namespace; a 40-check access-review matrix where every allowed answer carries what it buys; RBAC roles and bindings; pods; six workload kinds including the CronJob's nested template; secrets (metadata only unless asked); configmaps (key names only); nodes; admission webhooks; CRDs against a 26-entry operator table.

**Graceful degradation is the normal path.** A minimal ServiceAccount cannot list pods or RBAC, so every denial lands in `Report.Degraded` with its reason and HTTP status.

### Finding namespaces you cannot list

Probing an object every namespace has and treating 403 as "exists but unreadable" does not work: RBAC is evaluated before the object lookup, so a real namespace and a nonexistent one return identical 403s.

`SelfSubjectRulesReview` works: every authenticated identity may call it, so there are no permission-shaped false positives, and it answers whether the identity holds a permission in the namespace. A namespace nothing can touch contributes no edge. The report field is **ReachableNamespaces** ("reached, not listed").

Candidates are not just a wordlist: the current namespace is known, and namespaces usually share a convention, so it is split on its separators and each part used as a prefix and a suffix for every wordlist entry (111 words → 553 candidates).

## Reasoning (in the console)

**Tools ▾ → K8s Attack Paths**, or `POST /api/k8s/analyze`.

### Effort, not severity

Edge weights are attacker effort:

1. Following the cluster's own structure is nearly free (reading that a pod runs as an SA costs nothing).
2. An action costs what it costs to perform: one API call is cheap, a workload rollout or container escape is not.
3. Noise is cost: an action that writes an obvious audit entry is weighted up even when it is a single call.

Dijkstra therefore returns the least-effort route, not the shortest chain; nine ordering relations are pinned by a test.

### Severity and risk are different numbers

**Severity** is what the issue is anywhere — anything bound to cluster-admin is critical regardless of position. **Risk** is what it is worth here, adjusted by whether this foothold can reach the object and how cheaply. A critical misconfiguration in an unreachable namespace ranks below a medium one directly on the path.

### Two reports are the normal case

The compromised pod knows what it may do but usually cannot read RBAC; a read-only audit identity reads all of RBAC and holds no escalation primitive. Measured against the lab:

| Input | Paths found |
|---|---|
| Foothold alone | 0 |
| Reviewer alone | 1, and it is trivial |
| Merged | 5, including cluster-admin |

A merged result names both sources and keeps both sets of blind spots. Presenting two identities' evidence as one run would overstate what the implant saw.

### Built-in controllers are down-weighted, not hidden

Kubernetes' own controllers legitimately hold the rights these rules look for (e.g. `expand-controller` reading every secret, `generic-garbage-collector` holding `nodes/proxy`). They are down-weighted and labelled `expected`, never removed: a compromised controller is a genuine route, and a rule added to a system role must stay visible. The match is "every subject is built-in", not "any".

### The 46 rules

Grouped as RBAC (25) and workload/credential/cloud (21), each with MITRE ATT&CK technique IDs describing the action the finding enables. Every finding carries evidence an operator can check by hand.

`GET /api/k8s/rules` lists all rules; the Findings tab lists checks that could not run, with the reason — "no finding" and "not looked at" are different answers.

## Lab

`scripts/lib/k8s-lab.sh up|verify|down|kubectl` starts k3s as a single container (no kind/minikube/kubectl on the host) and applies `scripts/lib/k8s-lab-cluster.yaml`, which plants one documented escalation primitive per object, so a reported path can be checked against the manifest that created it.

The foothold is deliberately ordinary: get/list on pods, serviceaccounts and configmaps in its own namespace, plus exec into one other. Twelve assertions pin the lab's shape in both directions — what the foothold may do and what it must not.

Two real captures ship inside the console (`GET /api/k8s/demo`), so the card can be opened without a cluster. Every path the demo shows traces back to a manifest line.

## Limits

- **A namespace that exists and that the identity cannot touch is invisible.** A limit of the mechanism: existence cannot be confirmed without a permission somewhere.
- **`resourceNames` is not modelled.** A rule limited to named objects is treated as granting nothing; `RD-K8S-025` reports every such rule so the gap is visible.
- **A wildcard resource expands to escalation primitives only**, not to every API resource.
- **The command wrapper is unit-verified, not E2E.** `pkg/k8srecon` is verified end-to-end from a real pod against real k3s; the `cloud k8s --deep` flag mapping is covered by unit tests only, because the rascal takes commands from the mesh and has no single-shot flag.
- **The analysis cannot confirm a path still works.** It reasons from a report; a binding deleted five minutes ago still shows.
- **No AI narrative.** Cluster data is never sent to a third party for a risk summary.

Paired detection: `detection/sigma/k8s_attack_surface_enumeration.yml`, which keys on review cardinality per identity rather than a tool name. It notes that `--stealth` produces no review traffic, and that console-side analysis is invisible to audit rules because no request reaches the cluster.
