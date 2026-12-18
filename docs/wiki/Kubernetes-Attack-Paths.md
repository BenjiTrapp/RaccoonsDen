# Kubernetes Attack Paths

Drop an implant into a compromised Kubernetes pod, and get back the least-effort routes from that pod to cluster-admin, root on a node, every secret in the cluster, and the cloud account behind it — with every step traceable to an object you can go and read.

Two packages, deliberately split:

| | runs | does |
|---|---|---|
| `pkg/k8srecon` | **on the implant, in the pod** | enumerates: identity, effective permissions, objects, cloud bridges |
| `pkg/k8sgraph` | **in the operator console** | builds the weighted graph, finds paths, runs 46 inference rules |

**Why the split.** The graph engine and its rule set are the large half, and the implant pays for every byte it carries. The console also already renders force-directed graphs, so the visualisation is nearly free there. The consequence is a feature in its own right: the analysis is **pure**, computed entirely from a report — so a capture taken hours ago, on another network, from a pod that no longer exists still analyses. And it cannot confirm that any path still works today. Both facts are stated in every response.

**No `client-go`.** The Kubernetes API is plain REST/JSON over TLS and the in-pod ServiceAccount supplies the bearer token and the CA. Importing the official client would have dragged in hundreds of modules for the same HTTP calls — the same measurement that kept subfinder and katana out of this tree.

---

## Collecting (on the target)

```
cloud k8s --deep --json                 full enumeration
cloud k8s --deep --recon                identity + permissions only, no object listing
cloud k8s --deep --reviewer             whole-cluster audit (needs a read-only SA)
cloud k8s --deep --brute-ns             find namespaces this identity cannot list
cloud k8s --deep --stealth              skip SSRR/SSAR entirely
cloud k8s --deep --namespace a,b        restrict the scope
```

### Trying it on a real cluster — `./scripts/k8s-demo.sh`

The deep path needs a **real pod**: it reads its identity from the projected ServiceAccount token's own claims and refuses to pretend otherwise. So the demo puts a rascal pod inside a `kind` cluster and joins it to the full-live demo's mesh A:

```
./scripts/full-live-demo.sh start     # mesh A must be up first
./scripts/k8s-demo.sh start           # kind cluster + foothold pod
./scripts/k8s-demo.sh report          # the text report, over the mesh
```

The cluster is built to make the analysis non-trivial: SA `checkout` may **create pods** (the classic escalation primitive), SA `ci-runner` in the same namespace is bound to `cluster-admin` (the prize), a privileged pod with `hostPath:/` sits next door, and a synthetic secret and `DATABASE_URL` give secret and configmap enumeration something to return.

Measured on that cluster: the report comes back over the mesh at ~43 KB, the analyser builds **32 nodes / 35 edges**, and finds **one path** — *create a privileged pod with hostPath:/* — plus three findings, one of them *"Enumeration was blind in places"*. That blind spot is the honest part: the foothold cannot list rolebindings, so it cannot see that `ci-runner` is cluster-admin, and the report says so rather than inferring a path it has no evidence for.

### The second identity, and what it is worth — `analyze`

The demo also runs a read-only auditor pod (SA `reviewer`: `view` plus the RBAC objects `view` withholds), which is the identity `--deep --reviewer` exists for. `/api/k8s/analyze` takes it as a **second report**, used only for its inventory, and `./scripts/k8s-demo.sh analyze` collects both and prints the difference:

| | attacker only | + auditor inventory |
|---|---|---|
| graph nodes | 32 | **760** |
| graph edges | 35 | **2284** |
| reachable | 17 | **568** |
| paths | 1 | **4** |
| findings | 3 | **153** |

The paths that appear are exactly the ones the blind view could not justify:

```
schedule a pod with serviceAccountName: ci-runner in payments  → all-secrets         (1 hop)
schedule a pod with serviceAccountName: ci-runner in payments  → cluster-admin       (1 hop)
schedule a pod with serviceAccountName: ci-runner in payments  → node-root           (2 hops)
register a mutating webhook that adds a container or a secret  → cluster-persistence (2 hops)
```

That is the whole argument for the reviewer mode in two numbers: **1 path from the attacker's own view, 4 once someone may read the RBAC objects.** The attacker's report was not wrong — it was blind, and it said so.

**One trap, written down because it cost an afternoon.** A rascal built without the demo's baked operator public keys cannot verify a signed command and **discards it silently** — the peer still appears in the operator's list, the anchor still logs `c sent directly`, and no response ever arrives. The script builds the pod's rascal with the same `-X signing.publicKeyB64=…` flags the full-live demo uses. Build it by hand and you must too.

`--deep` is **opt-in** and that is not timidity: the plain `cloud k8s` path is a handful of requests, the deep one sends hundreds and **each access review is an audit-log entry**. The report states how many were sent. Outside a pod it refuses immediately — a local file check, no packets — rather than timing out against an API server that is not there.

### The foothold is free

Namespace, pod name and uid, node name and uid, and the ServiceAccount all come from the **projected token's own claims**: no API call, no permission at all. That is deliberately not the `TokenReview` + downward-API route, because `TokenReview` needs `create tokenreviews` (which a minimal SA often lacks) and the downward API only exposes the node if the pod spec asked for it. The claims always carry both.

The token's **audience list** comes from the same place, and a non-cluster audience (`sts.amazonaws.com` and friends) is the signal that this one credential is also meant for something outside the cluster.

### What it reads, and what it says when it cannot

SSRR per namespace; a **40-check access-review matrix** where every allowed answer carries *what it buys*; RBAC roles and bindings; pods; six workload kinds including the CronJob's nested template; secrets (**metadata only** unless asked); configmaps (key names only); nodes; admission webhooks; CRDs against a 26-entry operator table.

**Graceful degradation is the normal path, not an error path.** A minimal ServiceAccount cannot list pods or RBAC, so every denial lands in `Report.Degraded` with its reason and its HTTP status. A report that silently omitted what it could not read would make a cluster look cleaner than it is.

### Finding namespaces you cannot list

The intuitive probe does not work, and this was measured rather than assumed. Reading an object every namespace has and treating 403 as "exists but unreadable" is **wrong**, because RBAC is evaluated *before* the object lookup:

```
GET …/namespaces/rd-prod/serviceaccounts/default                  → 403
GET …/namespaces/definitely-not-real-xyz99/serviceaccounts/default → 403
```

Identical answers. The first version of this shipped that logic and "confirmed" **108** namespaces in a cluster that has **8**.

What works is `SelfSubjectRulesReview`: every authenticated identity may call it, so there are no permission-shaped false positives, and it answers the question that actually matters — not *does this namespace exist* but *do I hold a permission in it*. A namespace nothing can touch contributes no edge to a path. The field is called **ReachableNamespaces** and the report says "reached, not listed".

Candidates are not just a wordlist. One real namespace name is always known — our own — and namespaces almost always share a convention, so it is split on its separators and each part is used as a prefix *and* a suffix for every wordlist entry. 111 words become 553 candidates, which is how a next hop in `rd-prod` is found when the list only contains `prod`.

---

## Reasoning (in the console)

**Tools ▾ → ☸ K8s Attack Paths**, or `POST /api/k8s/analyze`.

### Effort, not severity

Edge weights are **attacker effort**:

1. Following the cluster's own structure is nearly free — reading that a pod runs as an SA costs an attacker nothing.
2. An action costs what it costs to perform: one API call is cheap, a workload rollout or a container escape is not.
3. **Noise is cost.** An action that writes an obvious audit entry is weighted up even when it is a single call.

So three RBAC lookups outrank one container escape, and Dijkstra returns the least-*effort* route rather than the shortest chain. A ranking by hop count would say the opposite, which is why nine ordering relations are pinned by a test.

### Severity and risk are different numbers

**Severity** is what the issue is, anywhere — anything bound to cluster-admin is critical and that does not change. **Risk** is what it is worth *here*, adjusted by whether this foothold can reach the object and how cheaply. A critical misconfiguration in a namespace the foothold cannot touch ranks below a medium one directly on its path, because the entire point of starting from a compromised pod is that position matters.

### Two reports are the normal case

The two halves of a real escalation path come from different vantage points. The compromised pod knows what *it* may do but usually cannot read RBAC; a read-only audit identity reads all of RBAC and holds no escalation primitive of its own. Measured against the lab:

| input | paths found |
|---|---|
| foothold alone | **0** |
| reviewer alone | **1**, and it is trivial |
| merged | **5**, including cluster-admin |

A merged result names **both** sources and keeps **both** sets of blind spots. Presenting two identities' evidence as one run would overstate what the implant saw.

### Built-in controllers are down-weighted, not hidden

Kubernetes' own controllers legitimately hold the rights these rules look for. Of 136 findings in the first run, **84** named kube-system components — `expand-controller` reading every secret, `generic-garbage-collector` holding `nodes/proxy`. At the same risk as a real over-grant they buried everything that mattered.

They are down-weighted and **labelled** (`expected`), never removed: a compromised controller is a genuine route, and a rule somebody *added* to a system role must stay visible. The match is "every subject is built-in", not "any" — a finding naming both a controller and a user-created identity is about the one that was added.

### The 46 rules

Grouped as RBAC (25) and workload/credential/cloud (21), each with MITRE ATT&CK technique ids chosen to describe the **action the finding enables** rather than a generic bucket. Every finding carries evidence an operator can check by hand; a finding whose evidence is a category is a guess wearing a finding's clothes.

`GET /api/k8s/rules` lists all of them, and the Findings tab lists the checks that **could not run** with the reason — because "no finding" and "not looked at" are different answers, and conflating them is how a report overstates how clean a cluster is.

---

## The lab

`scripts/lib/k8s-lab.sh up|verify|down|kubectl` starts k3s as a single container (no kind/minikube/kubectl on the host) and applies `scripts/lib/k8s-lab-cluster.yaml`, which plants **one documented escalation primitive per object** — so a reported path can be checked against the manifest that created it, and a path the engine *misses* is a measurable gap instead of an opinion.

The foothold is deliberately ordinary: get/list on pods, serviceaccounts and configmaps in its own namespace, plus exec into one other. If it were privileged, every path found would be a lab artefact. Twelve assertions pin the lab's shape in **both** directions — what the foothold may do, and what it must not.

The two real captures from that lab ship inside the console (`GET /api/k8s/demo`), so the card can be opened and understood without a cluster to hand. Every path the demo shows traces back to a manifest line.

---

## Honest limits

- **A namespace that exists and that the identity cannot touch is invisible.** That is a limit of the mechanism, not a bug: there is no way to confirm existence without a permission somewhere.
- **`resourceNames` is not modelled.** A rule limited to named objects is treated as granting nothing rather than being widened by a guess; `RD-K8S-025` reports every such rule so the gap is visible instead of silent.
- **A wildcard resource expands to escalation primitives only**, not to every resource in the API — otherwise one `["*"]` rule would produce thousands of edges that mean nothing.
- **The command wrapper is unit-verified, not E2E.** `pkg/k8srecon` itself is verified end-to-end from a real pod against real k3s; the `cloud k8s --deep` flag mapping is covered by unit tests only, because the rascal takes commands from the mesh and has no single-shot flag.
- **The analysis cannot confirm a path still works.** It reasons from a report. A binding deleted five minutes ago still shows.
- **No AI narrative.** The tool this reimplements sends cluster data to a third party for a risk summary; in a red-team tool that means a customer's attack paths, ServiceAccount names and namespaces leaving the building. Deliberately not built.

Paired detection: `detection/sigma/k8s_attack_surface_enumeration.yml`, which keys on review **cardinality** per identity rather than on a tool name — and states plainly that `--stealth` produces no review traffic at all, and that the console-side analysis is invisible to any audit rule because no request reaches the cluster.
