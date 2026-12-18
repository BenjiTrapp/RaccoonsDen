package k8sgraph

import (
	"strings"

	"internal/sync-mesh/pkg/k8srecon"
)

// ─────────────────────────────────────────────────────────────────────────────
//  Capabilities: the permissions the foothold HOLDS, as nodes
//
//  WHY NODES AND NOT JUST EDGE PROPERTIES. A path has to be readable as a
//  sequence of sentences. "I may create pods/exec in rd-prod" is a step; if it
//  were hidden inside an edge the operator would see the foothold jump into
//  another pod with no stated reason. Making the permission a node means every
//  hop in the output names either an object or the right that was used.
// ─────────────────────────────────────────────────────────────────────────────

func addCapabilities(g *Graph, rep *k8srecon.Report) {
	if g.FootholdID == "" {
		return
	}
	for _, chk := range rep.Permissions.Checks {
		if !chk.Allowed {
			continue
		}
		res := chk.Resource
		if chk.Subresource != "" {
			res += "/" + chk.Subresource
		}
		where := chk.Namespace
		if where == "" {
			where = "cluster-wide"
		}
		attrs := map[string]string{
			"verb":     chk.Verb,
			"resource": res,
			"scope":    where,
		}
		if why := k8srecon.WhyAllowed(chk); why != "" {
			attrs["consequence"] = why
		}
		cid := g.addNode(Node{
			ID:   idCapability(chk.Namespace, chk.Resource, chk.Subresource, chk.Verb),
			Kind: KindCapability, Name: chk.Verb + " " + res,
			Namespace: chk.Namespace,
			Label:     chk.Verb + " " + res,
			Attrs:     attrs,
		})
		g.addEdge(Edge{From: g.FootholdID, To: cid, Kind: EdgeHolds, Weight: weightFor(EdgeHolds),
			Why: "this identity is allowed to " + chk.Verb + " " + res + " in " + where})

		wireCapability(g, rep, chk, cid)
	}
}

// nsMatches reports whether a capability scoped to capNS applies in objNS. An
// empty capNS is cluster-wide and applies everywhere, which is the case that
// turns one permission into dozens of edges.
func nsMatches(capNS, objNS string) bool {
	return capNS == "" || capNS == objNS
}

// wireCapability connects a held permission to what it actually reaches. This
// is where the graph stops describing the cluster and starts describing moves.
func wireCapability(g *Graph, rep *k8srecon.Report, chk k8srecon.AccessCheck, cid string) {
	pods := rep.Cluster.Pods
	footholdPod := ""
	if rep.Foothold.SelfPod != nil {
		footholdPod = idPod(rep.Foothold.SelfPod.Namespace, rep.Foothold.SelfPod.Name)
	}

	switch {
	// ── exec / attach into another pod ────────────────────────────────────
	case chk.Resource == "pods" && (chk.Subresource == "exec" || chk.Subresource == "attach") &&
		(chk.Verb == "create" || chk.Verb == "*"):
		for _, p := range pods {
			if !nsMatches(chk.Namespace, p.Namespace) {
				continue
			}
			pid := idPod(p.Namespace, p.Name)
			if pid == footholdPod {
				continue // we are already there
			}
			g.addEdge(Edge{From: cid, To: pid, Kind: EdgeCanExec,
				Weight: weightFor(EdgeCanExec), Loud: loudFor(EdgeCanExec),
				Why: "kubectl " + chk.Subresource + " into " + p.Namespace + "/" + p.Name +
					" — from inside it, its mounted ServiceAccount token is a file"})
		}

	// ── create a pod as any ServiceAccount in scope ──────────────────────
	case chk.Resource == "pods" && chk.Subresource == "" &&
		(chk.Verb == "create" || chk.Verb == "*"):
		for _, sa := range rep.Cluster.ServiceAccounts {
			if !nsMatches(chk.Namespace, sa.Namespace) {
				continue
			}
			g.addEdge(Edge{From: cid, To: idSA(sa.Namespace, sa.Name), Kind: EdgeCanCreatePod,
				Weight: weightFor(EdgeCanCreatePod), Loud: loudFor(EdgeCanCreatePod),
				Why: "schedule a pod with serviceAccountName: " + sa.Name + " in " + sa.Namespace +
					" and read its token from inside the container you control"})
		}
		// A pod of our own can also be privileged, with the host mounted —
		// which is a node escape that needs no existing privileged pod.
		for _, n := range rep.Cluster.Nodes {
			g.addEdge(Edge{From: cid, To: idNode(n.Name), Kind: EdgeEscapesTo,
				Weight: wEscapePrivileged + wCreatePod, Loud: true,
				Why: "create a privileged pod with hostPath:/ (optionally nodeName: " + n.Name +
					") — the pod spec is the escape, no exploit required"})
		}

	// ── impersonation ─────────────────────────────────────────────────────
	case chk.Resource == "serviceaccounts" && chk.Verb == "impersonate":
		for _, sa := range rep.Cluster.ServiceAccounts {
			if !nsMatches(chk.Namespace, sa.Namespace) {
				continue
			}
			g.addEdge(Edge{From: cid, To: idSA(sa.Namespace, sa.Name), Kind: EdgeCanImpersonate,
				Weight: weightFor(EdgeCanImpersonate), Loud: loudFor(EdgeCanImpersonate),
				Why: "send Impersonate-User: system:serviceaccount:" + sa.Namespace + ":" + sa.Name +
					" — one header, no pod, no token to steal"})
		}
	case chk.Resource == "groups" && chk.Verb == "impersonate":
		// system:masters bypasses RBAC entirely, so this is a direct goal edge
		// rather than a step towards one.
		g.addEdge(Edge{From: cid, To: idGoal(GoalClusterAdmin), Kind: EdgeReaches,
			Weight: weightFor(EdgeCanImpersonate), Loud: true,
			Why: "impersonate the group system:masters, which the API server authorises " +
				"unconditionally — RBAC is not consulted at all"})

	// ── mint a token for another ServiceAccount ──────────────────────────
	case chk.Resource == "serviceaccounts" && chk.Subresource == "token" && chk.Verb == "create":
		for _, sa := range rep.Cluster.ServiceAccounts {
			if !nsMatches(chk.Namespace, sa.Namespace) {
				continue
			}
			g.addEdge(Edge{From: cid, To: idSA(sa.Namespace, sa.Name), Kind: EdgeMintsToken,
				Weight: weightFor(EdgeMintsToken), Loud: loudFor(EdgeMintsToken),
				Why: "POST serviceaccounts/" + sa.Name + "/token — the API hands back a working " +
					"credential, and the request looks like what every kubelet does all day"})
		}

	// ── patch a workload and inherit its identity ────────────────────────
	case (chk.Resource == "deployments" || chk.Resource == "daemonsets" ||
		chk.Resource == "statefulsets" || chk.Resource == "replicasets" ||
		chk.Resource == "cronjobs" || chk.Resource == "jobs") &&
		(chk.Verb == "patch" || chk.Verb == "update" || chk.Verb == "*"):
		for _, w := range rep.Cluster.Workloads {
			if !nsMatches(chk.Namespace, w.Namespace) {
				continue
			}
			if !strings.EqualFold(w.Kind+"s", chk.Resource) && !strings.EqualFold(w.Kind, strings.TrimSuffix(chk.Resource, "s")) {
				continue
			}
			g.addEdge(Edge{From: cid, To: idWorkload(w.Kind, w.Namespace, w.Name), Kind: EdgeCanPatch,
				Weight: weightFor(EdgeCanPatch), Loud: loudFor(EdgeCanPatch),
				Why: "patch " + w.Kind + " " + w.Namespace + "/" + w.Name +
					" — change its serviceAccountName, or add a privileged container, and wait " +
					"for the rollout"})
		}
	// Creating a workload is the same inheritance without needing an existing
	// one, and a DaemonSet lands on every node.
	case (chk.Resource == "daemonsets" || chk.Resource == "deployments" ||
		chk.Resource == "cronjobs" || chk.Resource == "jobs") && chk.Verb == "create":
		for _, sa := range rep.Cluster.ServiceAccounts {
			if !nsMatches(chk.Namespace, sa.Namespace) {
				continue
			}
			g.addEdge(Edge{From: cid, To: idSA(sa.Namespace, sa.Name), Kind: EdgeCanCreatePod,
				Weight: weightFor(EdgeCanCreatePod) + 2, Loud: true,
				Why: "create a " + strings.TrimSuffix(chk.Resource, "s") + " whose template runs as " +
					sa.Name})
		}
		if chk.Resource == "daemonsets" {
			for _, n := range rep.Cluster.Nodes {
				g.addEdge(Edge{From: cid, To: idNode(n.Name), Kind: EdgeEscapesTo,
					Weight: wEscapePrivileged + wCreatePod, Loud: true,
					Why: "a DaemonSet schedules a pod on EVERY node including " + n.Name +
						"; make it privileged with hostPath:/ and the escape is the spec"})
			}
		}

	// ── create or modify bindings: the direct route to cluster-admin ─────
	case (chk.Resource == "clusterrolebindings" || chk.Resource == "rolebindings") &&
		(chk.Verb == "create" || chk.Verb == "*"):
		g.addEdge(Edge{From: cid, To: idGoal(GoalClusterAdmin), Kind: EdgeCanBind,
			Weight: weightFor(EdgeCanBind), Loud: loudFor(EdgeCanBind),
			Why: "create a " + strings.TrimSuffix(chk.Resource, "s") + " binding cluster-admin " +
				"(or any ClusterRole) to this identity. One object, and it is the most reviewed " +
				"object in a cluster — effective and extremely visible"})
	case chk.Resource == "clusterroles" && (chk.Verb == "escalate" || chk.Verb == "bind"):
		g.addEdge(Edge{From: cid, To: idGoal(GoalClusterAdmin), Kind: EdgeCanBind,
			Weight: weightFor(EdgeCanBind) - 1, Loud: true,
			Why: "the " + chk.Verb + " verb exists precisely to permit granting rights this " +
				"identity does not itself hold"})
	case chk.Resource == "clusterroles" && (chk.Verb == "update" || chk.Verb == "patch"):
		g.addEdge(Edge{From: cid, To: idGoal(GoalClusterAdmin), Kind: EdgeCanBind,
			Weight: weightFor(EdgeCanBind) + 1, Loud: false,
			Why: "rewrite an existing ClusterRole that is ALREADY bound to this identity — no new " +
				"binding appears, which is quieter than creating one"})

	// ── read secrets ──────────────────────────────────────────────────────
	case chk.Resource == "secrets" && (chk.Verb == "get" || chk.Verb == "list" || chk.Verb == "*"):
		for _, s := range rep.Cluster.Secrets {
			if !nsMatches(chk.Namespace, s.Namespace) {
				continue
			}
			g.addEdge(Edge{From: cid, To: idSecret(s.Namespace, s.Name), Kind: EdgeReadsSecret,
				Weight: weightFor(EdgeReadsSecret), Loud: loudFor(EdgeReadsSecret),
				Why: "read secret " + s.Namespace + "/" + s.Name})
		}
		if chk.Namespace == "" {
			g.addEdge(Edge{From: cid, To: idGoal(GoalAllSecrets), Kind: EdgeReaches,
				Weight: weightFor(EdgeReaches),
				Why:    "cluster-wide secret read: every credential in the cluster, in one request"})
		}

	// ── the kubelet API: command execution without exec permission ───────
	case chk.Resource == "nodes" && chk.Subresource == "proxy":
		for _, n := range rep.Cluster.Nodes {
			g.addEdge(Edge{From: cid, To: idNode(n.Name), Kind: EdgeEscapesTo,
				Weight: wEscapeKubelet, Loud: false,
				Why: "proxy to the kubelet on " + n.Name + " and use its run endpoint — command " +
					"execution in any pod on that node, logged as a node proxy rather than an exec"})
		}

	// ── admission webhooks ────────────────────────────────────────────────
	case chk.Resource == "mutatingwebhookconfigurations" &&
		(chk.Verb == "create" || chk.Verb == "patch" || chk.Verb == "update" || chk.Verb == "*"):
		g.addEdge(Edge{From: cid, To: idGoal(GoalPersistence), Kind: EdgeInjectsVia,
			Weight: weightFor(EdgeInjectsVia), Loud: loudFor(EdgeInjectsVia),
			Why: "register a mutating webhook that adds a container, a volume or a " +
				"serviceAccountName to every object it matches — it fires on workloads that do " +
				"not exist yet"})
		for _, w := range rep.Cluster.Webhooks {
			if w.Kind == "MutatingWebhookConfiguration" {
				g.addEdge(Edge{From: cid, To: idWebhook(w.Name), Kind: EdgeInjectsVia,
					Weight: weightFor(EdgeInjectsVia), Loud: true,
					Why: "take over the existing webhook " + w.Name + " by repointing its " +
						"clientConfig, which needs no new object"})
			}
		}
	}
}

// ─────────────────────────────────────────────────────────────────────────────
//  Goals: what an attacker is actually after
//
//  Synthetic nodes, because the thing wanted is a STATE and not an object:
//  "cluster-admin" is a position, not a resource you can GET.
// ─────────────────────────────────────────────────────────────────────────────

const (
	GoalClusterAdmin = "cluster-admin"
	GoalNodeRoot     = "node-root"
	GoalAllSecrets   = "all-secrets"
	GoalCloudAccount = "cloud-account"
	GoalPersistence  = "cluster-persistence"
)

// goalMeta describes each goal for the renderer and the report.
var goalMeta = map[string]struct{ label, why string }{
	GoalClusterAdmin: {"cluster-admin",
		"full control of the cluster: every object, every namespace, every credential"},
	GoalNodeRoot: {"root on a node",
		"root on a host: every token mounted there, the container runtime, and the cloud " +
			"instance credentials"},
	GoalAllSecrets: {"every secret",
		"every credential in the cluster, which usually includes credentials for systems " +
			"outside it"},
	GoalCloudAccount: {"a cloud account",
		"an identity in the cloud account, reached from the cluster and audited somewhere else"},
	GoalPersistence: {"cluster-wide persistence",
		"a foothold that re-establishes itself in workloads that do not exist yet"},
}

func addGoals(g *Graph, rep *k8srecon.Report) {
	for name, meta := range goalMeta {
		g.addNode(Node{
			ID: idGoal(name), Kind: KindGoal, Name: name, Label: meta.label,
			Attrs: map[string]string{"why_it_matters": meta.why},
		})
	}

	// cluster-admin is reached by HOLDING a role that grants everything. The
	// role objects are the evidence, so the edge comes from the role.
	for _, r := range rep.Cluster.Roles {
		if !grantsEverything(r) {
			continue
		}
		g.addEdge(Edge{
			From: idRole(r.ClusterScope, r.Namespace, r.Name), To: idGoal(GoalClusterAdmin),
			Kind: EdgeReaches, Weight: weightFor(EdgeReaches),
			Why: roleOmnipotenceReason(r),
		})
	}

	// Root on any node is the node-root goal.
	for _, n := range rep.Cluster.Nodes {
		g.addEdge(Edge{From: idNode(n.Name), To: idGoal(GoalNodeRoot), Kind: EdgeReaches,
			Weight: weightFor(EdgeReaches), Why: "root on node " + n.Name})
	}

	// Any cloud identity is the cloud goal.
	for _, ci := range rep.CloudID {
		g.addEdge(Edge{From: idCloud(ci.Provider, ci.Identity), To: idGoal(GoalCloudAccount),
			Kind: EdgeReaches, Weight: weightFor(EdgeReaches),
			Why: "an identity in the " + ci.Provider + " account: " + ci.Identity})
	}

	// A secret whose keys look like credentials is a step towards the
	// all-secrets goal only if it is actually readable; that edge is added by
	// wireCapability, so nothing is asserted here.
}

// grantsEverything reports whether a role is cluster-admin-equivalent: a rule
// with a wildcard verb AND a wildcard resource. Checked structurally rather
// than by name, because a custom role with ["*"]/["*"] is cluster-admin under
// another name and would otherwise be missed entirely.
func grantsEverything(r k8srecon.Role) bool {
	for _, rule := range r.Rules {
		if containsAny(rule.Verbs, "*") &&
			containsAny(rule.Resources, "*") &&
			(len(rule.APIGroups) == 0 || containsAny(rule.APIGroups, "*")) {
			return true
		}
	}
	return false
}

func roleOmnipotenceReason(r k8srecon.Role) string {
	scope := "in namespace " + r.Namespace
	if r.ClusterScope {
		scope = "cluster-wide"
	}
	return r.Name + " grants verbs [*] on resources [*] " + scope +
		" — structurally cluster-admin, whatever it is called"
}

func containsAny(hay []string, needle string) bool {
	for _, h := range hay {
		if h == needle {
			return true
		}
	}
	return false
}

// wildcardSummary describes a role's wildcard use, which is the single most
// common over-grant and worth stating precisely rather than as a boolean.
func wildcardSummary(rules []k8srecon.PolicyRule) string {
	var parts []string
	for _, r := range rules {
		switch {
		case containsAny(r.Verbs, "*") && containsAny(r.Resources, "*"):
			parts = append(parts, "verbs [*] on resources [*]")
		case containsAny(r.Verbs, "*"):
			parts = append(parts, "verbs [*] on "+strings.Join(r.Resources, ","))
		case containsAny(r.Resources, "*"):
			parts = append(parts, strings.Join(r.Verbs, ",")+" on resources [*]")
		}
	}
	return strings.Join(dedup(parts), "; ")
}

// dangerousVerbResources names the rule/verb pairs that are escalation
// primitives rather than ordinary access.
var dangerousVerbResources = []struct {
	resource, verb, why string
}{
	{"clusterrolebindings", "create", "can bind any ClusterRole to any subject"},
	{"rolebindings", "create", "can grant roles inside a namespace"},
	{"clusterroles", "escalate", "can grant rights it does not hold"},
	{"clusterroles", "bind", "can bind roles stronger than itself"},
	{"serviceaccounts/token", "create", "can mint credentials for other identities"},
	{"serviceaccounts", "impersonate", "can act as other identities"},
	{"groups", "impersonate", "can impersonate system:masters and bypass RBAC"},
	{"pods/exec", "create", "can execute in other pods and read their tokens"},
	{"pods", "create", "can schedule pods with any identity or host access"},
	{"secrets", "get", "can read credentials"},
	{"secrets", "list", "can read every credential in scope"},
	{"nodes/proxy", "create", "can reach the kubelet and run commands on a node"},
	{"mutatingwebhookconfigurations", "create", "can inject into future workloads"},
}

func dangerousVerbs(rules []k8srecon.PolicyRule) []string {
	var out []string
	for _, r := range rules {
		for _, d := range dangerousVerbResources {
			resMatch := containsAny(r.Resources, d.resource) || containsAny(r.Resources, "*")
			verbMatch := containsAny(r.Verbs, d.verb) || containsAny(r.Verbs, "*")
			if resMatch && verbMatch {
				out = append(out, d.resource+":"+d.verb+" — "+d.why)
			}
		}
	}
	return dedup(out)
}

func summariseRules(rules []k8srecon.PolicyRule) string {
	var parts []string
	for _, r := range rules {
		if len(r.Resources) == 0 {
			continue
		}
		parts = append(parts, strings.Join(r.Verbs, ",")+" → "+strings.Join(r.Resources, ","))
		if len(parts) >= 12 {
			parts = append(parts, "…")
			break
		}
	}
	return strings.Join(parts, " | ")
}
