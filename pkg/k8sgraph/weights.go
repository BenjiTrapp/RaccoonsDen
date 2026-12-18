package k8sgraph

// Edge weights: ATTACKER EFFORT, lower is cheaper.
//
// HOW THESE NUMBERS WERE CHOSEN, because an arbitrary scale would make the
// pathfinder's output arbitrary too. Three rules, applied in order:
//
//  1. Following the cluster's own structure is free. Reading that a pod runs as
//     an SA, or that a binding grants a role, costs an attacker nothing — the
//     information is already in the report. These edges get ~0 so a path is
//     never ranked as expensive for merely describing the cluster.
//
//  2. An ACTION costs what it costs to perform. One API call with an existing
//     permission is cheap. Something needing a workload restart, a scheduler
//     decision or a container escape is expensive, because it takes time and
//     can fail.
//
//  3. Noise is cost. An action that writes an obvious audit entry, or that
//     changes cluster state a human might notice, is weighted up even when it
//     is technically a single call — an attacker who is caught has paid the
//     highest price there is.
//
// The absolute values do not matter; only their ratios do. They are spread
// across roughly two orders of magnitude so a genuinely expensive step cannot
// be outvoted by a handful of cheap ones.
const (
	// Structure — free, but not exactly zero: a tiny cost keeps the pathfinder
	// from wandering through thousands of structural hops when a direct action
	// exists, and makes the shortest structural explanation win.
	wStructure = 0.01

	// Reading something we already have permission for: one GET.
	wRead = 1

	// Using a credential we have obtained. Cheap, and quiet — this is what
	// makes token theft the backbone of most real paths.
	wUseToken = 1

	// One API call with a permission we hold, no state change.
	wCallQuiet = 2

	// exec into another pod. One call, but it is logged as an exec against a
	// named pod and a named container, which is among the most-watched events
	// in any cluster that watches anything.
	wExec = 6

	// Create a pod of our own: a scheduler decision, an image pull, and a new
	// object a human might see in `kubectl get pods`.
	wCreatePod = 10

	// Patch an existing workload and wait for the rollout. Changes something
	// that was working, which is both slow and the kind of thing a GitOps
	// controller reverts — or alerts on.
	wPatchWorkload = 14

	// Impersonation: one header, no state change, and it needs no pod at all.
	// Cheaper than exec on purpose — it really is the easier route when the
	// permission exists.
	wImpersonate = 4

	// Mint a token through serviceaccounts/token: one call, and the result is a
	// credential. Logged, but as a create on a subresource rather than an exec.
	wMintToken = 5

	// Create a binding. Trivially easy and extremely loud: a new
	// ClusterRoleBinding to cluster-admin is the single most reviewed object in
	// a cluster.
	wCreateBinding = 8

	// Container escape to the node. Expensive: it depends on the kernel, the
	// runtime and the exact combination of privileges, and it can crash the
	// workload. Weighted well above every RBAC route so a path only escapes
	// when RBAC offers nothing.
	wEscapePrivileged = 20 // privileged:true or SYS_ADMIN — the direct route
	wEscapeHostMount  = 24 // a writable host path: slower, needs a foothold on disk
	wEscapeHostPID    = 30 // hostPID alone: needs a process to attack
	wEscapeKubelet    = 18 // nodes/proxy: an API call, no escape needed at all

	// Root on a node reads every token mounted on it. Free once we are there,
	// which is exactly why a node escape is worth its high price.
	wNodeOwnsPod = 0.5

	// Assume a cloud role via a workload identity. One STS call, and it leaves
	// the cluster's audit log entirely — the cheapest way out of the cluster.
	wAssumeCloud = 3

	// Control a mutating webhook: injection into every future workload. One
	// call to create, then a wait for something to be scheduled.
	wWebhookInject = 12

	// Reaching a goal is free; the goal edge exists only to give the pathfinder
	// a terminus.
	wGoal = 0.01
)

// weightFor returns the weight for a movement edge kind, so the builder cannot
// drift from this table by typing a number inline.
func weightFor(k EdgeKind) float64 {
	switch k {
	case EdgeRunsAs, EdgeRunsOn, EdgeTemplates, EdgeInNamespace,
		EdgeGrantedBy, EdgeGrants, EdgeMounts, EdgeHolds:
		return wStructure
	case EdgeTokenFor, EdgeStealsToken:
		return wUseToken
	case EdgeReadsSecret:
		return wRead
	case EdgeCanExec:
		return wExec
	case EdgeCanCreatePod:
		return wCreatePod
	case EdgeCanPatch:
		return wPatchWorkload
	case EdgeInheritsSA:
		return wStructure
	case EdgeCanImpersonate:
		return wImpersonate
	case EdgeMintsToken:
		return wMintToken
	case EdgeCanBind:
		return wCreateBinding
	case EdgeEscapesTo:
		return wEscapePrivileged
	case EdgeNodeOwnsPods:
		return wNodeOwnsPod
	case EdgeAssumesCloud:
		return wAssumeCloud
	case EdgeInjectsVia:
		return wWebhookInject
	case EdgeReaches:
		return wGoal
	default:
		return wCallQuiet
	}
}

// loudFor reports whether an edge's action is conspicuous in an audit log.
// Separate from the weight because the two rank differently: an operator asking
// "what is quietest" wants a different order than "what is cheapest", and
// folding noise into one number would make both unanswerable.
func loudFor(k EdgeKind) bool {
	switch k {
	case EdgeCanExec, EdgeCanCreatePod, EdgeCanPatch, EdgeCanBind, EdgeInjectsVia:
		return true
	case EdgeMintsToken:
		// A TokenRequest create is logged, but it looks like what every kubelet
		// does thousands of times a day — present in the log, invisible in
		// practice unless someone is looking at the subject.
		return false
	case EdgeEscapesTo:
		// A container escape produces no API event at all. It is loud on the
		// HOST (auditd, EDR) and silent in the cluster, which is the opposite of
		// every RBAC route — worth stating rather than scoring.
		return false
	default:
		return false
	}
}
