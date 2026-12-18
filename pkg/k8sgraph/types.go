// Package k8sgraph turns a k8srecon.Report into a weighted attack graph and
// finds the cheapest escalation paths from the compromised pod to the things an
// attacker actually wants.
//
// WHY THIS IS A SEPARATE PACKAGE FROM pkg/k8srecon. The enumerator runs on the
// implant, inside the pod; this runs in the operator console. The split keeps
// the graph engine and its rule set — the large half — off the target, and the
// console already renders force-directed graphs, so the visualisation is nearly
// free there.
//
// WHAT "CHEAPEST" MEANS, because it is the whole design. Edges are weighted by
// ATTACKER EFFORT, not by probability or by risk. A path of three cheap hops
// beats one expensive hop, because a shorter-effort route is the one an attacker
// takes — and the one a defender should close first. Dijkstra then returns the
// least-effort route rather than the shortest hop count, which is the difference
// between "three RBAC lookups" and "escape the container, pivot the node".
//
// WHAT THE GRAPH CANNOT KNOW. It only ever sees what the foothold could read.
// Report.Degraded lists what was denied, and the graph carries that through to
// Graph.Blind so a path count is never mistaken for a complete picture: an
// identity that cannot read RBAC will produce few paths precisely because it is
// blind, not because the cluster is sound.
package k8sgraph

import (
	"fmt"
	"sort"
	"strings"
)

// NodeKind is what a node IS. Kept coarse on purpose: the renderer colours by
// kind, and a dozen categories is already at the limit of what reads.
type NodeKind string

const (
	KindPod       NodeKind = "pod"
	KindSA        NodeKind = "serviceaccount"
	KindRole      NodeKind = "role"    // Role or ClusterRole
	KindBinding   NodeKind = "binding" // RoleBinding or ClusterRoleBinding
	KindSecret    NodeKind = "secret"
	KindConfigMap NodeKind = "configmap"
	KindWorkload  NodeKind = "workload"
	KindNode      NodeKind = "node"
	KindNamespace NodeKind = "namespace"
	KindCloud     NodeKind = "cloud_identity"
	KindWebhook   NodeKind = "webhook"
	// KindCapability is a permission the foothold HOLDS, materialised as a node
	// so a path can pass through it. Without this a path could not express
	// "because I may exec" as a step — it would have to be hidden inside an
	// edge, and the operator would see a jump they cannot explain.
	KindCapability NodeKind = "capability"
	// KindGoal is a synthetic target: cluster-admin, node root, every secret.
	// Synthetic because the thing an attacker wants is a STATE, not an object.
	KindGoal NodeKind = "goal"
)

// EdgeKind is the relation, and each one is a sentence an operator can check.
type EdgeKind string

const (
	// Structure: how the cluster is wired, independent of any attacker.
	EdgeRunsAs      EdgeKind = "runs_as"      // pod → sa
	EdgeRunsOn      EdgeKind = "runs_on"      // pod → node
	EdgeTemplates   EdgeKind = "templates"    // workload → pod template
	EdgeInNamespace EdgeKind = "in_namespace" // anything → namespace
	EdgeGrantedBy   EdgeKind = "granted_by"   // sa → binding
	EdgeGrants      EdgeKind = "grants"       // binding → role
	EdgeMounts      EdgeKind = "mounts"       // pod → secret / configmap
	EdgeTokenFor    EdgeKind = "token_for"    // secret → sa  (an SA-token secret IS that identity)

	// Capability: what the current position permits.
	EdgeHolds EdgeKind = "holds" // sa → capability

	// Movement: the steps an attacker takes. These are the ones that carry real
	// weight, because each is an action with a cost and an audit trail.
	EdgeCanExec        EdgeKind = "can_exec"        // capability → pod
	EdgeStealsToken    EdgeKind = "steals_token"    // pod → sa        (read the mounted token)
	EdgeCanPatch       EdgeKind = "can_patch"       // capability → workload
	EdgeInheritsSA     EdgeKind = "inherits_sa"     // workload → sa   (after a template swap)
	EdgeCanCreatePod   EdgeKind = "can_create_pod"  // capability → sa (schedule a pod as any SA)
	EdgeCanImpersonate EdgeKind = "can_impersonate" // capability → sa
	EdgeMintsToken     EdgeKind = "mints_token"     // capability → sa (serviceaccounts/token)
	EdgeCanBind        EdgeKind = "can_bind"        // capability → goal (create a binding)
	EdgeEscapesTo      EdgeKind = "escapes_to"      // pod → node
	EdgeNodeOwnsPods   EdgeKind = "node_owns_pods"  // node → pod (root on the node reads every token)
	EdgeAssumesCloud   EdgeKind = "assumes_cloud"   // sa/node → cloud identity
	EdgeReadsSecret    EdgeKind = "reads_secret"    // capability → secret
	EdgeInjectsVia     EdgeKind = "injects_via"     // capability → webhook
	EdgeReaches        EdgeKind = "reaches"         // anything → goal
)

// Node is one vertex.
type Node struct {
	ID        string   `json:"id"`
	Kind      NodeKind `json:"kind"`
	Name      string   `json:"name"`
	Namespace string   `json:"namespace,omitempty"`
	// Label is what the renderer shows.
	Label string `json:"label"`
	// Attrs carries kind-specific detail for the inspector panel. Strings only,
	// so the renderer never has to type-switch.
	Attrs map[string]string `json:"attrs,omitempty"`
	// Foothold marks the single origin node.
	Foothold bool `json:"foothold,omitempty"`
	// Risk is 0..100, set by the inference rules, not by the builder: the
	// builder states facts, the rules judge them.
	Risk int `json:"risk,omitempty"`
}

// Edge is one directed relation.
type Edge struct {
	From string   `json:"from"`
	To   string   `json:"to"`
	Kind EdgeKind `json:"kind"`
	// Weight is attacker EFFORT. Lower is cheaper. Structural edges are ~0
	// because following them costs nothing; an action's weight is what it costs
	// to perform and how likely it is to be noticed.
	Weight float64 `json:"weight"`
	// Why is the sentence an operator reads in the path, and it must be
	// checkable against the cluster — "pod X mounts secret Y", not "possible
	// credential access".
	Why string `json:"why,omitempty"`
	// Loud marks an edge whose action is conspicuous in an audit log, so a path
	// can be ranked by noise as well as by effort.
	Loud bool `json:"loud,omitempty"`
}

// Graph is the whole thing.
type Graph struct {
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
	// FootholdID is where every path starts.
	FootholdID string `json:"foothold_id"`
	// Blind is what the enumeration could not see, carried through verbatim so
	// a path count is never read as a complete picture.
	Blind []string `json:"blind,omitempty"`
	// Notes are the builder's own honest caveats.
	Notes []string `json:"notes,omitempty"`

	index map[string]int // ID → position in Nodes
	out   map[string][]int
}

// NodeByID returns a node, or nil.
func (g *Graph) NodeByID(id string) *Node {
	if i, ok := g.index[id]; ok {
		return &g.Nodes[i]
	}
	return nil
}

// addNode inserts or merges. Merging matters: the same ServiceAccount is
// reached from a pod, from a binding and from a cloud annotation, and three
// copies would produce three disconnected subgraphs instead of one hub.
func (g *Graph) addNode(n Node) string {
	if g.index == nil {
		g.index = map[string]int{}
	}
	if i, ok := g.index[n.ID]; ok {
		ex := &g.Nodes[i]
		if ex.Label == "" {
			ex.Label = n.Label
		}
		for k, v := range n.Attrs {
			if ex.Attrs == nil {
				ex.Attrs = map[string]string{}
			}
			if _, have := ex.Attrs[k]; !have {
				ex.Attrs[k] = v
			}
		}
		if n.Foothold {
			ex.Foothold = true
		}
		return n.ID
	}
	g.index[n.ID] = len(g.Nodes)
	g.Nodes = append(g.Nodes, n)
	return n.ID
}

// addEdge appends, de-duplicating on (from, to, kind, WHY).
//
// Why is part of the key, and that is not cosmetic. A pod that is privileged
// AND mounts the host filesystem offers TWO distinct escape routes — same pair,
// same kind, different cost and different prerequisites. Keying without Why
// collapsed them to the cheaper one and the report lost a route the operator
// needs to close separately (caught by a test against the lab's node-escape
// pod, which has both).
//
// Parallel edges are fine for the pathfinder: Dijkstra iterates every out-edge
// and naturally takes the cheapest. When the SAME reason arrives twice, the
// cheaper weight wins.
func (g *Graph) addEdge(e Edge) {
	for i := range g.Edges {
		x := &g.Edges[i]
		if x.From == e.From && x.To == e.To && x.Kind == e.Kind && x.Why == e.Why {
			if e.Weight < x.Weight {
				*x = e
			}
			return
		}
	}
	g.Edges = append(g.Edges, e)
}

// buildIndex prepares the adjacency used by the pathfinder.
func (g *Graph) buildIndex() {
	g.out = make(map[string][]int, len(g.Nodes))
	for i := range g.Edges {
		g.out[g.Edges[i].From] = append(g.out[g.Edges[i].From], i)
	}
}

// ── ID helpers ───────────────────────────────────────────────────────────────
//
// IDs are stable and human-readable, which is deliberate: they appear in the
// path output, and "sa:rd-prod/rd-prod-deployer" tells an operator what they
// are looking at without a lookup.

func idPod(ns, name string) string       { return "pod:" + ns + "/" + name }
func idSA(ns, name string) string        { return "sa:" + ns + "/" + name }
func idSecret(ns, name string) string    { return "secret:" + ns + "/" + name }
func idConfigMap(ns, name string) string { return "cm:" + ns + "/" + name }
func idNode(name string) string          { return "node:" + name }
func idNamespace(name string) string     { return "ns:" + name }
func idWebhook(name string) string       { return "webhook:" + name }
func idWorkload(kind, ns, name string) string {
	return "wl:" + strings.ToLower(kind) + ":" + ns + "/" + name
}

func idRole(clusterScope bool, ns, name string) string {
	if clusterScope {
		return "clusterrole:" + name
	}
	return "role:" + ns + "/" + name
}

func idBinding(clusterScope bool, ns, name string) string {
	if clusterScope {
		return "clusterrolebinding:" + name
	}
	return "rolebinding:" + ns + "/" + name
}

func idCapability(ns, resource, subresource, verb string) string {
	r := resource
	if subresource != "" {
		r += "/" + subresource
	}
	where := ns
	if where == "" {
		where = "*"
	}
	return "cap:" + verb + ":" + r + "@" + where
}

func idCloud(provider, identity string) string {
	return "cloud:" + provider + ":" + identity
}

func idGoal(name string) string { return "goal:" + name }

// subjectID maps an RBAC subject to a node ID. Users and Groups get their own
// namespace-less IDs because a binding to system:masters or to a human is a
// real edge an operator must see, not something to drop for being non-SA.
func subjectID(s struct {
	Kind, Name, Namespace string
}) string {
	switch s.Kind {
	case "ServiceAccount":
		return idSA(s.Namespace, s.Name)
	case "Group":
		return "group:" + s.Name
	default:
		return "user:" + s.Name
	}
}

func (n Node) String() string {
	if n.Namespace != "" {
		return fmt.Sprintf("%s %s/%s", n.Kind, n.Namespace, n.Name)
	}
	return fmt.Sprintf("%s %s", n.Kind, n.Name)
}

// sortGraph makes the output deterministic so two runs can be diffed.
func (g *Graph) sortGraph() {
	sort.Slice(g.Nodes, func(i, j int) bool { return g.Nodes[i].ID < g.Nodes[j].ID })
	sort.Slice(g.Edges, func(i, j int) bool {
		a, b := g.Edges[i], g.Edges[j]
		if a.From != b.From {
			return a.From < b.From
		}
		if a.To != b.To {
			return a.To < b.To
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		// Parallel edges of the same kind exist (two escape routes out of one
		// pod), so the reason is part of the order or the sort is unstable.
		return a.Why < b.Why
	})
	// The index must be rebuilt after sorting, or every lookup points at the
	// wrong node — a bug that produces a plausible graph with scrambled labels.
	g.index = make(map[string]int, len(g.Nodes))
	for i := range g.Nodes {
		g.index[g.Nodes[i].ID] = i
	}
}
