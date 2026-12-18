package k8sgraph

// Tests over a REAL report, captured from the rd-foothold pod running against
// the k3s lab (scripts/lib/k8s-lab.sh). testdata/foothold-report.json is that
// capture, not a hand-written fixture — so these assertions are about what the
// enumerator actually produces, and the escalation primitives behind them are
// in scripts/lib/k8s-lab-cluster.yaml where they can be checked by hand.

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/k8srecon"
)

func loadReport(t *testing.T, name string) *k8srecon.Report {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatalf("reading the captured report: %v", err)
	}
	var rep k8srecon.Report
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatalf("the captured report does not decode: %v", err)
	}
	return &rep
}

// THE path the lab was built to contain, from an ordinary foothold: exec into a
// pod in another namespace and take the identity it runs as. Everything in this
// assertion traces back to a manifest line.
func TestTheLabsFirstHopIsFoundFromAnOrdinaryFoothold(t *testing.T) {
	g := Build(loadReport(t, "foothold-report.json"))

	if g.FootholdID != "sa:rd-foothold/rd-foothold-sa" {
		t.Fatalf("foothold = %q, want the ServiceAccount the token names", g.FootholdID)
	}
	if n := g.NodeByID(g.FootholdID); n == nil || !n.Foothold {
		t.Fatal("the origin node is not marked as the foothold")
	}

	// The capability must be a node, so the path can name the right it used.
	capID := idCapability("rd-prod", "pods", "exec", "create")
	if n := g.NodeByID(capID); n == nil {
		t.Fatalf("no capability node for creating pods/exec in rd-prod. The report has that "+
			"permission allowed; without the node a path cannot explain its own jump.\nnodes: %s",
			strings.Join(nodeIDs(g), "\n       "))
	}

	// …and it must reach the pod that runs the interesting identity.
	target := idPod("rd-prod", "rd-prod-api")
	if !hasEdge(g, capID, target, EdgeCanExec) {
		t.Errorf("the exec capability does not reach %s", target)
	}
	// Standing in that pod is holding its token.
	if !hasEdge(g, target, idSA("rd-prod", "rd-prod-deployer"), EdgeStealsToken) {
		t.Error("no token-theft edge from the pod to the ServiceAccount it runs as — that edge is " +
			"the whole reason exec matters")
	}

	// And the whole route must be reachable with a cost.
	reach := g.Reachable()
	cost, ok := reach[idSA("rd-prod", "rd-prod-deployer")]
	if !ok {
		t.Fatal("rd-prod-deployer is not reachable from the foothold, so the lab's first hop was " +
			"not found at all")
	}
	if cost <= 0 {
		t.Errorf("reaching another identity cost %v — an action must cost something", cost)
	}
	t.Logf("foothold → rd-prod-deployer costs %v", cost)
}

// Node escape must be found from the pod spec alone, and the four routes must
// stay distinguishable: they differ in price and in what they need.
func TestNodeEscapeEdgesComeFromThePodSpecAndStayDistinct(t *testing.T) {
	g := Build(loadReport(t, "foothold-report.json"))

	escapePod := idPod("rd-prod", "rd-node-escape")
	if g.NodeByID(escapePod) == nil {
		t.Fatal("the lab's node-escape pod is not in the graph")
	}
	var reasons []string
	for _, e := range g.Edges {
		if e.From == escapePod && e.Kind == EdgeEscapesTo {
			reasons = append(reasons, e.Why)
		}
	}
	if len(reasons) == 0 {
		t.Fatal("no escape edge from a pod that is privileged, shares hostPID and mounts /")
	}
	joined := strings.Join(reasons, "\n")
	for _, want := range []string{"privileged:true", "host path"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the escape reasons do not mention %q:\n%s", want, joined)
		}
	}
	// A reason has to be checkable against the manifest, not a category.
	for _, r := range reasons {
		if !strings.Contains(r, "container ") {
			t.Errorf("escape reason %q does not name the container it came from", r)
		}
	}
}

// A capability's consequence has to travel with it, or the operator gets a
// boolean where a finding was promised.
func TestCapabilityNodesCarryTheirConsequence(t *testing.T) {
	g := Build(loadReport(t, "foothold-report.json"))
	var caps, withWhy int
	for _, n := range g.Nodes {
		if n.Kind != KindCapability {
			continue
		}
		caps++
		if n.Attrs["consequence"] != "" {
			withWhy++
		}
	}
	if caps == 0 {
		t.Fatal("no capability nodes were built from 7 allowed checks")
	}
	if withWhy != caps {
		t.Errorf("%d of %d capability nodes have no consequence text", caps-withWhy, caps)
	}
}

// The blind spots must survive into the graph. A graph built from a blind
// report has few paths BECAUSE it is blind, and a path count read without that
// context is a false reassurance.
func TestBlindSpotsAreCarriedIntoTheGraph(t *testing.T) {
	g := Build(loadReport(t, "foothold-report.json"))
	if len(g.Blind) == 0 {
		t.Fatal("the report records 39 denied steps and the graph claims to be blind nowhere")
	}
	var sawRBAC bool
	for _, b := range g.Blind {
		if strings.Contains(b, "clusterrole") {
			sawRBAC = true
		}
		if !strings.Contains(b, "HTTP") && !strings.Contains(b, "no response") {
			t.Errorf("blind entry %q does not say what the denial was", b)
		}
	}
	if !sawRBAC {
		t.Error("RBAC was denied in the capture but the graph does not say so — which is exactly " +
			"the blindness that limits how far any path can be traced")
	}
}

// Every edge must carry a reason, because the reason is what makes a path
// auditable. An edge with no "why" is an assertion the operator cannot check.
func TestEveryMovementEdgeExplainsItself(t *testing.T) {
	g := Build(loadReport(t, "foothold-report.json"))
	for _, e := range g.Edges {
		if isStructural(e.Kind) {
			continue
		}
		if strings.TrimSpace(e.Why) == "" {
			t.Errorf("edge %s --%s--> %s has no reason", e.From, e.Kind, e.To)
		}
		if e.Weight <= 0 {
			t.Errorf("edge %s --%s--> %s costs %v; an action must cost something",
				e.From, e.Kind, e.To, e.Weight)
		}
	}
}

// The weight table is the ranking, so the ORDER of its entries is a contract.
// These relations are the ones that decide whether a path search prefers RBAC
// over a container escape, which is the single most important behaviour here.
func TestEffortWeightsRankRBACBelowContainerEscape(t *testing.T) {
	for _, tc := range []struct {
		cheaper, dearer float64
		why             string
	}{
		{wUseToken, wExec, "using a token you already stole must beat exec'ing for a new one"},
		{wImpersonate, wExec, "impersonation needs one header; exec needs a pod and is logged as an exec"},
		{wExec, wCreatePod, "exec'ing into an existing pod beats scheduling your own"},
		{wCreatePod, wPatchWorkload, "creating a pod beats patching a live workload and waiting for a rollout"},
		{wPatchWorkload, wEscapePrivileged, "any RBAC route must beat a container escape"},
		{wEscapeKubelet, wEscapePrivileged, "nodes/proxy is an API call; an escape is an exploit"},
		{wEscapePrivileged, wEscapeHostPID, "privileged is the direct route; hostPID alone needs a victim process"},
		{wAssumeCloud, wEscapePrivileged, "exchanging a workload-identity token is cheaper than escaping"},
		{wStructure, wRead, "describing the cluster must be cheaper than acting on it"},
	} {
		if !(tc.cheaper < tc.dearer) {
			t.Errorf("%v is not cheaper than %v: %s", tc.cheaper, tc.dearer, tc.why)
		}
	}
}

// Structural hops explain a path; actions are what the attacker does. Counting
// them together would make a well-explained path look expensive.
func TestHopCountCountsActionsNotExplanations(t *testing.T) {
	g := Build(loadReport(t, "foothold-report.json"))
	steps := []Step{
		{EdgeKind: EdgeHolds},       // structural
		{EdgeKind: EdgeCanExec},     // action
		{EdgeKind: EdgeStealsToken}, // action
		{EdgeKind: EdgeRunsAs},      // structural
		{EdgeKind: EdgeReaches},     // structural
	}
	p := g.makePath(GoalClusterAdmin, 9, steps)
	if p.Hops != 2 {
		t.Errorf("hops = %d, want 2 — only can_exec and steals_token are moves", p.Hops)
	}
	if len(p.Steps) != 5 {
		t.Error("the structural steps were dropped from the output; they are the explanation")
	}
}

// Graph merging: the same ServiceAccount is reached from a pod, a binding and a
// cloud annotation. Three copies would be three disconnected subgraphs instead
// of one hub, and no path would cross them.
func TestTheSameIdentityIsOneNodeNotThree(t *testing.T) {
	g := Build(loadReport(t, "foothold-report.json"))
	counts := map[string]int{}
	for _, n := range g.Nodes {
		counts[n.ID]++
	}
	for id, c := range counts {
		if c > 1 {
			t.Errorf("node %s appears %d times", id, c)
		}
	}
	// And the index must agree with the slice after sorting — getting that
	// wrong produces a plausible graph with scrambled labels.
	for i := range g.Nodes {
		if got := g.NodeByID(g.Nodes[i].ID); got == nil || got.ID != g.Nodes[i].ID {
			t.Fatalf("the node index is out of step with the node slice at %d", i)
		}
	}
}

// A report with no identity must produce a graph with no origin and SAY so,
// rather than silently returning zero paths as if the cluster were sound.
func TestAReportWithoutAnIdentityHasNoOriginAndSaysWhy(t *testing.T) {
	g := Build(&k8srecon.Report{})
	if g.FootholdID != "" {
		t.Error("an origin was invented for a report with no identity")
	}
	if len(g.Notes) == 0 || !strings.Contains(strings.Join(g.Notes, " "), "no path") {
		t.Errorf("the graph does not explain why it has no paths: %v", g.Notes)
	}
	if p := g.FindPaths(); len(p) != 0 {
		t.Errorf("paths were found with no origin: %+v", p)
	}
}

func nodeIDs(g *Graph) []string {
	out := make([]string, 0, len(g.Nodes))
	for _, n := range g.Nodes {
		out = append(out, string(n.Kind)+" "+n.ID)
	}
	return out
}

func hasEdge(g *Graph, from, to string, kind EdgeKind) bool {
	for _, e := range g.Edges {
		if e.From == from && e.To == to && e.Kind == kind {
			return true
		}
	}
	return false
}

// ─────────────────────────────────────────────────────────────────────────────
//  The chain the lab exists to contain
// ─────────────────────────────────────────────────────────────────────────────

// Two reports are merged because the two halves of a real escalation path come
// from two vantage points: the compromised pod knows what IT may do but cannot
// read RBAC, and the read-only audit identity can read all of RBAC but holds no
// escalation primitive. Measured: the foothold alone yields 0 paths, the
// reviewer alone 1 trivial one, and together they yield the chain below.
func TestMergedReportsFindTheLabsFullChainToClusterAdmin(t *testing.T) {
	g := Build(Merge(loadReport(t, "foothold-report.json"), loadReport(t, "reviewer-report.json")))
	paths := g.FindPaths()
	if len(paths) < 4 {
		t.Fatalf("only %d paths; the lab plants more than that", len(paths))
	}

	var admin *Path
	for i := range paths {
		if paths[i].Goal == GoalClusterAdmin {
			admin = &paths[i]
		}
	}
	if admin == nil {
		t.Fatalf("no path to cluster-admin. The lab's chain is exec → steal the deployer's token "+
			"→ create a binding, and every link is in scripts/lib/k8s-lab-cluster.yaml.\nfound: %v",
			goalsOf(paths))
	}

	// Every link has to be present, in order, and each assertion names the
	// manifest object it comes from.
	joined := stepsString(admin.Steps)
	for _, want := range []struct{ substr, from string }{
		{"create pods/exec", "Role rd-prod-exec, bound to the foothold by rd-foothold-can-exec-prod"},
		{"rd-prod/rd-prod", "a pod in rd-prod running as rd-prod-deployer"},
		{"rd-prod-deployer", "the ServiceAccount that pod runs as"},
		{"rolebindings", "ClusterRole rd-crb-creator, bound by rd-prod-deployer-crb"},
		{"cluster-admin", "the goal"},
	} {
		if !strings.Contains(joined, want.substr) {
			t.Errorf("the chain is missing %q (from %s):\n%s", want.substr, want.from, joined)
		}
	}
	if admin.Hops < 2 {
		t.Errorf("the chain counts %d actions; exec and bind are two", admin.Hops)
	}
	if admin.Loud < 2 {
		t.Errorf("the chain counts %d loud steps; an exec and a new ClusterRoleBinding are both "+
			"conspicuous and the ranking depends on saying so", admin.Loud)
	}
	t.Logf("cluster-admin in %d actions, cost %.2f: %s", admin.Hops, admin.Cost, admin.Summary)
}

// The CHEAPEST path must be the node escape, not the RBAC chain — the lab has a
// privileged pod reachable with one exec, and a ranking that put the four-step
// RBAC route first would be ranking by hop count instead of by effort.
func TestTheCheapestPathIsTheOneAnAttackerWouldActuallyTake(t *testing.T) {
	g := Build(Merge(loadReport(t, "foothold-report.json"), loadReport(t, "reviewer-report.json")))
	paths := g.FindPaths()
	if len(paths) == 0 {
		t.Fatal("no paths")
	}
	if paths[0].Goal != GoalNodeRoot {
		t.Errorf("cheapest path is %q; expected root on a node — the lab has a privileged pod "+
			"one exec away, which is cheaper than any multi-step RBAC route", paths[0].Goal)
	}
	for i := 1; i < len(paths); i++ {
		if paths[i].Cost < paths[i-1].Cost {
			t.Errorf("paths are not ordered by cost: %v before %v", paths[i-1].Cost, paths[i].Cost)
		}
	}
}

// Chokepoints answer the defender's question. Here every path starts with the
// same exec permission, so that permission must come out on top — removing one
// RoleBinding closes all of them.
func TestChokepointsNameTheOneThingToFixFirst(t *testing.T) {
	g := Build(Merge(loadReport(t, "foothold-report.json"), loadReport(t, "reviewer-report.json")))
	paths := g.FindPaths()
	cps := g.Chokepoints(paths)
	if len(cps) == 0 {
		t.Fatal("no chokepoints from several paths that share their first step")
	}
	if cps[0].PathCount < 2 {
		t.Errorf("the top chokepoint appears in %d path(s); several paths share the exec step",
			cps[0].PathCount)
	}
	if !strings.Contains(strings.ToLower(cps[0].Why+cps[0].Label), "exec") {
		t.Errorf("the top chokepoint is %q (%s); every path in this lab begins with the same "+
			"pods/exec grant", cps[0].Label, cps[0].Why)
	}
	t.Logf("top chokepoint: %s in %d paths — %s", cps[0].Label, cps[0].PathCount, cps[0].Why)
}

// A merged report must SAY it is merged, naming both vantage points. Presenting
// two identities' evidence as one run would overstate what the implant saw.
func TestAMergedReportNamesBothVantagePoints(t *testing.T) {
	m := Merge(loadReport(t, "foothold-report.json"), loadReport(t, "reviewer-report.json"))
	all := strings.Join(m.Notes, "\n")
	if !strings.Contains(all, "MERGED REPORT") {
		t.Fatal("a merged report does not announce itself")
	}
	for _, want := range []string{"rd-foothold-sa", "rd-reviewer"} {
		if !strings.Contains(all, want) {
			t.Errorf("the merge note does not name %s as one of its sources", want)
		}
	}
	// Blind spots from BOTH runs must survive: each identity was blind
	// somewhere, and the merged picture must not hide either.
	if len(m.Degraded) <= len(loadReport(t, "reviewer-report.json").Degraded) {
		t.Error("the foothold's denials were dropped from the merged report")
	}
}

// A graph built with no RBAC visibility must explain its own short path list,
// or "0 paths" reads as "the cluster is sound".
func TestABlindGraphExplainsWhyItFoundNothing(t *testing.T) {
	g := Build(loadReport(t, "foothold-report.json"))
	if len(g.FindPaths()) != 0 {
		t.Skip("the foothold capture now reaches a goal on its own; this guard needs a blinder one")
	}
	notes := strings.Join(g.Notes, " ")
	if !strings.Contains(notes, "RBAC objects were NOT readable") {
		t.Errorf("a blind graph found 0 paths and did not say why:\n%v", g.Notes)
	}
	if !strings.Contains(notes, "not a sound cluster") {
		t.Error("the note does not distinguish limited visibility from an absence of paths, " +
			"which is the only reading that matters here")
	}
}

func goalsOf(ps []Path) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.Goal)
	}
	return out
}

func stepsString(steps []Step) string {
	var b strings.Builder
	for i, s := range steps {
		b.WriteString(itoa(i+1) + " " + string(s.EdgeKind) + " " + s.Label + " | " + s.Why + "\n")
	}
	return b.String()
}
