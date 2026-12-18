package k8sgraph

import (
	"container/heap"
	"math"
	"sort"
	"strings"
)

// ─────────────────────────────────────────────────────────────────────────────
//  Pathfinding
//
//  Dijkstra from the foothold over the effort weights, which answers "what is
//  the cheapest way from here to there" rather than "what is the shortest
//  chain". The distinction is the point: three RBAC lookups beat one container
//  escape, and a ranking by hop count would say the opposite.
//
//  WHY NOT ALL PATHS. Enumerating every path in a cluster graph is exponential
//  and the output would be unreadable. What an operator needs is the cheapest
//  route to each goal, plus the few meaningfully DIFFERENT alternatives — so
//  this computes the optimum per goal and then looks for alternatives that
//  avoid the optimum's decisive step (see AlternativePaths).
// ─────────────────────────────────────────────────────────────────────────────

// Step is one hop in a path: the edge taken and the node it lands on.
type Step struct {
	EdgeKind EdgeKind `json:"edge_kind"`
	Why      string   `json:"why"`
	Weight   float64  `json:"weight"`
	Loud     bool     `json:"loud,omitempty"`
	NodeID   string   `json:"node_id"`
	NodeKind NodeKind `json:"node_kind"`
	Label    string   `json:"label"`
}

// Path is a route from the foothold to a goal.
type Path struct {
	Goal  string `json:"goal"`
	Label string `json:"label"`
	// Cost is the summed effort. Comparable only within one report.
	Cost float64 `json:"cost"`
	// Hops counts only the ACTIONS, not the structural edges — "four steps"
	// should mean four things the attacker does, not four facts about the
	// cluster.
	Hops  int    `json:"hops"`
	Loud  int    `json:"loud_steps"`
	Steps []Step `json:"steps"`
	// Risk is 0..100, filled by the inference layer.
	Risk int `json:"risk,omitempty"`
	// Summary is one sentence naming the decisive move, so a list of paths can
	// be read without opening each one.
	Summary string `json:"summary,omitempty"`
}

// pqItem is a priority-queue entry.
type pqItem struct {
	node string
	dist float64
	idx  int
}

type pq []*pqItem

func (p pq) Len() int           { return len(p) }
func (p pq) Less(i, j int) bool { return p[i].dist < p[j].dist }
func (p pq) Swap(i, j int)      { p[i], p[j] = p[j], p[i]; p[i].idx = i; p[j].idx = j }
func (p *pq) Push(x any)        { it := x.(*pqItem); it.idx = len(*p); *p = append(*p, it) }
func (p *pq) Pop() any          { old := *p; n := len(old); it := old[n-1]; *p = old[:n-1]; return it }

// shortestFrom runs Dijkstra and returns the distance and predecessor maps.
// blocked edges are skipped, which is how alternatives are found without
// rebuilding the graph.
func (g *Graph) shortestFrom(start string, blocked map[int]bool) (map[string]float64, map[string]int) {
	dist := map[string]float64{start: 0}
	prev := map[string]int{}
	done := map[string]bool{}

	q := &pq{}
	heap.Init(q)
	heap.Push(q, &pqItem{node: start, dist: 0})

	for q.Len() > 0 {
		it := heap.Pop(q).(*pqItem)
		if done[it.node] {
			continue
		}
		done[it.node] = true
		for _, ei := range g.out[it.node] {
			if blocked[ei] {
				continue
			}
			e := g.Edges[ei]
			nd := it.dist + e.Weight
			if cur, ok := dist[e.To]; !ok || nd < cur {
				dist[e.To] = nd
				prev[e.To] = ei
				heap.Push(q, &pqItem{node: e.To, dist: nd})
			}
		}
	}
	return dist, prev
}

// reconstruct walks the predecessor map back from target to start.
func (g *Graph) reconstruct(start, target string, prev map[string]int) []Step {
	var rev []Step
	cur := target
	// A cycle in prev would loop forever; the node count is a hard bound on a
	// simple path, so exceeding it means the map is inconsistent and the right
	// answer is "no path" rather than a hang.
	for guard := 0; cur != start && guard <= len(g.Nodes)+1; guard++ {
		ei, ok := prev[cur]
		if !ok {
			return nil
		}
		e := g.Edges[ei]
		n := g.NodeByID(e.To)
		st := Step{
			EdgeKind: e.Kind, Why: e.Why, Weight: e.Weight, Loud: e.Loud,
			NodeID: e.To,
		}
		if n != nil {
			st.NodeKind = n.Kind
			st.Label = n.Label
			if n.Namespace != "" && n.Kind != KindNamespace {
				st.Label = n.Namespace + "/" + n.Label
			}
		}
		rev = append(rev, st)
		cur = e.From
	}
	if cur != start {
		return nil
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev
}

// isStructural reports whether an edge kind merely describes the cluster. Those
// hops are kept in the path (they are the explanation) but not counted, so
// "hops" means moves.
func isStructural(k EdgeKind) bool {
	switch k {
	case EdgeRunsAs, EdgeRunsOn, EdgeTemplates, EdgeInNamespace,
		EdgeGrantedBy, EdgeGrants, EdgeMounts, EdgeHolds, EdgeReaches, EdgeInheritsSA:
		return true
	}
	return false
}

// FindPaths returns the cheapest path to each reachable goal, best first.
func (g *Graph) FindPaths() []Path {
	if g.FootholdID == "" {
		return nil
	}
	dist, prev := g.shortestFrom(g.FootholdID, nil)

	var out []Path
	for name := range goalMeta {
		gid := idGoal(name)
		d, ok := dist[gid]
		if !ok || math.IsInf(d, 1) {
			continue
		}
		steps := g.reconstruct(g.FootholdID, gid, prev)
		if len(steps) == 0 {
			continue
		}
		out = append(out, g.makePath(name, d, steps))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Cost != out[j].Cost {
			return out[i].Cost < out[j].Cost
		}
		return out[i].Goal < out[j].Goal
	})
	return out
}

func (g *Graph) makePath(goal string, cost float64, steps []Step) Path {
	p := Path{Goal: goal, Cost: round2(cost), Steps: steps}
	if m, ok := goalMeta[goal]; ok {
		p.Label = m.label
	} else {
		p.Label = goal
	}
	for _, s := range steps {
		if !isStructural(s.EdgeKind) {
			p.Hops++
		}
		if s.Loud {
			p.Loud++
		}
	}
	p.Summary = summarisePath(steps)
	return p
}

// summarisePath names the DECISIVE move — the most expensive non-structural
// step — because that is both what the attacker has to pull off and what a
// defender can remove to break the path.
func summarisePath(steps []Step) string {
	var best Step
	var found bool
	for _, s := range steps {
		if isStructural(s.EdgeKind) {
			continue
		}
		if !found || s.Weight > best.Weight {
			best = s
			found = true
		}
	}
	if !found {
		return "no action required: the identity already holds this"
	}
	why := best.Why
	if i := strings.Index(why, " — "); i > 0 {
		why = why[:i]
	}
	return why
}

// AlternativePaths returns routes to one goal that avoid the decisive step of
// the cheapest route.
//
// WHY THIS AND NOT k-shortest-paths. A list of k paths differing by one
// structural hop tells an operator nothing. What matters is: "if I remove this
// permission, is there another way?" So the optimum's most expensive action is
// blocked and the search is rerun — which answers exactly that question, and
// the answer is either a genuinely different route or "no, that step is the
// chokepoint".
func (g *Graph) AlternativePaths(goal string, max int) []Path {
	if g.FootholdID == "" || max <= 0 {
		return nil
	}
	gid := idGoal(goal)
	blocked := map[int]bool{}
	var out []Path

	for len(out) < max {
		dist, prev := g.shortestFrom(g.FootholdID, blocked)
		d, ok := dist[gid]
		if !ok || math.IsInf(d, 1) {
			break
		}
		steps := g.reconstruct(g.FootholdID, gid, prev)
		if len(steps) == 0 {
			break
		}
		out = append(out, g.makePath(goal, d, steps))

		// Block the decisive action of the route just found.
		worstIdx, worstW := -1, -1.0
		for _, s := range steps {
			if isStructural(s.EdgeKind) {
				continue
			}
			for ei := range g.Edges {
				e := g.Edges[ei]
				if e.To == s.NodeID && e.Kind == s.EdgeKind && !blocked[ei] && e.Weight > worstW {
					worstIdx, worstW = ei, e.Weight
				}
			}
		}
		if worstIdx < 0 {
			break
		}
		blocked[worstIdx] = true
	}
	return out
}

// Chokepoints returns the edges that appear in the most paths, which is the
// defender's answer to "what do I fix first".
//
// Counted over ACTIONS only: a structural edge appears in everything and
// removing it is not a thing anyone can do.
func (g *Graph) Chokepoints(paths []Path) []Chokepoint {
	type key struct {
		node string
		kind EdgeKind
	}
	count := map[key]int{}
	why := map[key]string{}
	for _, p := range paths {
		seen := map[key]bool{}
		for _, s := range p.Steps {
			if isStructural(s.EdgeKind) {
				continue
			}
			k := key{s.NodeID, s.EdgeKind}
			if seen[k] {
				continue
			}
			seen[k] = true
			count[k]++
			if why[k] == "" {
				why[k] = s.Why
			}
		}
	}
	var out []Chokepoint
	for k, n := range count {
		node := g.NodeByID(k.node)
		label := k.node
		if node != nil {
			label = node.Label
			if node.Namespace != "" {
				label = node.Namespace + "/" + label
			}
		}
		out = append(out, Chokepoint{
			EdgeKind: k.kind, NodeID: k.node, Label: label,
			PathCount: n, Why: why[k],
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].PathCount != out[j].PathCount {
			return out[i].PathCount > out[j].PathCount
		}
		return out[i].NodeID < out[j].NodeID
	})
	return out
}

// Chokepoint is one step that many paths share.
type Chokepoint struct {
	EdgeKind  EdgeKind `json:"edge_kind"`
	NodeID    string   `json:"node_id"`
	Label     string   `json:"label"`
	PathCount int      `json:"path_count"`
	Why       string   `json:"why"`
}

// Reachable returns every node reachable from the foothold with its cost. Used
// by the renderer to dim the parts of the graph no path can touch, which is
// what makes a large graph readable at all.
func (g *Graph) Reachable() map[string]float64 {
	if g.FootholdID == "" {
		return nil
	}
	dist, _ := g.shortestFrom(g.FootholdID, nil)
	for k, v := range dist {
		dist[k] = round2(v)
	}
	return dist
}

func round2(f float64) float64 { return math.Round(f*100) / 100 }
