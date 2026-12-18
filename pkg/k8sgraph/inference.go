package k8sgraph

import (
	"sort"
	"strings"

	"internal/sync-mesh/pkg/k8srecon"
)

// ─────────────────────────────────────────────────────────────────────────────
//  Inference rules
//
//  The graph states facts; these judge them. Keeping the two apart is what
//  makes a finding auditable: every Evidence line below is a concrete object or
//  rule the operator can go and read, and no rule is allowed to assert anything
//  the report did not contain.
//
//  WHY SEVERITY AND RISK ARE SEPARATE. Severity is what the issue IS —
//  "anything bound to cluster-admin is critical" — and it does not change with
//  the environment. Risk is what it is worth HERE, and it is adjusted by
//  reachability: a critical misconfiguration in a namespace this foothold
//  cannot touch scores lower than a medium one directly on its path. A single
//  number would hide that distinction, and the whole point of starting from a
//  foothold is that position matters.
//
//  EVERY RULE STATES WHAT IT CANNOT SEE. A rule that needs RBAC objects says so
//  when they were not readable, rather than reporting nothing — which would
//  read as "clean".
// ─────────────────────────────────────────────────────────────────────────────

// Severity is the inherent seriousness, independent of this cluster.
type Severity string

const (
	SevCritical Severity = "critical"
	SevHigh     Severity = "high"
	SevMedium   Severity = "medium"
	SevLow      Severity = "low"
	SevInfo     Severity = "info"
)

func (s Severity) base() int {
	switch s {
	case SevCritical:
		return 90
	case SevHigh:
		return 70
	case SevMedium:
		return 45
	case SevLow:
		return 20
	default:
		return 5
	}
}

// Finding is one judged issue.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	Title    string   `json:"title"`
	Severity Severity `json:"severity"`
	// Risk is 0..100 and environment-adjusted: severity, modified by whether
	// the affected object is reachable from this foothold and how cheaply.
	Risk int `json:"risk"`
	// ATTACK are MITRE ATT&CK technique IDs. Kept as given IDs rather than
	// names so they can be cross-referenced mechanically.
	ATTACK  []string `json:"attack,omitempty"`
	Summary string   `json:"summary"`
	// Evidence must be checkable by hand. A finding whose evidence is a
	// category rather than an object is a guess wearing a finding's clothes.
	Evidence []string `json:"evidence,omitempty"`
	// Nodes are graph node IDs, so the renderer can highlight what this is about.
	Nodes       []string `json:"nodes,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	// Reachable says whether this foothold can actually get to it, and at what
	// cost. The honest alternative to pretending every finding is equally
	// urgent.
	Reachable bool    `json:"reachable"`
	Cost      float64 `json:"cost,omitempty"`
	// Expected is set when the subject is a built-in Kubernetes component that
	// is SUPPOSED to hold this right. The finding stays — a compromised
	// controller is a real route, and a rule someone ADDED to a system role
	// would otherwise be invisible — but it is down-weighted and labelled so
	// "Kubernetes is like this" can be told apart from "somebody did this".
	Expected string `json:"expected,omitempty"`
}

// Rule is one check.
type Rule struct {
	ID       string
	Title    string
	Severity Severity
	ATTACK   []string
	// Needs names the report sections this rule depends on, so the engine can
	// say "this check could not run" instead of silently reporting nothing.
	Needs []string
	Check func(c *ruleCtx) []Finding
}

// ruleCtx is what a rule gets. It carries the reachability map so a rule never
// has to recompute it, and the helper constructors so every finding comes out
// in the same shape.
type ruleCtx struct {
	g     *Graph
	rep   *k8srecon.Report
	reach map[string]float64
	rule  *Rule
}

// find builds a finding from this rule's metadata, adjusting risk by
// reachability. Rules never set Risk themselves — a per-rule number would drift
// from the severity it claims.
func (c *ruleCtx) find(summary string, nodes []string, evidence []string, remediation string) Finding {
	f := Finding{
		RuleID: c.rule.ID, Title: c.rule.Title, Severity: c.rule.Severity,
		ATTACK: c.rule.ATTACK, Summary: summary,
		Evidence: evidence, Nodes: nodes, Remediation: remediation,
	}
	risk := c.rule.Severity.base()

	// BUILT-IN CONTROLLERS ARE SUPPOSED TO HAVE THESE RIGHTS, and reporting
	// them at the same risk as a real over-grant buries the findings that
	// matter. Measured against the lab: of 136 findings, the majority named
	// kube-system controllers — expand-controller reading every secret,
	// generic-garbage-collector holding nodes/proxy — all of which are how
	// Kubernetes works.
	//
	// They are NOT hidden: a compromised controller is a genuine route, and a
	// cluster where someone added a rule to a system role would otherwise be
	// invisible. They are down-weighted and labelled, so an operator can tell
	// "Kubernetes is like this" from "somebody did this".
	if builtin, which := isBuiltInIdentity(nodes); builtin {
		risk -= 45
		f.Expected = which
	}

	// Reachability adjustment. Cheapest reachable node wins: if ANY of the
	// affected objects is on a cheap path, the finding is urgent here.
	best := -1.0
	for _, id := range nodes {
		if d, ok := c.reach[id]; ok {
			if best < 0 || d < best {
				best = d
			}
		}
	}
	switch {
	case best < 0:
		// Not reachable from this foothold at all. Still reported — it matters
		// to the cluster, and a different foothold may reach it — but it is not
		// what to fix first.
		risk -= 25
	case best <= 2:
		risk += 10 // already held, or one quiet call away
	case best <= 8:
		risk += 5
	case best > 25:
		risk -= 5 // reachable, but only after expensive work
	}
	if risk > 100 {
		risk = 100
	}
	if risk < 1 {
		risk = 1
	}
	f.Risk = risk
	f.Reachable = best >= 0
	if best >= 0 {
		f.Cost = round2(best)
	}
	return f
}

// Analyze runs every rule and returns the findings, worst first.
func Analyze(g *Graph, rep *k8srecon.Report) *Analysis {
	a := &Analysis{}
	if g == nil || rep == nil {
		return a
	}
	reach := g.Reachable()
	if reach == nil {
		reach = map[string]float64{}
	}

	have := map[string]bool{
		"rbac":      len(rep.Cluster.Roles) > 0 && len(rep.Cluster.Bindings) > 0,
		"pods":      len(rep.Cluster.Pods) > 0 || rep.Foothold.SelfPod != nil,
		"nodes":     len(rep.Cluster.Nodes) > 0,
		"secrets":   len(rep.Cluster.Secrets) > 0,
		"workloads": len(rep.Cluster.Workloads) > 0,
		"webhooks":  len(rep.Cluster.Webhooks) > 0,
		"crds":      len(rep.Cluster.CRDs) > 0,
		"sa":        len(rep.Cluster.ServiceAccounts) > 0,
		"perms":     len(rep.Permissions.Checks) > 0 || len(rep.Permissions.Rules) > 0,
		"cloud":     len(rep.CloudID) > 0,
		"configmap": len(rep.Cluster.ConfigMaps) > 0,
	}

	for i := range allRules {
		r := &allRules[i]
		var missing []string
		for _, need := range r.Needs {
			// "webhooks", "crds" and "cloud" being empty is a legitimate
			// answer — the cluster may genuinely have none — so they never
			// count as a blind spot.
			switch need {
			case "webhooks", "crds", "cloud":
				continue
			}
			if !have[need] {
				missing = append(missing, need)
			}
		}
		if len(missing) > 0 {
			a.NotRun = append(a.NotRun, NotRun{
				RuleID: r.ID, Title: r.Title,
				Reason: "needs " + strings.Join(missing, " + ") + ", which this run could not read",
			})
			continue
		}
		ctx := &ruleCtx{g: g, rep: rep, reach: reach, rule: r}
		a.Findings = append(a.Findings, r.Check(ctx)...)
	}

	sort.Slice(a.Findings, func(i, j int) bool {
		if a.Findings[i].Risk != a.Findings[j].Risk {
			return a.Findings[i].Risk > a.Findings[j].Risk
		}
		if a.Findings[i].RuleID != a.Findings[j].RuleID {
			return a.Findings[i].RuleID < a.Findings[j].RuleID
		}
		return a.Findings[i].Summary < a.Findings[j].Summary
	})

	// Stamp the graph's nodes with the worst risk that touches them, so the
	// renderer can size or ring them without re-deriving anything.
	for _, f := range a.Findings {
		for _, id := range f.Nodes {
			if n := g.NodeByID(id); n != nil && f.Risk > n.Risk {
				n.Risk = f.Risk
			}
		}
	}

	a.Paths = g.FindPaths()
	a.Chokepoints = g.Chokepoints(a.Paths)
	a.RuleCount = len(allRules)
	return a
}

// Analysis is the whole judged result.
type Analysis struct {
	Findings    []Finding    `json:"findings"`
	Paths       []Path       `json:"paths"`
	Chokepoints []Chokepoint `json:"chokepoints,omitempty"`
	// NotRun is every check that could not be evaluated, with the reason. This
	// is the difference between "no finding" and "not looked at", and omitting
	// it is how a report overstates how clean a cluster is.
	NotRun    []NotRun `json:"not_run,omitempty"`
	RuleCount int      `json:"rule_count"`
}

// NotRun is a check that was skipped for lack of data.
type NotRun struct {
	RuleID string `json:"rule_id"`
	Title  string `json:"title"`
	Reason string `json:"reason"`
}

// Counts summarises by severity, for a header line.
func (a *Analysis) Counts() map[Severity]int {
	out := map[Severity]int{}
	for _, f := range a.Findings {
		out[f.Severity]++
	}
	return out
}

// RuleCatalogue returns every rule's metadata, so the console can show what is
// checked — including the checks that found nothing, which is the only way an
// operator can tell coverage from silence.
func RuleCatalogue() []Rule {
	out := make([]Rule, len(allRules))
	copy(out, allRules)
	return out
}

// builtInSubjectPrefixes are the identities Kubernetes itself ships. Matched on
// the ID so both the "sa:kube-system/…" and the "user:system:…" forms land.
var builtInSubjectPrefixes = []struct{ prefix, why string }{
	{"sa:kube-system/", "a kube-system ServiceAccount: one of the cluster's own controllers"},
	{"user:system:", "a built-in Kubernetes user (system:kube-controller-manager and friends)"},
	{"group:system:", "a built-in Kubernetes group"},
	{"sa:kube-node-lease/", "a kube-node-lease ServiceAccount"},
	{"sa:kube-public/", "a kube-public ServiceAccount"},
	{"clusterrole:system:", "a built-in ClusterRole that ships with Kubernetes"},
	{"clusterrole:cluster-admin", "the built-in cluster-admin role itself"},
}

// isBuiltInIdentity reports whether EVERY subject-shaped node in a finding is a
// built-in component. "Every" and not "any": a finding that names both a system
// controller and a user-created identity is about the user-created one, and
// down-weighting it would hide the thing that was actually added.
func isBuiltInIdentity(nodes []string) (bool, string) {
	var sawSubject bool
	var why string
	for _, id := range nodes {
		if !strings.HasPrefix(id, "sa:") && !strings.HasPrefix(id, "user:") &&
			!strings.HasPrefix(id, "group:") && !strings.HasPrefix(id, "clusterrole:") {
			continue // pods, nodes, secrets say nothing about who the actor is
		}
		sawSubject = true
		matched := false
		for _, b := range builtInSubjectPrefixes {
			if strings.HasPrefix(id, b.prefix) {
				matched = true
				if why == "" {
					why = b.why
				}
				break
			}
		}
		if !matched {
			return false, ""
		}
	}
	return sawSubject, why
}
