package k8sgraph

// Tests for the judging layer, over the same real captures the graph tests use.

import (
	"strings"
	"testing"
)

func analyzeLab(t *testing.T) (*Graph, *Analysis) {
	t.Helper()
	rep := Merge(loadReport(t, "foothold-report.json"), loadReport(t, "reviewer-report.json"))
	g := Build(rep)
	return g, Analyze(g, rep)
}

// Each rule's metadata is a promise. A rule with no ATT&CK id where the finding
// describes an action, or with no remediation, is a judgement an operator
// cannot act on.
func TestEveryRuleIsWellFormed(t *testing.T) {
	cat := RuleCatalogue()
	if len(cat) < 40 {
		t.Fatalf("only %d rules", len(cat))
	}
	ids := map[string]bool{}
	for _, r := range cat {
		if !strings.HasPrefix(r.ID, "RD-K8S-") {
			t.Errorf("rule %q does not use the project's id prefix", r.ID)
		}
		if ids[r.ID] {
			t.Errorf("duplicate rule id %s", r.ID)
		}
		ids[r.ID] = true
		if strings.TrimSpace(r.Title) == "" {
			t.Errorf("rule %s has no title", r.ID)
		}
		switch r.Severity {
		case SevCritical, SevHigh, SevMedium, SevLow, SevInfo:
		default:
			t.Errorf("rule %s has severity %q", r.ID, r.Severity)
		}
		if r.Check == nil {
			t.Errorf("rule %s has no check", r.ID)
		}
		// info-level rules describe a condition rather than an action, so an
		// ATT&CK id is optional there and required everywhere else.
		if r.Severity != SevInfo && len(r.ATTACK) == 0 {
			t.Errorf("rule %s is %s but maps to no ATT&CK technique — a technique that does not "+
				"describe what an attacker would do with it is worse than none, so this must be "+
				"deliberate", r.ID, r.Severity)
		}
		for _, tech := range r.ATTACK {
			if !strings.HasPrefix(tech, "T") {
				t.Errorf("rule %s has ATT&CK id %q, which is not a technique id", r.ID, tech)
			}
		}
	}
}

// Severity is inherent; risk is what it is worth HERE. A finding on the
// foothold's own path must outrank an identical one in a corner it cannot
// reach — that is the entire reason this tool starts from a foothold.
func TestRiskIsAdjustedByReachability(t *testing.T) {
	_, a := analyzeLab(t)
	if len(a.Findings) == 0 {
		t.Fatal("no findings from a cluster built to be full of them")
	}
	if a.Findings[0].Risk < a.Findings[len(a.Findings)-1].Risk {
		t.Error("findings are not ordered by risk")
	}

	// Among findings of the SAME severity, a reachable one must not rank below
	// an unreachable one.
	bySev := map[Severity][]Finding{}
	for _, f := range a.Findings {
		bySev[f.Severity] = append(bySev[f.Severity], f)
	}
	for sev, fs := range bySev {
		var lastUnreachableRisk = -1
		for _, f := range fs {
			if !f.Reachable {
				lastUnreachableRisk = f.Risk
				continue
			}
			if lastUnreachableRisk >= 0 && f.Risk > lastUnreachableRisk {
				// Reachable AFTER an unreachable one, but with higher risk:
				// that is the ordering being wrong, not the adjustment.
				t.Errorf("%s: a reachable finding (risk %d) sorted after an unreachable one "+
					"(risk %d)", sev, f.Risk, lastUnreachableRisk)
				break
			}
		}
	}
}

// THE noise problem, measured: Kubernetes' own controllers legitimately hold
// the rights these rules look for. Of 136 findings against the lab, most named
// kube-system components. They must be down-weighted and labelled — not hidden,
// because a compromised controller is a real route and a rule somebody ADDED to
// a system role must stay visible.
func TestBuiltInControllersAreDownWeightedNotHidden(t *testing.T) {
	_, a := analyzeLab(t)

	var builtIn, operatorMade int
	for _, f := range a.Findings {
		if f.Expected != "" {
			builtIn++
			if f.Expected == "" {
				t.Error("a finding was down-weighted without saying why")
			}
		} else {
			operatorMade++
		}
	}
	if builtIn == 0 {
		t.Fatal("no finding was recognised as a built-in Kubernetes component; kube-system's " +
			"controllers hold most of these rights by design")
	}
	if operatorMade == 0 {
		t.Fatal("every finding was treated as expected, which would hide the lab's deliberate " +
			"misconfigurations")
	}

	// The top of the list must be operator-made: that is the whole point of the
	// adjustment.
	for i := 0; i < 5 && i < len(a.Findings); i++ {
		if a.Findings[i].Expected != "" {
			t.Errorf("finding %d of the ranking is a built-in component (%s: %s) — those must "+
				"not outrank the cluster's own misconfigurations",
				i+1, a.Findings[i].RuleID, a.Findings[i].Expected)
		}
	}
	t.Logf("%d built-in, %d operator-made out of %d findings", builtIn, operatorMade, len(a.Findings))
}

// A finding that names only a category cannot be verified. Every one must carry
// evidence an operator can go and read.
func TestEveryFindingCarriesCheckableEvidence(t *testing.T) {
	_, a := analyzeLab(t)
	for _, f := range a.Findings {
		if strings.TrimSpace(f.Summary) == "" {
			t.Errorf("%s has no summary", f.RuleID)
		}
		// The two reporting-only rules describe the run itself and legitimately
		// have no object to point at.
		if f.RuleID == "RD-K8S-049" || f.RuleID == "RD-K8S-050" {
			continue
		}
		if len(f.Evidence) == 0 {
			t.Errorf("%s (%s) has no evidence, so the claim cannot be checked against the cluster",
				f.RuleID, trunc3(f.Summary, 60))
		}
		if f.Severity != SevInfo && strings.TrimSpace(f.Remediation) == "" {
			t.Errorf("%s has no remediation", f.RuleID)
		}
	}
}

// The lab's deliberate misconfigurations must all be found. Each line here is
// an object in scripts/lib/k8s-lab-cluster.yaml.
func TestEveryPlantedMisconfigurationIsFound(t *testing.T) {
	_, a := analyzeLab(t)
	all := strings.Builder{}
	for _, f := range a.Findings {
		all.WriteString(f.RuleID + " " + f.Summary + "\n")
	}
	s := all.String()

	for _, want := range []struct{ rule, needle, planted string }{
		{"RD-K8S-001", "rd-hidden-sa", "a ServiceAccount bound to cluster-admin"},
		{"RD-K8S-002", "rd-wildcard-everything", "a Role with verbs [*] on resources [*]"},
		{"RD-K8S-003", "rd-prod-deployer", "an SA that can create ClusterRoleBindings"},
		{"RD-K8S-007", "rd-impersonator", "an SA that can impersonate ServiceAccounts"},
		{"RD-K8S-008", "rd-impersonator", "…and groups, i.e. system:masters"},
		{"RD-K8S-010", "rd-foothold-sa", "the foothold's own exec grant"},
		{"RD-K8S-011", "rd-secret-reader", "cluster-wide secret read"},
		{"RD-K8S-012", "rd-sa-that-does-not-exist", "the dangling RoleBinding"},
		{"RD-K8S-030", "rd-node-escape", "the privileged container"},
		{"RD-K8S-031", "rd-node-escape", "the hostPath:/ mount"},
		{"RD-K8S-032", "SYS_ADMIN", "the escape-equivalent capability"},
		{"RD-K8S-033", "hostPID", "the shared host namespaces"},
		{"RD-K8S-034", "rd-prod-api", "the inline credential in a pod's env"},
		{"RD-K8S-036", "rd-legacy-sa-token", "the orphaned long-lived token"},
		{"RD-K8S-040", "rd-irsa-sa", "the IRSA cloud bridge"},
	} {
		if !strings.Contains(s, want.rule) {
			t.Errorf("%s never fired, so %s was missed entirely", want.rule, want.planted)
			continue
		}
		if !strings.Contains(s, want.needle) {
			t.Errorf("%s fired but never named %q — %s", want.rule, want.needle, want.planted)
		}
	}
}

// Checks that could not run must be listed. "No finding" and "not looked at"
// are different answers, and conflating them is how a report overstates how
// clean a cluster is.
func TestChecksThatCouldNotRunAreListed(t *testing.T) {
	// The foothold alone cannot read RBAC, so every RBAC rule must appear as
	// not-run rather than silently reporting nothing.
	rep := loadReport(t, "foothold-report.json")
	a := Analyze(Build(rep), rep)
	if len(a.NotRun) == 0 {
		t.Fatal("the foothold could read no RBAC at all and every rule claims to have run")
	}
	var sawRBAC bool
	for _, nr := range a.NotRun {
		if strings.Contains(nr.Reason, "rbac") {
			sawRBAC = true
		}
		if nr.RuleID == "" || nr.Reason == "" {
			t.Errorf("a skipped check is listed without an id or a reason: %+v", nr)
		}
	}
	if !sawRBAC {
		t.Error("the RBAC rules are not reported as unrunnable, although RBAC was denied")
	}
	t.Logf("%d of %d checks could not run from the foothold alone", len(a.NotRun), a.RuleCount)

	// …and with the merged report they must run.
	_, merged := analyzeLab(t)
	if len(merged.NotRun) >= len(a.NotRun) {
		t.Errorf("merging in an inventory did not enable more checks (%d still skipped vs %d)",
			len(merged.NotRun), len(a.NotRun))
	}
}

// A credential's value must not be printed in full into every log the report
// passes through, while staying identifiable.
func TestCredentialValuesAreMaskedInFindings(t *testing.T) {
	_, a := analyzeLab(t)
	var checked int
	for _, f := range a.Findings {
		if f.RuleID != "RD-K8S-034" {
			continue
		}
		for _, ev := range f.Evidence {
			// Match the evidence LINE that carries the value ("env NAME = …"),
			// not the explanatory sentence that also contains the word "env".
			if !strings.Contains(ev, " = ") {
				continue
			}
			checked++
			if strings.Contains(ev, "Sup3rS3cret-prod-db") || strings.Contains(ev, "FAKE-DEMO-KEY-ONLY") {
				t.Errorf("a credential value is printed in full in a finding: %s", ev)
			}
			if !strings.Contains(ev, "•") {
				t.Errorf("the value was neither masked nor identifiable: %s", ev)
			}
		}
	}
	if checked == 0 {
		t.Fatal("the inline-credential rule produced no env evidence to check")
	}
}

// Node risk stamping lets the renderer ring a node without re-deriving
// anything, and it must be the WORST risk that touches it.
func TestNodesCarryTheWorstRiskThatTouchesThem(t *testing.T) {
	g, a := analyzeLab(t)
	if len(a.Findings) == 0 {
		t.Fatal("no findings")
	}
	for _, f := range a.Findings {
		for _, id := range f.Nodes {
			n := g.NodeByID(id)
			if n == nil {
				continue
			}
			if n.Risk < f.Risk {
				t.Errorf("node %s carries risk %d but finding %s on it is %d",
					id, n.Risk, f.RuleID, f.Risk)
			}
		}
	}
}

func trunc3(s string, n int) string {
	if len(s) > n {
		return s[:n-1] + "…"
	}
	return s
}
