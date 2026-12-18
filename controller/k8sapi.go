package main

// HTTP surface for the Kubernetes attack-path engine.
//
//	GET  /api/k8s/rules    → the rule catalogue (what is checked, including the
//	                         checks that find nothing)
//	POST /api/k8s/analyze   → one or two k8srecon reports in, graph + paths +
//	                         findings out
//	GET  /api/k8s/demo      → the lab captures, so the card can be opened and
//	                         understood without a cluster to hand
//
// WHERE THE WORK IS SPLIT, and why this file is small. Enumeration runs on the
// IMPLANT, inside the compromised pod (pkg/k8srecon): it talks to the
// Kubernetes API with the pod's own ServiceAccount, Go-native, no client-go.
// Graph building, the weighted path search and the 46 inference rules run HERE
// (pkg/k8sgraph), so the implant never carries them — and the console already
// renders force-directed graphs, which makes the visualisation nearly free.
//
// NOTHING IN THIS FILE TOUCHES A CLUSTER. It is pure analysis over a report the
// operator already has. That matters: an operator can paste a report captured
// hours ago, on a different network, from a pod that no longer exists, and get
// the same answer.
//
// THE TWO-REPORT CASE IS THE NORMAL ONE. The two halves of a real escalation
// path come from different vantage points: the compromised pod knows what IT
// may do but usually cannot read RBAC, while a read-only audit identity can read
// all of RBAC but holds no escalation primitive of its own. Measured against the
// lab, the foothold alone yields 0 paths and the reviewer alone 1 trivial one;
// merged they yield five, including the chain to cluster-admin. So /analyze
// accepts both and labels the result as evidence from two positions.

import (
	"encoding/json"
	"fmt"
	"net/http"

	"internal/sync-mesh/pkg/k8sgraph"
	"internal/sync-mesh/pkg/k8srecon"
)

// k8sAnalyzeRequest is what the card posts.
type k8sAnalyzeRequest struct {
	// Report is the implant's enumeration, as emitted by `cloud k8s --json` or
	// cmd/k8sreconprobe. Accepted as a raw object so a report captured by an
	// older build still decodes field-by-field rather than failing whole.
	Report json.RawMessage `json:"report"`
	// Inventory is an optional second report, typically from a read-only
	// reviewer identity, used only for its object inventory.
	Inventory json.RawMessage `json:"inventory,omitempty"`
}

type k8sAnalyzeResponse struct {
	Graph    *k8sgraph.Graph    `json:"graph"`
	Analysis *k8sgraph.Analysis `json:"analysis"`
	// Reach is node ID → effort cost from the foothold, so the renderer can dim
	// what no path can touch instead of drawing a hairball.
	Reach map[string]float64 `json:"reach,omitempty"`
	// Summary is the implant's own text rendering of the report, kept so the
	// card can show the raw collection result next to the analysis.
	Summary string `json:"summary,omitempty"`
	// Honesty is what this answer does NOT establish. Always populated.
	Honesty []string `json:"honesty"`
	Error   string   `json:"error,omitempty"`
}

func registerK8sHandlers(mux *http.ServeMux) {
	// GET /api/k8s/rules — the catalogue. Exposed because an operator cannot
	// tell coverage from silence otherwise: a rule that found nothing and a
	// rule that does not exist look identical in a findings list.
	mux.HandleFunc("/api/k8s/rules", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		type ruleOut struct {
			ID       string   `json:"id"`
			Title    string   `json:"title"`
			Severity string   `json:"severity"`
			ATTACK   []string `json:"attack,omitempty"`
			Needs    []string `json:"needs,omitempty"`
		}
		cat := k8sgraph.RuleCatalogue()
		out := make([]ruleOut, 0, len(cat))
		for _, rl := range cat {
			out = append(out, ruleOut{
				ID: rl.ID, Title: rl.Title, Severity: string(rl.Severity),
				ATTACK: rl.ATTACK, Needs: rl.Needs,
			})
		}
		json.NewEncoder(w).Encode(map[string]any{
			"rules": out,
			"count": len(out),
			"note": "Every check this console runs. A rule listed here that produced no finding " +
				"was evaluated and found nothing; a rule listed in the analysis's not_run could " +
				"NOT be evaluated because the report lacked the data it needs. Those are different " +
				"answers and the difference is the point.",
		})
	})

	// POST /api/k8s/analyze
	mux.HandleFunc("/api/k8s/analyze", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		if r.Method != http.MethodPost {
			enc.Encode(k8sAnalyzeResponse{Error: "POST a report to this endpoint"})
			return
		}
		var req k8sAnalyzeRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<20)).Decode(&req); err != nil {
			enc.Encode(k8sAnalyzeResponse{Error: "decode: " + err.Error()})
			return
		}
		resp := analyzeK8sReports(req.Report, req.Inventory)
		enc.Encode(resp)
	})

	// GET /api/k8s/demo — the lab captures. A card that cannot be opened
	// without a Kubernetes cluster is a card nobody learns to read, so the two
	// real captures from the k3s lab ship with the console.
	mux.HandleFunc("/api/k8s/demo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		fh, inv, err := k8sgraph.DemoReports()
		if err != nil {
			enc.Encode(k8sAnalyzeResponse{Error: "the bundled lab captures are unavailable: " + err.Error()})
			return
		}
		fhJSON, _ := json.Marshal(fh)
		invJSON, _ := json.Marshal(inv)
		resp := analyzeK8sReports(fhJSON, invJSON)
		resp.Honesty = append(resp.Honesty,
			"THIS IS THE BUNDLED LAB CAPTURE, not your cluster. It was taken from a deliberately "+
				"vulnerable k3s cluster (scripts/lib/k8s-lab-cluster.yaml) so the card can be "+
				"read and understood without a cluster to hand. Every path it shows traces back "+
				"to a manifest line in that file.")
		enc.Encode(resp)
	})
}

// analyzeK8sReports is the whole analysis, shared by /analyze and /demo so the
// demo cannot drift from the real path.
func analyzeK8sReports(reportJSON, inventoryJSON json.RawMessage) k8sAnalyzeResponse {
	var resp k8sAnalyzeResponse

	if len(reportJSON) == 0 {
		resp.Error = "no report supplied. Run `cloud k8s --json` on a rascal inside a pod, or " +
			"cmd/k8sreconprobe, and paste the result here."
		return resp
	}
	var primary k8srecon.Report
	if err := json.Unmarshal(reportJSON, &primary); err != nil {
		resp.Error = "the report did not decode as a k8srecon report: " + err.Error()
		return resp
	}

	rep := &primary
	var merged bool
	if len(inventoryJSON) > 0 {
		var inv k8srecon.Report
		if err := json.Unmarshal(inventoryJSON, &inv); err != nil {
			resp.Error = "the second report did not decode: " + err.Error()
			return resp
		}
		rep = k8sgraph.Merge(&primary, &inv)
		merged = true
	}

	g := k8sgraph.Build(rep)
	a := k8sgraph.Analyze(g, rep)

	resp.Graph = g
	resp.Analysis = a
	resp.Reach = g.Reachable()
	resp.Summary = rep.Summary()

	// ── the honesty block, always ────────────────────────────────────────
	if rep.Foothold.Subject == "" {
		resp.Honesty = append(resp.Honesty,
			"The report names no identity, so there is no origin and NO path could be computed. "+
				"The objects below are what the report contained, nothing more.")
	}
	if len(rep.Degraded) > 0 {
		resp.Honesty = append(resp.Honesty, fmt.Sprintf(
			"%d collection step(s) were DENIED during enumeration, so every count here is a lower "+
				"bound. A short path list means limited visibility, not a sound cluster.",
			len(rep.Degraded)))
	}
	if len(a.NotRun) > 0 {
		resp.Honesty = append(resp.Honesty, fmt.Sprintf(
			"%d of %d checks could not be evaluated because the report lacks the data they need. "+
				"They are listed individually — \"no finding\" and \"not looked at\" are different "+
				"answers.", len(a.NotRun), a.RuleCount))
	}
	if !merged && len(rep.Cluster.Roles) == 0 {
		resp.Honesty = append(resp.Honesty,
			"RBAC objects are absent from this report, so paths stop at the identities that can be "+
				"reached and cannot continue through what those identities may do — that is written "+
				"in RoleBindings and Roles. Add a second report from a read-only audit identity to "+
				"continue the chain.")
	}
	if merged {
		resp.Honesty = append(resp.Honesty,
			"MERGED: the identity and capabilities are the first report's, the object inventory is "+
				"the second's. This is evidence from two vantage points, which is more than either "+
				"identity could establish alone — and not a single run.")
	}
	if rep.Permissions.SSARSkipped {
		resp.Honesty = append(resp.Honesty,
			"The access-review matrix was skipped during collection (stealth or --skip-ssar), so a "+
				"capability missing from this analysis is UNKNOWN rather than denied.")
	}
	var expected int
	for _, f := range a.Findings {
		if f.Expected != "" {
			expected++
		}
	}
	if expected > 0 {
		resp.Honesty = append(resp.Honesty, fmt.Sprintf(
			"%d of %d findings name a BUILT-IN Kubernetes component that is supposed to hold that "+
				"right. They are down-weighted and labelled rather than hidden, because a "+
				"compromised controller is a real route and a rule somebody ADDED to a system role "+
				"must stay visible.", expected, len(a.Findings)))
	}
	resp.Honesty = append(resp.Honesty,
		"Nothing in this analysis touched a cluster. It is computed entirely from the report, so it "+
			"can be re-run on a capture from a pod that no longer exists — and it cannot confirm "+
			"that any path still works today.")
	return resp
}
