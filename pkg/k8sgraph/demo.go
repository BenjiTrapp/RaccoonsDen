package k8sgraph

import (
	"embed"
	"encoding/json"
	"fmt"

	"internal/sync-mesh/pkg/k8srecon"
)

// The two real captures from the k3s lab, embedded so the console's card can be
// opened and understood without a Kubernetes cluster to hand.
//
// These are CAPTURES, not fixtures: each was produced by cmd/k8sreconprobe
// running inside a real pod against the cluster in
// scripts/lib/k8s-lab-cluster.yaml. Every path the card shows from them traces
// back to a manifest line in that file, which is what makes the demo worth
// shipping — a synthetic example would teach an operator to read a shape that
// does not occur.
//
//go:embed testdata/foothold-report.json testdata/reviewer-report.json
var demoFS embed.FS

// DemoReports returns the foothold capture and the reviewer capture.
func DemoReports() (foothold, inventory *k8srecon.Report, err error) {
	load := func(name string) (*k8srecon.Report, error) {
		b, rerr := demoFS.ReadFile("testdata/" + name)
		if rerr != nil {
			return nil, rerr
		}
		var rep k8srecon.Report
		if jerr := json.Unmarshal(b, &rep); jerr != nil {
			return nil, fmt.Errorf("%s: %w", name, jerr)
		}
		return &rep, nil
	}
	foothold, err = load("foothold-report.json")
	if err != nil {
		return nil, nil, err
	}
	inventory, err = load("reviewer-report.json")
	if err != nil {
		return nil, nil, err
	}
	return foothold, inventory, nil
}
