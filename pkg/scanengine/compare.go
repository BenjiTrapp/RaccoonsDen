package scanengine

import "sort"

// Delta is the comparison between two Builtin scans of related buffers —
// typically the same artifact before and after one obfuscation/mutation stage
// (garble, pkg/mutate's -conform, a loader wrap, ...). It operationalizes the
// table in docs/GO_RUNTIME_FINGERPRINTS.md §3, which was built by hand: running
// `scanengine -builtin -findings -file` on each variant and transcribing the
// result into markdown. CompareResults is that comparison as a reusable value,
// so a build pipeline can report "this stage moved the score by -0.15 by
// removing pe.high_entropy_section" automatically, on every build, rather than
// as a one-time manual measurement that goes stale the next time a Go-toolchain
// default changes (as §1 of that document records happening once already).
//
// WHAT THIS DOES NOT CLAIM. A lower score is not "more evasive" in any general
// sense — it is this scanner's own explained heuristics moving, which is a
// useful, auditable signal for THIS tool and nothing stronger. Comparing scores
// from the vendor *Engine and Builtin in the same Delta would be comparing two
// different detectors' opinions as if they were one; CompareResults takes two
// Results and trusts the caller to have produced both with the SAME Scanner.
type Delta struct {
	Before Result `json:"before"`
	After  Result `json:"after"`

	// ScoreDelta is After.Score - Before.Score. Negative means the after side
	// scores lower (fewer/weaker findings); positive means it scores higher.
	ScoreDelta     float64 `json:"scoreDelta"`
	VerdictChanged bool    `json:"verdictChanged"`

	// Added are findings present in After but not in Before, by ID — what the
	// stage introduced (a new packer-section name, a new suspicious import).
	Added []Finding `json:"added,omitempty"`
	// Removed are findings present in Before but not in After — what the stage
	// cleaned up. This is the list a caller wants when the question is "did
	// -conform actually do anything."
	Removed []Finding `json:"removed,omitempty"`
	// Changed are findings present on both sides whose weight differs — rare
	// (most weights are static per rule), but a custom rule set or a changed
	// heuristic can move one, and silently dropping that case would hide it.
	Changed []FindingChange `json:"changed,omitempty"`
}

// FindingChange is one finding ID whose weight differs between Before and
// After without the finding disappearing on either side.
type FindingChange struct {
	ID           string  `json:"id"`
	BeforeWeight float64 `json:"beforeWeight"`
	AfterWeight  float64 `json:"afterWeight"`
}

// CompareResults diffs two scan Results by Finding ID and reports what moved.
// It is a pure function over two already-computed Results — it does not scan
// anything itself, so a caller that already ran Scan/ScanFile for a build
// pipeline's stages pays no second scan to get the comparison.
func CompareResults(before, after Result) Delta {
	d := Delta{
		Before:         before,
		After:          after,
		ScoreDelta:     after.Score - before.Score,
		VerdictChanged: before.Verdict != after.Verdict,
	}

	bw := weightByID(before.Findings)
	aw := weightByID(after.Findings)

	for id, w := range aw {
		if _, ok := bw[id]; !ok {
			d.Added = append(d.Added, findingFor(after.Findings, id, w))
		}
	}
	for id, w := range bw {
		if _, ok := aw[id]; !ok {
			d.Removed = append(d.Removed, findingFor(before.Findings, id, w))
		} else if aw[id] != w {
			d.Changed = append(d.Changed, FindingChange{ID: id, BeforeWeight: w, AfterWeight: aw[id]})
		}
	}

	sort.Slice(d.Added, func(i, j int) bool { return d.Added[i].Weight > d.Added[j].Weight })
	sort.Slice(d.Removed, func(i, j int) bool { return d.Removed[i].Weight > d.Removed[j].Weight })
	sort.Slice(d.Changed, func(i, j int) bool { return d.Changed[i].ID < d.Changed[j].ID })
	return d
}

func weightByID(findings []Finding) map[string]float64 {
	m := make(map[string]float64, len(findings))
	for _, f := range findings {
		// A duplicate ID within one result (an archive member repeating a
		// container-level finding) keeps the FIRST weight seen; findings are
		// already sorted worst-first, so that is the dominant occurrence.
		if _, ok := m[f.ID]; !ok {
			m[f.ID] = f.Weight
		}
	}
	return m
}

func findingFor(findings []Finding, id string, weight float64) Finding {
	for _, f := range findings {
		if f.ID == id {
			return f
		}
	}
	return Finding{ID: id, Weight: weight}
}
