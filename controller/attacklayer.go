package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"internal/sync-mesh/pkg/attack"
	"internal/sync-mesh/pkg/store"
)

// ATT&CK coverage layer.
//
// Aggregates the active engagement's techniques from three sources into one
// per-technique state map:
//
//   - performed : audit-log auto-tags (every executed command is TTP-tagged by
//     pkg/attack.IDs into the store's audit.techniques column) + Attack-Flow
//     nodes marked "done".
//   - planned   : Attack-Flow node techniques (any non-done status).
//   - intel     : threat-group TTPs + threat-actor planning (needs/obstacles) —
//     the "Group + Actor" CTI dossier.
//
// It backs two loopback endpoints:
//
//   - GET /api/attack/layer     → JSON the web UI renders offline as the
//     "ATT&CK Coverage" sticky card (no external request, no phone-home).
//   - GET /api/attack/navigator → a downloadable MITRE ATT&CK Navigator layer
//     file (layer v4.5) the operator can open in their own Navigator instance
//     (https://mitre-attack.github.io/attack-navigator/).
//
// All data is derived read-only from the encrypted engagement store.

// techIDRe matches an ATT&CK technique or sub-technique ID (T1234 / T1234.001).
// Group TTPs, actor planning and flow-node technique fields are free text, so
// we scrape IDs out of them rather than trusting a normalized column.
var techIDRe = regexp.MustCompile(`(?i)\bT\d{4}(?:\.\d{3})?\b`)

// techState is one technique's aggregated coverage across the three sources.
type techState struct {
	ID        string   `json:"id"`
	Name      string   `json:"name,omitempty"`   // from pkg/attack catalog, "" if unmapped
	Tactic    string   `json:"tactic,omitempty"` // kebab-case slug, "" if unmapped
	Performed bool     `json:"performed"`
	Planned   bool     `json:"planned"`
	Intel     bool     `json:"intel"`
	Count     int      `json:"count"`             // performed occurrences (audit rows)
	Sources   []string `json:"sources,omitempty"` // human-readable provenance
}

type attackLayerResp struct {
	Active     string         `json:"active"`
	Techniques []*techState   `json:"techniques"`
	Counts     map[string]int `json:"counts"` // performed / planned / intel / total
}

// enterprise-attack tactic order for stable, matrix-friendly output.
var tacticOrder = []string{
	"reconnaissance", "resource-development", "initial-access", "execution",
	"persistence", "privilege-escalation", "defense-evasion", "credential-access",
	"discovery", "lateral-movement", "collection", "command-and-control",
	"exfiltration", "impact",
}

func tacticRank(t string) int {
	for i, x := range tacticOrder {
		if x == t {
			return i
		}
	}
	return len(tacticOrder) // unmapped techniques sort last
}

// state colours, shared by the Navigator layer and mirrored by the UI card.
const (
	colPerformed = "#e60d0d" // red   — actually executed
	colPlanned   = "#f4a521" // amber — planned in the Attack Flow
	colIntel     = "#3b6fb0" // blue  — group/actor CTI only
)

// buildAttackLayer reads the engagement store and aggregates the coverage map.
func buildAttackLayer(s *store.Store) attackLayerResp {
	states := map[string]*techState{}
	srcSets := map[string]map[string]bool{}

	get := func(id string) *techState {
		id = strings.ToUpper(id)
		ts := states[id]
		if ts == nil {
			ts = &techState{ID: id}
			if t, ok := attack.Lookup(id); ok {
				ts.Name, ts.Tactic = t.Name, t.Tactic
			}
			states[id] = ts
			srcSets[id] = map[string]bool{}
		}
		return ts
	}
	addSrc := func(id, src string) {
		if src != "" {
			srcSets[strings.ToUpper(id)][src] = true
		}
	}

	// 1) Performed — every audit row is auto-tagged with its technique IDs.
	if entries, err := s.QueryAudit(store.AuditFilter{Limit: 5000}); err == nil {
		for _, e := range entries {
			for _, id := range e.Techniques {
				id = strings.TrimSpace(id)
				if id == "" {
					continue
				}
				ts := get(id)
				ts.Performed = true
				ts.Count++
				label := e.Command
				if label == "" {
					label = e.Event
				}
				addSrc(id, "audit: "+label)
			}
		}
	}

	// 2) Planned (+ done) — Attack Flow node techniques.
	if doc, err := s.GetAttackFlow(); err == nil && strings.TrimSpace(doc) != "" {
		var fd struct {
			Nodes []struct {
				Label     string `json:"label"`
				Status    string `json:"status"`
				Technique string `json:"technique"`
				Notes     string `json:"notes"`
			} `json:"nodes"`
		}
		if json.Unmarshal([]byte(doc), &fd) == nil {
			for _, n := range fd.Nodes {
				for _, id := range extractTechIDs(n.Technique + " " + n.Label + " " + n.Notes) {
					ts := get(id)
					label := strings.TrimSpace(n.Label)
					if label == "" {
						label = id
					}
					if strings.EqualFold(n.Status, "done") {
						ts.Performed = true
						addSrc(id, "flow(done): "+label)
					} else {
						ts.Planned = true
						st := n.Status
						if st == "" {
							st = "planned"
						}
						addSrc(id, "flow("+st+"): "+label)
					}
				}
			}
		}
	}

	// 3) Intel — threat-group TTPs + actor planning (needs/obstacles).
	if g, err := s.GetThreatGroup(); err == nil {
		for _, id := range extractFromGoals(g.TTPs) {
			get(id).Intel = true
			addSrc(id, "group TTPs")
		}
	}
	if actors, err := s.ThreatActors(); err == nil {
		for _, a := range actors {
			name := a.Name
			if name == "" {
				name = a.ID
			}
			ids := append(extractFromGoals(a.Needs), extractFromGoals(a.Obstacles)...)
			for _, id := range ids {
				get(id).Intel = true
				addSrc(id, "actor: "+name)
			}
		}
	}

	// Attach (capped, sorted) provenance and flatten to a stable slice.
	const maxSrc = 8
	out := make([]*techState, 0, len(states))
	for id, ts := range states {
		srcs := make([]string, 0, len(srcSets[id]))
		for s := range srcSets[id] {
			srcs = append(srcs, s)
		}
		sort.Strings(srcs)
		if len(srcs) > maxSrc {
			extra := len(srcs) - maxSrc
			srcs = append(srcs[:maxSrc:maxSrc], fmt.Sprintf("+%d more", extra))
		}
		ts.Sources = srcs
		out = append(out, ts)
	}
	sort.Slice(out, func(i, j int) bool {
		if ri, rj := tacticRank(out[i].Tactic), tacticRank(out[j].Tactic); ri != rj {
			return ri < rj
		}
		return out[i].ID < out[j].ID
	})

	counts := map[string]int{}
	for _, ts := range out {
		counts["total"]++
		if ts.Performed {
			counts["performed"]++
		}
		if ts.Planned {
			counts["planned"]++
		}
		if ts.Intel {
			counts["intel"]++
		}
	}
	return attackLayerResp{Active: getActiveEngagement(), Techniques: out, Counts: counts}
}

// extractTechIDs pulls distinct, upper-cased ATT&CK IDs out of free text.
func extractTechIDs(text string) []string {
	if text == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range techIDRe.FindAllString(text, -1) {
		id := strings.ToUpper(m)
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// extractFromGoals parses the [{label,quotes[]}] JSON used by threat-group TTPs
// and actor needs/obstacles, scraping technique IDs from labels + quotes. If the
// value is not that shape it falls back to scanning the raw string.
func extractFromGoals(js string) []string {
	js = strings.TrimSpace(js)
	if js == "" {
		return nil
	}
	var goals []struct {
		Label  string   `json:"label"`
		Quotes []string `json:"quotes"`
	}
	if json.Unmarshal([]byte(js), &goals) != nil {
		return extractTechIDs(js)
	}
	var b strings.Builder
	for _, g := range goals {
		b.WriteString(g.Label)
		b.WriteByte(' ')
		for _, q := range g.Quotes {
			b.WriteString(q)
			b.WriteByte(' ')
		}
	}
	return extractTechIDs(b.String())
}

// ── MITRE ATT&CK Navigator layer (v4.5) ─────────────────────────────────────

type navVersions struct {
	Attack    string `json:"attack"`
	Navigator string `json:"navigator"`
	Layer     string `json:"layer"`
}
type navMeta struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
type navTech struct {
	TechniqueID string    `json:"techniqueID"`
	Color       string    `json:"color,omitempty"`
	Comment     string    `json:"comment,omitempty"`
	Enabled     bool      `json:"enabled"`
	Metadata    []navMeta `json:"metadata,omitempty"`
}
type navLegend struct {
	Label string `json:"label"`
	Color string `json:"color"`
}
type navLayer struct {
	Name         string      `json:"name"`
	Versions     navVersions `json:"versions"`
	Domain       string      `json:"domain"`
	Description  string      `json:"description"`
	Sorting      int         `json:"sorting"`
	HideDisabled bool        `json:"hideDisabled"`
	Techniques   []navTech   `json:"techniques"`
	LegendItems  []navLegend `json:"legendItems"`
}

func stateColor(ts *techState) string {
	switch {
	case ts.Performed:
		return colPerformed
	case ts.Planned:
		return colPlanned
	case ts.Intel:
		return colIntel
	}
	return ""
}

func stateWord(ts *techState) string {
	var w []string
	if ts.Performed {
		w = append(w, fmt.Sprintf("performed×%d", ts.Count))
	}
	if ts.Planned {
		w = append(w, "planned")
	}
	if ts.Intel {
		w = append(w, "intel")
	}
	return strings.Join(w, " + ")
}

func toNavigatorLayer(r attackLayerResp) navLayer {
	name := r.Active
	if name == "" {
		name = "engagement"
	}
	techs := make([]navTech, 0, len(r.Techniques))
	for _, ts := range r.Techniques {
		nt := navTech{
			TechniqueID: ts.ID,
			Color:       stateColor(ts),
			Comment:     stateWord(ts),
			Enabled:     true,
			Metadata:    []navMeta{{Name: "state", Value: stateWord(ts)}},
		}
		if len(ts.Sources) > 0 {
			nt.Metadata = append(nt.Metadata, navMeta{Name: "sources", Value: strings.Join(ts.Sources, "; ")})
		}
		techs = append(techs, nt)
	}
	return navLayer{
		Name:        name + " — ATT&CK coverage",
		Versions:    navVersions{Attack: "14", Navigator: "4.9.5", Layer: "4.5"},
		Domain:      "enterprise-attack",
		Description: "Engagement ATT&CK coverage: performed (audit log) / planned (attack flow) / CTI intel (group + actors). Generated offline from the encrypted engagement store.",
		Sorting:     0,
		Techniques:  techs,
		LegendItems: []navLegend{
			{Label: "Performed (audit)", Color: colPerformed},
			{Label: "Planned (attack flow)", Color: colPlanned},
			{Label: "Intel (group + actors)", Color: colIntel},
		},
	}
}

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	prevDash := false
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			prevDash = false
		case r == ' ' || r == '-' || r == '_':
			if !prevDash {
				b.WriteByte('-')
				prevDash = true
			}
		}
	}
	return strings.Trim(b.String(), "-")
}

// ── handlers ────────────────────────────────────────────────────────────────

// GET /api/attack/layer — coverage map for the offline sticky-card matrix.
func handleAttackLayer(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	writeJSON(w, buildAttackLayer(s))
}

// GET /api/attack/navigator — downloadable MITRE ATT&CK Navigator layer file.
func handleAttackNavigator(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	fname := slugify(getActiveEngagement())
	if fname == "" {
		fname = "engagement"
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="`+fname+`-attack-layer.json"`)
	// Allow the public MITRE ATT&CK Navigator to fetch this layer cross-origin when
	// the operator opts into the embedded "Live Navigator" view (graph.gohtml). The
	// Navigator's layerURL fetch is a simple GET (no preflight); scoping ACAO to the
	// Navigator origin keeps the endpoint from being readable by arbitrary sites.
	// Nothing is exposed unless the operator flips the opt-in phone-home toggle.
	w.Header().Set("Access-Control-Allow-Origin", "https://mitre-attack.github.io")
	w.Header().Set("Vary", "Origin")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(toNavigatorLayer(buildAttackLayer(s)))
}
