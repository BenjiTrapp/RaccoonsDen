package logmark

import (
	"regexp"
	"sort"
	"strings"
)

// Threat-intel marking has two halves.
//
//  1. CVE identifiers are a deterministic inline shape, so Scan marks them like
//     any other detector (category "ti", kind "cve").
//
//  2. Threat-actor / tooling names are not a shape — they are a corpus. logmark
//     deliberately does NOT embed that corpus (it would drag the ~5 MB ATT&CK
//     bundle and a pile of offensive-tool strings into anything that links it).
//     Instead the caller supplies the names it cares about and logmark matches
//     them literally. The controller builds that list from pkg/attackgroups
//     (group names + aliases + credited tooling) — see controller/logexplorer.go.
//
// HONESTY (carried from pkg/attackgroups): ATT&CK records attribution, aliases,
// tooling and techniques — NOT atomic IP/domain/hash indicators. So offline TI
// marking is CVE mentions + actor/tool/technique NAME mentions only. Reputation
// of an atomic indicator (is this IP/hash known-bad?) is the opt-in online path,
// never bundled.

// cveRE mirrors pkg/attackgroups.cveRE so the two agree on what a CVE looks like.
var cveRE = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,7}\b`)

func tiDetectors() []detector {
	return []detector{
		{re: cveRE, category: CategoryTI, kind: "cve", reason: "CVE identifier"},
	}
}

// Entity is one named thing worth flagging when it appears verbatim in log text:
// a threat-actor name/alias, a tool, or a technique label. RefID carries the
// source id (e.g. an ATT&CK Gxxxx / Sxxxx / Txxxx) for the findings panel.
type Entity struct {
	Name  string // the literal string to look for, e.g. "Mimikatz", "Cozy Bear", "APT29"
	Kind  string // "actor" | "tool" | "technique"
	RefID string // ATT&CK id or other source reference
}

// TIMatcher matches a fixed set of Entities against arbitrary text. It is built
// once (compiling one word-boundary alternation) and reused across many lines,
// so per-line TI marking stays cheap even with a few thousand names.
type TIMatcher struct {
	re    *regexp.Regexp
	byKey map[string]Entity // lower-cased name → entity
}

// NewTIMatcher compiles a matcher for the given entities. Names shorter than 3
// runes are dropped: single letters and two-letter aliases produce far more noise
// than signal in log text. Returns nil if nothing is left to match.
func NewTIMatcher(entities []Entity) *TIMatcher {
	byKey := make(map[string]Entity, len(entities))
	var alts []string
	for _, e := range entities {
		name := strings.TrimSpace(e.Name)
		if len([]rune(name)) < 3 {
			continue
		}
		key := strings.ToLower(name)
		if _, seen := byKey[key]; seen {
			continue
		}
		byKey[key] = e
		alts = append(alts, regexp.QuoteMeta(name))
	}
	if len(alts) == 0 {
		return nil
	}
	// Longest-first so the alternation prefers "APT29" over a shorter substring.
	sort.Slice(alts, func(i, j int) bool { return len(alts[i]) > len(alts[j]) })
	re := regexp.MustCompile(`(?i)(?:^|[^0-9A-Za-z])(` + strings.Join(alts, "|") + `)(?:[^0-9A-Za-z]|$)`)
	return &TIMatcher{re: re, byKey: byKey}
}

// Scan returns a TI mark for every entity mention in text. The marked span is the
// name itself (capture group 1), not the surrounding boundary characters.
func (m *TIMatcher) Scan(text string) []Match {
	if m == nil || text == "" {
		return nil
	}
	var out []Match
	for _, loc := range m.re.FindAllStringSubmatchIndex(text, -1) {
		s, e := loc[2], loc[3]
		if s < 0 || e <= s {
			continue
		}
		val := text[s:e]
		ent := m.byKey[strings.ToLower(val)]
		reason := "threat-intel " + ent.Kind + " mention"
		if ent.RefID != "" {
			reason += " (" + ent.RefID + ")"
		}
		out = append(out, Match{
			Category: CategoryTI,
			Kind:     ent.Kind,
			Reason:   reason,
			Start:    s,
			End:      e,
			// A public actor/tool name is not a secret; show it in full.
			Masked: val,
			Value:  val,
		})
	}
	return out
}

// Combine concatenates several match sets and resolves overlaps, so a caller can
// fold TIMatcher output into the Scan output as one sorted, non-overlapping list.
func Combine(sets ...[]Match) []Match {
	var all []Match
	for _, s := range sets {
		all = append(all, s...)
	}
	return dedupe(all)
}
