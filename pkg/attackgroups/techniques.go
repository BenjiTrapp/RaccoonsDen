package attackgroups

// Technique exposure for the report engine's bibliography.
//
// The embedded STIX bundle already carries every enterprise attack-pattern; the
// group dossier path just never needed them. Exposing them here is what lets
// pkg/reportdoc build a complete ATT&CK BibTeX file with NO download and no
// second copy of the corpus — the alternative was embedding another ~5 MB
// alongside it, or shelling out to a Python script that fetches mitre/cti at
// runtime (which a console feature in this tree must not do).
//
// Revoked and deprecated techniques are already dropped by parseBundle, so a
// bibliography built from this never cites a technique ATT&CK has retired.

import (
	"sort"
	"strings"
)

// Technique is one ATT&CK attack-pattern, flattened for citation.
type Technique struct {
	// ID is the ATT&CK external id: "T1059" or "T1059.001".
	ID string `json:"id"`
	// Name is the technique's display name.
	Name string `json:"name"`
	// Description is the full ATT&CK description with citation markers and
	// markdown links already flattened to plain text.
	Description string `json:"description,omitempty"`
	// Tactics are kill-chain phase names ("execution", "defense-evasion").
	Tactics []string `json:"tactics,omitempty"`
	// Platforms are the platforms ATT&CK lists ("Windows", "Linux").
	Platforms []string `json:"platforms,omitempty"`
	// URL is the canonical attack.mitre.org page, derived from the id so a
	// subtechnique resolves to its /techniques/T1059/001/ form.
	URL string `json:"url,omitempty"`
	// Sub reports whether this is a subtechnique (id contains a dot).
	Sub bool `json:"sub,omitempty"`
}

// Techniques returns every non-revoked, non-deprecated enterprise technique in
// the embedded corpus, sorted by ATT&CK id. Decoding the bundle is lazy and
// cached, so the first call pays for it and later calls are free.
func Techniques() ([]Technique, error) {
	idx, err := load()
	if err != nil {
		return nil, err
	}
	out := make([]Technique, 0, 800)
	for _, n := range idx.byID {
		if n.typ != "attack-pattern" || n.attackID == "" {
			continue
		}
		out = append(out, Technique{
			ID:          n.attackID,
			Name:        n.name,
			Description: cleanText(n.desc),
			Tactics:     uniqueStr(n.tactics),
			Platforms:   uniqueStr(n.platforms),
			URL:         TechniqueURL(n.attackID),
			Sub:         strings.Contains(n.attackID, "."),
		})
	}
	sort.Slice(out, func(i, j int) bool { return lessAttackID(out[i].ID, out[j].ID) })
	return out, nil
}

// TechniqueURL builds the canonical ATT&CK page URL for an id. A subtechnique's
// dot becomes a path separator: T1059.001 → /techniques/T1059/001/.
func TechniqueURL(id string) string {
	if id == "" {
		return ""
	}
	return "https://attack.mitre.org/techniques/" + strings.ReplaceAll(id, ".", "/") + "/"
}

// lessAttackID orders ids so a parent precedes its own subtechniques and
// numeric order is respected: T1003 < T1003.001 < T1005 < T1059.001 < T1059.010.
// A plain string sort gets the last pair wrong ("T1059.010" < "T1059.002" is
// false, but "T1059.10" < "T1059.2" is true for the zero-padded-less forms that
// also appear), so the comparison is on parsed parts.
func lessAttackID(a, b string) bool {
	ap, as := splitAttackID(a)
	bp, bs := splitAttackID(b)
	if ap != bp {
		return ap < bp
	}
	return as < bs
}

// splitAttackID returns the numeric parent and subtechnique parts of an id.
// A malformed id sorts last by yielding the maximum parent, which keeps the
// sort total rather than panicking on unexpected corpus content.
func splitAttackID(id string) (parent, sub int) {
	const last = 1 << 30
	s := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(id)), "T")
	base, subStr, hasSub := strings.Cut(s, ".")
	parent = atoiOr(base, last)
	if hasSub {
		sub = atoiOr(subStr, last)
	}
	return parent, sub
}

func atoiOr(s string, def int) int {
	if s == "" {
		return def
	}
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return def
		}
		n = n*10 + int(r-'0')
	}
	return n
}
