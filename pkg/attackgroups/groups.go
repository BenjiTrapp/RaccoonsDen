// Package attackgroups ingests MITRE ATT&CK "Group" (intrusion-set) intelligence
// from an embedded STIX 2.0 bundle so the Threat Profile editor can auto-fill a
// group dossier by name — fully OFFLINE, no phone-home. It is imported ONLY by
// the controller (never the rascal): the embedded catalog is ~5 MB and carries
// no operational value on target.
//
// The full enterprise-attack.json bundle is embedded gzipped (maximum fidelity,
// reproducible: `go run ./pkg/attackgroups/gen` refreshes it). It is decoded
// lazily on first use into a compact in-memory index and cached, so a controller
// that never opens the Threat Profile pays nothing.
//
// HONESTY: ATT&CK Groups describe attribution/aliases, the malware & tooling a
// group is credited with using, and the techniques (TTPs) it employs — so those
// map cleanly. ATT&CK does NOT record a group's *motivation, targeted sectors,
// targeted regions* or a real-world *first-seen* date, so those ThreatGroup
// fields are left for the operator and reported as gaps rather than guessed.
// CVEs are not first-class on a Group either; they are best-effort harvested
// from the group's used techniques/software and relationship notes (sparse but
// honest — surfaced with that caveat, and fed to the OSINT-graph cross-check).
package attackgroups

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"
)

//go:embed enterprise-attack.json.gz
var bundleGZ []byte

// TTP is one technique the group uses: an ATT&CK id + name label and any
// procedure note(s). Shape mirrors the web actor/group goal-editor
// ([{label,quotes[]}]) so the ingest result drops straight into the form.
type TTP struct {
	Label  string   `json:"label"`
	Quotes []string `json:"quotes,omitempty"`
}

// GroupBrief is a search-picker row (no heavy fields).
type GroupBrief struct {
	AttackID string   `json:"attack_id"`
	Name     string   `json:"name"`
	Aliases  []string `json:"aliases,omitempty"`
}

// GroupProfile is the ingested dossier, field-aligned with store.ThreatGroup.
type GroupProfile struct {
	AttackID   string   `json:"attack_id"`
	Name       string   `json:"name"`
	Aliases    []string `json:"aliases,omitempty"`
	Overview   string   `json:"overview,omitempty"`
	Tools      []string `json:"tools,omitempty"`
	TTPs       []TTP    `json:"ttps,omitempty"`
	CVEs       []string `json:"cves,omitempty"`
	References []string `json:"references,omitempty"`
	URL        string   `json:"url,omitempty"`
	Gaps       []string `json:"gaps,omitempty"` // ThreatGroup fields ATT&CK cannot fill
}

var cveRE = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,7}`)
var citationRE = regexp.MustCompile(`\(Citation:[^)]*\)`)

// mdLinkRE flattens ATT&CK's markdown links "[text](url)" to just "text" —
// the dossier fields are plain-text, and the URLs are captured in References.
var mdLinkRE = regexp.MustCompile(`\[([^\]]+)\]\([^)]+\)`)

// ── compact index built once from the bundle ───────────────────────────────

type node struct {
	typ       string
	name      string
	aliases   []string
	desc      string
	attackID  string   // mitre-attack external_id (Gxxxx / Txxxx / Sxxxx)
	tactics   []string // kill-chain phase names (techniques only)
	platforms []string // x_mitre_platforms (techniques only)
	refURLs   []string // external_reference urls
	cves      []string // CVEs found anywhere in the raw object
}

type useEdge struct {
	target string
	desc   string // relationship description (procedure note)
}

type index struct {
	byID    map[string]*node
	uses    map[string][]useEdge // intrusion-set id → used objects
	setByID map[string]*node     // intrusion-sets only
	nameIdx map[string]string    // lower(name|alias) → intrusion-set id
	order   []string             // intrusion-set ids, name-sorted
}

var (
	loadOnce sync.Once
	loaded   *index
	loadErr  error
	// loadedForTest lets tests inject a synthetic index and short-circuit the
	// embed decode; never set in production code.
	loadedForTest bool
)

// load decompresses and parses the embedded bundle exactly once.
func load() (*index, error) {
	if loadedForTest {
		return loaded, loadErr
	}
	loadOnce.Do(func() {
		zr, err := gzip.NewReader(bytes.NewReader(bundleGZ))
		if err != nil {
			loadErr = fmt.Errorf("attack bundle: %w", err)
			return
		}
		defer zr.Close()
		raw, err := io.ReadAll(zr)
		if err != nil {
			loadErr = fmt.Errorf("attack bundle: %w", err)
			return
		}
		loaded, loadErr = parseBundle(raw)
	})
	return loaded, loadErr
}

// parseBundle is separated from the embed so tests can feed a small synthetic
// bundle. It decodes each object leanly and scans its raw bytes for CVEs.
func parseBundle(raw []byte) (*index, error) {
	// Decode only the objects array as raw messages, then each object leanly —
	// this keeps peak memory bounded while still letting us CVE-scan raw bytes.
	var wrap struct {
		Objects []json.RawMessage `json:"objects"`
	}
	if err := json.Unmarshal(raw, &wrap); err != nil {
		return nil, fmt.Errorf("attack bundle decode: %w", err)
	}
	idx := &index{
		byID:    make(map[string]*node),
		uses:    make(map[string][]useEdge),
		setByID: make(map[string]*node),
		nameIdx: make(map[string]string),
	}
	type stixObj struct {
		Type               string   `json:"type"`
		ID                 string   `json:"id"`
		Name               string   `json:"name"`
		Aliases            []string `json:"aliases"`
		Description        string   `json:"description"`
		Revoked            bool     `json:"revoked"`
		Deprecated         bool     `json:"x_mitre_deprecated"`
		RelationshipType   string   `json:"relationship_type"`
		SourceRef          string   `json:"source_ref"`
		TargetRef          string   `json:"target_ref"`
		ExternalReferences []struct {
			SourceName string `json:"source_name"`
			ExternalID string `json:"external_id"`
			URL        string `json:"url"`
		} `json:"external_references"`
		KillChainPhases []struct {
			PhaseName string `json:"phase_name"`
		} `json:"kill_chain_phases"`
		Platforms []string `json:"x_mitre_platforms"`
	}

	var rels []stixObj
	for _, rm := range wrap.Objects {
		var o stixObj
		if err := json.Unmarshal(rm, &o); err != nil {
			continue // skip a malformed object, don't abort the whole catalog
		}
		if o.Type == "relationship" {
			if o.RelationshipType == "uses" {
				rels = append(rels, o)
			}
			continue
		}
		if o.Revoked || o.Deprecated {
			continue
		}
		n := &node{typ: o.Type, name: o.Name, aliases: o.Aliases, desc: o.Description, platforms: o.Platforms}
		for _, r := range o.ExternalReferences {
			if r.SourceName == "mitre-attack" && r.ExternalID != "" {
				n.attackID = r.ExternalID
			}
			if r.URL != "" {
				n.refURLs = append(n.refURLs, r.URL)
			}
		}
		for _, kc := range o.KillChainPhases {
			if kc.PhaseName != "" {
				n.tactics = append(n.tactics, kc.PhaseName)
			}
		}
		n.cves = uniqueUpper(cveRE.FindAllString(string(rm), -1))
		idx.byID[o.ID] = n
		if o.Type == "intrusion-set" {
			idx.setByID[o.ID] = n
			idx.nameIdx[strings.ToLower(strings.TrimSpace(o.Name))] = o.ID
			for _, a := range o.Aliases {
				if a = strings.TrimSpace(a); a != "" {
					idx.nameIdx[strings.ToLower(a)] = o.ID
				}
			}
			if n.attackID != "" {
				idx.nameIdx[strings.ToLower(n.attackID)] = o.ID
			}
		}
	}
	// Wire the "uses" edges from intrusion-sets only (ignore campaign→ etc.).
	for _, r := range rels {
		if _, ok := idx.setByID[r.SourceRef]; !ok {
			continue
		}
		idx.uses[r.SourceRef] = append(idx.uses[r.SourceRef], useEdge{target: r.TargetRef, desc: r.Description})
	}
	for id := range idx.setByID {
		idx.order = append(idx.order, id)
	}
	sort.Slice(idx.order, func(i, j int) bool {
		return idx.setByID[idx.order[i]].name < idx.setByID[idx.order[j]].name
	})
	return idx, nil
}

// Search returns intrusion-sets whose name/alias/ATT&CK-id contains q (case-
// insensitive). Empty q lists all, name-sorted. Capped at limit.
func Search(q string, limit int) ([]GroupBrief, error) {
	idx, err := load()
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 60
	}
	ql := strings.ToLower(strings.TrimSpace(q))
	var out []GroupBrief
	for _, id := range idx.order {
		n := idx.setByID[id]
		if ql != "" && !nodeMatches(n, ql) {
			continue
		}
		out = append(out, GroupBrief{AttackID: n.attackID, Name: n.name, Aliases: n.aliases})
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func nodeMatches(n *node, ql string) bool {
	if strings.Contains(strings.ToLower(n.name), ql) || strings.Contains(strings.ToLower(n.attackID), ql) {
		return true
	}
	for _, a := range n.aliases {
		if strings.Contains(strings.ToLower(a), ql) {
			return true
		}
	}
	return false
}

// Ingest resolves a group by ATT&CK id, exact name, or alias and returns its
// dossier mapped onto the ThreatGroup fields. Not found → error.
func Ingest(nameOrID string) (*GroupProfile, error) {
	idx, err := load()
	if err != nil {
		return nil, err
	}
	key := strings.ToLower(strings.TrimSpace(nameOrID))
	if key == "" {
		return nil, fmt.Errorf("empty group name")
	}
	id, ok := idx.nameIdx[key]
	if !ok {
		return nil, fmt.Errorf("no ATT&CK group matches %q (try the exact name, an alias, or a Gxxxx id)", nameOrID)
	}
	g := idx.setByID[id]

	p := &GroupProfile{
		AttackID: g.attackID,
		Name:     g.name,
		Overview: cleanText(g.desc),
		URL:      "https://attack.mitre.org/groups/" + g.attackID,
	}
	// Aliases minus the canonical name.
	for _, a := range g.aliases {
		if !strings.EqualFold(strings.TrimSpace(a), g.name) {
			p.Aliases = append(p.Aliases, a)
		}
	}

	cveSet := map[string]bool{}
	seenTech := map[string]bool{}
	seenTool := map[string]bool{}
	for _, e := range idx.uses[id] {
		t := idx.byID[e.target]
		if t == nil {
			continue
		}
		for _, c := range t.cves {
			cveSet[c] = true
		}
		for _, c := range uniqueUpper(cveRE.FindAllString(e.desc, -1)) {
			cveSet[c] = true
		}
		switch t.typ {
		case "attack-pattern":
			if t.attackID == "" || seenTech[t.attackID] {
				continue
			}
			seenTech[t.attackID] = true
			label := t.attackID + " " + t.name
			if len(t.tactics) > 0 {
				label += " [" + strings.Join(uniqueStr(t.tactics), ", ") + "]"
			}
			ttp := TTP{Label: label}
			if note := cleanText(e.desc); note != "" {
				ttp.Quotes = []string{note}
			}
			p.TTPs = append(p.TTPs, ttp)
		case "malware", "tool":
			if t.name == "" || seenTool[strings.ToLower(t.name)] {
				continue
			}
			seenTool[strings.ToLower(t.name)] = true
			p.Tools = append(p.Tools, t.name)
		}
	}
	sort.Slice(p.TTPs, func(i, j int) bool { return p.TTPs[i].Label < p.TTPs[j].Label })
	sort.Strings(p.Tools)
	for c := range cveSet {
		p.CVEs = append(p.CVEs, c)
	}
	sort.Strings(p.CVEs)

	// References: the ATT&CK group page first, then unique citation URLs.
	p.References = append(p.References, p.URL)
	seenURL := map[string]bool{p.URL: true}
	for _, u := range g.refURLs {
		if u != "" && !seenURL[u] {
			seenURL[u] = true
			p.References = append(p.References, u)
		}
	}

	// Honest gaps — fields ATT&CK simply does not carry for a Group.
	p.Gaps = []string{
		"Motivation, targeted sectors, targeted regions and a real-world first-seen date are not recorded by ATT&CK — fill these from your own CTI.",
	}
	if len(p.CVEs) == 0 {
		p.Gaps = append(p.Gaps, "No CVEs are associated with this group's ATT&CK techniques/software; add exploited CVEs from your own intel.")
	} else {
		p.Gaps = append(p.Gaps, "CVEs are best-effort harvested from the group's ATT&CK techniques/software/notes and may be incomplete.")
	}
	return p, nil
}

// cleanText strips ATT&CK "(Citation: …)" markers and collapses whitespace.
func cleanText(s string) string {
	s = mdLinkRE.ReplaceAllString(s, "$1")
	s = citationRE.ReplaceAllString(s, "")
	return strings.TrimSpace(strings.Join(strings.Fields(s), " "))
}

func uniqueUpper(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		u := strings.ToUpper(s)
		if !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	return out
}

func uniqueStr(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
