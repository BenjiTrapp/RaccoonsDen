package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/engagement"
	"internal/sync-mesh/pkg/keyderiv"
	"internal/sync-mesh/pkg/store"
)

// Per-engagement encrypted store lifecycle.
//
// Each engagement gets one adiantum-encrypted SQLite DB at <engagement>/store.db,
// keyed from the operator PSK (keyderiv label "store/v1"). The store is opened on
// engagement switch and closed on the next switch / shutdown. It unifies audit,
// notes, peers, bluecheck, transfers, findings and engagement-planning state.
//
// Everything here is best-effort and fail-open: a build without SQLite (the
// "nosqlite" tag) returns store.ErrNotAvailable from Open, and a missing PSK
// means no key — in both cases engStore stays nil and the controller keeps using
// the legacy JSON/JSONL persistence. The store augments those paths, it does not
// yet replace them at the call sites (that migration is incremental).

// storeKey derives the 32-byte store key from $MESH_PSK. Returns nil when no PSK
// is exported — the store then opens unencrypted only if a caller passes nil,
// which we never do: no PSK ⇒ no store (warned, not fatal).
func storeKey() []byte {
	psk := os.Getenv("MESH_PSK")
	if psk == "" {
		return nil
	}
	k := keyderiv.Key32(psk, "store/v1")
	return k[:]
}

// openEngagementStore opens (or creates) the encrypted DB for engagement `name`
// and runs the one-shot legacy migration. It replaces engStore under mu. A nil
// return with no log noise means the store is simply unavailable (nosqlite build
// or no PSK) — callers must treat engStore == nil as "fall back to legacy".
func openEngagementStore(name string) {
	if name == "" {
		return
	}
	key := storeKey()
	if key == nil {
		warnStore("MESH_PSK not set — engagement store stays closed (using legacy JSON persistence)")
		return
	}
	dir, err := engagement.Dir(name)
	if err != nil {
		warnStore("engagement dir: " + err.Error())
		return
	}
	dbPath := filepath.Join(dir, "store.db")

	s, err := store.Open(dbPath, key)
	if err != nil {
		if errors.Is(err, store.ErrNotAvailable) {
			// nosqlite build: quietly stay on the legacy model.
			return
		}
		warnStore(fmt.Sprintf("open store for %q: %v", name, err))
		return
	}

	// One-shot legacy migration: pull existing audit/notebook/bluecheck files in.
	if !s.Migrated() {
		if rep, err := s.MigrateEngagementDir(dir); err != nil {
			warnStore("migrate legacy artifacts: " + err.Error())
		} else {
			_ = s.MarkMigrated()
			if rep.AuditImported+rep.NotesImported+rep.BlueCheckImported > 0 {
				warnStore(fmt.Sprintf("migrated legacy artifacts: %d audit, %d notes, %d bluecheck (skipped %d)",
					rep.AuditImported, rep.NotesImported, rep.BlueCheckImported, rep.Skipped))
			}
		}
	}

	mu.Lock()
	engStore = s
	mu.Unlock()
}

// closeEngagementStore flushes and closes the current store, if any. vacuum
// compacts + secure-deletes free pages (used at engagement close, not on a plain
// switch). It is safe to call with no store open.
func closeEngagementStore(vacuum bool) {
	mu.Lock()
	s := engStore
	engStore = nil
	mu.Unlock()
	if s != nil {
		_ = s.Close(vacuum)
	}
}

// wireAuditSink installs the audit→store mirror. Every audit Entry written to
// the file is also inserted into the active store's audit table, keeping the
// queryable DB current after the one-shot migration backfilled the past.
//
// The sink runs UNDER the audit logger's mutex, so it must never call back into
// the logger (warnStore logs to audit → deadlock). Errors are therefore
// swallowed silently: the JSONL file remains the durable source of truth and a
// mirror miss is non-fatal. A recover guards logging against a store panic.
func wireAuditSink() {
	audit.Sink = func(e audit.Entry) {
		s := getStore()
		if s == nil {
			return
		}
		defer func() { _ = recover() }()
		_ = s.LogEvent(store.AuditEntry{
			Timestamp:  e.Timestamp,
			Event:      string(e.Event),
			Peer:       e.Peer,
			Actor:      e.Actor,
			Command:    e.Command,
			Detail:     e.Detail,
			Techniques: e.Techniques,
		})
	}
}

// wireStoreReportEnricher hooks the per-engagement store into engagement report
// generation, so `report` folds the client sheet, structured report findings and
// phase timeline in alongside the audit-derived sections. Fail-open: no PSK /
// nosqlite / no store data ⇒ nil, and the report renders from the audit log alone.
func wireStoreReportEnricher() {
	engagement.StoreEnricher = storeReportEnricher
}

// storeReportEnricher reads client/finding/phase data for `name` from its store.
// It reuses the already-open active store when possible, else opens a short-lived
// read handle (closed before returning). Returns nil when there is nothing to add.
func storeReportEnricher(name string) *engagement.StoreReport {
	if name == "" {
		return nil
	}
	s := getStore()
	if s == nil || name != getActiveEngagement() {
		key := storeKey()
		if key == nil {
			return nil
		}
		dir, err := engagement.Dir(name)
		if err != nil {
			return nil
		}
		h, err := store.Open(filepath.Join(dir, "store.db"), key)
		if err != nil {
			return nil // nosqlite build or unreadable DB — audit-only report
		}
		defer h.Close(false)
		s = h
	}

	plan, _ := s.GetPlan()
	sr := &engagement.StoreReport{}

	// Client: the one referenced by plan.client_id, else the first on file.
	if clients, err := s.Clients(); err == nil && len(clients) > 0 {
		chosen := clients[0]
		if id := plan["client_id"]; id != "" {
			for _, c := range clients {
				if c.ID == id {
					chosen = c
					break
				}
			}
		}
		rc := &engagement.ReportClient{
			Company: chosen.Company,
			Address: joinNonEmptyComma(chosen.Address, chosen.City, chosen.State, chosen.Zip),
			Website: chosen.Website,
		}
		if contacts, err := s.Contacts(chosen.ID); err == nil {
			for _, ct := range contacts {
				rc.Contacts = append(rc.Contacts, engagement.ReportContact{
					Name: ct.Name, Title: ct.Title, Email: ct.Email, Role: ct.Role,
				})
			}
		}
		sr.Client = rc
	}

	if rfs, err := s.ReportFindings(); err == nil {
		for _, f := range rfs {
			sr.ReportFindings = append(sr.ReportFindings, engagement.ReportFinding{
				Title:       f.Title,
				Category:    f.Category,
				Severity:    f.Severity,
				Background:  f.Background,
				Observation: f.Observation,
				Affected:    f.Affected,
				Remediation: f.Remediation,
				Status:      f.Status,
			})
		}
	}

	sr.Phases = phasesFromPlan(plan)

	// Threat profile: overarching group (CTI dossier) + actor personas.
	actorName := map[string]string{}
	if actors, err := s.ThreatActors(); err == nil {
		for _, a := range actors {
			actorName[a.ID] = a.Name
			sr.Actors = append(sr.Actors, engagement.ReportActor{
				Name:       a.Name,
				Alias:      a.Alias,
				Role:       a.Role,
				Category:   a.Category,
				Motto:      a.Motto,
				Capability: a.Capability,
				Intent:     a.Intent,
				Details:    splitLines(a.Details),
			})
		}
	}
	if g, err := s.GetThreatGroup(); err == nil && threatGroupNonEmpty(g) {
		sr.ThreatGroup = &engagement.ReportThreatGroup{
			Name:         g.Name,
			APR:          g.APR,
			ModeledAfter: g.ModeledAfter,
			Overview:     g.Overview,
			NotableOps:   g.NotableOps,
			Aliases:      parseStrList(g.Aliases),
			Origin:       g.Origin,
			Motivation:   g.Motivation,
			FirstSeen:    g.FirstSeen,
			Confidence:   g.Confidence,
			Sectors:      parseStrList(g.Sectors),
			Regions:      parseStrList(g.Regions),
			Tools:        parseStrList(g.Tools),
			CVEs:         parseStrList(g.CVEs),
			TTPs:         parseTTPs(g.TTPs),
			Modus:        g.Modus,
			References:   splitLines(g.References),
		}
	}

	// Attack flow: the opaque node/edge doc, decoded and resolved to labels.
	if doc, err := s.GetAttackFlow(); err == nil {
		if af := parseAttackFlow(doc, actorName); af != nil {
			sr.AttackFlow = af
		}
	}

	if sr.Client == nil && len(sr.ReportFindings) == 0 && len(sr.Phases) == 0 &&
		sr.ThreatGroup == nil && len(sr.Actors) == 0 && sr.AttackFlow == nil {
		return nil
	}
	return sr
}

// threatGroupNonEmpty reports whether a group carries any content worth
// rendering (an all-zero struct means no profile was authored).
func threatGroupNonEmpty(g store.ThreatGroup) bool {
	return g.Name != "" || g.APR != "" || g.Overview != "" || g.Modus != "" ||
		g.NotableOps != "" || g.Origin != "" || g.Motivation != "" ||
		g.TTPs != "" || g.Tools != "" || g.Sectors != "" || g.CVEs != ""
}

// parseStrList decodes a store JSON []string column, tolerating empty/invalid
// input (returns nil). Blank entries are dropped.
func parseStrList(js string) []string {
	js = strings.TrimSpace(js)
	if js == "" || js == "null" {
		return nil
	}
	var xs []string
	if json.Unmarshal([]byte(js), &xs) != nil {
		return nil
	}
	out := xs[:0]
	for _, x := range xs {
		if strings.TrimSpace(x) != "" {
			out = append(out, x)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// parseTTPs decodes the store's JSON [{label,quotes[]}] tradecraft column into
// report TTP entries.
func parseTTPs(js string) []engagement.ReportTTP {
	js = strings.TrimSpace(js)
	if js == "" || js == "null" {
		return nil
	}
	var raw []struct {
		Label  string   `json:"label"`
		Quotes []string `json:"quotes"`
	}
	if json.Unmarshal([]byte(js), &raw) != nil {
		return nil
	}
	var out []engagement.ReportTTP
	for _, t := range raw {
		if strings.TrimSpace(t.Label) == "" && len(t.Quotes) == 0 {
			continue
		}
		out = append(out, engagement.ReportTTP{Label: t.Label, Quotes: t.Quotes})
	}
	return out
}

// splitLines splits newline-separated free text into trimmed non-empty lines.
func splitLines(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, ln := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(ln); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// parseAttackFlow decodes the opaque attack-flow doc, resolving each node's
// actor ID to a display name and each edge's endpoints to node labels. Returns
// nil when the doc is empty or has no nodes.
func parseAttackFlow(doc string, actorName map[string]string) *engagement.ReportAttackFlow {
	doc = strings.TrimSpace(doc)
	if doc == "" {
		return nil
	}
	var raw struct {
		Nodes []struct {
			ID        string  `json:"id"`
			Label     string  `json:"label"`
			Status    string  `json:"status"`
			Technique string  `json:"technique"`
			Actor     string  `json:"actor"`
			Notes     string  `json:"notes"`
			X         float64 `json:"x"`
			Y         float64 `json:"y"`
		} `json:"nodes"`
		Edges []struct {
			From string `json:"from"`
			To   string `json:"to"`
		} `json:"edges"`
	}
	if json.Unmarshal([]byte(doc), &raw) != nil || len(raw.Nodes) == 0 {
		return nil
	}
	af := &engagement.ReportAttackFlow{}
	label := map[string]string{}
	for _, n := range raw.Nodes {
		lbl := n.Label
		if strings.TrimSpace(lbl) == "" {
			lbl = "(unnamed)"
		}
		label[n.ID] = lbl
		actor := n.Actor
		if nm, ok := actorName[actor]; ok {
			actor = nm
		}
		af.Nodes = append(af.Nodes, engagement.ReportFlowNode{
			ID: n.ID, Label: lbl, Status: n.Status, Technique: n.Technique,
			Actor: actor, Notes: n.Notes, X: n.X, Y: n.Y,
		})
	}
	for _, e := range raw.Edges {
		from, to := label[e.From], label[e.To]
		if from == "" || to == "" {
			continue
		}
		af.Edges = append(af.Edges, engagement.ReportFlowEdge{From: from, To: to})
	}
	return af
}

// phasesFromPlan projects the engagement_plan start_/end_ keys into an ordered
// phase timeline. A phase appears only when it has a start or end recorded.
func phasesFromPlan(plan map[string]string) []engagement.ReportPhase {
	if plan == nil {
		return nil
	}
	// TIBER-EU aligned phase model: three macro-phases (Preparation, Testing,
	// Closure) with the Testing phase split into its Threat-Intelligence and
	// Red-Team sub-stages, matching the framework's process flow.
	order := []struct{ key, label string }{
		{"preparation", "Preparation"},
		{"ti", "Threat Intelligence"},
		{"redteam", "Red Teaming"},
		{"closure", "Closure"},
	}
	var out []engagement.ReportPhase
	for _, p := range order {
		start, end := plan["start_"+p.key], plan["end_"+p.key]
		if start == "" && end == "" {
			continue
		}
		out = append(out, engagement.ReportPhase{Name: p.label, Start: start, End: end})
	}
	return out
}

// joinNonEmptyComma joins the non-empty parts with ", ".
func joinNonEmptyComma(parts ...string) string {
	var keep []string
	for _, p := range parts {
		if p != "" {
			keep = append(keep, p)
		}
	}
	return strings.Join(keep, ", ")
}

// getStore returns the active store handle (may be nil).
func getStore() *store.Store {
	mu.RLock()
	defer mu.RUnlock()
	return engStore
}

// warnStore emits a non-fatal store warning through the audit log if present,
// else to stderr. Never carries secrets.
func warnStore(msg string) {
	if auditLog != nil {
		auditLog.Log("engagement.store", "", "", "store: "+msg)
		return
	}
	fmt.Fprintln(os.Stderr, "store: "+msg)
}
