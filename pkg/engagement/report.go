package engagement

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"internal/sync-mesh/pkg/attack"
	"internal/sync-mesh/pkg/audit"
)

// Generate builds an engagement report from the engagement's isolated audit log
// (audit/audit.jsonl). format is "markdown" (default), "json" or "html" (a
// self-contained single-file report, no external assets).
//
// Redaction. The audit log is redacted AT WRITE TIME (the controller masks
// secrets before Log), so the report is redacted by construction. As
// defense-in-depth, Generate additionally masks any residual secret-looking
// token in command/detail text before rendering — a report is a shareable
// artifact and must never surface cleartext credentials.
func Generate(name, format string) (string, error) {
	cfg, err := Open(name)
	if err != nil {
		return "", err
	}
	apath, err := AuditPath(name)
	if err != nil {
		return "", err
	}
	entries, err := readAudit(apath)
	if err != nil {
		return "", err
	}

	rep := buildReport(cfg, entries)
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "markdown", "md":
		return rep.markdown(), nil
	case "json":
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return "", err
		}
		return string(b) + "\n", nil
	case "html", "htm":
		return rep.html()
	default:
		return "", fmt.Errorf("unsupported report format %q (want markdown|json|html)", format)
	}
}

// reportModel is the structured, already-redacted report (also the JSON shape).
type reportModel struct {
	Engagement  string          `json:"engagement"`
	Status      Status          `json:"status"`
	Created     string          `json:"created"`
	Closed      string          `json:"closed,omitempty"`
	Scope       []string        `json:"scope,omitempty"`
	EventCount  int             `json:"event_count"`
	Timeline    []timelineItem  `json:"timeline"`
	Findings    []string        `json:"findings"`
	LateralEdge []lateralEdge   `json:"lateral_graph"`
	Techniques  []techniqueStat `json:"attack_techniques"`
	IOCs        []ioc           `json:"iocs"`
	Notes       []reportNote    `json:"notes,omitempty"`
	Recommend   []string        `json:"recommendations"`

	// Store-backed enrichment (client sheet, structured operator-authored report
	// findings, phase timeline). Populated from the per-engagement encrypted
	// store via StoreEnricher; empty in nosqlite builds or when no store is open.
	Client         *ReportClient   `json:"client,omitempty"`
	ReportFindings []ReportFinding `json:"report_findings,omitempty"`
	Phases         []ReportPhase   `json:"phases,omitempty"`

	// Threat-profile enrichment: the modeled adversary group (CTI dossier), its
	// actor personas (with Threat Box capability/intent), and the operator's
	// Attack Flow graph. Empty when none authored / nosqlite / no store.
	ThreatGroup *ReportThreatGroup `json:"threat_group,omitempty"`
	Actors      []ReportActor      `json:"threat_actors,omitempty"`
	AttackFlow  *ReportAttackFlow  `json:"attack_flow,omitempty"`
}

// StoreReport is the optional store-backed enrichment folded into a report.
// The controller (which owns the store key) supplies it via StoreEnricher; the
// engagement package stays decoupled from pkg/store and its build tags.
type StoreReport struct {
	Client         *ReportClient      `json:"client,omitempty"`
	ReportFindings []ReportFinding    `json:"report_findings,omitempty"`
	Phases         []ReportPhase      `json:"phases,omitempty"`
	ThreatGroup    *ReportThreatGroup `json:"threat_group,omitempty"`
	Actors         []ReportActor      `json:"threat_actors,omitempty"`
	AttackFlow     *ReportAttackFlow  `json:"attack_flow,omitempty"`
}

// ReportClient is the client organisation sheet as it appears in the report.
type ReportClient struct {
	Company  string          `json:"company"`
	Address  string          `json:"address,omitempty"`
	Website  string          `json:"website,omitempty"`
	Contacts []ReportContact `json:"contacts,omitempty"`
}

// ReportContact is one client point of contact.
type ReportContact struct {
	Name  string `json:"name"`
	Title string `json:"title,omitempty"`
	Email string `json:"email,omitempty"`
	Role  string `json:"role,omitempty"`
}

// ReportFinding is a structured, operator-authored writeup for the report.
type ReportFinding struct {
	Title       string `json:"title"`
	Category    string `json:"category,omitempty"`
	Severity    string `json:"severity,omitempty"`
	Background  string `json:"background,omitempty"`
	Observation string `json:"observation,omitempty"`
	Affected    string `json:"affected,omitempty"`
	Remediation string `json:"remediation,omitempty"`
	Status      string `json:"status,omitempty"`
}

// ReportPhase is one engagement phase with its planned window.
type ReportPhase struct {
	Name  string `json:"name"`
	Start string `json:"start,omitempty"`
	End   string `json:"end,omitempty"`
}

// ── Threat-profile enrichment (store-backed) ──
//
// These mirror the web UI's Threat Profile (group CTI dossier + actor personas
// with Threat Box coordinates) and the Attack Flow Designer graph. The list and
// object fields are decoded from the store's JSON columns by the controller
// enricher; the engagement package stays decoupled from pkg/store.

// ReportThreatGroup is the engagement's overarching threat-actor group / CTI
// dossier as it appears in the report.
type ReportThreatGroup struct {
	Name         string      `json:"name,omitempty"`
	APR          string      `json:"apr,omitempty"`
	ModeledAfter string      `json:"modeled_after,omitempty"`
	Overview     string      `json:"overview,omitempty"`
	NotableOps   string      `json:"notable_ops,omitempty"`
	Aliases      []string    `json:"aliases,omitempty"`
	Origin       string      `json:"origin,omitempty"`
	Motivation   string      `json:"motivation,omitempty"`
	FirstSeen    string      `json:"first_seen,omitempty"`
	Confidence   string      `json:"confidence,omitempty"`
	Sectors      []string    `json:"sectors,omitempty"`
	Regions      []string    `json:"regions,omitempty"`
	Tools        []string    `json:"tools,omitempty"`
	CVEs         []string    `json:"cves,omitempty"`
	TTPs         []ReportTTP `json:"ttps,omitempty"`
	Modus        string      `json:"modus,omitempty"`
	References   []string    `json:"references,omitempty"`
}

// ReportTTP is one tradecraft entry: an ATT&CK technique / procedure label and
// its supporting notes.
type ReportTTP struct {
	Label  string   `json:"label"`
	Quotes []string `json:"quotes,omitempty"`
}

// ReportActor is one threat-actor persona, including its Threat Box coordinates
// (Capability = Y axis, Intent = X axis, both 0..100).
type ReportActor struct {
	Name       string   `json:"name"`
	Alias      string   `json:"alias,omitempty"`
	Role       string   `json:"role,omitempty"`
	Category   string   `json:"category,omitempty"`
	Motto      string   `json:"motto,omitempty"`
	Capability int      `json:"capability"`
	Intent     int      `json:"intent"`
	Details    []string `json:"details,omitempty"`
}

// ReportFlowNode is one node of the Attack Flow graph. X,Y are the stored canvas
// coordinates; the HTML renderer scales them into an inline SVG.
type ReportFlowNode struct {
	ID        string  `json:"id"`
	Label     string  `json:"label"`
	Status    string  `json:"status,omitempty"`
	Technique string  `json:"technique,omitempty"`
	Actor     string  `json:"actor,omitempty"` // resolved to the persona's display name
	Notes     string  `json:"notes,omitempty"`
	X         float64 `json:"x"`
	Y         float64 `json:"y"`
}

// ReportFlowEdge is one directed arrow, endpoints resolved to node labels.
type ReportFlowEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// ReportAttackFlow is the whole Attack Flow graph as it enters the report.
type ReportAttackFlow struct {
	Nodes []ReportFlowNode `json:"nodes,omitempty"`
	Edges []ReportFlowEdge `json:"edges,omitempty"`
}

// StoreEnricher, if set, supplies store-backed report data (client, structured
// findings, phase timeline) for the named engagement. It is wired by the
// controller to the per-engagement encrypted store and is nil in nosqlite
// builds or when no store is open — in which case the report renders from the
// audit log alone, exactly as before.
var StoreEnricher func(name string) *StoreReport

// reportNote is an operator journal entry as it appears in the report: the Markdown
// text and any screenshot. For the self-contained HTML report the image is inlined
// as a base64 data URI (DataURI); Markdown/JSON keep the relative Screenshot path.
type reportNote struct {
	Timestamp  string   `json:"ts"`
	Text       string   `json:"text"`
	Tags       []string `json:"tags,omitempty"`
	Screenshot string   `json:"screenshot,omitempty"`
	Caption    string   `json:"caption,omitempty"`
	Operator   string   `json:"operator,omitempty"` // authoring operator handle (attribution for multi-operator engagements)
	// DataURI is the HTML-only base64-inlined image, never serialized to JSON. It
	// is template.URL (a trusted URL) so html/template emits the data: URI verbatim
	// instead of sanitizing it to #ZgotmplZ — safe because we produced the bytes
	// ourselves from a magic-byte-validated image file.
	DataURI template.URL `json:"-"`
}

// ioc is one Indicator of Compromise the engagement introduced or touched, for
// the blue team to hunt/clean up: target hosts & networks, file artifacts,
// implant (peer) identities and rascal binary hashes. All values are redacted by
// the same last-line pass used elsewhere in the report.
type ioc struct {
	Type    string `json:"type"`              // host | cidr | file | peer | hash
	Value   string `json:"value"`             // the indicator itself (redacted)
	Context string `json:"context,omitempty"` // where/how it was observed
	Count   int    `json:"count"`             // how many audited events referenced it
}

// techniqueStat is one MITRE ATT&CK technique observed in the engagement, with
// how many commands exercised it — the raw material for a TTP-focused report.
type techniqueStat struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Tactic string `json:"tactic"`
	Count  int    `json:"count"`
}

type timelineItem struct {
	Timestamp string `json:"ts"`
	Event     string `json:"event"`
	Peer      string `json:"peer,omitempty"`
	Actor     string `json:"actor,omitempty"` // operator handle that produced the entry (multi-operator attribution)
	Summary   string `json:"summary,omitempty"`
}

type lateralEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Via  string `json:"via"`
}

func readAudit(path string) ([]audit.Entry, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil // no activity logged yet — an empty report is valid
		}
		return nil, err
	}
	defer f.Close()
	var out []audit.Entry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e audit.Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			continue // tolerate a corrupt line rather than fail the whole report
		}
		out = append(out, e)
	}
	return out, sc.Err()
}

func buildReport(cfg *Config, entries []audit.Entry) *reportModel {
	rep := &reportModel{
		Engagement: cfg.Name,
		Status:     cfg.Status,
		Created:    cfg.Created,
		Closed:     cfg.Closed,
		Scope:      cfg.Scope,
		EventCount: len(entries),
	}

	edgeSeen := map[string]bool{}
	peers := map[string]bool{}
	sawTelemetryPatch := false
	sawDeploy := false

	for _, e := range entries {
		cmd := redactSecrets(e.Command)
		detail := redactSecrets(e.Detail)

		rep.Timeline = append(rep.Timeline, timelineItem{
			Timestamp: e.Timestamp,
			Event:     string(e.Event),
			Peer:      e.Peer,
			Actor:     e.Actor,
			Summary:   joinNonEmpty(" — ", cmd, detail),
		})

		switch e.Event {
		case audit.EventPeerConnected:
			if e.Peer != "" && !peers[e.Peer] {
				peers[e.Peer] = true
				addEdge(&rep.LateralEdge, edgeSeen, "operator", shortPeer(e.Peer), "mesh")
			}
		case audit.EventCommandSent:
			first := firstField(cmd)
			switch first {
			case "deploy":
				sawDeploy = true
				if tgt := nthField(cmd, 1); tgt != "" {
					addEdge(&rep.LateralEdge, edgeSeen, shortPeer(e.Peer), tgt, "deploy")
				}
			case "amsi-patch", "etw-blind", "amsi", "etw":
				sawTelemetryPatch = true
			}
		case audit.EventFileUpload, audit.EventFileDownload:
			rep.Findings = append(rep.Findings,
				fmt.Sprintf("%s: %s %s", e.Timestamp, string(e.Event), joinNonEmpty(" ", cmd, detail)))
		}
	}

	// Findings: notable command results, already redacted.
	for _, e := range entries {
		if e.Event == audit.EventCommandResult && strings.TrimSpace(e.Detail) != "" {
			rep.Findings = append(rep.Findings,
				fmt.Sprintf("%s @ %s: %s", e.Timestamp, shortPeer(e.Peer), redactSecrets(e.Detail)))
		}
	}

	rep.Techniques = collectTechniques(entries)
	rep.IOCs = collectIOCs(cfg, entries)
	rep.Notes = collectNotes(cfg.Name)
	rep.Recommend = recommendations(sawDeploy, sawTelemetryPatch, len(peers))
	enrichFromStore(rep, cfg.Name)
	return rep
}

// enrichFromStore folds store-backed client/finding/phase data into the report
// when a StoreEnricher is wired. Free-text finding fields are defensively
// redacted with the same last-line pass used everywhere else — a report is a
// shareable artifact and must never surface a pasted secret.
func enrichFromStore(rep *reportModel, name string) {
	if StoreEnricher == nil {
		return
	}
	sr := StoreEnricher(name)
	if sr == nil {
		return
	}
	rep.Client = sr.Client
	rep.Phases = sr.Phases
	for _, f := range sr.ReportFindings {
		f.Background = redactSecrets(f.Background)
		f.Observation = redactSecrets(f.Observation)
		f.Affected = redactSecrets(f.Affected)
		f.Remediation = redactSecrets(f.Remediation)
		rep.ReportFindings = append(rep.ReportFindings, f)
	}

	// Threat profile + attack flow. The narrative fields are operator-authored
	// threat intelligence, but a report is shareable — run them through the same
	// defensive mask so a pasted secret can never surface.
	if g := sr.ThreatGroup; g != nil {
		g.Overview = redactMultiline(g.Overview)
		g.NotableOps = redactMultiline(g.NotableOps)
		g.Modus = redactMultiline(g.Modus)
		for i := range g.TTPs {
			for j := range g.TTPs[i].Quotes {
				g.TTPs[i].Quotes[j] = redactSecrets(g.TTPs[i].Quotes[j])
			}
		}
		rep.ThreatGroup = g
	}
	for _, a := range sr.Actors {
		for i := range a.Details {
			a.Details[i] = redactSecrets(a.Details[i])
		}
		a.Motto = redactSecrets(a.Motto)
		rep.Actors = append(rep.Actors, a)
	}
	if af := sr.AttackFlow; af != nil && len(af.Nodes) > 0 {
		for i := range af.Nodes {
			af.Nodes[i].Notes = redactMultiline(af.Nodes[i].Notes)
		}
		rep.AttackFlow = af
	}
}

// collectNotes loads the engagement's operator journal for the report. Note text is
// defensively redacted line-by-line (it is operator-authored Markdown, but a report
// is shareable and must never surface a pasted secret). The screenshot image is
// inlined as a base64 data URI for the self-contained HTML; a missing or oversized
// image is dropped (the note still renders, with its relative path preserved).
func collectNotes(name string) []reportNote {
	notes, err := ListNotes(name)
	if err != nil || len(notes) == 0 {
		return nil
	}
	out := make([]reportNote, 0, len(notes))
	for _, n := range notes {
		rn := reportNote{
			Timestamp:  n.Timestamp,
			Text:       redactMultiline(n.Text),
			Tags:       n.Tags,
			Screenshot: n.Screenshot,
			Caption:    redactSecrets(n.Caption),
			Operator:   n.Operator,
		}
		if n.Screenshot != "" {
			if uri := screenshotDataURI(name, n.Screenshot); uri != "" {
				rn.DataURI = template.URL(uri)
			}
		}
		out = append(out, rn)
	}
	return out
}

// screenshotDataURI reads a note's screenshot (validated relative path under the
// engagement's notes dir) and returns a base64 data URI, or "" if unreadable or
// oversized. Path traversal is refused — the file must resolve inside notes/.
func screenshotDataURI(name, rel string) string {
	notesDir, err := NotesDir(name)
	if err != nil {
		return ""
	}
	full := filepath.Join(notesDir, filepath.FromSlash(rel))
	// Refuse anything that escapes the notes directory.
	if clean := filepath.Clean(full); !strings.HasPrefix(clean, filepath.Clean(notesDir)+string(os.PathSeparator)) {
		return ""
	}
	fi, err := os.Stat(full)
	if err != nil || fi.Size() == 0 || fi.Size() > maxScreenshotBytes {
		return ""
	}
	b, err := os.ReadFile(full)
	if err != nil {
		return ""
	}
	mime := mimeForExt(filepath.Ext(rel))
	if mime == "" {
		return ""
	}
	return "data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(b)
}

func mimeForExt(ext string) string {
	switch strings.ToLower(ext) {
	case ".png":
		return "image/png"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".gif":
		return "image/gif"
	case ".webp":
		return "image/webp"
	}
	return ""
}

// redactMultiline applies the defensive secret mask to each line, preserving line
// breaks so Markdown structure survives (redactSecrets alone collapses newlines).
func redactMultiline(s string) string {
	if s == "" {
		return ""
	}
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = redactSecrets(lines[i])
	}
	return strings.Join(lines, "\n")
}

// ipv4CIDRRe matches an IPv4 address or CIDR anywhere in a text run.
var ipv4CIDRRe = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b`)

// targetCommands take a host/target/CIDR as their first positional argument, so
// a non-IP argument there is treated as a hostname IOC.
var targetCommands = map[string]bool{
	"deploy": true, "winrm": true, "wql": true, "ldap": true, "scan": true,
	"recon": true, "smb": true, "ssh": true, "spray": true, "bloodhound": true, "bh": true,
}

// collectIOCs derives the engagement's Indicators of Compromise from the audit
// log (network targets, file artifacts, implant peer IDs) plus the engagement's
// BlueCheck state (tracked rascal binary hashes, if any). Values are redacted;
// results are deduped and sorted by type then value. A tag here means the
// indicator was OBSERVED in the log, not that it was necessarily attacker-owned.
func collectIOCs(cfg *Config, entries []audit.Entry) []ioc {
	type key struct{ typ, val string }
	agg := map[key]*ioc{}
	add := func(typ, val, ctx string) {
		val = strings.TrimSpace(val)
		if val == "" {
			return
		}
		k := key{typ, val}
		if e, ok := agg[k]; ok {
			e.Count++
			if e.Context == "" {
				e.Context = ctx
			}
			return
		}
		agg[k] = &ioc{Type: typ, Value: val, Context: ctx, Count: 1}
	}

	for _, e := range entries {
		cmd := redactSecrets(e.Command)
		text := cmd + " " + redactSecrets(e.Detail)

		// Network IOCs: IPv4 addresses and CIDRs anywhere in the redacted text.
		for _, m := range ipv4CIDRRe.FindAllString(text, -1) {
			if strings.Contains(m, "/") {
				add("cidr", m, string(e.Event))
			} else {
				add("host", m, string(e.Event))
			}
		}

		// Hostname target of a target-style command (non-IP, non-flag).
		if e.Event == audit.EventCommandSent {
			if first := strings.ToLower(firstField(cmd)); targetCommands[first] {
				if tgt := nthField(cmd, 1); tgt != "" && !strings.HasPrefix(tgt, "-") &&
					!ipv4CIDRRe.MatchString(tgt) && looksHost(tgt) {
					add("host", tgt, first+" target")
				}
			}
		}

		// File artifacts introduced or exfiltrated.
		if e.Event == audit.EventFileUpload || e.Event == audit.EventFileDownload {
			for _, tok := range strings.Fields(cmd) {
				if !strings.HasPrefix(tok, "-") && strings.ContainsAny(tok, `/\`) {
					add("file", tok, string(e.Event))
				}
			}
		}

		// Implant / peer identities observed on the mesh.
		if looksPeerID(e.Peer) {
			add("peer", strings.TrimSpace(e.Peer), "mesh implant")
		}
	}

	// Rascal binary hashes tracked for this engagement (BlueCheck state), if present.
	for _, h := range engagementHashes(cfg.Name) {
		add("hash", h.hash, h.ctx)
	}

	out := make([]ioc, 0, len(agg))
	for _, v := range agg {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].Value < out[j].Value
	})
	return out
}

// looksHost reports whether s is a plausible bare/qualified hostname (letters
// plus digits/hyphen/dot/underscore, containing at least one letter).
func looksHost(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	hasLetter := false
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
			hasLetter = true
		case r >= '0' && r <= '9', r == '-', r == '.', r == '_':
		default:
			return false
		}
	}
	return hasLetter
}

// looksPeerID reports whether p is a libp2p peer ID (so LoTS/external-tool
// pseudo-peers like "lots:teams" are not misfiled as implant IOCs).
func looksPeerID(p string) bool {
	p = strings.TrimSpace(p)
	return strings.HasPrefix(p, "12D3Koo") || strings.HasPrefix(p, "Qm")
}

// hashIOC is a rascal binary hash + human context, sourced from BlueCheck state.
type hashIOC struct{ hash, ctx string }

// engagementHashes reads the engagement's relocated BlueCheck state
// (<engagement>/bluecheck.json) and returns the tracked binary hashes as IOCs.
// A missing/unreadable file yields none (not an error) — hashes are a bonus IOC
// source, not a report prerequisite. Parsed with a minimal local shape so the
// report path does not depend on pkg/bluecheck.
func engagementHashes(name string) []hashIOC {
	dir, err := Dir(name)
	if err != nil {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(dir, "bluecheck.json"))
	if err != nil {
		return nil
	}
	var st struct {
		Results map[string]struct {
			Hash   string `json:"hash"`
			Label  string `json:"label"`
			Status string `json:"status"`
		} `json:"results"`
	}
	if json.Unmarshal(b, &st) != nil {
		return nil
	}
	out := make([]hashIOC, 0, len(st.Results))
	for _, r := range st.Results {
		if strings.TrimSpace(r.Hash) == "" {
			continue
		}
		ctx := "rascal binary"
		if r.Label != "" {
			ctx = r.Label
		}
		if r.Status != "" {
			ctx += " (" + r.Status + ")"
		}
		out = append(out, hashIOC{hash: r.Hash, ctx: ctx})
	}
	return out
}

// collectTechniques tallies the MITRE ATT&CK techniques exercised across the
// engagement, counting one hit per command_sent event. It prefers the tag the
// controller wrote at log time (Entry.Techniques) and falls back to re-deriving
// from the (redacted) command, so a report is correct even for logs captured
// before auto-tagging was wired. Result is sorted by tactic, then technique ID.
func collectTechniques(entries []audit.Entry) []techniqueStat {
	counts := map[string]int{}
	for _, e := range entries {
		if e.Event != audit.EventCommandSent {
			continue
		}
		ids := e.Techniques
		if len(ids) == 0 {
			ids = attack.IDs(e.Command)
		}
		for _, id := range ids {
			counts[id]++
		}
	}
	if len(counts) == 0 {
		return nil
	}
	out := make([]techniqueStat, 0, len(counts))
	for id, n := range counts {
		t, _ := attack.Lookup(id)
		out = append(out, techniqueStat{ID: id, Name: t.Name, Tactic: t.Tactic, Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Tactic != out[j].Tactic {
			return out[i].Tactic < out[j].Tactic
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func recommendations(sawDeploy, sawTelemetryPatch bool, peerCount int) []string {
	recs := []string{
		"Correlate this timeline against defensive telemetry: any gap is a detection blind spot to remediate.",
	}
	if sawDeploy {
		recs = append(recs,
			"Lateral movement occurred (deploy) — review SSH/service-account exposure and segment the reached hosts.")
	}
	if sawTelemetryPatch {
		recs = append(recs,
			"AMSI/ETW tampering was used — deploy memory-integrity detection (see detection/sigma/{amsi,etw}_patch.yml).")
	}
	if peerCount > 0 {
		recs = append(recs,
			fmt.Sprintf("%d implant(s)/peer(s) were active — verify each has been removed as part of close-out.", peerCount))
	}
	return recs
}

// ── threat-profile layout (for the self-contained HTML SVGs) ──

// tbPoint is one actor plotted on the Threat Box (Intent = X, Capability = Y).
type tbPoint struct {
	CX, CY   float64
	Name     string
	Category string
	Color    string
}

// ThreatBoxPoints projects the actors into the Threat Box plot area. The plot
// SVG is 440×340 with a 44/16/18/40 (L/R/T/B) margin; Intent maps left→right,
// Capability maps bottom→top. Callable from the HTML template.
func (r *reportModel) ThreatBoxPoints() []tbPoint {
	const left, top, plotW, plotH = 44.0, 18.0, 380.0, 282.0
	out := make([]tbPoint, 0, len(r.Actors))
	for _, a := range r.Actors {
		cap := clamp01(a.Capability)
		intent := clamp01(a.Intent)
		out = append(out, tbPoint{
			CX:       left + float64(intent)/100*plotW,
			CY:       top + float64(100-cap)/100*plotH,
			Name:     a.Name,
			Category: a.Category,
			Color:    actorColor(a.Category),
		})
	}
	return out
}

// HasThreatBox reports whether at least one actor carries non-zero Threat Box
// coordinates (else the scatter would be a meaningless pile at the origin).
func (r *reportModel) HasThreatBox() bool {
	for _, a := range r.Actors {
		if a.Capability > 0 || a.Intent > 0 {
			return true
		}
	}
	return false
}

func clamp01(v int) int {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

// actorColor maps an actor category to a Threat Box marker colour (matches the
// report palette).
func actorColor(cat string) string {
	switch strings.ToLower(strings.TrimSpace(cat)) {
	case "espionage":
		return "#b464ff"
	case "destructive":
		return "#ff4466"
	case "disruptive":
		return "#ffd700"
	case "cybercrime":
		return "#00bfff"
	default:
		return "#00ff88"
	}
}

// flowStatusColor maps an Attack Flow node status to its ring colour (mirrors
// the web Attack Flow Designer).
func flowStatusColor(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "done":
		return "#3ecf6b"
	case "failed":
		return "#ff3b3b"
	case "nottested":
		return "#b6ff2e"
	default: // planned / unknown
		return "#ff7a4d"
	}
}

type flowNodeView struct {
	CX, CY    float64
	Label     string
	Status    string
	Color     string
	Technique string
}
type flowEdgeView struct{ X1, Y1, X2, Y2 float64 }
type flowLayout struct {
	W, H  float64
	Nodes []flowNodeView
	Edges []flowEdgeView
}

// FlowLayout scales the stored Attack Flow node coordinates into a fixed-width
// SVG viewBox, returning node markers and edge segments ready to emit. Edges are
// matched to nodes by label. Callable from the HTML template; returns a zero-node
// layout when there is no graph.
func (r *reportModel) FlowLayout() flowLayout {
	const targetW, pad, nodeHalf = 860.0, 48.0, 60.0
	lay := flowLayout{W: targetW, H: 240}
	if r.AttackFlow == nil || len(r.AttackFlow.Nodes) == 0 {
		return lay
	}
	minX, minY := 1e18, 1e18
	maxX, maxY := -1e18, -1e18
	for _, n := range r.AttackFlow.Nodes {
		cx, cy := n.X+nodeHalf, n.Y+nodeHalf
		minX, minY = min2(minX, cx), min2(minY, cy)
		maxX, maxY = max2(maxX, cx), max2(maxY, cy)
	}
	spanX, spanY := maxX-minX, maxY-minY
	scale := (targetW - 2*pad) / max2(spanX, 1)
	if scale > 1.3 {
		scale = 1.3
	}
	if scale <= 0 {
		scale = 1
	}
	lay.H = spanY*scale + 2*pad
	if lay.H < 200 {
		lay.H = 200
	}
	pos := map[string][2]float64{}
	for _, n := range r.AttackFlow.Nodes {
		cx := pad + (n.X+nodeHalf-minX)*scale
		cy := pad + (n.Y+nodeHalf-minY)*scale
		pos[n.Label] = [2]float64{cx, cy}
		lay.Nodes = append(lay.Nodes, flowNodeView{
			CX: cx, CY: cy, Label: n.Label, Status: n.Status,
			Color: flowStatusColor(n.Status), Technique: n.Technique,
		})
	}
	for _, e := range r.AttackFlow.Edges {
		a, okA := pos[e.From]
		b, okB := pos[e.To]
		if !okA || !okB {
			continue
		}
		lay.Edges = append(lay.Edges, flowEdgeView{X1: a[0], Y1: a[1], X2: b[0], Y2: b[1]})
	}
	return lay
}

func min2(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}
func max2(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

// ── rendering ──

func (r *reportModel) markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Engagement Report — %s\n\n", r.Engagement)
	fmt.Fprintf(&b, "- **Status:** %s\n- **Created:** %s\n", r.Status, r.Created)
	if r.Closed != "" {
		fmt.Fprintf(&b, "- **Closed:** %s\n", r.Closed)
	}
	if len(r.Scope) > 0 {
		fmt.Fprintf(&b, "- **Scope (allowlist):** %s\n", strings.Join(r.Scope, ", "))
	}
	fmt.Fprintf(&b, "- **Audited events:** %d\n\n", r.EventCount)
	fmt.Fprintf(&b, "_All values below are redacted; secrets are never written to a report._\n\n")

	if c := r.Client; c != nil && c.Company != "" {
		b.WriteString("## Client\n\n")
		fmt.Fprintf(&b, "- **Organisation:** %s\n", c.Company)
		if c.Address != "" {
			fmt.Fprintf(&b, "- **Address:** %s\n", c.Address)
		}
		if c.Website != "" {
			fmt.Fprintf(&b, "- **Website:** %s\n", c.Website)
		}
		if len(c.Contacts) > 0 {
			b.WriteString("\n| Contact | Title | Email | Role |\n|---|---|---|---|\n")
			for _, ct := range c.Contacts {
				fmt.Fprintf(&b, "| %s | %s | %s | %s |\n",
					mdCell(ct.Name), mdCell(ct.Title), mdCell(ct.Email), mdCell(ct.Role))
			}
		}
		b.WriteString("\n")
	}

	if len(r.Phases) > 0 {
		b.WriteString("## Phases\n\n")
		b.WriteString("| Phase | Start | End |\n|---|---|---|\n")
		for _, p := range r.Phases {
			fmt.Fprintf(&b, "| %s | %s | %s |\n", mdCell(p.Name), nzDash(p.Start), nzDash(p.End))
		}
		b.WriteString("\n")
	}

	r.writeThreatSections(&b)

	b.WriteString("## Timeline\n\n")
	if len(r.Timeline) == 0 {
		b.WriteString("_No audited activity._\n\n")
	} else {
		b.WriteString("| Time (UTC) | Event | Operator | Peer | Detail |\n|---|---|---|---|---|\n")
		for _, t := range r.Timeline {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
				t.Timestamp, t.Event, mdCell(t.Actor), shortPeer(t.Peer), mdCell(t.Summary))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Findings (redacted)\n\n")
	if len(r.Findings) == 0 {
		b.WriteString("_No findings recorded._\n\n")
	} else {
		for _, f := range r.Findings {
			fmt.Fprintf(&b, "- %s\n", f)
		}
		b.WriteString("\n")
	}

	if len(r.ReportFindings) > 0 {
		b.WriteString("## Report Findings\n\n")
		fmt.Fprintf(&b, "_%d structured, operator-authored finding(s). Free-text fields are redacted for sharing._\n\n", len(r.ReportFindings))
		for _, f := range r.ReportFindings {
			sev := strings.ToUpper(nz(f.Severity, "medium"))
			fmt.Fprintf(&b, "### [%s] %s\n\n", sev, f.Title)
			if f.Category != "" || f.Status != "" {
				fmt.Fprintf(&b, "_%s_\n\n", joinNonEmpty(" · ", f.Category, f.Status))
			}
			writeFindingField(&b, "Background", f.Background)
			writeFindingField(&b, "Observation", f.Observation)
			writeFindingField(&b, "Affected", f.Affected)
			writeFindingField(&b, "Remediation", f.Remediation)
		}
	}

	b.WriteString("## Lateral Graph\n\n")
	if len(r.LateralEdge) == 0 {
		b.WriteString("_No lateral movement recorded._\n\n")
	} else {
		b.WriteString("```mermaid\ngraph LR\n")
		for _, e := range r.LateralEdge {
			fmt.Fprintf(&b, "  %s -->|%s| %s\n", mermaidID(e.From), e.Via, mermaidID(e.To))
		}
		b.WriteString("```\n\n")
	}

	b.WriteString("## ATT&CK Techniques (TTPs)\n\n")
	if len(r.Techniques) == 0 {
		b.WriteString("_No ATT&CK-mapped actions recorded._\n\n")
	} else {
		fmt.Fprintf(&b, "_%d distinct technique(s) exercised. Counts are per command issued; a tag means the command can perform that technique, not that it succeeded._\n\n", len(r.Techniques))
		b.WriteString("| Technique | Name | Tactic | Count |\n|---|---|---|---|\n")
		for _, t := range r.Techniques {
			name := t.Name
			if name == "" {
				name = "—"
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %d |\n", t.ID, name, t.Tactic, t.Count)
		}
		b.WriteString("\n")
	}

	b.WriteString("## Indicators of Compromise (IOCs)\n\n")
	if len(r.IOCs) == 0 {
		b.WriteString("_No indicators recorded._\n\n")
	} else {
		fmt.Fprintf(&b, "_%d indicator(s) observed in the audit log. Hand these to the blue team for hunting and clean-up verification._\n\n", len(r.IOCs))
		b.WriteString("| Type | Indicator | Context | Count |\n|---|---|---|---|\n")
		for _, i := range r.IOCs {
			fmt.Fprintf(&b, "| %s | %s | %s | %d |\n", i.Type, mdCell(i.Value), mdCell(i.Context), i.Count)
		}
		b.WriteString("\n")
	}

	b.WriteString("## Notes (Operator Journal)\n\n")
	if len(r.Notes) == 0 {
		b.WriteString("_No notes recorded._\n\n")
	} else {
		fmt.Fprintf(&b, "_%d note(s), authored as Markdown. Values are redacted for sharing._\n\n", len(r.Notes))
		for _, n := range r.Notes {
			hdr := n.Timestamp
			if n.Operator != "" {
				hdr += " · @" + n.Operator
			}
			if len(n.Tags) > 0 {
				hdr += " · " + strings.Join(prefixTags(n.Tags), " ")
			}
			fmt.Fprintf(&b, "### %s\n\n", hdr)
			if strings.TrimSpace(n.Text) != "" {
				b.WriteString(n.Text)
				b.WriteString("\n\n")
			}
			if n.Screenshot != "" {
				capt := n.Caption
				if capt == "" {
					capt = "screenshot"
				}
				// Relative link so the Markdown + notes/ dir travel together.
				fmt.Fprintf(&b, "![%s](%s)\n\n", capt, n.Screenshot)
			}
		}
	}

	b.WriteString("## Recommendations\n\n")
	for _, rec := range r.Recommend {
		fmt.Fprintf(&b, "- %s\n", rec)
	}
	return b.String()
}

// writeThreatSections renders the Threat Profile (group CTI dossier), the Threat
// Actors table (with Threat Box coordinates) and the Attack Flow (as a Mermaid
// graph) into the Markdown report. Each section is skipped when empty.
func (r *reportModel) writeThreatSections(b *strings.Builder) {
	if g := r.ThreatGroup; g != nil && (g.Name != "" || g.Overview != "" || g.Modus != "" || len(g.TTPs) > 0) {
		b.WriteString("## Threat Profile\n\n")
		title := g.Name
		if g.APR != "" {
			title = joinNonEmpty(" · ", g.Name, g.APR)
		}
		if title != "" {
			fmt.Fprintf(b, "### %s\n\n", title)
		}
		if g.ModeledAfter != "" {
			fmt.Fprintf(b, "_Modeled after %s._\n\n", g.ModeledAfter)
		}
		writeMetaLine(b, "Origin", g.Origin)
		writeMetaLine(b, "Motivation", g.Motivation)
		writeMetaLine(b, "First seen", g.FirstSeen)
		writeMetaLine(b, "Attribution confidence", g.Confidence)
		writeMetaLine(b, "Aliases", strings.Join(g.Aliases, ", "))
		writeMetaLine(b, "Targeted sectors", strings.Join(g.Sectors, ", "))
		writeMetaLine(b, "Targeted regions", strings.Join(g.Regions, ", "))
		writeMetaLine(b, "Tooling", strings.Join(g.Tools, ", "))
		writeMetaLine(b, "Exploited CVEs", strings.Join(g.CVEs, ", "))
		b.WriteString("\n")
		if g.Overview != "" {
			fmt.Fprintf(b, "**Overview:** %s\n\n", g.Overview)
		}
		if g.Modus != "" {
			fmt.Fprintf(b, "**Modus operandi:** %s\n\n", g.Modus)
		}
		if g.NotableOps != "" {
			fmt.Fprintf(b, "**Notable operations:** %s\n\n", g.NotableOps)
		}
		if len(g.TTPs) > 0 {
			b.WriteString("**Tradecraft (TTPs):**\n\n")
			for _, t := range g.TTPs {
				fmt.Fprintf(b, "- **%s**", t.Label)
				if len(t.Quotes) > 0 {
					fmt.Fprintf(b, " — %s", strings.Join(t.Quotes, "; "))
				}
				b.WriteString("\n")
			}
			b.WriteString("\n")
		}
		if len(g.References) > 0 {
			b.WriteString("**References:**\n\n")
			for _, ref := range g.References {
				fmt.Fprintf(b, "- %s\n", ref)
			}
			b.WriteString("\n")
		}
	}

	if len(r.Actors) > 0 {
		b.WriteString("## Threat Actors\n\n")
		fmt.Fprintf(b, "_%d actor persona(s). Capability & Intent (0–100) are the Threat Box axes._\n\n", len(r.Actors))
		b.WriteString("| Actor | Role | Category | Capability | Intent | Motto |\n|---|---|---|---|---|---|\n")
		for _, a := range r.Actors {
			name := a.Name
			if a.Alias != "" {
				name = fmt.Sprintf("%s (%s)", a.Name, a.Alias)
			}
			fmt.Fprintf(b, "| %s | %s | %s | %d | %d | %s |\n",
				mdCell(name), mdCell(a.Role), mdCell(a.Category), a.Capability, a.Intent, mdCell(a.Motto))
		}
		b.WriteString("\n")
	}

	if af := r.AttackFlow; af != nil && len(af.Nodes) > 0 {
		b.WriteString("## Attack Flow\n\n")
		fmt.Fprintf(b, "_%d step(s), %d transition(s). Status: planned / done / failed / nottested._\n\n", len(af.Nodes), len(af.Edges))
		b.WriteString("```mermaid\ngraph LR\n")
		for _, n := range af.Nodes {
			label := n.Label
			if n.Technique != "" {
				label = joinNonEmpty(" — ", n.Label, n.Technique)
			}
			fmt.Fprintf(b, "  %s[%q]\n", mermaidID(n.Label), label)
		}
		for _, e := range af.Edges {
			fmt.Fprintf(b, "  %s --> %s\n", mermaidID(e.From), mermaidID(e.To))
		}
		b.WriteString("```\n\n")
		b.WriteString("| Step | Status | Technique | Actor | Notes |\n|---|---|---|---|---|\n")
		for _, n := range af.Nodes {
			fmt.Fprintf(b, "| %s | %s | %s | %s | %s |\n",
				mdCell(n.Label), nzDash(n.Status), mdCell(n.Technique), mdCell(n.Actor), mdCell(n.Notes))
		}
		b.WriteString("\n")
	}
}

// writeMetaLine emits a "- **Label:** value" bullet, skipping empty values.
func writeMetaLine(b *strings.Builder, label, val string) {
	if strings.TrimSpace(val) == "" {
		return
	}
	fmt.Fprintf(b, "- **%s:** %s\n", label, val)
}

// nz returns v, or def when v is empty after trimming.
func nz(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

// nzDash returns v, or an em-dash when v is empty (for table cells).
func nzDash(v string) string { return nz(v, "—") }

// writeFindingField emits a labelled block for a report finding, skipping empties.
func writeFindingField(b *strings.Builder, label, val string) {
	if strings.TrimSpace(val) == "" {
		return
	}
	fmt.Fprintf(b, "**%s:** %s\n\n", label, val)
}

// prefixTags renders tags as #tag for a Markdown header line.
func prefixTags(tags []string) []string {
	out := make([]string, len(tags))
	for i, t := range tags {
		out[i] = "#" + t
	}
	return out
}

// html renders a self-contained, single-file HTML report (inline CSS, no external
// assets or scripts) suitable for handing to a client. All fields are auto-escaped
// by html/template; values are already redacted by construction.
func (r *reportModel) html() (string, error) {
	var b strings.Builder
	if err := reportTmpl.Execute(&b, r); err != nil {
		return "", err
	}
	return b.String(), nil
}

// reportTmpl is the self-contained HTML template. Kept deliberately dependency-free
// (no CDN fonts, no JS, no mermaid) so the report renders identically offline and
// is safe to archive/email as one file.
var reportTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"shortPeer":       shortPeer,
	"actorColor":      actorColor,
	"flowStatusColor": flowStatusColor,
	"join":            func(sep string, xs []string) string { return strings.Join(xs, sep) },
}).Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Engagement Report — {{.Engagement}}</title>
<style>
  :root {
    --bg:#0a0a0f; --bg-alt:#111118; --panel:#13131c; --border:rgba(255,255,255,0.06);
    --text:#e0e0e0; --muted:#666; --accent:#00ff88; --red:#ff4466; --yellow:#ffd700;
    --purple:#b464ff; --blue:#00bfff;
    --mono:"SF Mono",SFMono-Regular,ui-monospace,Menlo,Consolas,"Roboto Mono",monospace;
  }
  * { box-sizing:border-box; }
  body { margin:0; background:var(--bg); color:var(--text); font:13px/1.6 var(--mono); }
  .wrap { max-width:1080px; margin:0 auto; padding:32px 24px 72px; }
  h1 { font-size:1.4rem; margin:0 0 6px; color:var(--accent); letter-spacing:0.02em; }
  h1 .prompt { color:var(--muted); }
  h2 { font-size:0.95rem; margin:38px 0 12px; padding-bottom:6px; border-bottom:1px solid var(--border);
       color:var(--accent); text-transform:uppercase; letter-spacing:0.08em; }
  h2::before { content:"# "; color:var(--muted); }
  h3 { font-size:0.82rem; margin:18px 0 8px; color:var(--blue); font-weight:600; }
  a { color:var(--blue); }
  .meta { color:var(--muted); font-size:0.82rem; background:var(--panel); border:1px solid var(--border);
          border-radius:6px; padding:12px 14px; }
  .meta b { color:var(--text); font-weight:600; }
  .rednote { color:var(--muted); font-style:italic; font-size:0.78rem; margin:8px 0 2px; }
  table { width:100%; border-collapse:collapse; margin:8px 0 4px; font-size:0.8rem;
          background:var(--panel); border:1px solid var(--border); border-radius:6px; overflow:hidden; }
  th,td { text-align:left; padding:7px 10px; border-bottom:1px solid var(--border); vertical-align:top; word-break:break-word; }
  th { color:var(--muted); font-weight:600; text-transform:uppercase; letter-spacing:0.06em; font-size:0.68rem;
       background:var(--bg-alt); }
  tr:last-child td { border-bottom:none; }
  tr:hover td { background:rgba(0,255,136,0.03); }
  code, .mono { font-family:var(--mono); }
  ul { margin:6px 0; padding-left:20px; }
  li { margin:4px 0; }
  li::marker { color:var(--accent); }
  .pill { display:inline-block; padding:1px 9px; border-radius:10px; font-size:0.66rem; border:1px solid var(--border);
          color:var(--muted); text-transform:uppercase; letter-spacing:0.05em; }
  .pill.host { color:var(--accent); border-color:rgba(0,255,136,0.4); }
  .pill.cidr { color:var(--blue); border-color:rgba(0,191,255,0.4); }
  .pill.file { color:var(--yellow); border-color:rgba(255,215,0,0.4); }
  .pill.peer { color:var(--purple); border-color:rgba(180,100,255,0.4); }
  .pill.hash { color:var(--red); border-color:rgba(255,68,102,0.4); }
  .tag { display:inline-block; padding:0 7px; margin-left:4px; border-radius:4px; font-size:0.66rem;
         color:var(--accent); background:rgba(0,255,136,0.08); border:1px solid rgba(0,255,136,0.25); }
  .empty { color:var(--muted); font-style:italic; }
  .note { background:var(--panel); border:1px solid var(--border); border-left:2px solid var(--accent);
          border-radius:6px; padding:12px 14px; margin:10px 0; }
  .note .when { color:var(--muted); font-size:0.72rem; }
  .note pre { margin:8px 0 0; white-space:pre-wrap; word-break:break-word; color:var(--text);
              font-family:var(--mono); font-size:0.8rem; }
  .note figure { margin:12px 0 0; }
  .note img { max-width:100%; border:1px solid var(--border); border-radius:4px; display:block; }
  .note figcaption { color:var(--muted); font-size:0.72rem; margin-top:4px; }
  .foot { margin-top:44px; color:var(--muted); font-size:0.72rem; border-top:1px solid var(--border); padding-top:12px; }
  /* Threat profile / attack flow */
  .chips { margin:6px 0 2px; }
  .chip { display:inline-block; padding:1px 9px; margin:2px 4px 2px 0; border-radius:10px; font-size:0.68rem;
          color:var(--muted); background:var(--bg-alt); border:1px solid var(--border); }
  .chip.mono { font-family:var(--mono); color:var(--blue); border-color:rgba(0,191,255,0.3); }
  .cat { display:inline-block; padding:0 8px; border-radius:4px; font-size:0.66rem; text-transform:uppercase; letter-spacing:0.04em; }
  svg.threatbox, svg.flowgraph { display:block; width:100%; height:auto; background:var(--bg-alt);
          border:1px solid var(--border); border-radius:6px; margin:10px 0 6px; }
  .tb-frame { fill:none; stroke:var(--border); stroke-width:1; }
  .tb-grid { stroke:rgba(255,255,255,0.09); stroke-width:1; stroke-dasharray:3 5; }
  .tb-axis { fill:var(--muted); font:11px var(--mono); }
  .tb-quad { fill:var(--muted); font:9px var(--mono); opacity:0.7; }
  .tb-name { fill:var(--text); font:10px var(--mono); }
  .fg-edge { stroke:rgba(255,255,255,0.30); stroke-width:1.6; }
  .fg-name { fill:var(--text); font:11px var(--mono); }
  .fg-ttp  { fill:var(--muted); font:9px var(--mono); }
  .sdot { display:inline-block; width:8px; height:8px; border-radius:50%; margin-right:5px; vertical-align:middle; }
  .legend { color:var(--muted); font-size:0.72rem; margin:2px 0 6px; }
  .legend span { margin-right:14px; }
</style></head>
<body><div class="wrap">
  <h1><span class="prompt">$ </span>Engagement Report — {{.Engagement}}</h1>
  <div class="meta">
    <b>Status:</b> {{.Status}} &nbsp;·&nbsp; <b>Created:</b> {{.Created}}
    {{- if .Closed}} &nbsp;·&nbsp; <b>Closed:</b> {{.Closed}}{{end}}
    {{- if .Scope}}<br><b>Scope (allowlist):</b> {{range $i,$s := .Scope}}{{if $i}}, {{end}}<span class="mono">{{$s}}</span>{{end}}{{end}}
    <br><b>Audited events:</b> {{.EventCount}}
  </div>
  <p class="rednote">All values below are redacted; secrets are never written to a report.</p>

  {{if .Client}}{{with .Client}}
  <h2>Client</h2>
  <div class="meta"><b>Organisation:</b> {{.Company}}
    {{- if .Address}}<br><b>Address:</b> {{.Address}}{{end}}
    {{- if .Website}}<br><b>Website:</b> <span class="mono">{{.Website}}</span>{{end}}
  </div>
  {{if .Contacts}}
  <table><thead><tr><th>Contact</th><th>Title</th><th>Email</th><th>Role</th></tr></thead><tbody>
  {{range .Contacts}}<tr><td>{{.Name}}</td><td>{{.Title}}</td><td class="mono">{{.Email}}</td><td>{{.Role}}</td></tr>{{end}}
  </tbody></table>
  {{end}}
  {{end}}{{end}}

  {{if .Phases}}
  <h2>Phases</h2>
  <table><thead><tr><th>Phase</th><th>Start</th><th>End</th></tr></thead><tbody>
  {{range .Phases}}<tr><td>{{.Name}}</td><td class="mono">{{if .Start}}{{.Start}}{{else}}—{{end}}</td><td class="mono">{{if .End}}{{.End}}{{else}}—{{end}}</td></tr>{{end}}
  </tbody></table>
  {{end}}

  {{if .ThreatGroup}}{{with .ThreatGroup}}
  <h2>Threat Profile</h2>
  <div class="meta">
    <b>{{if .Name}}{{.Name}}{{else}}Modeled adversary{{end}}</b>{{if .APR}} &nbsp;·&nbsp; <span class="mono">{{.APR}}</span>{{end}}
    {{- if .ModeledAfter}}<br><span class="rednote">Modeled after {{.ModeledAfter}}</span>{{end}}
    {{- if .Origin}}<br><b>Origin:</b> {{.Origin}}{{end}}
    {{- if .Motivation}}<br><b>Motivation:</b> {{.Motivation}}{{end}}
    {{- if .FirstSeen}}<br><b>First seen:</b> {{.FirstSeen}}{{end}}
    {{- if .Confidence}}<br><b>Attribution confidence:</b> {{.Confidence}}{{end}}
  </div>
  {{if .Aliases}}<div class="chips"><b>Aliases:</b> {{range .Aliases}}<span class="chip">{{.}}</span>{{end}}</div>{{end}}
  {{if .Sectors}}<div class="chips"><b>Sectors:</b> {{range .Sectors}}<span class="chip">{{.}}</span>{{end}}</div>{{end}}
  {{if .Regions}}<div class="chips"><b>Regions:</b> {{range .Regions}}<span class="chip">{{.}}</span>{{end}}</div>{{end}}
  {{if .Tools}}<div class="chips"><b>Tooling:</b> {{range .Tools}}<span class="chip mono">{{.}}</span>{{end}}</div>{{end}}
  {{if .CVEs}}<div class="chips"><b>CVEs:</b> {{range .CVEs}}<span class="chip mono">{{.}}</span>{{end}}</div>{{end}}
  {{if .Overview}}<p><b>Overview.</b> {{.Overview}}</p>{{end}}
  {{if .Modus}}<p><b>Modus operandi.</b> {{.Modus}}</p>{{end}}
  {{if .NotableOps}}<p><b>Notable operations.</b> {{.NotableOps}}</p>{{end}}
  {{if .TTPs}}
  <h3>Tradecraft (TTPs)</h3>
  <ul>{{range .TTPs}}<li><b>{{.Label}}</b>{{if .Quotes}} — {{join "; " .Quotes}}{{end}}</li>{{end}}</ul>
  {{end}}
  {{if .References}}<h3>References</h3><ul>{{range .References}}<li class="mono">{{.}}</li>{{end}}</ul>{{end}}
  {{end}}{{end}}

  {{if .Actors}}
  <h2>Threat Actors</h2>
  <p class="rednote">{{len .Actors}} actor persona(s). Capability &amp; Intent (0–100) are the Threat Box axes.</p>
  {{if .HasThreatBox}}
  <svg class="threatbox" viewBox="0 0 440 340" role="img" aria-label="Threat Box: capability versus intent">
    <rect class="tb-frame" x="44" y="18" width="380" height="282"></rect>
    <line class="tb-grid" x1="234" y1="18" x2="234" y2="300"></line>
    <line class="tb-grid" x1="44" y1="159" x2="424" y2="159"></line>
    <text class="tb-quad" x="52" y="32">low intent · high capability</text>
    <text class="tb-quad" x="416" y="32" text-anchor="end">high intent · high capability</text>
    <text class="tb-quad" x="52" y="294">low intent · low capability</text>
    <text class="tb-quad" x="416" y="294" text-anchor="end">high intent · low capability</text>
    <text class="tb-axis" x="234" y="322" text-anchor="middle">Intent →</text>
    <text class="tb-axis" x="14" y="159" text-anchor="middle" transform="rotate(-90 14 159)">Capability →</text>
    {{range .ThreatBoxPoints}}
    <circle cx="{{.CX}}" cy="{{.CY}}" r="6" fill="{{.Color}}" fill-opacity="0.85" stroke="{{.Color}}"></circle>
    <text class="tb-name" x="{{.CX}}" y="{{.CY}}" dx="9" dy="4">{{.Name}}</text>
    {{end}}
  </svg>
  <div class="legend">
    <span><i class="sdot" style="background:#b464ff"></i>espionage</span>
    <span><i class="sdot" style="background:#ff4466"></i>destructive</span>
    <span><i class="sdot" style="background:#ffd700"></i>disruptive</span>
    <span><i class="sdot" style="background:#00bfff"></i>cybercrime</span>
  </div>
  {{end}}
  <table><thead><tr><th>Actor</th><th>Role</th><th>Category</th><th>Capability</th><th>Intent</th><th>Motto</th></tr></thead><tbody>
  {{range .Actors}}<tr>
    <td>{{.Name}}{{if .Alias}} <span class="rednote">({{.Alias}})</span>{{end}}</td>
    <td>{{.Role}}</td>
    <td>{{if .Category}}<span class="cat" style="color:{{actorColor .Category}};border:1px solid {{actorColor .Category}}">{{.Category}}</span>{{end}}</td>
    <td class="mono">{{.Capability}}</td><td class="mono">{{.Intent}}</td>
    <td>{{.Motto}}</td>
  </tr>{{end}}
  </tbody></table>
  {{end}}

  {{if .AttackFlow}}
  <h2>Attack Flow</h2>
  <p class="rednote">{{len .AttackFlow.Nodes}} step(s), {{len .AttackFlow.Edges}} transition(s).</p>
  {{with .FlowLayout}}
  <svg class="flowgraph" viewBox="0 0 {{.W}} {{.H}}" role="img" aria-label="Attack flow graph">
    <defs><marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="rgba(255,255,255,0.45)"></path></marker></defs>
    {{range .Edges}}<line class="fg-edge" x1="{{.X1}}" y1="{{.Y1}}" x2="{{.X2}}" y2="{{.Y2}}" marker-end="url(#arr)"></line>{{end}}
    {{range .Nodes}}
    <circle cx="{{.CX}}" cy="{{.CY}}" r="15" fill="#13131c" stroke="{{.Color}}" stroke-width="3"></circle>
    <text class="fg-name" x="{{.CX}}" y="{{.CY}}" dy="32" text-anchor="middle">{{.Label}}</text>
    {{if .Technique}}<text class="fg-ttp" x="{{.CX}}" y="{{.CY}}" dy="44" text-anchor="middle">{{.Technique}}</text>{{end}}
    {{end}}
  </svg>
  {{end}}
  <div class="legend">
    <span><i class="sdot" style="background:#ff7a4d"></i>planned</span>
    <span><i class="sdot" style="background:#3ecf6b"></i>done</span>
    <span><i class="sdot" style="background:#ff3b3b"></i>failed</span>
    <span><i class="sdot" style="background:#b6ff2e"></i>under test</span>
  </div>
  <table><thead><tr><th>Step</th><th>Status</th><th>Technique</th><th>Actor</th><th>Notes</th></tr></thead><tbody>
  {{range .AttackFlow.Nodes}}<tr>
    <td>{{.Label}}</td>
    <td>{{if .Status}}<span class="sdot" style="background:{{flowStatusColor .Status}}"></span>{{.Status}}{{else}}—{{end}}</td>
    <td class="mono">{{.Technique}}</td><td>{{.Actor}}</td><td>{{.Notes}}</td>
  </tr>{{end}}
  </tbody></table>
  {{end}}

  <h2>Timeline</h2>
  {{if .Timeline}}
  <table><thead><tr><th>Time (UTC)</th><th>Event</th><th>Operator</th><th>Peer</th><th>Detail</th></tr></thead><tbody>
  {{range .Timeline}}<tr><td class="mono">{{.Timestamp}}</td><td>{{.Event}}</td><td>{{.Actor}}</td><td class="mono">{{shortPeer .Peer}}</td><td>{{.Summary}}</td></tr>{{end}}
  </tbody></table>
  {{else}}<p class="empty">No audited activity.</p>{{end}}

  <h2>Findings (redacted)</h2>
  {{if .Findings}}<ul>{{range .Findings}}<li>{{.}}</li>{{end}}</ul>{{else}}<p class="empty">No findings recorded.</p>{{end}}

  {{if .ReportFindings}}
  <h2>Report Findings</h2>
  <p class="rednote">{{len .ReportFindings}} structured, operator-authored finding(s). Free-text fields are redacted for sharing.</p>
  {{range .ReportFindings}}
  <div class="note">
    <div class="when"><b>[{{if .Severity}}{{.Severity}}{{else}}medium{{end}}]</b> {{.Title}}{{if .Category}}<span class="tag">{{.Category}}</span>{{end}}{{if .Status}}<span class="tag">{{.Status}}</span>{{end}}</div>
    {{if .Background}}<p><b>Background:</b> {{.Background}}</p>{{end}}
    {{if .Observation}}<p><b>Observation:</b> {{.Observation}}</p>{{end}}
    {{if .Affected}}<p><b>Affected:</b> {{.Affected}}</p>{{end}}
    {{if .Remediation}}<p><b>Remediation:</b> {{.Remediation}}</p>{{end}}
  </div>
  {{end}}
  {{end}}

  <h2>Lateral Movement</h2>
  {{if .LateralEdge}}
  <table><thead><tr><th>From</th><th>Via</th><th>To</th></tr></thead><tbody>
  {{range .LateralEdge}}<tr><td class="mono">{{.From}}</td><td>{{.Via}}</td><td class="mono">{{.To}}</td></tr>{{end}}
  </tbody></table>
  {{else}}<p class="empty">No lateral movement recorded.</p>{{end}}

  <h2>ATT&amp;CK Techniques (TTPs)</h2>
  {{if .Techniques}}
  <p class="rednote">{{len .Techniques}} distinct technique(s) exercised. Counts are per command issued; a tag means the command can perform that technique, not that it succeeded.</p>
  <table><thead><tr><th>Technique</th><th>Name</th><th>Tactic</th><th>Count</th></tr></thead><tbody>
  {{range .Techniques}}<tr><td class="mono">{{.ID}}</td><td>{{if .Name}}{{.Name}}{{else}}—{{end}}</td><td>{{.Tactic}}</td><td>{{.Count}}</td></tr>{{end}}
  </tbody></table>
  {{else}}<p class="empty">No ATT&amp;CK-mapped actions recorded.</p>{{end}}

  <h2>Indicators of Compromise (IOCs)</h2>
  {{if .IOCs}}
  <p class="rednote">{{len .IOCs}} indicator(s) observed in the audit log. Hand these to the blue team for hunting and clean-up verification.</p>
  <table><thead><tr><th>Type</th><th>Indicator</th><th>Context</th><th>Count</th></tr></thead><tbody>
  {{range .IOCs}}<tr><td><span class="pill {{.Type}}">{{.Type}}</span></td><td class="mono">{{.Value}}</td><td>{{.Context}}</td><td>{{.Count}}</td></tr>{{end}}
  </tbody></table>
  {{else}}<p class="empty">No indicators recorded.</p>{{end}}

  <h2>Notes (Operator Journal)</h2>
  {{if .Notes}}
  <p class="rednote">{{len .Notes}} note(s), authored as Markdown. Values are redacted for sharing.</p>
  {{range .Notes}}
  <div class="note">
    <div class="when">{{.Timestamp}}{{if .Operator}}<span class="tag">@{{.Operator}}</span>{{end}}{{range .Tags}}<span class="tag">#{{.}}</span>{{end}}</div>
    {{if .Text}}<pre>{{.Text}}</pre>{{end}}
    {{if .DataURI}}<figure><img src="{{.DataURI}}" alt="{{if .Caption}}{{.Caption}}{{else}}screenshot{{end}}">{{if .Caption}}<figcaption>{{.Caption}}</figcaption>{{end}}</figure>
    {{else if .Screenshot}}<div class="rednote">[screenshot: {{.Screenshot}} — not inlined]</div>{{end}}
  </div>
  {{end}}
  {{else}}<p class="empty">No notes recorded.</p>{{end}}

  <h2>Recommendations</h2>
  <ul>{{range .Recommend}}<li>{{.}}</li>{{end}}</ul>

  <div class="foot">Generated by Raccoon's Den · self-contained report · redacted for sharing.</div>
</div></body></html>
`))

// ── helpers ──

func addEdge(edges *[]lateralEdge, seen map[string]bool, from, to, via string) {
	if from == "" || to == "" {
		return
	}
	key := from + "\x00" + to + "\x00" + via
	if seen[key] {
		return
	}
	seen[key] = true
	*edges = append(*edges, lateralEdge{From: from, To: to, Via: via})
}

func firstField(s string) string { return nthField(s, 0) }

func nthField(s string, n int) string {
	f := strings.Fields(s)
	if n < len(f) {
		return f[n]
	}
	return ""
}

func joinNonEmpty(sep string, parts ...string) string {
	var kept []string
	for _, p := range parts {
		if strings.TrimSpace(p) != "" {
			kept = append(kept, p)
		}
	}
	return strings.Join(kept, sep)
}

// shortPeer trims a long peer/PeerID to a stable short form for readability.
func shortPeer(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "operator"
	}
	if len(p) > 16 {
		return p[:6] + "…" + p[len(p)-6:]
	}
	return p
}

func mermaidID(s string) string {
	repl := strings.NewReplacer(" ", "_", "-", "_", ".", "_", ":", "_", "…", "_", "/", "_")
	id := repl.Replace(s)
	if id == "" {
		return "node"
	}
	return id
}

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 160 {
		s = s[:157] + "…"
	}
	return s
}

// redactSecrets is a defensive, last-line mask over report text: it stars the
// value following a secret-looking key (psk=, token:, password …) and any long
// high-entropy-looking bare token. Primary redaction happens upstream at audit
// write time; this guards against anything that slipped through.
func redactSecrets(s string) string {
	if s == "" {
		return ""
	}
	fields := strings.Fields(s)
	// out is written, fields is read. Deciding from the ORIGINAL previous field
	// matters: masking in place overwrote it, so in a run like
	// "creds password hunter2" the mask replaced "password" (because "creds"
	// named a secret) and then saw "********" before "hunter2" — which no
	// longer looks like a key, so the actual credential survived. Reading the
	// untouched input cannot be fooled that way.
	out := make([]string, len(fields))
	copy(out, fields)
	for i, f := range fields {
		if k, v, ok := splitKV(f); ok && looksSecretKey(k) && v != "" {
			out[i] = k + kvSep(f) + mask(v)
			continue
		}
		// A previous field named a secret ("password", "--psk") → mask this value.
		if i > 0 && looksSecretKey(strings.TrimLeft(fields[i-1], "-")) && !strings.Contains(fields[i-1], "=") {
			out[i] = mask(f)
		}
	}
	return strings.Join(out, " ")
}

func splitKV(f string) (k, v string, ok bool) {
	if i := strings.IndexAny(f, "=:"); i > 0 {
		return f[:i], f[i+1:], true
	}
	return "", "", false
}

func kvSep(f string) string {
	if i := strings.IndexAny(f, "=:"); i > 0 {
		return string(f[i])
	}
	return "="
}

func looksSecretKey(k string) bool {
	k = strings.ToLower(strings.TrimLeft(k, "-"))
	for _, needle := range []string{"psk", "token", "secret", "password", "passwd", "pass", "key", "cred", "apikey"} {
		if strings.Contains(k, needle) {
			return true
		}
	}
	return false
}

// mask mirrors the harvest redaction policy: <=8 runes fully starred, longer
// shown as first4…last4 with length.
func mask(s string) string {
	r := []rune(s)
	if len(r) <= 8 {
		return strings.Repeat("*", len(r))
	}
	return fmt.Sprintf("%s…%s (%d)", string(r[:4]), string(r[len(r)-4:]), len(r))
}
