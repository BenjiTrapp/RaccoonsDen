package reportdoc

// Sync: engagement data in, generated LaTeX out.
//
// This is the part that makes the engine worth having. Everything a red-team
// report needs in a table or a figure already exists somewhere in the
// engagement — the findings register, the Attack Flow designer, the threat
// actors with their Threat Box coordinates, the notepad with its screenshots,
// the ATT&CK counts derived from the audit log, the phase plan. Sync turns all
// of it into generated/*.tex, and never touches a line the operator wrote.
//
// Three rules the whole file obeys:
//
//  1. EVERY injected string is escaped (EscapeTeX) and redacted
//     (engagement.RedactForReport). Escaping is correctness — a client called
//     "Smith & Sons" must not break the compile. Redaction is the control from
//     blueprint §6: store text reaches a shareable document here, and a
//     credential pasted into a finding must not surface in a figure caption.
//     Operator PROSE is not redacted and never passes through this file.
//
//  2. Figures are emitted as \rdFigure{<kind>}{<tikz fallback>}. A real TeX
//     engine expands the fallback; the console's own renderer recognises the
//     kind and draws from the same data natively. Both paths, one source.
//
//  3. Only plain TikZ primitives are used — no pgf-pie, no package the shipped
//     preamble does not declare. The pie wedges and the Threat Box axes are
//     computed here in Go, where they can be tested, rather than delegated to
//     a package that may not be installed.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"path"
	"regexp"
	"sort"
	"strings"

	"internal/sync-mesh/pkg/engagement"
)

// ── inputs ──
//
// Sync takes a plain data struct rather than reaching into the store, for the
// same reason pkg/engagement's report does: it keeps the LaTeX generator
// testable without a database, and it keeps the store free of any knowledge of
// LaTeX. The controller assembles this from the encrypted store.

// SyncClient is the client organisation block.
type SyncClient struct {
	Company  string
	Address  string
	Website  string
	Contacts []SyncContact
}

// SyncContact is one named contact.
type SyncContact struct{ Name, Title, Email, Role string }

// SyncPhase is one row of the engagement phase plan.
type SyncPhase struct{ Name, Start, End string }

// SyncFinding is one entry of the findings register.
type SyncFinding struct {
	ID          int64
	Title       string
	Category    string
	Severity    string
	Background  string
	Observation string
	Affected    string
	Remediation string
	Evidence    string
	Status      string
	SortOrder   int
}

// SyncActor is one modelled threat actor, with its Threat Box coordinates
// (0..100 on each axis).
type SyncActor struct {
	Name       string
	Alias      string
	Role       string
	Category   string
	Motto      string
	Capability int
	Intent     int
	Details    []string
}

// SyncThreatGroup is the modelled adversary dossier.
type SyncThreatGroup struct {
	Name         string
	APR          string
	ModeledAfter string
	Origin       string
	Motivation   string
	FirstSeen    string
	Confidence   string
	Aliases      []string
	Sectors      []string
	Regions      []string
	Tools        []string
	CVEs         []string
	Overview     string
	Modus        string
	NotableOps   string
	TTPs         []SyncTTP
	References   []string
}

// SyncTTP is one tradecraft entry of the dossier.
type SyncTTP struct {
	Label  string
	Quotes []string
}

// SyncFlowNode / SyncFlowEdge are the Attack Flow graph as the designer stored
// it. X,Y are canvas coordinates; Sync rescales them into the figure.
type SyncFlowNode struct {
	ID        string
	Label     string
	Status    string
	Technique string
	Actor     string
	Notes     string
	X, Y      float64
}

// SyncFlowEdge is one directed transition, by node label.
type SyncFlowEdge struct{ From, To string }

// SyncTechnique is one exercised ATT&CK technique and how many actions hit it.
type SyncTechnique struct {
	ID     string
	Name   string
	Tactic string
	Count  int
}

// SyncIOC is one indicator observed in the audit log.
type SyncIOC struct {
	Type    string
	Value   string
	Context string
	Count   int
}

// SyncNote is one operator journal entry. Screenshot is the notebook-relative
// path; ScreenshotBytes carries the image when it could be read, in which case
// Sync stores it as a report asset and references it from the document.
type SyncNote struct {
	ID              string
	Timestamp       string
	Text            string
	Tags            []string
	Operator        string
	Caption         string
	Screenshot      string
	ScreenshotBytes []byte
	ScreenshotMime  string
}

// SyncInput is everything Sync reads.
type SyncInput struct {
	Engagement string
	Status     string
	Created    string
	Closed     string
	Scope      []string
	Branding   Branding

	Client      *SyncClient
	Phases      []SyncPhase
	Findings    []SyncFinding
	Actors      []SyncActor
	ThreatGroup *SyncThreatGroup
	FlowNodes   []SyncFlowNode
	FlowEdges   []SyncFlowEdge
	Techniques  []SyncTechnique
	IOCs        []SyncIOC
	Notes       []SyncNote

	// CitedExtra are technique ids the project's authored prose cites, so the
	// narrowed bibliography keeps resolving them. The controller collects these
	// with CitedTechniques over the authored files.
	CitedExtra []string
	// FullBibliography emits every technique in the corpus instead of only the
	// cited ones. Costs ~570 KB and makes any \cite an operator later writes
	// resolve without a re-sync.
	FullBibliography bool
}

// ── outputs ──

// SyncAsset is an image Sync wants stored as a report asset.
type SyncAsset struct {
	Path   string
	Mime   string
	Bytes  []byte
	Source string // "notepad"
	Origin string // the note id it came from
}

// SyncResult is what Sync produced, plus a human-readable account of it. The
// Stats lines are shown to the operator after a sync: "7 findings, 3 notes (2
// screenshots), 19 techniques" is the difference between a button that worked
// and a button that appeared to.
type SyncResult struct {
	Files  []File
	Assets []SyncAsset
	Stats  []string
	// Warnings name what could not be included and why — a screenshot that
	// failed to read, a flow edge pointing at a node that no longer exists.
	// A sync that silently drops content is worse than one that complains.
	Warnings []string
}

// Sync renders every generated file for the project. Authored files are never
// returned, so a caller cannot accidentally write over operator prose.
func Sync(in SyncInput) SyncResult {
	in.Branding.Normalize(in.Engagement)
	tx := texer{redact: !in.Branding.NoRedactInjected}
	res := SyncResult{}

	// config.tex — branding. Regenerated on every sync so a settings change is
	// picked up even if the operator only pressed Sync.
	res.Files = append(res.Files, File{
		Path: ConfigTeX, Kind: KindGenerated, Body: in.Branding.TexConfig(),
	})

	add := func(name, body string) {
		res.Files = append(res.Files, File{
			Path: GeneratedDir + name, Kind: KindGenerated, Body: body,
		})
	}

	add("engagement.tex", genEngagement(in, tx))
	add("timeline.tex", genTimeline(in, tx))
	add("severity.tex", genSeverity(in, tx))
	add("threat.tex", genThreat(in, tx))
	add("attackflow.tex", genAttackFlow(in, tx, &res))
	add("ttps.tex", genTTPs(in, tx))
	add("findings.tex", genFindings(in, tx, &res))
	add("iocs.tex", genIOCs(in, tx))
	add("notes.tex", genNotes(in, tx, &res))

	// Assets: notepad screenshots.
	for _, n := range in.Notes {
		if n.Screenshot == "" {
			continue
		}
		if len(n.ScreenshotBytes) == 0 {
			res.Warnings = append(res.Warnings,
				fmt.Sprintf("note %s references %s, which could not be read — the note is included without it",
					shortID(n.ID), n.Screenshot))
			continue
		}
		res.Assets = append(res.Assets, SyncAsset{
			Path:   noteAssetPath(n),
			Mime:   nzStr(n.ScreenshotMime, "image/png"),
			Bytes:  n.ScreenshotBytes,
			Source: AssetSourceNotepad,
			Origin: n.ID,
		})
	}

	// Bibliography, narrowed to what the document cites unless asked for all.
	cited := in.CitedExtra
	for _, t := range in.Techniques {
		cited = append(cited, t.ID)
	}
	for _, n := range in.FlowNodes {
		cited = append(cited, extractTechniqueIDs(n.Technique)...)
	}
	for _, f := range in.Findings {
		cited = append(cited, findingTechniques(f)...)
	}
	if in.ThreatGroup != nil {
		for _, t := range in.ThreatGroup.TTPs {
			cited = append(cited, extractTechniqueIDs(t.Label)...)
		}
	}
	var bibOnly []string
	if !in.FullBibliography {
		bibOnly = cited
		if len(bibOnly) == 0 {
			// An empty narrowing would emit the WHOLE corpus (Bibliography
			// treats nil as "everything"), which is the opposite of what an
			// empty citation set means. Ask for one harmless entry instead.
			bibOnly = []string{"T1059"}
		}
	}
	if bib, err := Bibliography(bibOnly); err == nil {
		res.Files = append(res.Files, File{Path: BibPath, Kind: KindGenerated, Body: bib})
	} else {
		res.Warnings = append(res.Warnings, "bibliography not regenerated: "+err.Error())
	}

	res.Stats = append(res.Stats,
		fmt.Sprintf("%d finding(s)", len(in.Findings)),
		fmt.Sprintf("%d technique(s)", len(in.Techniques)),
		fmt.Sprintf("%d note(s), %d screenshot(s)", len(in.Notes), len(res.Assets)),
		fmt.Sprintf("%d attack-flow step(s)", len(in.FlowNodes)),
		fmt.Sprintf("%d actor(s)", len(in.Actors)),
		fmt.Sprintf("%d indicator(s)", len(in.IOCs)),
	)
	sort.Slice(res.Files, func(i, j int) bool { return res.Files[i].Path < res.Files[j].Path })
	return res
}

// AssetSourceNotepad tags assets Sync imported from the operator journal, so a
// later sync can retire them without touching an operator's own upload.
const AssetSourceNotepad = "notepad"

// AssetDir prefixes every stored asset.
const AssetDir = "assets/"

// noteAssetPath is the stable asset path for a note's screenshot. Keyed on the
// note id so a re-sync overwrites the same row instead of accumulating copies.
func noteAssetPath(n SyncNote) string {
	ext := strings.ToLower(path.Ext(n.Screenshot))
	switch ext {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp":
	default:
		ext = ".png"
	}
	return AssetDir + "note-" + sanitizeAssetID(n.ID) + ext
}

var assetIDRe = regexp.MustCompile(`[^a-zA-Z0-9]+`)

func sanitizeAssetID(s string) string {
	s = assetIDRe.ReplaceAllString(s, "")
	if s == "" {
		return "unknown"
	}
	if len(s) > 32 {
		s = s[:32]
	}
	return s
}

// ── per-file generators ──

// hdr is the banner every generated file carries, so an operator who opens one
// in the editor knows why their edit will vanish.
func hdr(name, what string) string {
	return fmt.Sprintf(`%% generated/%s — GENERATED by Report ▸ Sync. Do not edit.
%%
%% Source: %s.
%% Every value below is escaped for LaTeX and passed through the report's
%% secret mask. Change the source, then press Sync.

`, name, what)
}

func genEngagement(in SyncInput, t texer) string {
	var b strings.Builder
	b.WriteString(hdr("engagement.tex", "the engagement's client record and scope allowlist"))

	if c := in.Client; c != nil && strings.TrimSpace(c.Company) != "" {
		b.WriteString("\\subsubsection*{Client}\n\n")
		b.WriteString("\\begin{longtable}{@{}p{0.26\\linewidth}p{0.68\\linewidth}@{}}\n")
		t.row(&b, "Organisation", c.Company)
		t.row(&b, "Address", c.Address)
		t.row(&b, "Website", c.Website)
		b.WriteString("\\end{longtable}\n\n")

		if len(c.Contacts) > 0 {
			b.WriteString("\\subsubsection*{Contacts}\n\n")
			b.WriteString("\\begin{longtable}{@{}p{0.26\\linewidth}p{0.20\\linewidth}p{0.28\\linewidth}p{0.18\\linewidth}@{}}\n")
			b.WriteString("\\rdHeadRow \\rdHeadCell{Name} & \\rdHeadCell{Title} & \\rdHeadCell{Email} & \\rdHeadCell{Role} \\\\\n")
			b.WriteString("\\endhead\n")
			for i, ct := range c.Contacts {
				if i%2 == 1 {
					b.WriteString("\\rdTintRow ")
				}
				fmt.Fprintf(&b, "%s & %s & \\texttt{%s} & %s \\\\\n",
					t.cell(ct.Name), t.cell(ct.Title), t.cell(ct.Email), t.cell(ct.Role))
			}
			b.WriteString("\\end{longtable}\n\n")
		}
	}

	b.WriteString("\\subsubsection*{Authorised scope}\n\n")
	if len(in.Scope) == 0 {
		b.WriteString("\\textit{No scope allowlist is recorded for this engagement. " +
			"State the authorised boundary here — a report without one cannot be " +
			"audited against what was permitted.}\n\n")
	} else {
		b.WriteString("The engagement was authorised against the following targets. " +
			"Everything else was out of bounds for its duration.\n\n")
		b.WriteString("\\begin{itemize}[leftmargin=1.4em]\n")
		for _, s := range in.Scope {
			fmt.Fprintf(&b, "  \\item \\texttt{%s}\n", t.cell(s))
		}
		b.WriteString("\\end{itemize}\n\n")
	}

	b.WriteString("\\begin{longtable}{@{}p{0.26\\linewidth}p{0.68\\linewidth}@{}}\n")
	t.row(&b, "Engagement", in.Engagement)
	t.row(&b, "Status", in.Status)
	t.row(&b, "Opened", in.Created)
	t.row(&b, "Closed", in.Closed)
	// The C2 platform belongs in the record as well as on the cover: a reader
	// who comes to this table to check what was authorised is the same reader
	// who needs to know which framework the traffic in their logs came from.
	t.row(&b, "C2 platform", in.Branding.C2)
	b.WriteString("\\end{longtable}\n")
	return b.String()
}

func genTimeline(in SyncInput, t texer) string {
	var b strings.Builder
	b.WriteString(hdr("timeline.tex", "the engagement phase plan (Engagement ▸ Planner)"))
	if len(in.Phases) == 0 {
		b.WriteString("\\textit{No phase plan is recorded. Set the phase dates in " +
			"Engagement ▸ Planner and press Sync.}\n")
		return b.String()
	}
	b.WriteString("\\begin{longtable}{@{}p{0.40\\linewidth}p{0.26\\linewidth}p{0.26\\linewidth}@{}}\n")
	b.WriteString("\\rdHeadRow \\rdHeadCell{Phase} & \\rdHeadCell{Start} & \\rdHeadCell{End} \\\\\n")
	b.WriteString("\\endhead\n")
	for i, p := range in.Phases {
		if i%2 == 1 {
			b.WriteString("\\rdTintRow ")
		}
		fmt.Fprintf(&b, "%s & \\texttt{%s} & \\texttt{%s} \\\\\n",
			t.cell(p.Name), t.dash(p.Start), t.dash(p.End))
	}
	b.WriteString("\\end{longtable}\n")
	return b.String()
}

// severityOrder is the canonical severity ranking used for grouping, counting
// and colouring. One list, so a new severity cannot be half-added.
var severityOrder = []string{"critical", "high", "medium", "low", "info"}

var severityColor = map[string]string{
	"critical": "rdsevcritical",
	"high":     "rdsevhigh",
	"medium":   "rdsevmedium",
	"low":      "rdsevlow",
	"info":     "rdsevinfo",
}

// normSeverity maps a stored severity to one of severityOrder. An unknown
// value becomes "info" rather than being dropped — a finding must never vanish
// from the report because its severity was misspelled.
func normSeverity(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "critical", "crit":
		return "critical"
	case "high":
		return "high"
	case "medium", "med", "moderate":
		return "medium"
	case "low":
		return "low"
	case "info", "informational", "information", "none":
		return "info"
	}
	return "info"
}

func severityCounts(fs []SyncFinding) map[string]int {
	out := map[string]int{}
	for _, f := range fs {
		out[normSeverity(f.Severity)]++
	}
	return out
}

func genSeverity(in SyncInput, t texer) string {
	var b strings.Builder
	b.WriteString(hdr("severity.tex", "the findings register, counted by severity"))
	counts := severityCounts(in.Findings)
	total := len(in.Findings)
	if total == 0 {
		b.WriteString("\\textit{No findings are recorded yet.}\n")
		return b.String()
	}

	var slices []pieSlice
	for _, sev := range severityOrder {
		if counts[sev] == 0 {
			continue
		}
		slices = append(slices, pieSlice{
			Label: fmt.Sprintf("%s (%d)", titleWord(sev), counts[sev]),
			Value: float64(counts[sev]),
			Color: severityColor[sev],
		})
	}

	b.WriteString("\\begin{figure}[H]\\centering\n")
	b.WriteString(texFigure("severitypie", texPie(slices, 2.6, t), pieData("severitypie", slices, 2.6)))
	fmt.Fprintf(&b, "\\caption{Findings by severity (%d total).}\n", total)
	b.WriteString("\\end{figure}\n\n")

	b.WriteString("\\begin{longtable}{@{}p{0.30\\linewidth}p{0.18\\linewidth}p{0.18\\linewidth}@{}}\n")
	b.WriteString("\\rdHeadRow \\rdHeadCell{Severity} & \\rdHeadCell{Count} & \\rdHeadCell{Share} \\\\\n")
	b.WriteString("\\endhead\n")
	for i, sev := range severityOrder {
		if i%2 == 1 {
			b.WriteString("\\rdTintRow ")
		}
		pct := 0.0
		if total > 0 {
			pct = float64(counts[sev]) / float64(total) * 100
		}
		fmt.Fprintf(&b, "\\rdSeverity{%s} & %d & %.0f\\%% \\\\\n", sev, counts[sev], pct)
	}
	fmt.Fprintf(&b, "\\rdHeadRow \\rdHeadCell{Total} & \\rdHeadCell{%d} & \\rdHeadCell{100\\%%} \\\\\n", total)
	b.WriteString("\\end{longtable}\n")
	return b.String()
}

func genThreat(in SyncInput, t texer) string {
	var b strings.Builder
	b.WriteString(hdr("threat.tex", "the modelled threat actors and adversary dossier (Engagement ▸ Threat Profile)"))

	if g := in.ThreatGroup; g != nil && (g.Name != "" || g.Overview != "" || len(g.TTPs) > 0) {
		title := g.Name
		if g.APR != "" {
			title = joinNonEmptyStr(" · ", g.Name, g.APR)
		}
		if title != "" {
			fmt.Fprintf(&b, "\\subsubsection*{%s}\n\n", t.cell(title))
		}
		if g.ModeledAfter != "" {
			fmt.Fprintf(&b, "\\textit{Modelled after %s.}\n\n", t.cell(g.ModeledAfter))
		}
		b.WriteString("\\begin{longtable}{@{}p{0.26\\linewidth}p{0.68\\linewidth}@{}}\n")
		t.row(&b, "Origin", g.Origin)
		t.row(&b, "Motivation", g.Motivation)
		t.row(&b, "First seen", g.FirstSeen)
		t.row(&b, "Attribution confidence", g.Confidence)
		t.row(&b, "Aliases", strings.Join(g.Aliases, ", "))
		t.row(&b, "Targeted sectors", strings.Join(g.Sectors, ", "))
		t.row(&b, "Targeted regions", strings.Join(g.Regions, ", "))
		t.row(&b, "Tooling", strings.Join(g.Tools, ", "))
		t.row(&b, "Exploited CVEs", strings.Join(g.CVEs, ", "))
		b.WriteString("\\end{longtable}\n\n")

		t.para(&b, "Overview", g.Overview)
		t.para(&b, "Modus operandi", g.Modus)
		t.para(&b, "Notable operations", g.NotableOps)

		if len(g.TTPs) > 0 {
			b.WriteString("\\textbf{Tradecraft}\n\n\\begin{itemize}[leftmargin=1.4em]\n")
			for _, ttp := range g.TTPs {
				fmt.Fprintf(&b, "  \\item \\textbf{%s}", t.cell(ttp.Label))
				if len(ttp.Quotes) > 0 {
					quoted := make([]string, 0, len(ttp.Quotes))
					for _, q := range ttp.Quotes {
						quoted = append(quoted, t.cell(q))
					}
					fmt.Fprintf(&b, " — %s", strings.Join(quoted, "; "))
				}
				b.WriteString("\n")
			}
			b.WriteString("\\end{itemize}\n\n")
		}
		if len(g.References) > 0 {
			b.WriteString("\\textbf{References}\n\n\\begin{itemize}[leftmargin=1.4em]\n")
			for _, r := range g.References {
				fmt.Fprintf(&b, "  \\item \\texttt{%s}\n", t.cell(r))
			}
			b.WriteString("\\end{itemize}\n\n")
		}
	}

	if len(in.Actors) == 0 {
		if in.ThreatGroup == nil {
			b.WriteString("\\textit{No threat model is recorded. Build one in " +
				"Engagement ▸ Threat Profile and press Sync.}\n")
		}
		return b.String()
	}

	if hasThreatBox(in.Actors) {
		b.WriteString("\\begin{figure}[H]\\centering\n")
		b.WriteString(texFigure("threatbox", texThreatBox(in.Actors, t), threatBoxData(in.Actors, t)))
		b.WriteString("\\caption{Threat Box: modelled actors by capability and intent.}\n")
		b.WriteString("\\end{figure}\n\n")
	}

	b.WriteString("\\begin{longtable}{@{}p{0.24\\linewidth}p{0.20\\linewidth}p{0.18\\linewidth}p{0.10\\linewidth}p{0.10\\linewidth}@{}}\n")
	b.WriteString("\\rdHeadRow \\rdHeadCell{Actor} & \\rdHeadCell{Role} & \\rdHeadCell{Category} & \\rdHeadCell{Cap.} & \\rdHeadCell{Intent} \\\\\n")
	b.WriteString("\\endhead\n")
	for i, a := range in.Actors {
		if i%2 == 1 {
			b.WriteString("\\rdTintRow ")
		}
		name := a.Name
		if a.Alias != "" {
			name = fmt.Sprintf("%s (%s)", a.Name, a.Alias)
		}
		fmt.Fprintf(&b, "%s & %s & %s & %d & %d \\\\\n",
			t.cell(name), t.cell(a.Role), t.cell(a.Category),
			clampPct(a.Capability), clampPct(a.Intent))
	}
	b.WriteString("\\end{longtable}\n")
	return b.String()
}

func genAttackFlow(in SyncInput, t texer, res *SyncResult) string {
	var b strings.Builder
	b.WriteString(hdr("attackflow.tex", "the Attack Flow designer (Engagement ▸ Attack Flow)"))
	if len(in.FlowNodes) == 0 {
		b.WriteString("\\textit{No attack flow is recorded. Build one in " +
			"Engagement ▸ Attack Flow and press Sync.}\n")
		return b.String()
	}

	lay := layoutFlow(in.FlowNodes, in.FlowEdges)
	for _, w := range lay.warnings {
		res.Warnings = append(res.Warnings, w)
	}

	b.WriteString("\\begin{figure}[H]\\centering\n")
	b.WriteString(texFigure("attackflow", texFlow(lay, t), flowData(lay, t)))
	fmt.Fprintf(&b, "\\caption{Attack flow: %d step(s), %d transition(s).}\n",
		len(in.FlowNodes), len(lay.edges))
	b.WriteString("\\label{fig:attackflow}\n\\end{figure}\n\n")

	b.WriteString("\\begin{longtable}{@{}p{0.26\\linewidth}p{0.14\\linewidth}p{0.16\\linewidth}p{0.36\\linewidth}@{}}\n")
	b.WriteString("\\rdHeadRow \\rdHeadCell{Step} & \\rdHeadCell{Outcome} & \\rdHeadCell{Technique} & \\rdHeadCell{Notes} \\\\\n")
	b.WriteString("\\endhead\n")
	for i, n := range in.FlowNodes {
		if i%2 == 1 {
			b.WriteString("\\rdTintRow ")
		}
		fmt.Fprintf(&b, "%s & %s & %s & %s \\\\\n",
			t.cell(n.Label), t.dash(n.Status), t.techCell(n.Technique), t.cell(n.Notes))
	}
	b.WriteString("\\end{longtable}\n")
	return b.String()
}

func genTTPs(in SyncInput, t texer) string {
	var b strings.Builder
	b.WriteString(hdr("ttps.tex", "ATT&CK techniques counted from the engagement's audit log"))
	if len(in.Techniques) == 0 {
		b.WriteString("\\textit{No ATT\\&CK-mapped actions are recorded for this engagement.}\n")
		return b.String()
	}

	// Tactic distribution: a pie over tactics, which is what a reader wants
	// first ("where did the effort go"), with the technique table beneath.
	byTactic := map[string]int{}
	for _, t := range in.Techniques {
		tac := t.Tactic
		if tac == "" {
			tac = "unmapped"
		}
		byTactic[tac] += t.Count
	}
	tactics := make([]string, 0, len(byTactic))
	for k := range byTactic {
		tactics = append(tactics, k)
	}
	sort.Strings(tactics)
	var slices []pieSlice
	for i, tac := range tactics {
		slices = append(slices, pieSlice{
			Label: fmt.Sprintf("%s (%d)", prettyTactic(tac), byTactic[tac]),
			Value: float64(byTactic[tac]),
			Color: tacticPalette[i%len(tacticPalette)],
		})
	}
	b.WriteString("\\begin{figure}[H]\\centering\n")
	b.WriteString(texFigure("tacticpie", texPie(slices, 2.8, t), pieData("tacticpie", slices, 2.8)))
	b.WriteString("\\caption{Actions by ATT\\&CK tactic. Counts are actions taken, not impact.}\n")
	b.WriteString("\\end{figure}\n\n")

	total := 0
	for _, t := range in.Techniques {
		total += t.Count
	}
	fmt.Fprintf(&b, "%d distinct technique(s) across %d recorded action(s).\n\n",
		len(in.Techniques), total)

	b.WriteString("\\begin{longtable}{@{}p{0.16\\linewidth}p{0.40\\linewidth}p{0.26\\linewidth}p{0.10\\linewidth}@{}}\n")
	b.WriteString("\\rdHeadRow \\rdHeadCell{Technique} & \\rdHeadCell{Name} & \\rdHeadCell{Tactic} & \\rdHeadCell{Actions} \\\\\n")
	b.WriteString("\\endhead\n")
	for i, tech := range in.Techniques {
		if i%2 == 1 {
			b.WriteString("\\rdTintRow ")
		}
		fmt.Fprintf(&b, "%s & %s & %s & %d \\\\\n",
			t.techCell(tech.ID), t.corpus(nzStr(tech.Name, "—")),
			t.corpus(prettyTactic(tech.Tactic)), tech.Count)
	}
	b.WriteString("\\end{longtable}\n")
	return b.String()
}

func genFindings(in SyncInput, t texer, res *SyncResult) string {
	var b strings.Builder
	b.WriteString(hdr("findings.tex", "the findings register (Report ▸ Findings)"))
	if len(in.Findings) == 0 {
		b.WriteString("\\textit{No findings are recorded. Add them in Report ▸ Findings " +
			"and press Sync.}\n")
		return b.String()
	}

	// Group by severity, preserving the register's own order within a group.
	grouped := map[string][]SyncFinding{}
	for _, f := range in.Findings {
		sev := normSeverity(f.Severity)
		grouped[sev] = append(grouped[sev], f)
	}

	// Identifiers are assigned in document order and are STABLE for a given
	// register order, so the document and the register cannot disagree.
	seq := 0
	for _, sev := range severityOrder {
		group := grouped[sev]
		if len(group) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\\subsection{%s}\n\n", titleWord(sev))
		for _, f := range group {
			seq++
			id := fmt.Sprintf("%s-%03d", in.Branding.Assessment, seq)
			writeFinding(&b, in, t, f, id, sev, res)
		}
	}
	return b.String()
}

// writeFinding renders one \finding call. The mapping from the register's
// fields is deliberate and documented, because it is the one place where the
// store's shape and the document's shape have to meet:
//
//	Background + Observation → the description paragraphs
//	Affected                 → the measurable-impact list
//	extracted T-ids          → the ATT&CK list
//	Remediation              → the recommendation list
//	Evidence                 → a monospaced evidence block
func writeFinding(b *strings.Builder, in SyncInput, t texer, f SyncFinding, id, sev string, res *SyncResult) {
	desc := joinNonEmptyStr("\n\n", t.multi(f.Background), t.multi(f.Observation))
	if strings.TrimSpace(desc) == "" {
		desc = "\\textit{No description recorded.}"
	}
	if f.Evidence != "" {
		desc += "\n\n" + t.texEvidence(f.Evidence)
	}

	impact := t.items(f.Affected)
	if impact == "" {
		impact = "  \\item \\textit{No measurable impact recorded.}\n"
	}
	remed := t.items(f.Remediation)
	if remed == "" {
		remed = "  \\item \\textit{No recommendation recorded.}\n"
	}

	ids := findingTechniques(f)
	var mitre strings.Builder
	if len(ids) == 0 {
		mitre.WriteString("  \\item \\textit{No ATT\\&CK technique recorded for this finding.}\n")
		res.Warnings = append(res.Warnings,
			fmt.Sprintf("finding %s (%q) names no ATT&CK technique — add one to its text so the report can cite it",
				id, trimTo(f.Title, 40)))
	} else {
		for _, tid := range ids {
			fmt.Fprintf(&mitre, "  \\item \\textbf{%s} \\cite{%s}\n", tid, tid)
		}
	}

	title := f.Title
	if strings.TrimSpace(title) == "" {
		title = "Untitled finding"
	}
	// The \finding macro has no category slot, so a category the operator set
	// is appended to the title rather than dropped.
	if strings.TrimSpace(f.Category) != "" {
		title = fmt.Sprintf("%s (%s)", title, f.Category)
	}

	fmt.Fprintf(b, "\\finding{%s}{%s}{%s}\n{%s}\n{%s}\n{%s}\n{%s}\n\n",
		t.cell(id), sev, t.cell(title), desc, impact, mitre.String(), remed)
}

func genIOCs(in SyncInput, t texer) string {
	var b strings.Builder
	b.WriteString(hdr("iocs.tex", "indicators observed in the engagement's audit log"))
	if len(in.IOCs) == 0 {
		b.WriteString("\\textit{No indicators were recorded for this engagement.}\n")
		return b.String()
	}
	fmt.Fprintf(&b, "%d indicator(s). An entry records that the indicator was "+
		"observed in this engagement's audit log; it is not an assertion that the "+
		"indicator is malicious.\n\n", len(in.IOCs))
	b.WriteString("\\begin{longtable}{@{}p{0.12\\linewidth}p{0.40\\linewidth}p{0.30\\linewidth}p{0.10\\linewidth}@{}}\n")
	b.WriteString("\\rdHeadRow \\rdHeadCell{Type} & \\rdHeadCell{Indicator} & \\rdHeadCell{Context} & \\rdHeadCell{Seen} \\\\\n")
	b.WriteString("\\endhead\n")
	for i, c := range in.IOCs {
		if i%2 == 1 {
			b.WriteString("\\rdTintRow ")
		}
		fmt.Fprintf(&b, "%s & \\texttt{%s} & %s & %d \\\\\n",
			t.cell(c.Type), t.cell(c.Value), t.cell(c.Context), c.Count)
	}
	b.WriteString("\\end{longtable}\n")
	return b.String()
}

func genNotes(in SyncInput, t texer, res *SyncResult) string {
	var b strings.Builder
	b.WriteString(hdr("notes.tex", "the operator journal (the notepad), chronologically"))
	if len(in.Notes) == 0 {
		b.WriteString("\\textit{No notes were recorded for this engagement.}\n")
		return b.String()
	}
	for _, n := range in.Notes {
		// The header is assembled from already-escaped pieces (the tag markers
		// are LaTeX we emit ourselves), so it goes through cellRaw. Every
		// operator-supplied part is escaped individually here — an operator
		// handle containing an underscore is ordinary and would otherwise
		// break the compile.
		head := EscapeTeX(n.Timestamp)
		if strings.TrimSpace(n.Operator) != "" {
			head = joinNonEmptyStr(" · ", head, "@"+EscapeTeX(n.Operator))
		}
		if len(n.Tags) > 0 {
			tags := make([]string, 0, len(n.Tags))
			for _, t := range n.Tags {
				tags = append(tags, "\\#"+EscapeTeX(t))
			}
			head = joinNonEmptyStr(" · ", head, strings.Join(tags, " "))
		}
		fmt.Fprintf(&b, "\\paragraph{%s}\n", t.cellRaw(head))
		if txt := t.multi(n.Text); strings.TrimSpace(txt) != "" {
			b.WriteString(txt + "\n\n")
		}
		if n.Screenshot != "" && len(n.ScreenshotBytes) > 0 {
			capt := n.Caption
			if strings.TrimSpace(capt) == "" {
				capt = "Screenshot captured during the engagement."
			}
			b.WriteString("\\begin{figure}[H]\\centering\n")
			// \rdImage, not \includegraphics: a screenshot the store no longer
			// has is a HARD ERROR in a real engine and would cost the operator
			// the whole PDF. See the macro in preamble.tex.
			fmt.Fprintf(&b, "\\rdImage{width=0.85\\linewidth,keepaspectratio}{%s}\n",
				noteAssetPath(n))
			fmt.Fprintf(&b, "\\caption{%s}\n", t.cell(capt))
			b.WriteString("\\end{figure}\n\n")
		}
	}
	return b.String()
}

// ── figures: plain TikZ, computed here ──

// FigureDataPrefix marks the machine-readable sidecar line that precedes a
// \rdFigure. It is a LaTeX COMMENT, so a real TeX engine skips it entirely and
// expands the TikZ fallback; the console's own Go renderer reads it and draws
// the figure from the numbers instead.
//
// This is what keeps "one source, two renderers" honest. The alternative was
// for the Go renderer to parse the TikZ we emit — i.e. to re-derive a pie chart
// from the arc commands we just computed — which is fragile in exactly the
// place where it is hardest to notice being wrong.
const FigureDataPrefix = "% rdfig "

// texFigure wraps a TikZ body in the \rdFigure marker, preceded by the figure's
// data as a base64 JSON comment. data may be nil, in which case only the TikZ
// fallback exists and the built-in renderer reports the figure as unsupported
// rather than drawing something it guessed.
func texFigure(kind string, tikz string, data interface{}) string {
	var head string
	if data != nil {
		if raw, err := json.Marshal(data); err == nil {
			head = FigureDataPrefix + kind + " " +
				base64.StdEncoding.EncodeToString(raw) + "\n"
		}
	}
	return head + fmt.Sprintf("\\rdFigure{%s}{%%\n%s}\n", kind, tikz)
}

// FigureData is the sidecar payload: everything the built-in renderer needs to
// draw one figure, in the units it draws in (centimetres).
type FigureData struct {
	Kind   string          `json:"kind"`
	Slices []FigurePie     `json:"slices,omitempty"`
	Radius float64         `json:"radius,omitempty"`
	Actors []FigureActor   `json:"actors,omitempty"`
	Width  float64         `json:"w,omitempty"`
	Height float64         `json:"h,omitempty"`
	Nodes  []FigureNode    `json:"nodes,omitempty"`
	Edges  []FigureSegment `json:"edges,omitempty"`
	Phases []string        `json:"phases,omitempty"`
	Groups []FigureGroup   `json:"groups,omitempty"`
}

// FigurePie is one wedge: a value, a label and a document colour name.
type FigurePie struct {
	Label string  `json:"label"`
	Value float64 `json:"value"`
	Color string  `json:"color"`
}

// FigureActor is one Threat Box marker, already clamped to 0..100.
type FigureActor struct {
	Name       string `json:"name"`
	Capability int    `json:"cap"`
	Intent     int    `json:"intent"`
	Color      string `json:"color"`
}

// FigureNode is one attack-flow step, in figure centimetres.
type FigureNode struct {
	Label     string  `json:"label"`
	Technique string  `json:"ttp,omitempty"`
	Color     string  `json:"color"`
	X         float64 `json:"x"`
	Y         float64 `json:"y"`
}

// FigureSegment is one arrow, in figure centimetres.
type FigureSegment struct {
	X1 float64 `json:"x1"`
	Y1 float64 `json:"y1"`
	X2 float64 `json:"x2"`
	Y2 float64 `json:"y2"`
}

// FigureGroup labels a span of phases (the TIBER strip's brackets).
type FigureGroup struct {
	Label string `json:"label"`
	From  int    `json:"from"`
	To    int    `json:"to"`
}

type pieSlice struct {
	Label string
	Value float64
	Color string
}

// tacticPalette cycles through the document's own colours for tactic wedges.
// Deliberately short and reused: a 13-colour chart nobody can read is worse
// than a 6-colour chart with repeats, and the legend carries the names.
var tacticPalette = []string{
	"rdprimary", "rdaccent", "rdsevmedium", "rdsevhigh",
	"rdsevlow", "rdsevinfo", "rdalert", "rdsevcritical",
}

// texPie draws a pie chart with plain TikZ arcs and a legend.
//
// pgf-pie would do this in one line, but it is a package the shipped preamble
// does not declare and may not be installed. The wedge geometry is three lines
// of trigonometry and is computed here, where a test can check that the angles
// sum to 360 and that a single-slice chart is a full circle rather than a
// degenerate arc.
func texPie(slices []pieSlice, radius float64, t texer) string {
	var total float64
	for _, s := range slices {
		total += s.Value
	}
	if total <= 0 || len(slices) == 0 {
		return "\\begin{tikzpicture}\\node{\\textit{no data}};\\end{tikzpicture}\n"
	}

	var b strings.Builder
	b.WriteString("\\begin{tikzpicture}\n")

	// A single slice is a full circle: an arc from 90° to 450° degenerates in
	// some renderers, and "one severity" is a common case for a small report.
	if len(slices) == 1 {
		fmt.Fprintf(&b, "  \\fill[%s] (0,0) circle [radius=%.2fcm];\n", slices[0].Color, radius)
	} else {
		angle := 90.0 // start at twelve o'clock and run clockwise
		for _, s := range slices {
			sweep := s.Value / total * 360
			start, end := angle, angle-sweep
			fmt.Fprintf(&b,
				"  \\fill[%s] (0,0) -- (%.2f:%.2fcm) arc[start angle=%.2f, end angle=%.2f, radius=%.2fcm] -- cycle;\n",
				s.Color, start, radius, start, end, radius)
			angle = end
		}
	}

	// Legend to the right of the chart, one row per slice.
	legendX := radius + 0.6
	legendTop := radius - 0.2
	for i, s := range slices {
		y := legendTop - float64(i)*0.52
		fmt.Fprintf(&b, "  \\fill[%s] (%.2fcm,%.2fcm) rectangle ++(0.32cm,0.32cm);\n",
			s.Color, legendX, y)
		fmt.Fprintf(&b, "  \\node[anchor=west,font=\\small] at (%.2fcm,%.2fcm) {%s};\n",
			legendX+0.46, y+0.16, t.corpus(s.Label))
	}
	b.WriteString("\\end{tikzpicture}\n")
	return b.String()
}

// pieData mirrors texPie's inputs for the built-in renderer.
func pieData(kind string, slices []pieSlice, radius float64) *FigureData {
	d := &FigureData{Kind: kind, Radius: radius}
	for _, s := range slices {
		d.Slices = append(d.Slices, FigurePie{Label: s.Label, Value: s.Value, Color: s.Color})
	}
	return d
}

// threatBoxData mirrors texThreatBox's inputs, with the same clamping, the same
// category colours and the same redaction — the two renderers must plot the
// same points AND print the same labels.
func threatBoxData(actors []SyncActor, t texer) *FigureData {
	d := &FigureData{Kind: "threatbox", Width: 10, Height: 7}
	for _, a := range actors {
		d.Actors = append(d.Actors, FigureActor{
			Name: t.plain(a.Name), Capability: clampPct(a.Capability),
			Intent: clampPct(a.Intent), Color: actorCategoryColor(a.Category),
		})
	}
	return d
}

// flowData mirrors the laid-out attack flow.
func flowData(lay flowLayout, t texer) *FigureData {
	d := &FigureData{Kind: "attackflow", Width: lay.w, Height: lay.h}
	for _, n := range lay.nodes {
		d.Nodes = append(d.Nodes, FigureNode{
			Label: t.plain(n.label), Technique: t.plain(n.technique),
			Color: n.color, X: n.x, Y: n.y,
		})
	}
	for _, e := range lay.edges {
		d.Edges = append(d.Edges, FigureSegment{X1: e.x1, Y1: e.y1, X2: e.x2, Y2: e.y2})
	}
	return d
}

func hasThreatBox(actors []SyncActor) bool {
	for _, a := range actors {
		if a.Capability > 0 || a.Intent > 0 {
			return true
		}
	}
	return false
}

// actorCategoryColor mirrors the console's Threat Box palette so the figure in
// the PDF and the card in the browser agree.
func actorCategoryColor(cat string) string {
	switch strings.ToLower(strings.TrimSpace(cat)) {
	case "espionage":
		return "rdprimary"
	case "destructive":
		return "rdsevcritical"
	case "disruptive":
		return "rdsevmedium"
	case "cybercrime":
		return "rdaccent"
	}
	return "rdsevinfo"
}

// texThreatBox plots the actors on a capability/intent matrix: intent runs
// left→right, capability bottom→top, both 0..100.
func texThreatBox(actors []SyncActor, t texer) string {
	const w, h = 10.0, 7.0
	var b strings.Builder
	b.WriteString("\\begin{tikzpicture}\n")
	fmt.Fprintf(&b, "  \\draw[rdrule] (0,0) rectangle (%.2fcm,%.2fcm);\n", w, h)
	fmt.Fprintf(&b, "  \\draw[rdrule,dashed] (%.2fcm,0) -- (%.2fcm,%.2fcm);\n", w/2, w/2, h)
	fmt.Fprintf(&b, "  \\draw[rdrule,dashed] (0,%.2fcm) -- (%.2fcm,%.2fcm);\n", h/2, w, h/2)
	fmt.Fprintf(&b, "  \\node[anchor=north,font=\\small] at (%.2fcm,-0.25cm) {Intent $\\rightarrow$};\n", w/2)
	fmt.Fprintf(&b, "  \\node[anchor=south,rotate=90,font=\\small] at (-0.3cm,%.2fcm) {Capability $\\rightarrow$};\n", h/2)

	for _, a := range actors {
		x := float64(clampPct(a.Intent)) / 100 * w
		y := float64(clampPct(a.Capability)) / 100 * h
		col := actorCategoryColor(a.Category)
		fmt.Fprintf(&b, "  \\fill[%s] (%.2fcm,%.2fcm) circle [radius=0.13cm];\n", col, x, y)
		fmt.Fprintf(&b, "  \\node[anchor=west,font=\\scriptsize] at (%.2fcm,%.2fcm) {%s};\n",
			x+0.18, y, t.cell(a.Name))
	}
	b.WriteString("\\end{tikzpicture}\n")
	return b.String()
}

// flowStatusColor maps an Attack Flow outcome to a document colour.
func flowStatusColor(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "done":
		return "rdsevlow"
	case "failed":
		return "rdsevcritical"
	case "nottested", "not-tested", "untested":
		return "rdsevmedium"
	}
	return "rdsevinfo" // planned / unknown
}

type flowPlaced struct {
	label     string
	technique string
	color     string
	x, y      float64
}

type flowSeg struct{ x1, y1, x2, y2 float64 }

type flowLayout struct {
	w, h     float64
	nodes    []flowPlaced
	edges    []flowSeg
	warnings []string
}

// layoutFlow rescales the designer's canvas coordinates into a figure-sized
// box. Edges are matched to nodes by label, which is what the designer stores —
// an edge naming a node that no longer exists is reported rather than dropped
// silently, because a missing arrow is invisible in the output.
func layoutFlow(nodes []SyncFlowNode, edges []SyncFlowEdge) flowLayout {
	const targetW, pad = 14.0, 0.9
	lay := flowLayout{w: targetW, h: 5.0}
	if len(nodes) == 0 {
		return lay
	}

	minX, minY := math.Inf(1), math.Inf(1)
	maxX, maxY := math.Inf(-1), math.Inf(-1)
	for _, n := range nodes {
		minX, maxX = math.Min(minX, n.X), math.Max(maxX, n.X)
		minY, maxY = math.Min(minY, n.Y), math.Max(maxY, n.Y)
	}
	spanX, spanY := maxX-minX, maxY-minY
	// Designer coordinates are canvas pixels; the figure is centimetres. Scale
	// to the target width, then clamp: an unclamped scale turns a two-node flow
	// whose nodes are 30px apart into a figure 7cm per step, and a 4000px
	// canvas into overlapping dots.
	scale := 0.02
	if spanX > 0 {
		scale = (targetW - 2*pad) / spanX
	}
	scale = math.Min(math.Max(scale, 0.002), 0.08)
	lay.h = math.Max(spanY*scale+2*pad, 4.0)

	pos := map[string][2]float64{}
	for i, n := range nodes {
		x := pad + (n.X-minX)*scale
		y := lay.h - pad - (n.Y-minY)*scale // LaTeX y grows upward, canvas down
		if spanX == 0 && spanY == 0 {
			// Every node at one spot: lay them out in a row instead of stacking
			// them invisibly on top of each other.
			x = pad + float64(i)*((targetW-2*pad)/math.Max(float64(len(nodes)-1), 1))
			y = lay.h / 2
		}
		label := n.Label
		if strings.TrimSpace(label) == "" {
			label = fmt.Sprintf("step %d", i+1)
		}
		pos[n.Label] = [2]float64{x, y}
		lay.nodes = append(lay.nodes, flowPlaced{
			label: label, technique: n.Technique,
			color: flowStatusColor(n.Status), x: x, y: y,
		})
	}

	for _, e := range edges {
		a, okA := pos[e.From]
		b, okB := pos[e.To]
		if !okA || !okB {
			missing := e.From
			if okA {
				missing = e.To
			}
			lay.warnings = append(lay.warnings,
				fmt.Sprintf("attack-flow transition %q → %q references a step (%q) that no longer exists — the arrow is omitted",
					trimTo(e.From, 24), trimTo(e.To, 24), trimTo(missing, 24)))
			continue
		}
		lay.edges = append(lay.edges, flowSeg{x1: a[0], y1: a[1], x2: b[0], y2: b[1]})
	}
	return lay
}

// texFlow renders the laid-out graph as plain TikZ.
func texFlow(lay flowLayout, t texer) string {
	var b strings.Builder
	b.WriteString("\\begin{tikzpicture}[>=latex]\n")
	for _, e := range lay.edges {
		fmt.Fprintf(&b, "  \\draw[rdrule,->,thick] (%.2fcm,%.2fcm) -- (%.2fcm,%.2fcm);\n",
			e.x1, e.y1, e.x2, e.y2)
	}
	for _, n := range lay.nodes {
		fmt.Fprintf(&b, "  \\filldraw[fill=white,draw=%s,line width=1.2pt] (%.2fcm,%.2fcm) circle [radius=0.22cm];\n",
			n.color, n.x, n.y)
		fmt.Fprintf(&b, "  \\node[anchor=north,font=\\scriptsize,text width=2.6cm,align=center] at (%.2fcm,%.2fcm) {%s};\n",
			n.x, n.y-0.3, t.cell(n.label))
		if n.technique != "" {
			fmt.Fprintf(&b, "  \\node[anchor=south,font=\\tiny,text=rdsevinfo] at (%.2fcm,%.2fcm) {%s};\n",
				n.x, n.y+0.3, t.cell(n.technique))
		}
	}
	b.WriteString("\\end{tikzpicture}\n")
	return b.String()
}

// ── text helpers ──
//
// texer is the ONLY way store text enters a generated file. Every method
// applies redaction then escaping, in that order: the mask works on the
// original text, and escaping must come last or it would escape the mask's own
// characters.
//
// WHY REDACTION IS A SWITCH. The mask is a word-based heuristic, and on prose
// it has false positives: "Password reuse across 212 workstations" becomes
// "Password ***** across 212 workstations", because the word before the token
// named a secret. In the HTML report that is a cosmetic blemish; in a client
// PDF it is a sentence the client cannot read. But the fields it guards —
// above all Evidence, which is pasted tool output — are exactly where a real
// credential ends up.
//
// So it is on by default and the operator can turn it off per project, with
// the consequence stated in the UI. Neither silently mangling a deliverable
// nor silently shipping a credential is acceptable; choosing for the operator
// without telling them is what makes it a trap.
type texer struct{ redact bool }

func (t texer) mask(s string) string {
	if !t.redact {
		return s
	}
	return engagement.RedactForReport(s)
}

func (t texer) maskMulti(s string) string {
	if !t.redact {
		return s
	}
	return engagement.RedactForReportMultiline(s)
}

// cell renders a single-line table cell or inline value.
func (t texer) cell(s string) string {
	return EscapeTeX(t.mask(collapse(s)))
}

// corpus is cell for a value from a CLOSED, IN-TREE VOCABULARY: an ATT&CK
// technique name, a tactic name. It escapes but does not mask.
//
// This is not an optimisation, it is a correctness fix. The mask looks for a
// secret-naming word followed by a token, so the tactic "Credential Access"
// became "Credential ******" and the technique "Unsecured Credentials:
// Credentials In Files" became "Unsecured Credentials: Cred…ials (11) ** Files"
// — in the ATT&CK table of a client deliverable. These strings come from the
// STIX bundle embedded in this repository. They cannot contain an engagement
// secret, so masking them is pure damage: it costs the reader the name of the
// tactic and protects nothing.
func (t texer) corpus(s string) string {
	return EscapeTeX(collapse(s))
}

// plain is cell WITHOUT the TeX escaping: the same text, for a consumer that is
// not LaTeX. It exists for the figure sidecars (FigureDataPrefix), which are
// JSON read by the console's own renderer.
//
// IT MUST STAY THE SAME TEXT. The sidecar and the TikZ fallback in a figure are
// two spellings of one picture, and the mask is a policy decision — if the
// sidecar carried raw text while the TikZ carried masked text, then whether a
// credential appears in the deliverable would depend on WHICH ENGINE compiled
// it. That is exactly the class of difference nobody notices until a client
// has the document. TestFigureSidecarAndTikzDrawTheSameWords pins it.
func (t texer) plain(s string) string {
	return collapse(t.mask(s))
}

// cellRaw is cell for a value that already contains LaTeX we emitted
// ourselves (a note header with \# tags). Redaction still applies; escaping
// does not, because the caller escaped the parts that needed it.
func (t texer) cellRaw(s string) string {
	return t.mask(collapse(s))
}

// multi renders a multi-paragraph block.
func (t texer) multi(s string) string {
	return EscapeTeXMultiline(t.maskMulti(s))
}

// items renders a block of text as \item lines, one per non-empty line. A
// leading bullet marker the operator typed is removed so the list does not
// render "- - thing".
func (t texer) items(s string) string {
	var b strings.Builder
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		line = strings.TrimLeft(line, "-*• \t")
		if line == "" {
			continue
		}
		fmt.Fprintf(&b, "  \\item %s\n", t.cell(line))
	}
	return b.String()
}

// texEvidence renders an evidence blob as a monospaced block. Lines are
// escaped and joined with \\ because the \rdEvidence macro is not a verbatim
// environment (it cannot be: its body is interpolated into an \input-ed file).
func (t texer) texEvidence(s string) string {
	lines := strings.Split(strings.ReplaceAll(strings.TrimSpace(s), "\r\n", "\n"), "\n")
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		esc := EscapeTeX(t.mask(l))
		// Preserve leading indentation, which a monospaced evidence block
		// usually depends on for meaning. LaTeX collapses leading whitespace,
		// so it becomes one explicit kern of the right width (1ex per column,
		// a tab counting as four).
		if trimmed := strings.TrimLeft(l, " \t"); len(trimmed) < len(l) {
			cols := 0
			for _, r := range l[:len(l)-len(trimmed)] {
				if r == '\t' {
					cols += 4
				} else {
					cols++
				}
			}
			esc = fmt.Sprintf("\\hspace*{%dex}%s", cols, strings.TrimLeft(esc, " \t"))
		}
		out = append(out, esc)
	}
	return fmt.Sprintf("\\rdEvidence{}{%s}", strings.Join(out, "\\\\\n"))
}

// row writes a two-column definition row, skipping an empty value.
func (t texer) row(b *strings.Builder, label, value string) {
	if strings.TrimSpace(value) == "" {
		return
	}
	fmt.Fprintf(b, "\\textbf{%s} & %s \\\\\n", EscapeTeX(label), t.cell(value))
}

// para writes a labelled paragraph, skipping an empty value.
func (t texer) para(b *strings.Builder, label, value string) {
	if strings.TrimSpace(value) == "" {
		return
	}
	fmt.Fprintf(b, "\\textbf{%s.} %s\n\n", EscapeTeX(label), t.multi(value))
}

// techCell renders a technique id as monospace, or an em-dash when empty.
func (t texer) techCell(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return "\\texttt{" + t.cell(s) + "}"
}

func (t texer) dash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return t.cell(s)
}

func collapse(s string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(s, "\n", " ")), " ")
}

func nzStr(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

func joinNonEmptyStr(sep string, parts ...string) string {
	var kept []string
	for _, p := range parts {
		if strings.TrimSpace(p) != "" {
			kept = append(kept, p)
		}
	}
	return strings.Join(kept, sep)
}

func clampPct(v int) int {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

func trimTo(s string, n int) string {
	s = collapse(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func shortID(s string) string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}

// prettyTactic turns an ATT&CK kill-chain phase name into prose:
// "command-and-control" → "Command and Control".
func prettyTactic(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "—"
	}
	parts := strings.Split(s, "-")
	for i, p := range parts {
		if p == "and" || p == "or" {
			continue
		}
		parts[i] = titleWord(p)
	}
	return strings.Join(parts, " ")
}

// techniqueInTextRe finds ATT&CK ids inside operator prose. Used to map a
// finding to techniques, since the findings register has no dedicated ATT&CK
// field — the operator writes "T1059.001" in the observation and this picks it
// up. A finding that names none is reported as a sync warning rather than
// silently losing its mapping.
var techniqueInTextRe = regexp.MustCompile(`\bT\d{4}(?:\.\d{3})?\b`)

func extractTechniqueIDs(s string) []string {
	found := techniqueInTextRe.FindAllString(s, -1)
	seen := map[string]bool{}
	var out []string
	for _, f := range found {
		id := normalizeTechniqueID(f)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// findingTechniques collects the technique ids a finding names, across every
// field an operator might have written one into.
func findingTechniques(f SyncFinding) []string {
	return extractTechniqueIDs(strings.Join([]string{
		f.Title, f.Category, f.Background, f.Observation, f.Affected,
		f.Remediation, f.Evidence,
	}, "\n"))
}
