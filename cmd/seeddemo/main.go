// Command seeddemo populates an engagement's encrypted store with a realistic
// demo dossier so the graph UI's Engagement, Report, Threat-Profile and
// Attack-Flow views have something to render out of the box — the reporting
// counterpart to the docker/live demo scripts (which only seed a live mesh).
//
// It writes DIRECTLY to <engagement>/store.db using the same adiantum key the
// controller derives (keyderiv.Key32($MESH_PSK, "store/v1")), so no running
// rascal, controller or HTTP endpoint is required. Launch the controller later
// with the SAME $MESH_PSK to read it back:
//
//	MESH_PSK=<psk> controller --graph -engagement <name>
//
// Usage:
//
//	MESH_PSK=<psk> go run ./cmd/seeddemo [-engagement demo-nordbruecke] [-psk <psk>]
//
// It is idempotent: clients/plan/threat/attack-flow are upserts, report findings
// are rebuilt each run, and harvest findings / audit events are seeded only when
// their tables are empty. AUTHORIZED DEMO DATA ONLY — every value here is
// fictional.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"time"

	"internal/sync-mesh/pkg/engagement"
	"internal/sync-mesh/pkg/keyderiv"
	"internal/sync-mesh/pkg/store"
)

func main() {
	var (
		name = flag.String("engagement", "demo-nordbruecke", "engagement name to create/seed")
		psk  = flag.String("psk", "", "operator PSK (else $MESH_PSK); required to key the store")
	)
	flag.Parse()

	secret := *psk
	if secret == "" {
		secret = os.Getenv("MESH_PSK")
	}
	if secret == "" {
		fail("no PSK: set $MESH_PSK or pass -psk (the store key is derived from it; launch the controller with the SAME PSK)")
	}

	// Ensure the engagement dir tree exists and is the active one.
	if _, err := engagement.New(*name, []string{"10.20.0.0/16", "nordbruecke.corp"}); err != nil {
		// Already exists is fine — we upsert into it.
		if !strings.Contains(err.Error(), "already exists") {
			fail("create engagement: %v", err)
		}
	}
	if err := engagement.Use(*name); err != nil {
		fail("select engagement: %v", err)
	}
	dir, err := engagement.Dir(*name)
	if err != nil {
		fail("engagement dir: %v", err)
	}

	key := keyderiv.Key32(secret, "store/v1")
	s, err := store.Open(filepath.Join(dir, "store.db"), key[:])
	if err != nil {
		fail("open store: %v", err)
	}
	defer s.Close(false)
	s.SetPersistFull(true) // demo: allow cleartext harvest values into the DB

	seedClient(s)
	seedPlan(s)
	seedReportFindings(s)
	seedHarvestFindings(s)
	seedThreatGroup(s)
	actorIDs := seedThreatActors(s)
	seedAttackFlow(s, actorIDs)
	seedAudit(s)
	seedNotes(*name)

	fmt.Printf("\n✓ seeded demo dossier into engagement %q\n", *name)
	fmt.Printf("  store: %s\n", filepath.Join(dir, "store.db"))
	fmt.Printf("\n  view it:  MESH_PSK=<same-psk> controller --graph -engagement %s\n", *name)
	fmt.Printf("            then open the Engagement / Report / Threat Profile / Attack Flow tabs.\n")
}

// ── clients + contacts ──────────────────────────────────────────────────────

func seedClient(s *store.Store) {
	must("client", s.UpsertClient(store.Client{
		ID:      "nordbruecke",
		Company: "Nordbrücke Finanz AG",
		Address: "Hafenstraße 42",
		City:    "Hamburg",
		State:   "HH",
		Zip:     "20457",
		Phone:   "+49 40 555 0100",
		Website: "https://nordbruecke.example",
		Notes:   "Regionalbank, ~2.400 Mitarbeiter. Kronjuwelen: Kernbanksystem (T24) + SWIFT-Gateway.",
	}))
	must("contact", s.UpsertContact(store.Contact{
		ID: "nb-ciso", ClientID: "nordbruecke", Name: "Dr. Katrin Vogel",
		Title: "CISO", Email: "k.vogel@nordbruecke.example", Phone: "+49 40 555 0111",
		Role: "primary", Notes: "Auftraggeberin, Freigabe der Rules of Engagement.",
	}))
	must("contact", s.UpsertContact(store.Contact{
		ID: "nb-soc", ClientID: "nordbruecke", Name: "Marek Sowa",
		Title: "SOC Lead", Email: "m.sowa@nordbruecke.example", Phone: "+49 40 555 0122",
		Role: "technical", Notes: "White-Cell / Blue-Team-Kontakt für Deconfliction.",
	}))
}

// ── engagement plan / timeline ───────────────────────────────────────────────

func seedPlan(s *store.Store) {
	now := time.Now().UTC()
	d := func(days int) string { return now.AddDate(0, 0, days).Format("2006-01-02") }
	plan := [][2]string{
		{"client_id", "nordbruecke"},
		{"charge_code", "RT-2026-0042"},
		{"type", "TIBER-EU Red Team"},
		{"location", "Hamburg / Remote"},
		{"focus", "Kernbanksystem, SWIFT-Gateway, AD-Tier-0"},
		{"objectives", "1) Fußfassen ohne Malware-Alarm  2) Domain-Dominanz  3) Zugriff auf SWIFT-Freigabeprozess demonstrieren"},
		{"targets", "10.20.0.0/16, nordbruecke.corp, VPN-Portal, M365-Tenant"},
		{"exclusions", "Produktions-Zahlungsverkehr NICHT auslösen; keine DoS; Kunden-PII nicht exfiltrieren"},
		{"phase", "Red Teaming"},
		{"start_preparation", d(-28)}, {"end_preparation", d(-15)},
		{"start_ti", d(-14)}, {"end_ti", d(-8)},
		{"start_redteam", d(-7)}, {"end_redteam", d(14)},
		{"start_closure", d(15)}, {"end_closure", d(21)},
		{"outbrief", d(23)},
	}
	for _, kv := range plan {
		must("plan "+kv[0], s.SetPlan(kv[0], kv[1]))
	}
}

// ── report findings ──────────────────────────────────────────────────────────

func seedReportFindings(s *store.Store) {
	// Rebuild each run so re-seeding doesn't duplicate.
	if existing, err := s.ReportFindings(); err == nil {
		for _, f := range existing {
			_ = s.DeleteReportFinding(f.ID)
		}
	}
	findings := []store.ReportFinding{
		{
			Title: "Kerberoasting eines Service-Accounts mit schwachem Passwort", Category: "Active Directory",
			Severity: "critical", Status: "final", Peer: "WKS-FIN-07", SortOrder: 1,
			Background:  "Service-Accounts mit SPN geben verschlüsselte TGS-Tickets an jeden authentifizierten Nutzer aus. Schwache Passwörter lassen sich offline knacken.",
			Observation: "Der Account svc_t24_batch (SPN MSSQLSvc/t24db01) besaß ein 9-stelliges Passwort und wurde in 41 Minuten offline geknackt (T1558.003). Der Account ist Mitglied von 'T24 Admins'.",
			Affected:    "svc_t24_batch, t24db01.nordbruecke.corp",
			Remediation: "gMSA (Group Managed Service Accounts) einführen; Rest auf ≥25-stellige zufällige Passwörter; SPN-Accounts aus privilegierten Gruppen entfernen.",
			Evidence:    "GetUserSPNs → hashcat -m 13100 (siehe attack-flow Node ad-kerberoast).",
		},
		{
			Title: "Unbeaufsichtigte SMB-Freigabe mit AD-Anmeldeskripten (Klartext-Credentials)", Category: "Credential Exposure",
			Severity: "high", Status: "final", Peer: "WKS-FIN-07", SortOrder: 2,
			Background:  "Logon-Skripte auf \\\\dc01\\NETLOGON sind für 'Authenticated Users' lesbar.",
			Observation: "map.cmd enthielt ein eingebettetes 'net use' mit dem Klartext-Passwort des Accounts backup_op (T1552.001). Der Account hat lokale Admin-Rechte auf 63 Servern, erreichbar über SMB (T1021.002).",
			Affected:    "\\\\dc01\\NETLOGON\\map.cmd, backup_op",
			Remediation: "Credentials aus Skripten entfernen; GPO-Preferences (cpassword) prüfen; backup_op auf LAPS/gMSA umstellen.",
			Evidence:    "harvest findings collector=share.",
		},
		{
			Title: "VPN-Portal ohne MFA für Legacy-Clients", Category: "External / Access",
			Severity: "medium", Status: "final", SortOrder: 3,
			Background:  "Das VPN-Portal erzwingt MFA nur für den modernen Client, nicht für den IPsec/L2TP-Fallback.",
			Observation: "Mit gültigen (gephishten) Credentials war ein L2TP-Login OHNE zweiten Faktor möglich (T1133, T1078).",
			Affected:    "vpn.nordbruecke.example (L2TP/IPsec)",
			Remediation: "MFA für ALLE Zugriffspfade erzwingen; Legacy-Protokolle deaktivieren.",
		},
		{
			Title: "Fehlende Egress-Filterung ermöglicht C2 über HTTPS", Category: "Network",
			Severity: "low", Status: "draft", SortOrder: 4,
			Background:  "Ausgehender 443/tcp ist ohne TLS-Inspection oder Domänen-Allowlist erlaubt.",
			Observation: "Beacon-Traffic zu einem CDN-fronted Endpoint blieb 6 Tage unentdeckt (T1071.001, T1090.004).",
			Affected:    "Client-VLANs 10.20.10.0/24",
			Remediation: "Egress-Proxy mit Allowlist + TLS-Inspection für Client-Netze.",
		},
		{
			Title: "Positiv: EDR erkannte und blockierte LSASS-Dump via comsvcs", Category: "Positive Observation",
			Severity: "info", Status: "final", SortOrder: 5,
			Observation: "Der Versuch, LSASS via comsvcs.dll MiniDump zu dumpen (T1003.001), wurde vom EDR sofort geblockt und an das SOC gemeldet (MTTD ~90 s). Gute Baseline.",
			Remediation: "Beibehalten; Regel auf weitere Dump-Methoden ausweiten.",
		},
	}
	for _, f := range findings {
		if _, err := s.AddReportFinding(f); err != nil {
			warn("report-finding %q: %v", f.Title, err)
		}
	}
}

// ── harvest findings (only when empty) ───────────────────────────────────────

func seedHarvestFindings(s *store.Store) {
	if n, err := s.CountFindings(); err == nil && n > 0 {
		return
	}
	findings := []store.Finding{
		{Collector: "share", Peer: "WKS-FIN-07", Type: "password", Path: "\\\\dc01\\NETLOGON\\map.cmd",
			Preview: "net use ... /user:CORP\\backup_op ******", Detail: "Klartext-Credential in Anmeldeskript", Value: "backup_op:Winter2026!Nord", Source: "logon-script"},
		{Collector: "kerberos", Peer: "WKS-FIN-07", Type: "tgs", Preview: "svc_t24_batch (SPN MSSQLSvc/t24db01)",
			Detail: "Kerberoast-Hash offline geknackt", Value: "svc_t24_batch:T24batch2026", Source: "GetUserSPNs"},
		{Collector: "browser", Peer: "WKS-FIN-07", Type: "cookie", Preview: "vpn.nordbruecke.example session",
			Detail: "Gespeicherte VPN-Portal-Session im Chrome-Profil", Source: "chrome-login-data"},
	}
	for _, f := range findings {
		if err := s.AddFinding(f); err != nil {
			warn("finding %s: %v", f.Collector, err)
		}
	}
}

// ── threat group (CTI dossier) ───────────────────────────────────────────────

func seedThreatGroup(s *store.Store) {
	must("threat-group", s.SetThreatGroup(store.ThreatGroup{
		Name:         "Advanced Persistent Racoons",
		APR:          "APR-1",
		ModeledAfter: "FIN7 / Carbanak",
		Overview:     "Finanzmotivierte Gruppe, spezialisiert auf Banken und Zahlungsdienstleister. Zugang über Spear-Phishing, dann geduldige Ausweitung bis zum Zahlungsfreigabe-Prozess.",
		NotableOps:   "Simulierte Kampagne gegen den SWIFT-Freigabeprozess der Nordbrücke Finanz AG.",
		Aliases:      jsonList("Carbon Spider", "Coreid", "Sangria Tempest"),
		Origin:       "Osteuropa (vermutet)",
		Motivation:   "financial",
		FirstSeen:    "2020",
		Confidence:   "Medium",
		Sectors:      jsonList("Banking", "Payment Processing", "Retail"),
		Regions:      jsonList("EU", "DACH", "Nordics"),
		Tools:        jsonList("Cobalt Strike", "Kerberoasting", "living-off-the-land", "internal spear-phishing"),
		CVEs:         jsonList("CVE-2023-23397", "CVE-2021-34527"),
		TTPs:         jsonTTPs([]ttp{{"T1558.003 Kerberoasting", []string{"SPN-Accounts mit schwachem Passwort offline geknackt"}}, {"T1534 Internal Spearphishing", []string{"Mail über den internen Relay als kompromittierter Nutzer"}}, {"T1078 Valid Accounts", []string{"VPN-Login ohne MFA über Legacy-Pfad"}}}),
		Modus:        "Phishing → Kerberoast → laterale Bewegung via valider Accounts → Tier-0 → Demonstration des Zugriffs auf den Freigabeprozess (ohne echte Transaktion).",
		References:   "https://attack.mitre.org/groups/G0046/\nInternes CTI-Briefing NB-2026-03",
	}))
}

// ── threat actors (personas) ─────────────────────────────────────────────────

func seedThreatActors(s *store.Store) map[string]string {
	actors := []store.ThreatActor{
		{
			ID: "apr-operator", Name: "\"Der Operator\"", Alias: "apr-01", Role: "Hands-on-Keyboard Intrusion Operator",
			Category: "cybercrime", Capability: 78, Intent: 85, SortOrder: 1,
			Motto:     "Geduld schlägt Geschwindigkeit.",
			Details:   "Erfahrener Post-Exploitation-Operator.\nBevorzugt living-off-the-land, meidet lauten Malware-Einsatz.\nArbeitet in EU-Geschäftszeiten, um im Rauschen zu verschwinden.",
			Needs:     jsonTTPs([]ttp{{"Gültige Domänen-Credentials", []string{"nutzt Kerberoasting statt Exploits"}}, {"Egress ohne Inspection", []string{"CDN-fronted C2"}}}),
			Obstacles: jsonTTPs([]ttp{{"EDR auf LSASS-Zugriff", []string{"comsvcs-Dump wurde geblockt"}}, {"MFA überall", []string{"Legacy-VPN war die Lücke"}}}),
		},
		{
			ID: "apr-accessbroker", Name: "\"Die Türöffnerin\"", Alias: "apr-02", Role: "Initial Access Broker",
			Category: "cybercrime", Capability: 55, Intent: 70, SortOrder: 2,
			Motto:     "Der erste Klick ist der teuerste.",
			Details:   "Spezialisiert auf glaubwürdiges Spear-Phishing gegen Finanz-Backoffice.\nRecherchiert Rechnungs- und Freigabeprozesse für maßgeschneiderte Köder.",
			Needs:     jsonTTPs([]ttp{{"Interner Mail-Relay", []string{"Versand als kompromittierter Nutzer (T1534)"}}}),
			Obstacles: jsonTTPs([]ttp{{"Awareness-Training", []string{"gemeldete Test-Mail nach 4 Minuten"}}}),
		},
	}
	ids := map[string]string{}
	for _, a := range actors {
		must("threat-actor "+a.ID, s.UpsertThreatActor(a))
		ids[a.Role] = a.ID
	}
	return ids
}

// ── attack flow (node/edge graph) ────────────────────────────────────────────

func seedAttackFlow(s *store.Store, actorIDs map[string]string) {
	broker := actorIDs["Initial Access Broker"]
	operator := actorIDs["Hands-on-Keyboard Intrusion Operator"]
	doc := flowDoc{
		Nodes: []flowNode{
			{ID: "phish", Label: "Internal Spear-Phishing", X: 80, Y: 60, Status: "done", Technique: "T1534", Actor: broker, Icon: "mail", Notes: "Mail über den internen Relay an das Finanz-Backoffice."},
			{ID: "access", Label: "Valid Account (WKS-FIN-07)", X: 320, Y: 60, Status: "done", Technique: "T1078", Actor: broker, Icon: "key", Notes: "Fußfassen auf der Workstation."},
			{ID: "kerberoast", Label: "Kerberoasting svc_t24_batch", X: 320, Y: 220, Status: "done", Technique: "T1558.003", Actor: operator, Icon: "ticket", Notes: "SPN-Ticket offline geknackt (41 min)."},
			{ID: "lateral", Label: "Lateral Movement → t24db01", X: 560, Y: 220, Status: "done", Technique: "T1021.002", Actor: operator, Icon: "share", Notes: "SMB mit backup_op-Credential aus NETLOGON-Skript."},
			{ID: "tier0", Label: "Domain Dominance (Tier-0)", X: 800, Y: 220, Status: "in-progress", Technique: "T1078.002", Actor: operator, Icon: "crown", Notes: "'T24 Admins' → DA-Pfad."},
			{ID: "objective", Label: "Zugriff SWIFT-Freigabeprozess (demonstriert)", X: 800, Y: 60, Status: "planned", Technique: "T1657", Actor: operator, Icon: "target", Notes: "Nur Nachweis, keine Transaktion (ROE)."},
		},
		Edges: []flowEdge{
			{From: "phish", To: "access", Label: "liefert"},
			{From: "access", To: "kerberoast", Label: "enumeriert SPNs"},
			{From: "kerberoast", To: "lateral"},
			{From: "access", To: "lateral", Label: "NETLOGON-Cred"},
			{From: "lateral", To: "tier0"},
			{From: "tier0", To: "objective", Label: "Ziel"},
		},
	}
	b, err := json.Marshal(doc)
	if err != nil {
		fail("marshal attack flow: %v", err)
	}
	must("attack-flow", s.SetAttackFlow(string(b)))
}

// ── audit trail (only when empty) ────────────────────────────────────────────

func seedAudit(s *store.Store) {
	if n, err := s.CountAudit(); err == nil && n > 0 {
		return
	}
	base := time.Now().UTC().Add(-6 * 24 * time.Hour)
	ts := func(mins int) string { return base.Add(time.Duration(mins) * time.Minute).Format(time.RFC3339) }
	events := []store.AuditEntry{
		{Timestamp: ts(0), Event: "engagement.start", Actor: "alice", Detail: "Red-Team-Phase gestartet"},
		{Timestamp: ts(35), Event: "command", Peer: "WKS-FIN-07", Actor: "alice", Command: "spearphish", Detail: "Köder an backoffice zugestellt", Techniques: []string{"T1534"}},
		{Timestamp: ts(190), Event: "command", Peer: "WKS-FIN-07", Actor: "alice", Command: "harvest", Detail: "NETLOGON-Skript-Credential gefunden", Techniques: []string{"T1552.001"}},
		{Timestamp: ts(240), Event: "command", Peer: "WKS-FIN-07", Actor: "bob", Command: "recon", Detail: "GetUserSPNs → 1 kerberoastbarer Account", Techniques: []string{"T1558.003"}},
		{Timestamp: ts(410), Event: "command", Peer: "t24db01", Actor: "bob", Command: "lateral", Detail: "SMB-Session mit backup_op", Techniques: []string{"T1021.002", "T1078"}},
		{Timestamp: ts(455), Event: "detection", Peer: "WKS-FIN-07", Actor: "soc", Detail: "EDR blockierte LSASS-Dump (comsvcs) — deconflicted", Techniques: []string{"T1003.001"}},
	}
	for _, e := range events {
		if err := s.LogEvent(e); err != nil {
			warn("audit %s: %v", e.Event, err)
		}
	}
}

// ── small JSON helpers for the store's opaque list/TTP columns ───────────────

type ttp struct {
	Label  string
	Quotes []string
}

func jsonList(items ...string) string {
	b, _ := json.Marshal(items)
	return string(b)
}

func jsonTTPs(ts []ttp) string {
	type entry struct {
		Label  string   `json:"label"`
		Quotes []string `json:"quotes"`
	}
	out := make([]entry, 0, len(ts))
	for _, t := range ts {
		out = append(out, entry{Label: t.Label, Quotes: t.Quotes})
	}
	b, _ := json.Marshal(out)
	return string(b)
}

type flowNode struct {
	ID        string  `json:"id"`
	Label     string  `json:"label"`
	X         float64 `json:"x"`
	Y         float64 `json:"y"`
	Status    string  `json:"status,omitempty"`
	Technique string  `json:"technique,omitempty"`
	Actor     string  `json:"actor,omitempty"`
	Notes     string  `json:"notes,omitempty"`
	Icon      string  `json:"icon,omitempty"`
}

type flowEdge struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Label string `json:"label,omitempty"`
}

type flowDoc struct {
	Nodes []flowNode `json:"nodes"`
	Edges []flowEdge `json:"edges"`
}

// ── operator journal (notepad) ───────────────────────────────────────────────
//
// The notepad is NOT in the store: it is the engagement's own
// notes/notebook.jsonl plus image files under notes/screenshots/ (pkg/engagement
// owns both). It is seeded here because the report engine pulls notes AND their
// screenshots into the deliverable's appendix, so a dossier without a journal
// leaves that feature with nothing to show.
//
// Screenshots are SYNTHESISED, not shipped: a committed binary demo asset is a
// binary nobody reviews, and a PNG this file writes itself is auditable in the
// diff that creates it. They are deliberately crude — a terminal-looking panel
// with coloured bands — because their job is to prove the pipeline carries an
// image from the notepad into the report, not to look like a real capture.
func seedNotes(name string) {
	notes, err := engagement.ListNotes(name)
	if err == nil && len(notes) > 0 {
		return // idempotent: a journal already exists
	}

	type seed struct {
		text    string
		tags    []string
		op      string
		caption string
		shot    []byte
	}
	seeds := []seed{
		{
			text: "Phishing-Welle 2 ausgeliefert (12 Empfänger, Finanzbuchhaltung). " +
				"Zwei Klicks innerhalb von 9 Minuten, ein Loader-Start.",
			tags: []string{"initial-access", "milestone"}, op: "alice",
		},
		{
			text: "Loader läuft auf FIBU-W041. Beacon-Intervall auf 45s/30% Jitter gesetzt, " +
				"damit das Muster nicht aus der Baseline sticht.\n\n" +
				"Kein Alert in der SIEM-Konsole bis hierher — das gehört in die " +
				"Detection-Gap-Tabelle, nicht in die Erfolgsmeldung.",
			tags: []string{"c2"}, op: "alice",
			caption: "Beacon-Callback nach dem Loader-Start (T1071.001).",
			shot:    demoShot("beacon"),
		},
		{
			text: "Unconstrained Delegation auf PRINT-01 bestätigt. Coerced Auth gegen DC02, " +
				"TGT für DC02$ im Cache. Ab hier ist der Weg zu Domain Admin kurz (T1558.001).",
			tags: []string{"privilege-escalation", "finding"}, op: "bob",
			caption: "Erbeutetes TGT für das Domain-Controller-Konto.",
			shot:    demoShot("ticket"),
		},
		{
			text: "SWIFT-Gateway erreichbar, aber NICHT angefasst — ausserhalb des " +
				"schriftlich autorisierten Scopes. Als bewusste Grenze im Bericht vermerken, " +
				"sonst liest es sich wie eine Kontrolle, die gehalten hat.",
			tags: []string{"scope", "roe"}, op: "bob",
		},
	}

	for _, sd := range seeds {
		n := engagement.Note{Text: sd.text, Tags: sd.tags, Operator: sd.op, Caption: sd.caption}
		if len(sd.shot) > 0 {
			rel, err := engagement.SaveScreenshot(name, "demo.png", sd.shot)
			if err != nil {
				warn("screenshot: %v", err)
			} else {
				n.Screenshot = rel
			}
		}
		if _, err := engagement.AddNote(name, n); err != nil {
			warn("note: %v", err)
		}
	}
	fmt.Printf("  notes:  %d journal entries (2 with screenshots)\n", len(seeds))
}

// demoShot renders a small, obviously-synthetic PNG so the notepad has an image
// the report engine can carry into the appendix. Pure stdlib: image/png, no
// fixture file, no external tool.
func demoShot(kind string) []byte {
	const w, h = 520, 300
	img := image.NewRGBA(image.Rect(0, 0, w, h))

	bg := color.RGBA{0x0d, 0x11, 0x17, 0xff}
	bar := color.RGBA{0x1b, 0x24, 0x2e, 0xff}
	accent := color.RGBA{0x2e, 0x8b, 0x74, 0xff}
	alert := color.RGBA{0xb3, 0x34, 0x4a, 0xff}
	if kind == "ticket" {
		accent, alert = color.RGBA{0xc8, 0x92, 0x2a, 0xff}, color.RGBA{0x1f, 0x3a, 0x5f, 0xff}
	}

	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			c := bg
			switch {
			case y < 22:
				c = bar // title bar
			case y > h-16:
				c = bar // status bar
			}
			img.Set(x, y, c)
		}
	}
	// Pseudo-terminal lines: deterministic widths so the image is reproducible.
	lens := []int{430, 300, 470, 210, 380, 340, 150, 410, 260}
	for i, ln := range lens {
		y0 := 42 + i*26
		col := accent
		if i%3 == 2 {
			col = color.RGBA{0x9a, 0xa7, 0xb4, 0xff}
		}
		if i == 6 {
			col = alert
		}
		for y := y0; y < y0+9 && y < h-18; y++ {
			for x := 24; x < 24+ln && x < w-16; x++ {
				img.Set(x, y, col)
			}
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil
	}
	return buf.Bytes()
}

// ── error helpers ────────────────────────────────────────────────────────────

func must(what string, err error) {
	if err != nil {
		warn("%s: %v", what, err)
	}
}

func warn(format string, args ...any) { fmt.Fprintf(os.Stderr, "seeddemo: "+format+"\n", args...) }

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "seeddemo: "+format+"\n", args...)
	os.Exit(1)
}
