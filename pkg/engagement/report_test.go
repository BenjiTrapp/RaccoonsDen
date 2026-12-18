package engagement

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/audit"
)

// writeAudit writes entries as JSON-lines into the engagement's audit log.
func writeAudit(t *testing.T, name string, entries []audit.Entry) {
	t.Helper()
	p, err := AuditPath(name)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	enc := json.NewEncoder(&b)
	for _, e := range entries {
		if err := enc.Encode(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func syntheticEntries() []audit.Entry {
	return []audit.Entry{
		{Timestamp: "2026-03-04T05:00:00Z", Event: audit.EventPeerConnected, Peer: "12D3KooWAlphaPeerLongIdentifier"},
		{Timestamp: "2026-03-04T05:01:00Z", Event: audit.EventCommandSent, Peer: "12D3KooWAlphaPeerLongIdentifier", Command: "deploy 10.0.0.5 --psk hunter2superlongsecretvalue"},
		{Timestamp: "2026-03-04T05:02:00Z", Event: audit.EventCommandSent, Peer: "12D3KooWAlphaPeerLongIdentifier", Command: "amsi-patch"},
		{Timestamp: "2026-03-04T05:03:00Z", Event: audit.EventCommandResult, Peer: "12D3KooWAlphaPeerLongIdentifier", Detail: "token=abcd1234efgh5678 zzzz"},
		{Timestamp: "2026-03-04T05:04:00Z", Event: audit.EventFileDownload, Peer: "12D3KooWAlphaPeerLongIdentifier", Command: "download /etc/shadow"},
	}
}

func TestGenerateMarkdownRedactsSecrets(t *testing.T) {
	withHermeticRoot(t)
	if _, err := New("rep", []string{"10.0.0.0/24"}); err != nil {
		t.Fatal(err)
	}
	writeAudit(t, "rep", syntheticEntries())

	md, err := Generate("rep", "markdown")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	// Structural expectations.
	for _, want := range []string{"# Engagement Report — rep", "## Timeline", "## Lateral Graph", "```mermaid", "## Recommendations"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q", want)
		}
	}
	// Deploy → lateral edge + recommendation; amsi-patch → memory-integrity rec.
	if !strings.Contains(md, "-->|deploy|") {
		t.Error("expected a deploy lateral edge")
	}
	if !strings.Contains(md, "memory-integrity") {
		t.Error("expected amsi/etw memory-integrity recommendation")
	}

	// CRITICAL: no cleartext secrets survive into the report.
	for _, secret := range []string{"hunter2superlongsecretvalue", "abcd1234efgh5678"} {
		if strings.Contains(md, secret) {
			t.Errorf("report leaked cleartext secret %q", secret)
		}
	}
	// The redaction marker (…) should be present where the secret was masked.
	if !strings.Contains(md, "…") {
		t.Error("expected masked-value marker in report")
	}
}

func TestGenerateStoreEnrichment(t *testing.T) {
	withHermeticRoot(t)
	if _, err := New("enr", nil); err != nil {
		t.Fatal(err)
	}
	// Install a synthetic enricher for this test only.
	StoreEnricher = func(name string) *StoreReport {
		if name != "enr" {
			return nil
		}
		return &StoreReport{
			Client: &ReportClient{
				Company:  "Acme Corp",
				Contacts: []ReportContact{{Name: "Jo Smith", Email: "jo@acme.example", Role: "primary"}},
			},
			ReportFindings: []ReportFinding{{
				Title:      "SMB signing not required",
				Severity:   "high",
				Background: "leaked token=abcd1234efgh5678 should be redacted",
			}},
			Phases: []ReportPhase{{Name: "Testing", Start: "2026-03-01", End: "2026-03-05"}},
		}
	}
	t.Cleanup(func() { StoreEnricher = nil })

	md, err := Generate("enr", "markdown")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	for _, want := range []string{"## Client", "Acme Corp", "Jo Smith", "## Report Findings", "SMB signing not required", "## Phases", "Testing"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown missing %q:\n%s", want, md)
		}
	}
	// The redaction pass must scrub the secret-looking token in a finding field.
	if strings.Contains(md, "abcd1234efgh5678") {
		t.Fatalf("finding free-text not redacted:\n%s", md)
	}

	// JSON shape carries the enrichment too.
	js, err := Generate("enr", "json")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(js), &m); err != nil {
		t.Fatalf("json: %v", err)
	}
	if m["client"] == nil || m["report_findings"] == nil || m["phases"] == nil {
		t.Fatalf("json missing enrichment keys: %s", js)
	}
}

func TestGenerateTTPSection(t *testing.T) {
	withHermeticRoot(t)
	if _, err := New("ttp", nil); err != nil {
		t.Fatal(err)
	}
	writeAudit(t, "ttp", syntheticEntries())

	md, err := Generate("ttp", "markdown")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if !strings.Contains(md, "## ATT&CK Techniques (TTPs)") {
		t.Fatal("markdown missing TTP section")
	}
	// deploy → T1570/T1105, amsi-patch → T1562.001 (derived via fallback, since
	// the synthetic entries carry no pre-written ttps tag).
	for _, want := range []string{"T1570", "T1105", "T1562.001", "Lateral Tool Transfer"} {
		if !strings.Contains(md, want) {
			t.Errorf("TTP section missing %q", want)
		}
	}

	// JSON shape carries the structured techniques too.
	out, _ := Generate("ttp", "json")
	var m reportModel
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Techniques) == 0 {
		t.Fatal("json report has no attack_techniques")
	}
	found := false
	for _, tq := range m.Techniques {
		if tq.ID == "T1562.001" {
			found = true
			if tq.Count != 1 || tq.Tactic == "" || tq.Name == "" {
				t.Errorf("T1562.001 stat malformed: %+v", tq)
			}
		}
	}
	if !found {
		t.Error("expected T1562.001 in attack_techniques")
	}
}

func TestGenerateIOCs(t *testing.T) {
	withHermeticRoot(t)
	if _, err := New("ioc", nil); err != nil {
		t.Fatal(err)
	}
	entries := []audit.Entry{
		{Timestamp: "2026-03-04T05:00:00Z", Event: audit.EventPeerConnected, Peer: "12D3KooWImplantOne"},
		{Timestamp: "2026-03-04T05:01:00Z", Event: audit.EventCommandSent, Peer: "12D3KooWImplantOne", Command: "scan 10.0.0.0/24"},
		{Timestamp: "2026-03-04T05:02:00Z", Event: audit.EventCommandSent, Peer: "12D3KooWImplantOne", Command: "deploy 10.0.0.5 --psk hunter2superlongsecretvalue"},
		{Timestamp: "2026-03-04T05:03:00Z", Event: audit.EventCommandSent, Peer: "12D3KooWImplantOne", Command: "winrm dc01.corp.local admin -env"},
		{Timestamp: "2026-03-04T05:04:00Z", Event: audit.EventFileDownload, Peer: "12D3KooWImplantOne", Command: "download /etc/shadow"},
	}
	writeAudit(t, "ioc", entries)

	out, err := Generate("ioc", "json")
	if err != nil {
		t.Fatalf("Generate json: %v", err)
	}
	var m reportModel
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{} // value -> type
	for _, i := range m.IOCs {
		got[i.Value] = i.Type
	}
	checks := map[string]string{
		"10.0.0.0/24":        "cidr",
		"10.0.0.5":           "host",
		"dc01.corp.local":    "host",
		"/etc/shadow":        "file",
		"12D3KooWImplantOne": "peer",
	}
	for val, typ := range checks {
		if got[val] != typ {
			t.Errorf("IOC %q: type=%q, want %q (all: %+v)", val, got[val], typ, m.IOCs)
		}
	}
	// The secret must never appear as an IOC or anywhere in the report.
	if strings.Contains(out, "hunter2superlongsecretvalue") {
		t.Error("IOC report leaked a cleartext secret")
	}

	// Markdown carries the IOC section.
	md, _ := Generate("ioc", "markdown")
	if !strings.Contains(md, "## Indicators of Compromise (IOCs)") {
		t.Error("markdown missing IOC section")
	}
	if !strings.Contains(md, "/etc/shadow") {
		t.Error("markdown IOC section missing the file artifact")
	}
}

func TestGenerateHTMLSelfContained(t *testing.T) {
	withHermeticRoot(t)
	if _, err := New("htmlrep", []string{"10.0.0.0/24"}); err != nil {
		t.Fatal(err)
	}
	writeAudit(t, "htmlrep", syntheticEntries())

	out, err := Generate("htmlrep", "html")
	if err != nil {
		t.Fatalf("Generate html: %v", err)
	}
	for _, want := range []string{"<!DOCTYPE html>", "Engagement Report — htmlrep", "ATT&amp;CK Techniques", "Indicators of Compromise", "<style>"} {
		if !strings.Contains(out, want) {
			t.Errorf("html missing %q", want)
		}
	}
	// Self-contained: no external assets/scripts.
	for _, bad := range []string{"<script", "http://", "https://", "src="} {
		if strings.Contains(out, bad) {
			t.Errorf("html report is not self-contained (found %q)", bad)
		}
	}
	// Redaction still holds in HTML.
	if strings.Contains(out, "hunter2superlongsecretvalue") {
		t.Error("html report leaked a cleartext secret")
	}
}

func TestGenerateJSONShape(t *testing.T) {
	withHermeticRoot(t)
	if _, err := New("jrep", nil); err != nil {
		t.Fatal(err)
	}
	writeAudit(t, "jrep", syntheticEntries())

	out, err := Generate("jrep", "json")
	if err != nil {
		t.Fatalf("Generate json: %v", err)
	}
	var m reportModel
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatalf("json report does not parse: %v", err)
	}
	if m.Engagement != "jrep" {
		t.Errorf("engagement = %q", m.Engagement)
	}
	if m.EventCount != 5 {
		t.Errorf("event_count = %d, want 5", m.EventCount)
	}
	if len(m.LateralEdge) == 0 {
		t.Error("expected at least one lateral edge")
	}
	// Marshalled JSON must not carry the raw secret either.
	if strings.Contains(out, "hunter2superlongsecretvalue") {
		t.Error("json report leaked cleartext secret")
	}
}

func TestGenerateOperatorAttribution(t *testing.T) {
	withHermeticRoot(t)
	if _, err := New("who", []string{"10.0.0.0/24"}); err != nil {
		t.Fatal(err)
	}
	// Audit entries carry the acting operator (as Logger.Log stamps them).
	writeAudit(t, "who", []audit.Entry{
		{Timestamp: "2026-03-04T05:00:00Z", Event: audit.EventCommandSent, Peer: "12D3KooWImplant", Command: "whoami", Actor: "alice"},
		{Timestamp: "2026-03-04T05:01:00Z", Event: audit.EventCommandSent, Peer: "12D3KooWImplant", Command: "peers", Actor: "bob"},
	})
	if _, err := AddNote("who", Note{Text: "alice found a share", Operator: "alice"}); err != nil {
		t.Fatal(err)
	}

	// Markdown: notes header shows @operator; timeline has an Operator column.
	md, err := Generate("who", "markdown")
	if err != nil {
		t.Fatalf("Generate markdown: %v", err)
	}
	for _, want := range []string{
		"@alice", // note authorship header
		"| Time (UTC) | Event | Operator | Peer | Detail |", // timeline header row
		"| alice |", "| bob |", // timeline actor cells
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q", want)
		}
	}

	// HTML: operator surfaces in the notes card and the timeline row.
	html, err := Generate("who", "html")
	if err != nil {
		t.Fatalf("Generate html: %v", err)
	}
	if !strings.Contains(html, "@alice") || !strings.Contains(html, "<th>Operator</th>") {
		t.Error("html report missing operator attribution")
	}

	// JSON: timeline items carry the structured actor.
	out, _ := Generate("who", "json")
	var m reportModel
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatal(err)
	}
	actors := map[string]bool{}
	for _, ti := range m.Timeline {
		if ti.Actor != "" {
			actors[ti.Actor] = true
		}
	}
	if !actors["alice"] || !actors["bob"] {
		t.Errorf("timeline actors missing: %+v", m.Timeline)
	}
}

func TestGenerateEmptyAuditIsValid(t *testing.T) {
	withHermeticRoot(t)
	if _, err := New("empty", nil); err != nil {
		t.Fatal(err)
	}
	// No audit file written at all.
	md, err := Generate("empty", "markdown")
	if err != nil {
		t.Fatalf("Generate on empty audit should succeed: %v", err)
	}
	if !strings.Contains(md, "_No audited activity._") {
		t.Error("expected empty-timeline placeholder")
	}
}

func TestGenerateUnknownFormat(t *testing.T) {
	withHermeticRoot(t)
	if _, err := New("fmt", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := Generate("fmt", "pdf"); err == nil {
		t.Error("unsupported format must error")
	}
}

func TestRedactSecretsUnit(t *testing.T) {
	cases := map[string]string{
		"psk=short":                      "psk=*****",
		"--password verylongsecretvalue": "--password very…alue (19)",
		"harmless text here":             "harmless text here",
		// Two secret-naming words in a row. The in-place version masked
		// "password" (because "creds" named a secret) and then saw the mask
		// rather than the word before "hunter2", so the real credential came
		// through untouched.
		"stolen creds password hunter2": "stolen creds ******** *******",
	}
	for in, want := range cases {
		if got := redactSecrets(in); got != want {
			t.Errorf("redactSecrets(%q) = %q, want %q", in, got, want)
		}
	}
}
