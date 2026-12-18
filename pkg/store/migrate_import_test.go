//go:build !nosqlite

package store

import (
	"os"
	"path/filepath"
	"testing"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestMigrateEngagementDir(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "audit", "audit.jsonl"),
		`{"ts":"2026-01-01T00:00:00Z","event":"command","peer":"p1","cmd":"whoami","ttps":["T1033"]}`+"\n"+
			`{"ts":"2026-01-02T00:00:00Z","event":"connect","peer":"p2"}`+"\n"+
			`this is not json`+"\n")
	writeFile(t, filepath.Join(dir, "notes", "notebook.jsonl"),
		`{"id":"n1","ts":"2026-01-01T00:00:00Z","text":"note one","tags":["finding"]}`+"\n")
	writeFile(t, filepath.Join(dir, "bluecheck.json"),
		`{"config":{},"results":{"h1":{"hash":"abc","status":"clean","source":"manual"}}}`)

	s := openTemp(t)
	rep, err := s.MigrateEngagementDir(dir)
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if rep.AuditImported != 2 || rep.Skipped != 1 {
		t.Fatalf("audit: imported=%d skipped=%d", rep.AuditImported, rep.Skipped)
	}
	if rep.NotesImported != 1 {
		t.Fatalf("notes: %d", rep.NotesImported)
	}
	if rep.BlueCheckImported != 1 {
		t.Fatalf("bluecheck: %d", rep.BlueCheckImported)
	}
	if n, _ := s.CountAudit(); n != 2 {
		t.Fatalf("audit rows: %d", n)
	}
	if bc, _ := s.BlueChecks(); len(bc) != 1 || bc[0].Hash != "abc" {
		t.Fatalf("bluecheck rows: %+v", bc)
	}

	// Migration flag round-trip.
	if s.Migrated() {
		t.Fatal("Migrated true before MarkMigrated")
	}
	if err := s.MarkMigrated(); err != nil {
		t.Fatalf("mark: %v", err)
	}
	if !s.Migrated() {
		t.Fatal("Migrated false after MarkMigrated")
	}
}

func TestMigrateMissingDirIsClean(t *testing.T) {
	s := openTemp(t)
	rep, err := s.MigrateEngagementDir(filepath.Join(t.TempDir(), "does-not-exist"))
	if err != nil {
		t.Fatalf("missing dir should not error: %v", err)
	}
	if rep.AuditImported != 0 || rep.NotesImported != 0 {
		t.Fatalf("expected empty report, got %+v", rep)
	}
}

func TestImportNmap(t *testing.T) {
	xml := `<?xml version="1.0"?><nmaprun>
	  <host>
	    <address addr="10.0.0.5" addrtype="ipv4"/>
	    <hostnames><hostname name="web01"/></hostnames>
	    <ports>
	      <port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx"/></port>
	      <port protocol="tcp" portid="443"><state state="closed"/><service name="https"/></port>
	    </ports>
	  </host>
	</nmaprun>`
	s := openTemp(t)
	rep, err := s.ImportScan([]byte(xml), "")
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if rep.Format != "nmap" || rep.Findings != 1 || rep.Hosts != 1 || rep.Skipped != 1 {
		t.Fatalf("report: %+v", rep)
	}
	rf, _ := s.ReportFindings()
	if len(rf) != 1 || rf[0].Severity != "info" {
		t.Fatalf("findings: %+v", rf)
	}
}

func TestImportNuclei(t *testing.T) {
	jsonl := `{"template-id":"cve-2021-1234","host":"https://x","matched-at":"https://x/a","info":{"name":"Bad","severity":"high","description":"boom"}}` + "\n" +
		`not json` + "\n" +
		`{"template-id":"tech-detect","host":"https://x","info":{"name":"Tech","severity":"info"}}`
	s := openTemp(t)
	rep, err := s.ImportScan([]byte(jsonl), "")
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if rep.Format != "nuclei" || rep.Findings != 2 || rep.Skipped != 1 {
		t.Fatalf("report: %+v", rep)
	}
}

func TestImportNessus(t *testing.T) {
	x := `<NessusClientData_v2><Report name="r"><ReportHost name="10.0.0.9">
	  <ReportItem severity="3" pluginName="Old SSL" port="443" protocol="tcp"><synopsis>weak</synopsis><description>desc</description><solution>upgrade</solution></ReportItem>
	  <ReportItem severity="0" pluginName="Info" port="0" protocol="tcp"><synopsis>fyi</synopsis></ReportItem>
	</ReportHost></Report></NessusClientData_v2>`
	s := openTemp(t)
	rep, err := s.ImportScan([]byte(x), "")
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if rep.Format != "nessus" || rep.Findings != 1 || rep.Skipped != 1 {
		t.Fatalf("report: %+v", rep)
	}
	rf, _ := s.ReportFindings()
	if rf[0].Severity != "high" {
		t.Fatalf("severity: %s", rf[0].Severity)
	}
}

func TestImportBurp(t *testing.T) {
	x := `<issues><issue><name>XSS</name><host>http://x</host><path>/q</path><severity>High</severity>` +
		`<issueBackground>&lt;p&gt;bg&lt;/p&gt;</issueBackground><issueDetail>detail</issueDetail></issue></issues>`
	s := openTemp(t)
	rep, err := s.ImportScan([]byte(x), "")
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if rep.Format != "burp" || rep.Findings != 1 {
		t.Fatalf("report: %+v", rep)
	}
	rf, _ := s.ReportFindings()
	if rf[0].Severity != "high" || rf[0].Background != "bg" {
		t.Fatalf("finding: %+v", rf[0])
	}
}
