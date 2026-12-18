package recon

import (
	"context"
	"strings"
	"testing"
)

// fakeWinRMExecutor records the shell+command it was asked to run and returns a
// canned result, so the pure WQL engine can be exercised with no network.
type fakeWinRMExecutor struct {
	gotShell WinRMShell
	gotCmd   string
	res      ExecResult
	err      error
}

func (f *fakeWinRMExecutor) Run(_ context.Context, shell WinRMShell, command string) (ExecResult, error) {
	f.gotShell = shell
	f.gotCmd = command
	return f.res, f.err
}

// Every canned query must use single-quoted WQL literals only (no double quote)
// and must build into valid PowerShell in every format, so the double-quote-wrap
// invariant in buildWQLPowerShell holds. Namespaces must be quote-free.
func TestCannedWQLInvariants(t *testing.T) {
	seen := map[string]bool{}
	for _, q := range cannedWQL {
		if q.Name == "" || q.Query == "" || q.Category == "" || q.Desc == "" {
			t.Errorf("canned query %q has an empty required field", q.Name)
		}
		if seen[q.Name] {
			t.Errorf("duplicate canned query name %q", q.Name)
		}
		seen[q.Name] = true
		if strings.Contains(q.Query, "\"") {
			t.Errorf("canned query %q contains a double quote (breaks PS wrap): %s", q.Name, q.Query)
		}
		if !strings.Contains(strings.ToUpper(q.Query), "SELECT ") || !strings.Contains(strings.ToUpper(q.Query), " FROM ") {
			t.Errorf("canned query %q is not a SELECT ... FROM ...: %s", q.Name, q.Query)
		}
		if strings.ContainsAny(q.Namespace, "'\"") {
			t.Errorf("canned query %q has an invalid namespace %q", q.Name, q.Namespace)
		}
		for _, f := range []WQLFormat{WQLJSON, WQLList, WQLTable, WQLCSV, WQLCount} {
			if _, err := buildWQLPowerShell(q.Namespace, q.Query, f); err != nil {
				t.Errorf("canned query %q fails to build in format %s: %v", q.Name, f, err)
			}
		}
	}
	if _, ok := LookupWQL("AV"); !ok { // case-insensitive lookup
		t.Errorf("LookupWQL should be case-insensitive")
	}
	if _, ok := LookupWQL("nope"); ok {
		t.Errorf("LookupWQL returned a hit for a bogus name")
	}
}

func TestBuildWQLPowerShell(t *testing.T) {
	cmd, err := buildWQLPowerShell(`root\SecurityCenter2`, "SELECT displayName FROM AntiVirusProduct", WQLJSON)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	// Namespace single-quoted, query double-quoted, JSON pipeline present.
	for _, want := range []string{
		"Get-CimInstance -Namespace 'root\\SecurityCenter2'",
		"-Query \"SELECT displayName FROM AntiVirusProduct\"",
		"-ErrorAction Stop",
		"ConvertTo-Json",
	} {
		if !strings.Contains(cmd, want) {
			t.Errorf("built command missing %q\ngot: %s", want, cmd)
		}
	}

	// A raw query carrying a double quote must be rejected (would break the wrap).
	if _, err := buildWQLPowerShell("", `SELECT * FROM Win32_Service WHERE Name="x"`, WQLJSON); err == nil {
		t.Errorf("expected rejection of a double-quoted WQL query")
	}
	// Empty query rejected.
	if _, err := buildWQLPowerShell("", "   ", WQLJSON); err == nil {
		t.Errorf("expected rejection of an empty query")
	}
	// A namespace with a quote is rejected.
	if _, err := buildWQLPowerShell("root\\bad'ns", "SELECT * FROM X", WQLJSON); err == nil {
		t.Errorf("expected rejection of a quoted namespace")
	}
	// Format selection.
	for f, want := range map[WQLFormat]string{
		WQLList:  "Format-List",
		WQLTable: "Format-Table",
		WQLCSV:   "ConvertTo-Csv",
		WQLCount: "Measure-Object",
	} {
		cmd, err := buildWQLPowerShell("", "SELECT * FROM Win32_Process", f)
		if err != nil {
			t.Fatalf("build %s: %v", f, err)
		}
		if !strings.Contains(cmd, want) {
			t.Errorf("format %s: missing %q in %s", f, want, cmd)
		}
	}
}

func TestRunWQL(t *testing.T) {
	fe := &fakeWinRMExecutor{res: ExecResult{Stdout: `{"Name":"box"}`, ExitCode: 0}}
	rep := RunWQL(context.Background(), WQLConfig{
		Host:      "10.0.0.5",
		QueryName: "host",
		Namespace: DefaultWQLNamespace,
		Query:     "SELECT Name FROM Win32_ComputerSystem",
		Format:    WQLJSON,
	}, fe)

	if fe.gotShell != ShellPowerShell {
		t.Errorf("WQL must run in PowerShell, got %q", fe.gotShell)
	}
	if !strings.Contains(fe.gotCmd, "Get-CimInstance") {
		t.Errorf("executor did not receive a Get-CimInstance command: %s", fe.gotCmd)
	}
	if !rep.Succeeded || rep.ExitCode != 0 {
		t.Errorf("expected success, got succeeded=%v exit=%d err=%q", rep.Succeeded, rep.ExitCode, rep.Error)
	}
	if rep.Port != 5985 || rep.Transport != "http" {
		t.Errorf("default port/transport wrong: %d/%s", rep.Port, rep.Transport)
	}
	if rep.Rows != `{"Name":"box"}` {
		t.Errorf("rows not carried through: %q", rep.Rows)
	}
	if rep.PSCommand == "" {
		t.Errorf("PSCommand should be surfaced for transparency")
	}
	if len(rep.RestGaps) == 0 {
		t.Errorf("RestGaps must be surfaced (honesty contract)")
	}
	if !strings.Contains(strings.Join(rep.RestGaps, " "), "DCOM") {
		t.Errorf("RestGaps must document the WMI/DCOM transport gap")
	}

	// HTTPS default port.
	rep = RunWQL(context.Background(), WQLConfig{Host: "h", HTTPS: true, Query: "SELECT * FROM X"}, fe)
	if rep.Port != 5986 || rep.Transport != "https" {
		t.Errorf("https default wrong: %d/%s", rep.Port, rep.Transport)
	}

	// A build error (double-quoted raw query) must surface as rep.Error without
	// ever invoking the executor.
	fe2 := &fakeWinRMExecutor{}
	rep = RunWQL(context.Background(), WQLConfig{Host: "h", Query: `SELECT * FROM X WHERE a="b"`}, fe2)
	if rep.Error == "" {
		t.Errorf("expected a build error to surface")
	}
	if fe2.gotCmd != "" {
		t.Errorf("executor must not run when the query fails to build")
	}
}

func TestWQLCatalogText(t *testing.T) {
	txt := WQLCatalogText()
	for _, want := range []string{"av", "vm-detect", "wmi-persist-filters", "Raw WQL", "--format"} {
		if !strings.Contains(txt, want) {
			t.Errorf("catalog text missing %q", want)
		}
	}
}
