package relayscan

import (
	"strings"
	"testing"
)

func sampleFindings() []Finding {
	return []Finding{
		{
			Host:      "10.0.0.5",
			SMB:       &SMB2Result{DialectRevision: 0x0311, SigningEnabled: true, SigningRequired: false},
			Relayable: true,
			Severity:  SevHigh,
			SevLabel:  "HIGH",
			Reasons:   []string{"SMB2 signing NOT required → SMB relay target"},
			Coercion:  []CoercionSignal{{Vector: VecSMB, Present: true}},
		},
		{
			Host:      "intranet.corp",
			HTTP:      []*HTTPResult{{URL: "http://intranet.corp/", NTLM: true}},
			Relayable: true,
			Severity:  SevMedium,
			SevLabel:  "MEDIUM",
			Reasons:   []string{"HTTP NTLM endpoint http://intranet.corp/ → relayable pending EPA"},
			Gaps:      []string{"EPA/channel-binding enforcement at http://intranet.corp/ not confirmed remotely"},
		},
		{
			Host:     "dc01.corp",
			SMB:      &SMB2Result{SigningRequired: true},
			Severity: SevNone,
		},
	}
}

func TestWriteTargetList(t *testing.T) {
	var b strings.Builder
	if err := WriteTargetList(&b, sampleFindings()); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.Contains(out, "smb://10.0.0.5") {
		t.Fatalf("target list missing SMB relay target:\n%s", out)
	}
	if !strings.Contains(out, "http://intranet.corp/") {
		t.Fatalf("target list missing HTTP relay target:\n%s", out)
	}
	if strings.Contains(out, "dc01.corp") {
		t.Fatalf("non-relayable host leaked into target list:\n%s", out)
	}
}

func TestWriteMarkdownIncludesGaps(t *testing.T) {
	var b strings.Builder
	if err := WriteMarkdown(&b, sampleFindings()); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.Contains(out, "2 relayable") {
		t.Fatalf("markdown summary wrong:\n%s", out)
	}
	if !strings.Contains(out, "Documented gaps") || !strings.Contains(out, "EPA") {
		t.Fatalf("markdown missing gaps section:\n%s", out)
	}
	// A SevNone host must not appear in the table.
	if strings.Contains(out, "dc01.corp") {
		t.Fatalf("SevNone host leaked into markdown table:\n%s", out)
	}
}

func TestWriteCSV(t *testing.T) {
	var b strings.Builder
	if err := WriteCSV(&b, sampleFindings()); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.Contains(out, "host,severity,relayable") {
		t.Fatalf("csv header missing:\n%s", out)
	}
	if !strings.Contains(out, "10.0.0.5,HIGH,true,false") {
		t.Fatalf("csv relayable row wrong:\n%s", out)
	}
}

func TestWriteJSON(t *testing.T) {
	var b strings.Builder
	if err := WriteJSON(&b, sampleFindings()); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.Contains(out, `"severity": "HIGH"`) {
		t.Fatalf("json severity label missing:\n%s", out)
	}
}
