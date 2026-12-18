package vulnintel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestSearchSploitusMapping locks the sploitus field mapping to the real API
// schema (verified live): title = concise headline, type = upstream origin,
// source = the full body dump (the "wall"), cve_list = authoritative CVEs.
// Regression guard: the body must land in Detail (folded in the UI), NOT in
// Author (which previously rendered the whole wall inline as the meta line).
func TestSearchSploitusMapping(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"exploits":[{` +
			`"id":"EDB-ID:48212","href":"https://sploitus.com/x","title":"Centos WebPanel 7 - 'term' SQL Injection",` +
			`"type":"exploitdb","published":"2020-03-03","description":"CWP term SQLi",` +
			`"source":"## https://sploitus.com/exploit?id=EDB-ID:48212\n# Exploit Title: Centos WebPanel 7\n# CVE : CVE-2020-10230\n# Payload: term=a' OR SLEEP(5)-- JCpP",` +
			`"score":9.8,"cve_list":["CVE-2020-10230"]}]}`))
	}))
	defer srv.Close()

	old := sploitusURL
	sploitusURL = srv.URL
	defer func() { sploitusURL = old }()

	got, err := searchSploitus(context.Background(), ExploitOptions{
		Query: "centos webpanel", Limit: 10, HTTPClient: http.DefaultClient,
	})
	if err != nil {
		t.Fatalf("searchSploitus: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("want 1 result, got %d", len(got))
	}
	e := got[0]
	if e.Title != "Centos WebPanel 7 - 'term' SQL Injection" {
		t.Errorf("title should be the concise headline, got %q", e.Title)
	}
	if e.Author != "" {
		t.Errorf("Author must NOT carry the body wall (regression), got %q", e.Author)
	}
	if !strings.Contains(e.Detail, "# Payload:") || !strings.HasPrefix(e.Detail, "##") {
		t.Errorf("body dump should be folded into Detail, got %q", e.Detail)
	}
	if e.Type != "exploitdb" {
		t.Errorf("Type should carry the upstream origin, got %q", e.Type)
	}
	if len(e.CVEs) != 1 || e.CVEs[0] != "CVE-2020-10230" {
		t.Errorf("CVEs should come from cve_list, got %v", e.CVEs)
	}
	if e.Note != "CWP term SQLi" {
		t.Errorf("Note should carry the short description, got %q", e.Note)
	}
}

// TestSplitSploitusEntry covers the real-world case where sploitus packs the
// entire Exploit-DB header (a "## <url>" link + "# Field: value" comment lines)
// onto one line as the title. The headline must be carved off cleanly and the
// remainder handed over as detail (starting at the first comment marker).
func TestSplitSploitusEntry(t *testing.T) {
	raw := "Centos WebPanel 7 - 'term' SQL Injection ## https://sploitus.com/exploit?id=EXPLOITPACK:9EE70CAA # Exploit Title: Centos WebPanel 7 - 'term' SQL Injection # Date: 2020-03-03 # CVE : CVE-2020-10230 # Payload: https://x:2031/a?term=a' OR SLEEP(5)-- JCpP"
	title, detail := splitSploitusEntry(raw)
	if title != "Centos WebPanel 7 - 'term' SQL Injection" {
		t.Fatalf("title = %q", title)
	}
	if detail == "" || detail[0] != '#' {
		t.Fatalf("detail should start at the first comment marker, got %q", detail)
	}
	// The CVE must still be discoverable from the combined text (title+detail).
	cves := findCVEs(title + " " + detail)
	if len(cves) != 1 || cves[0] != "CVE-2020-10230" {
		t.Fatalf("cves = %v, want [CVE-2020-10230]", cves)
	}
}

// TestSplitSploitusEntryPlain leaves an ordinary, structure-free title alone.
func TestSplitSploitusEntryPlain(t *testing.T) {
	title, detail := splitSploitusEntry("  Apache Struts RCE PoC  ")
	if title != "Apache Struts RCE PoC" || detail != "" {
		t.Fatalf("plain title split wrongly: title=%q detail=%q", title, detail)
	}
}

// TestSplitSploitusEntryCaps bounds a pathological headline and detail so a
// full source-code paste cannot bloat the payload or the list row.
func TestSplitSploitusEntryCaps(t *testing.T) {
	long := ""
	for i := 0; i < 500; i++ {
		long += "A"
	}
	body := ""
	for i := 0; i < 20000; i++ {
		body += "B"
	}
	title, detail := splitSploitusEntry(long + " # dump: " + body)
	if len([]rune(title)) > 181 { // 180 + the ellipsis rune
		t.Fatalf("title not capped: %d runes", len([]rune(title)))
	}
	if len(detail) > 8100 {
		t.Fatalf("detail not capped: %d bytes", len(detail))
	}
}
