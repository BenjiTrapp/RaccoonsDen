//go:build !nosqlite

package store

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html"
	"strings"
)

// ImportScan detects the scanner format from the raw bytes and imports its
// findings into report_findings. Supported: Nmap XML, Nessus (.nessus) XML,
// Nuclei JSONL, Burp XML. format may be "" (auto-detect) or one of
// nmap|nessus|nuclei|burp to force it.
//
// Imported findings land in status "draft" so the operator curates before they
// reach a report. Nmap open ports become low/info inventory findings (no
// vuln data in an Nmap scan); Nessus/Nuclei/Burp carry real severities.
func (s *Store) ImportScan(data []byte, format string) (ImportReport, error) {
	if format == "" {
		format = detectScanFormat(data)
	}
	switch format {
	case "nmap":
		return s.importNmap(data)
	case "nessus":
		return s.importNessus(data)
	case "nuclei":
		return s.importNuclei(data)
	case "burp":
		return s.importBurp(data)
	default:
		return ImportReport{}, fmt.Errorf("store: unrecognised scan format (want nmap|nessus|nuclei|burp)")
	}
}

// detectScanFormat sniffs the payload. Nuclei is JSONL (starts with '{');
// the XML dialects are told apart by their root/marker elements.
func detectScanFormat(data []byte) string {
	trim := bytes.TrimSpace(data)
	if len(trim) == 0 {
		return ""
	}
	if trim[0] == '{' || trim[0] == '[' {
		return "nuclei"
	}
	head := string(trim)
	if len(head) > 4096 {
		head = head[:4096]
	}
	switch {
	case strings.Contains(head, "<NessusClientData") || strings.Contains(head, "<Report ") && strings.Contains(head, "ReportHost"):
		return "nessus"
	case strings.Contains(head, "<issues") || strings.Contains(head, "<issue>"):
		return "burp"
	case strings.Contains(head, "<nmaprun"):
		return "nmap"
	}
	return ""
}

// ── Nmap XML ──────────────────────────────────────────────────────────────

func (s *Store) importNmap(data []byte) (ImportReport, error) {
	var run struct {
		Hosts []struct {
			Address []struct {
				Addr string `xml:"addr,attr"`
				Type string `xml:"addrtype,attr"`
			} `xml:"address"`
			Hostnames []struct {
				Name string `xml:"name,attr"`
			} `xml:"hostnames>hostname"`
			Ports []struct {
				Protocol string `xml:"protocol,attr"`
				PortID   string `xml:"portid,attr"`
				State    struct {
					State string `xml:"state,attr"`
				} `xml:"state"`
				Service struct {
					Name    string `xml:"name,attr"`
					Product string `xml:"product,attr"`
					Version string `xml:"version,attr"`
				} `xml:"service"`
			} `xml:"ports>port"`
		} `xml:"host"`
	}
	if err := xml.Unmarshal(data, &run); err != nil {
		return ImportReport{Format: "nmap"}, fmt.Errorf("nmap xml: %w", err)
	}
	rep := ImportReport{Format: "nmap"}
	for _, h := range run.Hosts {
		addr := firstIPv4(h.Address)
		name := ""
		if len(h.Hostnames) > 0 {
			name = h.Hostnames[0].Name
		}
		host := strings.TrimSpace(addr + " " + name)
		if host == "" {
			host = "unknown-host"
		}
		var openPorts []string
		for _, p := range h.Ports {
			if p.State.State != "open" {
				rep.Skipped++
				continue
			}
			svc := strings.TrimSpace(p.Service.Name + " " + p.Service.Product + " " + p.Service.Version)
			openPorts = append(openPorts, strings.TrimSpace(p.PortID+"/"+p.Protocol+" "+svc))
		}
		if len(openPorts) == 0 {
			continue
		}
		rep.Hosts++
		_, err := s.AddReportFinding(ReportFinding{
			Title:       "Open service inventory: " + host,
			Category:    "reconnaissance",
			Severity:    "info",
			Observation: "Open ports discovered by Nmap:\n" + strings.Join(openPorts, "\n"),
			Affected:    host,
			Status:      "draft",
		})
		if err != nil {
			return rep, err
		}
		rep.Findings++
	}
	return rep, nil
}

func firstIPv4(addrs []struct {
	Addr string `xml:"addr,attr"`
	Type string `xml:"addrtype,attr"`
}) string {
	for _, a := range addrs {
		if a.Type == "ipv4" {
			return a.Addr
		}
	}
	if len(addrs) > 0 {
		return addrs[0].Addr
	}
	return ""
}

// ── Nessus (.nessus) XML ────────────────────────────────────────────────

func (s *Store) importNessus(data []byte) (ImportReport, error) {
	var doc struct {
		Report struct {
			Hosts []struct {
				Name  string `xml:"name,attr"`
				Items []struct {
					Severity    int    `xml:"severity,attr"`
					PluginName  string `xml:"pluginName,attr"`
					Port        string `xml:"port,attr"`
					Protocol    string `xml:"protocol,attr"`
					Synopsis    string `xml:"synopsis"`
					Description string `xml:"description"`
					Solution    string `xml:"solution"`
					PluginOut   string `xml:"plugin_output"`
				} `xml:"ReportItem"`
			} `xml:"ReportHost"`
		} `xml:"Report"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return ImportReport{Format: "nessus"}, fmt.Errorf("nessus xml: %w", err)
	}
	rep := ImportReport{Format: "nessus"}
	for _, h := range doc.Report.Hosts {
		rep.Hosts++
		for _, it := range h.Items {
			if it.Severity == 0 { // informational — skip to keep the report signal-heavy
				rep.Skipped++
				continue
			}
			affected := h.Name
			if it.Port != "" && it.Port != "0" {
				affected += ":" + it.Port + "/" + it.Protocol
			}
			_, err := s.AddReportFinding(ReportFinding{
				Title:       it.PluginName,
				Category:    "vulnerability",
				Severity:    nessusSeverity(it.Severity),
				Background:  strings.TrimSpace(it.Synopsis),
				Observation: strings.TrimSpace(it.Description + "\n\n" + it.PluginOut),
				Affected:    affected,
				Remediation: strings.TrimSpace(it.Solution),
				Status:      "draft",
			})
			if err != nil {
				return rep, err
			}
			rep.Findings++
		}
	}
	return rep, nil
}

func nessusSeverity(n int) string {
	switch n {
	case 4:
		return "critical"
	case 3:
		return "high"
	case 2:
		return "medium"
	case 1:
		return "low"
	default:
		return "info"
	}
}

// ── Nuclei JSONL ───────────────────────────────────────────────────────

func (s *Store) importNuclei(data []byte) (ImportReport, error) {
	rep := ImportReport{Format: "nuclei"}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev struct {
			TemplateID string `json:"template-id"`
			Host       string `json:"host"`
			MatchedAt  string `json:"matched-at"`
			Type       string `json:"type"`
			Info       struct {
				Name        string `json:"name"`
				Severity    string `json:"severity"`
				Description string `json:"description"`
				Remediation string `json:"remediation"`
			} `json:"info"`
		}
		if json.Unmarshal(line, &ev) != nil {
			rep.Skipped++
			continue
		}
		affected := ev.MatchedAt
		if affected == "" {
			affected = ev.Host
		}
		title := ev.Info.Name
		if title == "" {
			title = ev.TemplateID
		}
		_, err := s.AddReportFinding(ReportFinding{
			Title:       title,
			Category:    "vulnerability",
			Severity:    normSeverity(ev.Info.Severity),
			Observation: strings.TrimSpace(ev.Info.Description),
			Affected:    affected,
			Remediation: strings.TrimSpace(ev.Info.Remediation),
			Evidence:    "nuclei template: " + ev.TemplateID,
			Status:      "draft",
		})
		if err != nil {
			return rep, err
		}
		rep.Findings++
	}
	return rep, sc.Err()
}

// ── Burp Suite XML ───────────────────────────────────────────────────────

func (s *Store) importBurp(data []byte) (ImportReport, error) {
	var doc struct {
		Issues []struct {
			Name            string `xml:"name"`
			Host            string `xml:"host"`
			Path            string `xml:"path"`
			Severity        string `xml:"severity"`
			IssueBackground string `xml:"issueBackground"`
			IssueDetail     string `xml:"issueDetail"`
			RemediationBg   string `xml:"remediationBackground"`
		} `xml:"issue"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return ImportReport{Format: "burp"}, fmt.Errorf("burp xml: %w", err)
	}
	rep := ImportReport{Format: "burp"}
	hosts := map[string]bool{}
	for _, is := range doc.Issues {
		affected := strings.TrimSpace(is.Host + is.Path)
		hosts[is.Host] = true
		_, err := s.AddReportFinding(ReportFinding{
			Title:       is.Name,
			Category:    "web",
			Severity:    normSeverity(is.Severity),
			Background:  stripHTML(is.IssueBackground),
			Observation: stripHTML(is.IssueDetail),
			Affected:    affected,
			Remediation: stripHTML(is.RemediationBg),
			Status:      "draft",
		})
		if err != nil {
			return rep, err
		}
		rep.Findings++
	}
	rep.Hosts = len(hosts)
	return rep, nil
}

// normSeverity maps free-form scanner severities to our canonical set.
func normSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium", "moderate":
		return "medium"
	case "low":
		return "low"
	case "info", "information", "informational":
		return "info"
	default:
		return "medium"
	}
}

// stripHTML removes Burp's HTML markup for plain-text storage (best-effort).
func stripHTML(s string) string {
	var b strings.Builder
	inTag := false
	for _, r := range s {
		switch {
		case r == '<':
			inTag = true
		case r == '>':
			inTag = false
		case !inTag:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(html.UnescapeString(b.String()))
}
