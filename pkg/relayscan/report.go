package relayscan

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// WriteJSON writes findings as indented JSON.
func WriteJSON(w io.Writer, findings []Finding) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(findings)
}

// WriteCSV writes one row per host: host, severity, relayable, smb signing,
// http NTLM, coercion vectors.
func WriteCSV(w io.Writer, findings []Finding) error {
	cw := csv.NewWriter(w)
	defer cw.Flush()
	if err := cw.Write([]string{"host", "severity", "relayable", "smb_signing_required", "http_ntlm", "coercion"}); err != nil {
		return err
	}
	for _, f := range findings {
		smb := "n/a"
		if f.SMB != nil {
			smb = fmt.Sprintf("%t", f.SMB.SigningRequired)
		}
		http := "no"
		if len(f.HTTP) > 0 {
			http = "yes"
		}
		var vecs []string
		for _, c := range f.Coercion {
			vecs = append(vecs, string(c.Vector))
		}
		row := []string{
			f.Host, f.Severity.String(), fmt.Sprintf("%t", f.Relayable),
			smb, http, strings.Join(vecs, "|"),
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	return cw.Error()
}

// WriteMarkdown writes a human-readable report grouped by severity, including an
// explicit "documented gaps" section so unconfirmed/not-probed items are never
// mistaken for clean results.
func WriteMarkdown(w io.Writer, findings []Finding) error {
	var b strings.Builder
	b.WriteString("# NTLM Relay Reconnaissance\n\n")

	relayable := 0
	for _, f := range findings {
		if f.Relayable {
			relayable++
		}
	}
	fmt.Fprintf(&b, "%d hosts scanned, **%d relayable**.\n\n", len(findings), relayable)

	b.WriteString("| Host | Severity | Relayable | Signal |\n|---|---|---|---|\n")
	for _, f := range findings {
		if f.Severity == SevNone {
			continue
		}
		fmt.Fprintf(&b, "| %s | %s | %t | %s |\n",
			f.Host, f.Severity, f.Relayable, strings.Join(f.Reasons, "; "))
	}

	var gaps []string
	seen := map[string]bool{}
	for _, f := range findings {
		for _, g := range f.Gaps {
			if !seen[g] {
				seen[g] = true
				gaps = append(gaps, fmt.Sprintf("%s: %s", f.Host, g))
			}
		}
	}
	if len(gaps) > 0 {
		b.WriteString("\n## Documented gaps (not probed / not confirmed)\n\n")
		for _, g := range gaps {
			fmt.Fprintf(&b, "- %s\n", g)
		}
	}

	_, err := io.WriteString(w, b.String())
	return err
}

// WriteTargetList writes an ntlmrelayx-style target list: one relayable target
// per line, protocol-prefixed (smb://host, http(s)://…). Feed directly to a
// relay engine (pkg/relay or impacket ntlmrelayx).
func WriteTargetList(w io.Writer, findings []Finding) error {
	for _, f := range findings {
		if !f.Relayable {
			continue
		}
		if f.SMB != nil && f.SMB.Relayable() {
			if _, err := fmt.Fprintf(w, "smb://%s\n", f.Host); err != nil {
				return err
			}
		}
		for _, h := range f.HTTP {
			if _, err := fmt.Fprintf(w, "%s\n", h.URL); err != nil {
				return err
			}
		}
	}
	return nil
}
