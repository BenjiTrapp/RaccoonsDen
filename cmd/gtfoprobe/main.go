// Command gtfoprobe runs every GTFOBins template in the table against the REAL
// binary and reports which ones actually produce root.
//
// A verification harness, not a product surface. It exists because a table of
// shell templates that nobody executes is a table of guesses: the first run of
// this found that every ENVIRON[]-style template is broken under sudo, because
// sudo strips the environment the template reads from.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"internal/sync-mesh/pkg/privesc"
)

const proof = "id -u; id -un"

func main() {
	mode := "sudo"
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	var ok, bad, miss int
	for _, g := range privesc.GTFObins {
		var tmpl, label, bin string
		switch mode {
		case "sudo":
			tmpl, label, bin = g.Sudo, "sudo", g.Bin
		case "suid":
			tmpl, label, bin = g.SUID, "suid", "suid-"+g.Bin
		case "cap":
			// A CAP-ONLY copy: no setuid bit. ruby refuses -e under setuid but
			// not under a file capability, and a binary carrying both reports
			// the capability vector as broken when it is not.
			tmpl, label, bin = g.Cap, "cap", "cap-"+g.Bin
		}
		if tmpl == "" {
			continue
		}
		if _, err := exec.LookPath(bin); err != nil {
			fmt.Printf("  —  %-10s %-5s nicht installiert (%s)\n", g.Bin, label, bin)
			miss++
			continue
		}
		full := tmpl
		if mode == "sudo" {
			// The ENGINE's own expansion, not a prefix of our own: prefixing
			// is exactly the bug this harness found, and a harness that keeps
			// doing it would keep hiding it.
			full = privesc.ExpandSudo(tmpl)
		} else {
			// Replace the plain binary name with the lab's SUID copy.
			full = strings.Replace(tmpl, g.Bin, bin, 1)
		}
		out, err := run(full)
		clean := strings.ReplaceAll(strings.TrimSpace(out), "\n", " ")
		switch {
		case strings.Contains(out, "root") && strings.Contains(out, "0"):
			fmt.Printf("  ✓  %-10s %-5s %s\n", g.Bin, label, clean)
			ok++
		default:
			why := clean
			if err != nil && clean == "" {
				why = err.Error()
			}
			if why == "" {
				why = "(keine Ausgabe — Vorlage lief, lieferte nichts)"
			}
			fmt.Printf("  ✗  %-10s %-5s %.110s\n", g.Bin, label, why)
			bad++
		}
	}
	fmt.Printf("\n  %s: %d bestätigt root, %d gescheitert, %d nicht installiert\n", mode, ok, bad, miss)
}

func run(tmpl string) (string, error) {
	c := exec.Command("/bin/sh", "-c", privesc.ExpandTemplateForTest(tmpl, proof))
	c.Env = append(os.Environ(), privesc.EnvCmd+"="+proof)
	done := make(chan struct{})
	var out []byte
	var err error
	go func() { out, err = c.CombinedOutput(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		if c.Process != nil {
			_ = c.Process.Kill()
		}
		return "", fmt.Errorf("Zeitüberschreitung (10s) — interaktive Vorlage?")
	}
	return string(out), err
}
