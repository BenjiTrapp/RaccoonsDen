// Command wlprobe verifies pkg/weblog against real server output.
// A verification harness, not a product surface.
package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"internal/sync-mesh/pkg/weblog"
)

func main() {
	dir := os.Args[1]
	if len(os.Args) > 2 && os.Args[2] == "agents" {
		agentCheck(dir)
		return
	}
	if len(os.Args) > 2 && os.Args[2] == "report" {
		reportCheck(dir)
		return
	}
	if len(os.Args) > 2 && os.Args[2] == "sentry" {
		sentryCheck(dir)
		return
	}
	want := map[string]string{
		"combined.log": "COMBINED_USER", "common.log": "COMMON",
		"vhost.log": "VCOMBINED", "vhost_port.log": "VCOMBINED",
		"timed.log": "APACHE_TIMED", "nginx-combined.log": "COMBINED",
		"nginx-rich.log": "NGINX_RICH", "nginx-tls.log": "NGINX_TLS",
		"nginx-xff.log": "NGINX_XFF", "caddy.log": "CADDY", "squid.log": "SQUID",
		// Genuinely ambiguous: a vhost-first and an XFF-first combined log have
		// the same shape. Detection names the alternative rather than resolving
		// it, so either answer is correct here and the NOTE is the product.
		"redirector.log": "VCOMBINED",
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.log"))
	sort.Strings(files)
	for _, fp := range files {
		base := filepath.Base(fp)
		lines := read(fp)
		// 1. Erkennung
		det, derr := weblog.Detect(lines, time.UTC)
		got := "—"
		if det != nil {
			got = det.Name
		}
		mark := "  "
		if w, ok := want[base]; ok {
			if w == got {
				mark = "✓ "
			} else {
				mark = "✗ "
			}
		}
		fmt.Printf("%s%-20s erkannt=%-15s", mark, base, got)
		if derr != nil {
			fmt.Printf(" FEHLER: %v", trunc(derr.Error(), 90))
		}
		fmt.Println()
		if det == nil || det.Format == nil {
			continue
		}
		// 2. Jede Zeile parsen
		var ok, bad int
		var firstErr string
		var r0 *weblog.Record
		filled := map[string]int{}
		for _, l := range lines {
			if strings.TrimSpace(l) == "" {
				continue
			}
			rec, err := det.Format.Parse(l)
			if err != nil {
				bad++
				if firstErr == "" {
					firstErr = err.Error()
				}
				continue
			}
			if rec == nil {
				continue
			}
			ok++
			if r0 == nil {
				r0 = rec
			}
			count(rec, filled)
		}
		fmt.Printf("    %d geparst, %d gescheitert", ok, bad)
		if firstErr != "" {
			fmt.Printf("  erster Fehler: %s", trunc(firstErr, 80))
		}
		fmt.Println()
		if r0 != nil {
			fmt.Printf("    erste Zeile: host=%s t=%s %s %s?%s %s st=%d b=%d\n",
				r0.Client(), tfmt(r0), r0.Method, r0.URI, r0.Query, r0.Proto, r0.Status, r0.Bytes)
			extra := []string{}
			if r0.VHost != "" {
				extra = append(extra, "vhost="+r0.VHost+":"+r0.Port)
			}
			if r0.RemoteUser != "" {
				extra = append(extra, "user="+r0.RemoteUser)
			}
			if r0.Referer != "" {
				extra = append(extra, "ref="+trunc(r0.Referer, 34))
			}
			if r0.UserAgent != "" {
				extra = append(extra, "ua="+trunc(r0.UserAgent, 34))
			}
			if r0.MIME != "" {
				extra = append(extra, "mime="+r0.MIME)
			}
			if r0.TLSProto != "" {
				extra = append(extra, "tls="+r0.TLSProto+"/"+r0.TLSCipher+"/"+r0.TLSGroup)
			}
			if r0.ServeKnown {
				extra = append(extra, fmt.Sprintf("serve=%v", time.Duration(r0.ServeNanos)))
			}
			if len(r0.XFFHosts) > 0 {
				extra = append(extra, "xff="+strings.Join(r0.XFFHosts, "|"))
			}
			if len(extra) > 0 {
				fmt.Printf("                 %s\n", strings.Join(extra, "  "))
			}
		}
	}
}

func count(r *weblog.Record, m map[string]int) {
	if r.RemoteUser != "" {
		m["user"]++
	}
	if r.TLSProto != "" {
		m["tls"]++
	}
	if len(r.XFFHosts) > 0 {
		m["xff"]++
	}
}
func tfmt(r *weblog.Record) string {
	if !r.TimeKnown {
		return "(keine Zeit)"
	}
	return r.Time.Format("2006-01-02T15:04:05Z07")
}
func read(p string) []string {
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out
}
func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n-1] + "…"
	}
	return s
}
