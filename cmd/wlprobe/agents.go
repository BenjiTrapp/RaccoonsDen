package main

import (
	"bufio"
	"fmt"
	"os"
	"sort"
	"time"

	"internal/sync-mesh/pkg/weblog"
)

// agentCheck classifies every distinct user agent in the corpus.
func agentCheck(dir string) {
	seen := map[string]bool{}
	for _, name := range []string{"combined.log", "nginx-combined.log", "caddy.log"} {
		f, err := os.Open(dir + "/" + name)
		if err != nil {
			continue
		}
		var lines []string
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			lines = append(lines, sc.Text())
		}
		f.Close()
		d, err := weblog.Detect(lines, time.UTC)
		if err != nil {
			continue
		}
		for _, l := range lines {
			r, e := d.Format.Parse(l)
			if e != nil || r == nil || r.UserAgent == "" {
				continue
			}
			seen[r.UserAgent] = true
		}
	}
	var uas []string
	for u := range seen {
		uas = append(uas, u)
	}
	sort.Strings(uas)
	fmt.Printf("── %d verschiedene User-Agents im Korpus\n", len(uas))
	for _, u := range uas {
		a := weblog.ClassifyAgent(u, true)
		fmt.Printf("  %-9s %-22s %-26s %s\n", a.Class, a.Browser, a.OS, trunc(u, 54))
	}
}
