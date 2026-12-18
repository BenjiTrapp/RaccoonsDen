package main

import (
	"bufio"
	"fmt"
	"os"
	"time"

	"internal/sync-mesh/pkg/weblog"
)

func reportCheck(path string) {
	f, err := os.Open(path)
	if err != nil {
		fmt.Println(err)
		return
	}
	var lines []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	f.Close()
	d, err := weblog.Detect(lines, time.UTC)
	if err != nil {
		fmt.Println("detect:", err)
		return
	}
	an, err := weblog.NewAnalyzer(d.Format, weblog.Options{Loc: time.UTC, MaxItems: 6})
	if err != nil {
		fmt.Println(err)
		return
	}
	for _, l := range lines {
		an.AddLine(l)
	}
	rep := an.Report()
	g := rep.General
	fmt.Printf("══ %s als %s (geprüft=%v)\n", path, g.Format, g.FormatVerified)
	fmt.Printf("   %d Anfragen (%d gültig, %d ungültig), %d Besucher, %d Hosts, %d Dateien, %d statisch, %d 404er\n",
		g.TotalRequests, g.ValidRequests, g.InvalidRequests, g.UniqueVisitors, g.UniqueHosts,
		g.RequestedFiles, g.StaticFiles, g.NotFound)
	fmt.Printf("   %d Crawler-Treffer, %d Bytes, Zeitraum %s … %s\n",
		g.CrawlerHits, g.Bandwidth, tf(g.First), tf(g.Last))
	for _, p := range rep.Panels {
		if !p.Available {
			fmt.Printf("   ── %-26s NICHT VERFÜGBAR: %.72s…\n", p.Title, p.Why)
			continue
		}
		if p.Total == 0 {
			continue
		}
		fmt.Printf("   ── %-26s %d Zeilen, %d Treffer\n", p.Title, p.Total, p.Hits)
		for i, it := range p.Items {
			if i >= 4 {
				break
			}
			extra := ""
			if it.AvgNanos > 0 {
				extra = fmt.Sprintf(" avg=%v", time.Duration(it.AvgNanos))
			}
			if len(it.Methods) > 0 {
				extra += fmt.Sprintf(" %v", it.Methods)
			}
			fmt.Printf("      %6d %5.1f%% %4dv  %-46s%s\n", it.Hits, it.HitsPct, it.Visitors, trunc(it.Key, 46), extra)
			for j, c := range it.Children {
				if j >= 2 {
					break
				}
				fmt.Printf("             └ %4d  %s\n", c.Hits, trunc(c.Key, 56))
			}
		}
	}
	for _, n := range rep.Notes {
		fmt.Printf("   note: %.118s\n", n)
	}
}

func tf(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.Format("15:04:05")
}
