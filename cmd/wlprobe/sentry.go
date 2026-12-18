package main

import (
	"bufio"
	"fmt"
	"os"
	"time"

	"internal/sync-mesh/pkg/weblog"
)

func sentryCheck(path string) {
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

	// Das Redirector-Format: XFF zuerst, dann der Socket-Peer, Referer, Agent.
	fm, err := weblog.Compile(`~h{, } %h %^ %^ [%d:%t %^] "%r" %s %b "%R" "%u"`,
		"%d/%b/%Y", "%H:%M:%S", "", time.UTC)
	if err != nil {
		fmt.Println("compile:", err)
		return
	}

	prof := &weblog.BeaconProfile{
		Endpoints: []string{"/api/v2/telemetry"},
		UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
			"(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		PollMinMs: 300, PollMaxMs: 1500, JitterPct: 0,
		Host: "wl-nginx",
	}
	s := weblog.NewSentry(fm, prof)
	for _, l := range lines {
		s.AddLine(l)
	}
	rep := s.Report()
	fmt.Printf("══ Redirector-Prüfung: %d Treffer auf Callback-URIs, %d andere, %d Adressen\n",
		rep.BeaconHits, rep.OtherHits, rep.Clients)
	for _, fd := range rep.Findings {
		fmt.Printf("\n  [%s] %s\n", fd.Severity, fd.Kind)
		fmt.Printf("     %s\n", fd.What)
		fmt.Printf("     warum: %.150s\n", fd.Why)
		for _, c := range fd.Confirm {
			fmt.Printf("     bestätigen: %.130s\n", c)
		}
	}
	fmt.Println()
	for _, sk := range rep.SkippedChecks {
		fmt.Printf("  übersprungen: %.130s\n", sk)
	}
	for _, n := range rep.Notes {
		fmt.Printf("  note: %.130s\n", n)
	}
}
