// Command wbprobe verifies the Winbindex client against the live index.
// A verification harness, not a product surface.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"internal/sync-mesh/pkg/pegraph"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	c := pegraph.NewWinbindexClient()

	// 1. Index-Lookup
	res, err := c.Lookup(ctx, "version.dll")
	if err != nil {
		fmt.Println("lookup:", err)
		os.Exit(1)
	}
	fmt.Printf("== Lookup version.dll: %d Revisionen, %d Builds\n", len(res.Entries), len(res.Builds))
	fmt.Printf("   Builds: %v…\n", first(res.Builds, 8))
	e := res.Entries[0]
	fmt.Printf("   neueste: %s  %s  %d B  %s  machine=%s\n", e.Version, e.SHA256[:16], e.Size, e.SigningStatus, e.Machine())
	fmt.Printf("   URL: %s\n", e.SymbolURL)
	for _, n := range res.Notes {
		fmt.Println("   note:", trunc(n, 118))
	}

	// 2. Download verweigert ohne AllowDownload
	if _, err := c.Fetch(ctx, "version.dll", e); err == nil {
		fmt.Println("   FEHLER: Download wurde ohne AllowDownload erlaubt")
	} else {
		fmt.Printf("\n== ohne AllowDownload: verweigert — %s\n", trunc(err.Error(), 108))
	}

	// 3. Enrichment der lokal geparsten Datei
	b, perr := pegraph.Parse("/tmp/sys32/version.dll")
	if perr != nil {
		fmt.Println("parse:", perr)
		os.Exit(1)
	}
	en, eerr := c.Enrich(ctx, b)
	if eerr != nil {
		fmt.Println("enrich:", eerr)
		os.Exit(1)
	}
	fmt.Printf("\n== Enrichment der lokalen version.dll (sha256 %s…)\n", b.SHA256[:16])
	fmt.Printf("   erkannt über: %s\n", en.MatchedBy)
	fmt.Printf("   Builds: %v   Version: %s   signiert: %s\n", en.Builds, en.Version, en.SigningStatus)
	fmt.Printf("   bekannte Revisionen dieses Namens: %d\n", en.KnownRevisions)
	for _, n := range en.Notes {
		fmt.Println("   note:", trunc(n, 118))
	}

	// 4. Die Frage, die der Index NICHT beantworten kann
	cov, cerr := c.BuildCoverage(ctx, b, "kernel32.dll")
	if cerr != nil {
		fmt.Println("coverage:", cerr)
		os.Exit(1)
	}
	fmt.Printf("\n== Build-Abdeckung für Import kernel32.dll: beantwortbar=%v\n", cov.Answerable)
	for _, n := range cov.Notes {
		fmt.Println("   note:", trunc(n, 118))
		break
	}
	for _, h := range cov.HowToAnswer {
		fmt.Println("   wie:", trunc(h, 118))
	}
}

func first(s []string, n int) []string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n-1] + "…"
	}
	return s
}
