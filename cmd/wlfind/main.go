// Command wlfind runs the access-log discovery and prints what it found.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"internal/sync-mesh/pkg/weblogfind"
)

func main() {
	asJSON := len(os.Args) > 1 && os.Args[1] == "json"
	res := weblogfind.Discover(weblogfind.Options{})
	if asJSON {
		b, _ := json.MarshalIndent(res, "", " ")
		fmt.Println(string(b))
		return
	}
	fmt.Printf("══ %s: %d Kandidaten, %d Konfigurationen gelesen\n",
		res.OS, len(res.Candidates), len(res.ConfigsRead))
	for _, c := range res.ConfigsRead {
		fmt.Printf("   cfg: %s\n", c)
	}
	for _, c := range res.Candidates {
		mark := "  "
		if !c.Readable {
			mark = "✗ "
		}
		fmt.Printf("%s%-44s %-11s %-13s %8d B  %s\n", mark, c.Path, c.Source, c.Server,
			c.Size, c.Modified.Format(time.RFC3339))
		if c.FormatName != "" || c.FormatSpec != "" {
			fmt.Printf("     Format %q %.70s\n", c.FormatName, c.FormatSpec)
		}
		if c.Why != "" {
			fmt.Printf("     %.110s\n", c.Why)
		}
		if len(c.Rotated) > 0 {
			fmt.Printf("     rotiert: %v\n", c.Rotated)
		}
		if len(c.Head) > 0 {
			fmt.Printf("     erste Zeile: %.100s\n", c.Head[0])
		}
	}
	for _, n := range res.Notes {
		fmt.Printf("   note: %.124s\n", n)
	}
}
