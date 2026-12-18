//go:build ignore

// Regenerate pkg/attackgroups/enterprise-attack.json.gz from the upstream MITRE
// ATT&CK STIX bundle. Run from the repo root:
//
//	go run ./pkg/attackgroups/gen
//
// This is the ONLY code path that phones home, and only at authoring time — the
// controller itself is fully offline. Pin/override the source with the first
// argument if you need a specific ATT&CK release tag.
package main

import (
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

const defaultSrc = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"

func main() {
	src := defaultSrc
	if len(os.Args) > 1 {
		src = os.Args[1]
	}
	out := "pkg/attackgroups/enterprise-attack.json.gz"

	fmt.Fprintf(os.Stderr, "fetching %s …\n", src)
	c := &http.Client{Timeout: 5 * time.Minute}
	resp, err := c.Get(src)
	if err != nil {
		fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fatal(fmt.Errorf("HTTP %d fetching bundle", resp.StatusCode))
	}
	f, err := os.Create(out)
	if err != nil {
		fatal(err)
	}
	defer f.Close()
	zw, _ := gzip.NewWriterLevel(f, gzip.BestCompression)
	n, err := io.Copy(zw, resp.Body)
	if err != nil {
		fatal(err)
	}
	if err := zw.Close(); err != nil {
		fatal(err)
	}
	fmt.Fprintf(os.Stderr, "wrote %s (%d bytes uncompressed streamed)\n", out, n)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
