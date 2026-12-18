//go:build !linux

package main

import "fmt"

// The pty driver this harness exercises is Linux-only (it opens /dev/ptmx), so
// there is nothing to verify here. Saying so beats an empty package, which Go
// treats as a build error rather than a skip.
func main() {
	fmt.Println("ptyprobe verifies the interactive GTFOBins forms through a pseudo-terminal, " +
		"which is Linux-only. Run it inside the lab container.")
}
