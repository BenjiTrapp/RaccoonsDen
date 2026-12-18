// Command ghostrunner is a standalone dev/test harness for runtime-testing COFF
// BOFs (Sprint 3) against the in-tree loader (pkg/bof), without standing up the
// full rascal+controller mesh. It is a testing tool, not part of the shipped
// agent — build it for windows/amd64, copy to a detonation VM, run, observe.
//
// scripts/test/bof-detonate.py automates the build + stage-over-HTTP + WinRM detonate
// loop around this binary; run it directly only for manual one-offs.
//
//	ghostrunner <coff-file> [arg ...]
//
// where each arg is typed: "i:<int>" (int32), "s:<string>", or "f:<path>"
// (file contents as a raw blob). Args are packed in Beacon data order and passed
// to bof.Run(coff, "go", args); BeaconPrintf output and the Result error print.
package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"internal/sync-mesh/pkg/bof"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: ghostrunner <coff-file> [i:N|s:str|f:path ...]")
		os.Exit(2)
	}
	coff, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "read coff: %v\n", err)
		os.Exit(1)
	}

	var packed []interface{}
	for _, a := range os.Args[2:] {
		switch {
		case strings.HasPrefix(a, "i:"):
			n, err := strconv.Atoi(a[2:])
			if err != nil {
				fmt.Fprintf(os.Stderr, "bad int arg %q: %v\n", a, err)
				os.Exit(1)
			}
			packed = append(packed, int32(n))
		case strings.HasPrefix(a, "s:"):
			packed = append(packed, a[2:])
		case strings.HasPrefix(a, "f:"):
			b, err := os.ReadFile(a[2:])
			if err != nil {
				fmt.Fprintf(os.Stderr, "read blob %q: %v\n", a, err)
				os.Exit(1)
			}
			fmt.Printf("[runner] blob %s = %d bytes\n", a[2:], len(b))
			packed = append(packed, b)
		default:
			packed = append(packed, a)
		}
	}

	args := bof.PackArgs(packed...)
	fmt.Printf("[runner] coff=%d bytes, packed-args=%d bytes\n", len(coff), len(args))

	bof.ResetOutput()
	res := bof.Run(coff, "go", args)

	fmt.Print("=== BEACON OUTPUT ===\n")
	fmt.Println(bof.GetOutput())
	if res.Output != "" {
		fmt.Printf("=== RESULT.Output ===\n%s\n", res.Output)
	}
	fmt.Printf("=== RESULT.Err = %v ===\n", res.Err)
	if res.Err != nil {
		os.Exit(1)
	}
}
