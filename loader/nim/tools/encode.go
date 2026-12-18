//go:build ignore

// encode.go — operator helper: RC4-mask + disguise a payload into the artifact
// the Nim loader (loader/nim/) consumes. Standalone (go:build ignore), so it is
// excluded from `go build ./...` / `go test ./...`.
//
//	go run loader/nim/tools/encode.go <in> <out> [key] [raw|ipv4|json]
//
// Defaults: key = the loader default (matches rd_loader.nim -d:rc4key default),
// disguise = raw.
package main

import (
	"fmt"
	"os"

	"internal/sync-mesh/pkg/loaderpack"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: encode <in> <out> [key] [raw|ipv4|json]")
		os.Exit(2)
	}
	in, out := os.Args[1], os.Args[2]
	key := "sync-mesh/loader/rc4/v1"
	if len(os.Args) > 3 && os.Args[3] != "" {
		key = os.Args[3]
	}
	d := loaderpack.DisguiseRaw
	if len(os.Args) > 4 {
		switch os.Args[4] {
		case "ipv4", "txt":
			d = loaderpack.DisguiseIPv4List
		case "json":
			d = loaderpack.DisguiseJSON
		case "raw", "":
			d = loaderpack.DisguiseRaw
		default:
			fmt.Fprintf(os.Stderr, "unknown disguise %q\n", os.Args[4])
			os.Exit(2)
		}
	}
	payload, err := os.ReadFile(in)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	enc, err := loaderpack.Encode(payload, []byte(key), d)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(out, enc, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("encoded %d bytes -> %s (%d bytes, disguise=%s)\n", len(payload), out, len(enc), d)
}
