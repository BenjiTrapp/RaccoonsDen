package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"time"

	"internal/sync-mesh/pkg/bluecheck"
)

// cmdPreflight implements `kitgen preflight <binary>`: a CI/pre-deploy gate that
// SHA-256s a built artifact and looks the hash up on VirusTotal (lookup-only, never
// upload — same OpSec contract as the BlueCheck monitor). It is a thin CLI wrapper
// over bluecheck.LookupHash.
//
// Exit codes (so a CI pipeline can branch on them):
//
//	0  CLEAN        — hash not present on VT (404). Safe to ship (see caveat below).
//	1  BURNED       — hash present on VT (200). Do NOT ship this build.
//	2  INDETERMINATE— no VT key, bad input, rate-limited, or network/API error.
//
// Caveat printed to the operator: a 404 means only "not currently on VT", NOT
// "undetected in the wild" — never overstate a clean result.
func cmdPreflight() {
	args := os.Args[2:]
	var (
		binPath string
		quiet   bool
	)
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--help", "-h":
			printPreflightUsage()
			return
		case "--quiet", "-q":
			quiet = true
		default:
			if binPath == "" {
				binPath = args[i]
			}
		}
	}
	if binPath == "" {
		printPreflightUsage()
		os.Exit(2)
	}

	data, err := os.ReadFile(binPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "preflight: cannot read %s: %v\n", binPath, err)
		os.Exit(2)
	}
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	if !quiet {
		fmt.Printf("preflight: %s\n  sha256 %s\n", binPath, hash)
	}

	key := os.Getenv(bluecheck.EnvAPIKey)
	if key == "" {
		fmt.Fprintf(os.Stderr, "preflight: %s not set — cannot check VirusTotal (indeterminate)\n", bluecheck.EnvAPIKey)
		os.Exit(2)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := bluecheck.LookupHash(ctx, key, hash)
	if err != nil {
		fmt.Fprintf(os.Stderr, "preflight: VirusTotal lookup failed (indeterminate): %v\n", err)
		os.Exit(2)
	}

	if res.Present {
		fmt.Printf("preflight: ❌ BURNED — present on VirusTotal (malicious=%d suspicious=%d, first seen %s)\n",
			res.Malicious, res.Suspicious, firstSeenOrUnknown(res.FirstSeen))
		fmt.Println("preflight: do NOT deploy this build — regenerate a fresh variant (kitgen generate ... --variants).")
		os.Exit(1)
	}

	fmt.Println("preflight: ✅ CLEAN — hash not currently on VirusTotal.")
	if !quiet {
		fmt.Println("preflight: (a 404 means 'not on VT now', NOT 'undetected in the wild' — do not overstate.)")
	}
	os.Exit(0)
}

func firstSeenOrUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func printPreflightUsage() {
	fmt.Println()
	fmt.Println("Usage: kitgen preflight <binary> [--quiet]")
	fmt.Println()
	fmt.Println("SHA-256s a built rascal and looks the hash up on VirusTotal (lookup-only,")
	fmt.Println("never uploads). Intended as a CI/pre-deploy burn gate.")
	fmt.Println()
	fmt.Println("Requires the VT_API_KEY environment variable.")
	fmt.Println()
	fmt.Println("Exit codes:  0 clean (404)   1 burned (present on VT)   2 indeterminate")
	fmt.Println()
}
