//go:build windows

// Command blockdllprobe verifies launch.block_non_ms_signed_dlls end to end.
//
// A VERIFICATION HARNESS, NOT A PRODUCT SURFACE. The knob was a tick box
// nothing read; pkg/evasion/launch.go now applies it for real. "The call
// returned success" is not the same claim as "a non-Microsoft DLL can no longer
// load here", so this proves the second one:
//
//  1. load a non-Microsoft-signed DLL — it must SUCCEED
//  2. apply the policy through the same LaunchConfig.Apply() the rascal uses
//  3. load it again — it must now FAIL
//
// Step 1 matters as much as step 3: without it, a DLL that was never loadable
// in the first place would make the policy look effective when nothing changed.
//
//	GOOS=windows GOARCH=arm64 go build -o blockdllprobe.exe ./cmd/blockdllprobe
//	blockdllprobe.exe <path-to-a-non-microsoft-dll> [audit]
//
// Same posture as cmd/pegraphprobe and cmd/dllhuntprobe.
package main

import (
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/windows"

	"internal/sync-mesh/pkg/evasion"
)

func tryLoad(path string) error {
	h, err := windows.LoadLibraryEx(path, 0, 0x00000001 /* DONT_RESOLVE_DLL_REFERENCES */)
	if err != nil {
		return err
	}
	windows.FreeLibrary(h)
	return nil
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: blockdllprobe <non-microsoft.dll> [audit]")
		os.Exit(2)
	}
	target := os.Args[1]
	audit := len(os.Args) > 2 && strings.EqualFold(os.Args[2], "audit")

	fmt.Printf("blockdllprobe — target DLL: %s\n", target)
	fmt.Printf("  mode: %s\n", map[bool]string{true: "AUDIT (nothing should be blocked)",
		false: "ENFORCE (the load should be refused)"}[audit])

	// ── 1. before ──
	beforeErr := tryLoad(target)
	fmt.Printf("\n  [1] load BEFORE the policy: ")
	if beforeErr == nil {
		fmt.Println("OK — the DLL is loadable, so a later refusal means something")
	} else {
		fmt.Printf("FAILED (%v)\n", beforeErr)
		fmt.Println("      ⚠ this DLL was not loadable to begin with, so step 3 proves NOTHING.")
		fmt.Println("      Pick a non-Microsoft-signed DLL this process can actually map.")
		os.Exit(1)
	}

	// ── 2. apply, through the real code path ──
	res := evasion.LaunchConfig{
		BlockNonMSSignedDLLs: true,
		BlockDLLsAuditOnly:   audit,
	}.Apply()
	fmt.Printf("\n  [2] LaunchConfig.Apply():\n")
	for _, a := range res.Applied {
		fmt.Printf("      applied: %s\n", a)
	}
	for _, s := range res.Skipped {
		fmt.Printf("      skipped: %s\n", s)
	}
	if len(res.Applied) == 0 {
		fmt.Println("      ⚠ the policy was not applied; step 3 cannot distinguish anything.")
		os.Exit(1)
	}

	// ── 3. after ──
	afterErr := tryLoad(target)
	fmt.Printf("\n  [3] load AFTER the policy:  ")
	switch {
	case afterErr != nil:
		fmt.Printf("REFUSED (%v)\n", afterErr)
	default:
		fmt.Println("OK — still loadable")
	}

	// ── verdict ──
	fmt.Printf("\n  VERDICT: ")
	switch {
	case audit && afterErr == nil:
		fmt.Println("CORRECT — audit mode logged and blocked nothing, which is what it is for.")
	case audit && afterErr != nil:
		fmt.Println("WRONG — audit mode BLOCKED the load. AuditMicrosoftSignedOnly must not " +
			"enforce; an operator using audit to measure would be breaking the host.")
		os.Exit(1)
	case !audit && afterErr != nil:
		fmt.Println("CORRECT — the policy is in force: a non-Microsoft-signed DLL that loaded " +
			"a moment ago is now refused by the kernel. This is what blocks an EDR's " +
			"user-mode injection, and equally what will block ours.")
	default:
		fmt.Println("WRONG — the policy reported success and the DLL still loads. The knob " +
			"claims protection it does not provide.")
		os.Exit(1)
	}
}
