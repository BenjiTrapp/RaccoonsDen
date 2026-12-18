//go:build windows

package sleepmaskbof

import (
	"strings"
	"testing"

	"internal/sync-mesh/pkg/bof"
)

// TestDetonateSelfTest is the live-detonation gate for the sleep-mask BOF. It
// loads the embedded COFF through the in-memory loader (pkg/bof/loader_windows.go,
// pure Go) and runs the self-test entry, which allocates its own RX region, masks
// it (RW→RC4→RX) on a timer-queue worker while the caller parks, and proves the
// round-trip. This file builds ONLY on Windows, so it is not compiled on the
// darwin/arm64 dev host — it turns the README's "runtime UNVERIFIED on native x64"
// note into an executable check to run on a native x64 Windows host (or under
// `go test -exec wine` on an emulation host with kernel32/advapi32 present).
func TestDetonateSelfTest(t *testing.T) {
	if !bof.LoaderActive {
		t.Skip("COFF loader not compiled in")
	}
	obj, err := Object("windows", "x64")
	if err != nil {
		t.Fatalf("Object: %v", err)
	}
	// Self-test mode: empty base, explicit 4 KiB region, short sleep to keep the
	// test fast. Packed in the exact order the BOF's go() reads (sleepMs, size,
	// base) — identical to BuildPayload.
	args := bof.PackArgs(int32(50), int32(4096), "")

	bof.ResetOutput()
	res := bof.Run(obj, "go", args)
	if res.Err != nil {
		t.Fatalf("Run: %v", res.Err)
	}
	out := res.Output + bof.GetOutput()
	if !strings.Contains(out, "sleepmask self-test OK") {
		t.Fatalf("self-test did not confirm the masking round-trip; output:\n%s", out)
	}
	// The BOF's own asserts (round-trip mismatch, not-actually-encrypted, ran on
	// caller thread) all print CALLBACK_ERROR text — none of those markers may be
	// present in a healthy run.
	for _, bad := range []string{"did NOT round-trip", "NOT actually encrypted", "ran on the CALLER"} {
		if strings.Contains(out, bad) {
			t.Fatalf("self-test reported a failure mode %q; output:\n%s", bad, out)
		}
	}
}

// TestDetonateRegionRejectsBadBase exercises the operator-supplied-region branch
// (non-empty base + positive size) and asserts it rejects an unparseable base
// cleanly instead of dereferencing garbage. Masking a real live region is covered
// by the self-test path above (which allocates + masks + verifies its own
// region); here we only need the region branch's honest error handling.
func TestDetonateRegionRejectsBadBase(t *testing.T) {
	if !bof.LoaderActive {
		t.Skip("COFF loader not compiled in")
	}
	obj, err := Object("windows", "x64")
	if err != nil {
		t.Fatalf("Object: %v", err)
	}
	// base "0x0" parses to a zero address → the BOF must report an invalid base.
	args := bof.PackArgs(int32(10), int32(4096), "0x0")

	bof.ResetOutput()
	res := bof.Run(obj, "go", args)
	if res.Err != nil {
		t.Fatalf("Run: %v", res.Err)
	}
	out := res.Output + bof.GetOutput()
	if !strings.Contains(out, "invalid region base") {
		t.Fatalf("region mode with base 0x0 should report an invalid base; output:\n%s", out)
	}
}
