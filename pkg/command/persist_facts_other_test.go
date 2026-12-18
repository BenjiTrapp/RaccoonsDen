//go:build !linux

package command

import (
	"runtime"
	"testing"
)

func TestMachineIDFactIsEmptyWithNoImplementedSourceOnThisPlatform(t *testing.T) {
	// This file is gated !linux; persist_facts_linux_test.go covers the
	// real /etc/machine-id read on the live host instead. The deliberate
	// claim this test pins is "report what you have and leave the rest
	// empty" (the dispatch's own instruction) — not an error.
	if got := machineIDFact(); got != "" {
		t.Errorf("machineIDFact() = %q on %s, want empty (no implemented source here)", got, runtime.GOOS)
	}
}
