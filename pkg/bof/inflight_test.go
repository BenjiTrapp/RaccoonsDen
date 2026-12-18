package bof

// The execution slot: one BOF at a time, and a named, timely refusal instead of
// a silent block. These tests need no loader, so they run on every platform —
// unlike the defect they guard against, which was only ever visible on a live
// implant.

import (
	"strings"
	"testing"
	"time"
)

func TestSlotRefusesWithTheHoldersNameInsteadOfBlocking(t *testing.T) {
	release, err := acquireSlot("vncserver (bind 0.0.0.0:5900)", time.Second)
	if err != nil {
		t.Fatalf("taking a free slot: %v", err)
	}
	defer release()

	// A second BOF must come back quickly, and the error must name what is in
	// the way. The old behaviour was to block forever: the rascal logged
	// "Executing: …" and never answered, which from the operator's seat is
	// indistinguishable from a dead implant.
	start := time.Now()
	_, err = acquireSlot("busybof bf-cat", 150*time.Millisecond)
	took := time.Since(start)
	if err == nil {
		t.Fatal("the slot was handed out twice — two BOFs would share one global " +
			"Beacon output buffer and one data parser")
	}
	if took > time.Second {
		t.Errorf("waited %s for a refusal; the deadline was 150ms", took)
	}
	if !strings.Contains(err.Error(), "vncserver") {
		t.Errorf("the error does not name the holder, so an operator cannot act on it: %v", err)
	}
}

func TestInFlightReportsTheRunningBof(t *testing.T) {
	if name, _, busy := InFlight(); busy {
		t.Fatalf("the slot is already held by %q before this test ran", name)
	}
	release, err := acquireSlot("busybof bf-ls", time.Second)
	if err != nil {
		t.Fatalf("taking a free slot: %v", err)
	}
	name, elapsed, busy := InFlight()
	if !busy {
		t.Fatal("InFlight says nothing is running while a slot is held")
	}
	if name != "busybof bf-ls" {
		t.Errorf("InFlight name = %q, want %q", name, "busybof bf-ls")
	}
	if elapsed < 0 {
		t.Errorf("InFlight elapsed = %s", elapsed)
	}

	release()
	if name, _, busy := InFlight(); busy {
		t.Errorf("the slot is still reported as held by %q after release", name)
	}
	// Releasing twice must be harmless: the loaders release from a defer, and a
	// double release would unblock a slot someone else already owns.
	release()
	release()
	if _, _, busy := InFlight(); busy {
		t.Error("a repeated release corrupted the slot state")
	}
}

func TestSlotIsReusableAfterRelease(t *testing.T) {
	for i := 0; i < 3; i++ {
		release, err := acquireSlot("bof go (2048 bytes)", time.Second)
		if err != nil {
			t.Fatalf("round %d: %v", i, err)
		}
		release()
	}
}
