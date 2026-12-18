package rdpinputbof

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/bof"
)

// The object has to be a COFF for x86-64, not merely some bytes.
func TestObjectIsAnX64Coff(t *testing.T) {
	obj, err := Object("windows", "x64")
	if err != nil {
		t.Fatalf("Object(windows,x64): %v", err)
	}
	if !bytes.HasPrefix(obj, []byte{0x64, 0x86}) {
		t.Errorf("object does not start with COFF x86-64 magic 6486 (got %x)", obj[:2])
	}
	c, err := bof.Parse(obj)
	if err != nil {
		t.Fatalf("the embedded object does not parse as COFF: %v", err)
	}

	// The entry point the loader calls, and nothing the loader cannot resolve.
	//
	// THE SECOND HALF IS THE POINT. The loader resolves Beacon API names and
	// LIB$Func imports; anything else is an object that fails to load on the
	// target rather than in CI. A 128-entry INPUT array on the stack put
	// ___chkstk_ms in this list, which is how the batch limit came to be 64.
	var haveGo bool
	var strays []string
	for i := range c.Symbols {
		s := &c.Symbols[i]
		name := c.SymbolName(s)
		if name == "go" && s.SectionNumber > 0 {
			haveGo = true
		}
		if s.SectionNumber != 0 || !s.IsExternal() || name == "" {
			continue
		}
		switch {
		case strings.HasPrefix(name, "__imp_Beacon"),
			strings.Contains(name, "$"):
			// Beacon API, or LIB$Func — both resolvable.
		default:
			strays = append(strays, name)
		}
	}
	if !haveGo {
		t.Error("the object defines no go() entry point")
	}
	if len(strays) > 0 {
		t.Errorf("undefined symbols the loader cannot resolve: %v — the object would "+
			"fail to load on the target, not here", strays)
	}
}

// Every platform that has no object is refused BY NAME, with the reason. The
// alternative is what vncbof had to fix: a peer served the wrong object and an
// operator reading "invalid magic number" as a loader defect.
func TestPlatformsWithoutAnObjectAreRefusedWithAReason(t *testing.T) {
	for _, os := range []string{"linux", "darwin", "macos", ""} {
		_, err := Object(os, "x64")
		if err == nil {
			t.Errorf("Object(%q) returned an object; there is none", os)
			continue
		}
		want := os
		if os == "" {
			want = "linux"
		}
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Object(%q) error does not name the platform: %v", os, err)
		}
		if !strings.Contains(err.Error(), "RDP targets are Windows") {
			t.Errorf("Object(%q) error does not say why there is no object: %v", os, err)
		}
	}
	if _, err := Object("windows", "arm64"); err == nil {
		t.Error("windows/arm64 was served the x64 object")
	}
	if _, err := Object("plan9", "x64"); err == nil {
		t.Error("an unknown OS was served an object")
	}
}

// Pack writes the 8-byte records rdpinput.c parses, wrapped in the single
// length-prefixed binary argument BeaconDataExtract reads.
func TestPackLaysOutTheRecordsTheBofParses(t *testing.T) {
	ev := []Event{
		{Kind: KindMove, X: 1234, Y: 4321},
		{Kind: KindKey, Arg: 1, Code: 0x41},
	}
	args, err := Pack(ev)
	if err != nil {
		t.Fatal(err)
	}
	// PackArgs: total length, then per-arg length, then the blob.
	if len(args) < 8 {
		t.Fatalf("packed %d bytes, too short to hold a length prefix", len(args))
	}
	total := binary.LittleEndian.Uint32(args[0:4])
	argLen := binary.LittleEndian.Uint32(args[4:8])
	blob := args[8:]
	if int(total) != len(args)-4 {
		t.Errorf("outer length %d does not match %d bytes of payload", total, len(args)-4)
	}
	if int(argLen) != len(blob) || len(blob) != len(ev)*8 {
		t.Fatalf("blob is %d bytes for %d events (arg length says %d); want %d",
			len(blob), len(ev), argLen, len(ev)*8)
	}
	if blob[0] != KindMove || binary.LittleEndian.Uint16(blob[4:6]) != 1234 ||
		binary.LittleEndian.Uint16(blob[6:8]) != 4321 {
		t.Errorf("first record is not the move event: %x", blob[0:8])
	}
	if blob[8] != KindKey || blob[9] != 1 ||
		binary.LittleEndian.Uint16(blob[10:12]) != 0x41 {
		t.Errorf("second record is not the key event: %x", blob[8:16])
	}
}

// An oversized batch is REFUSED, not truncated: a dropped key release leaves a
// modifier stuck down on the target, and the operator cannot see that happen.
func TestAnOversizedBatchIsRefusedRatherThanTruncated(t *testing.T) {
	_, err := Pack(make([]Event, MaxBatch+1))
	if err == nil {
		t.Fatal("a batch of MaxBatch+1 was accepted")
	}
	if !strings.Contains(err.Error(), "stuck down") {
		t.Errorf("the refusal does not say what truncation would cost: %v", err)
	}
	if _, err := Pack(make([]Event, MaxBatch)); err != nil {
		t.Errorf("a batch of exactly MaxBatch was refused: %v", err)
	}
	if _, err := Pack(nil); err == nil {
		t.Error("an empty batch was accepted")
	}
}

// MaxBatch must agree with the C side, or a batch the Go code accepts is
// silently clipped by the BOF — which is the stuck-modifier fault again, moved
// one layer down where no test can see it.
func TestMaxBatchAgreesWithTheCSource(t *testing.T) {
	src, err := readCSource()
	if err != nil {
		t.Skipf("C source not available from the test's working directory: %v", err)
	}
	want := "#define MAX_EVENTS 64"
	if !strings.Contains(src, want) {
		t.Errorf("rdpinput.c does not contain %q, so MaxBatch=%d may not match it",
			want, MaxBatch)
	}
	if MaxBatch != 64 {
		t.Errorf("MaxBatch is %d but the C source says 64", MaxBatch)
	}
}
