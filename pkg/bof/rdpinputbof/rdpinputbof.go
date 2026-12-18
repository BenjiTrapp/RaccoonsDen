// Package rdpinputbof ships the prebuilt input-injection BOF and the encoder
// that packs a batch of pointer and keyboard events for it.
//
// WHY IT EXISTS. The RDP viewer used to deliver every single input event as
//
//	powershell -NoProfile -c "$sig='[DllImport("user32.dll")] …';
//	                          Add-Type -MemberDefinition $sig …; keybd_event(…)"
//
// — a process spawn AND a C# compile per keystroke. That is hundreds of
// milliseconds of latency, powershell.exe plus csc.exe in the process tree for
// every click, and a typed password that arrives out of order whenever two
// compiles finish in the wrong sequence. This runs in the implant's own process
// and hands the whole batch to ONE SendInput call.
//
// WINDOWS ONLY, deliberately. rdpview drives an RDP session and RDP targets are
// Windows; a Linux object would be dead weight embedded in every rascal. Other
// platforms are refused BY NAME rather than served the wrong object — the
// lesson vncbof learned when a darwin peer was relabelled as Linux upstream and
// the operator saw "invalid magic number", which reads as a loader defect
// rather than as an unimplemented feature.
package rdpinputbof

import (
	"embed"
	"encoding/binary"
	"fmt"

	"internal/sync-mesh/pkg/bof"
)

//go:embed objs/rdpinput.coff.x64.o
var objFS embed.FS

// Kinds of event, matching the record layout rdpinput.c parses.
const (
	// KindMove carries an absolute pointer position in SCREEN PIXELS. The BOF
	// normalises it to SendInput's 0..65535 using GetSystemMetrics, because the
	// target is the only side that knows its own resolution — the controller's
	// viewer reports a hardcoded 1920x1080, and converting here put every click
	// on a 2560x1440 host two thirds of the way to where the operator aimed.
	KindMove   = 1
	KindButton = 2 // arg: 0 left, 1 middle, 2 right; bit 7 set = press
	KindWheel  = 3 // x carries the delta as a signed 16-bit value
	KindKey    = 4 // code is the virtual-key code, arg 1 = press
)

// MaxBatch is how many events one call carries.
//
// It mirrors MAX_EVENTS in rdpinput.c, and the number is not arbitrary: the
// INPUT array lives on the BOF's stack, 64 entries is 2560 bytes, and 128 would
// be 5 KB — past the page where the compiler inserts a stack probe, which makes
// the object depend on ___chkstk_ms. The loader resolves Beacon API names and
// LIB$Func imports and nothing else, so that is an object that will not load.
// Measured by reading the symbol table before shipping it.
const MaxBatch = 64

// Event is one pointer or keyboard action.
type Event struct {
	Kind byte
	Arg  byte
	Code uint16
	X, Y uint16
}

// Object returns the embedded BOF object for the given target OS/arch.
func Object(os, arch string) ([]byte, error) {
	switch os {
	case "windows", "win":
		switch arch {
		case "x64", "amd64", "":
			data, err := objFS.ReadFile("objs/rdpinput.coff.x64.o")
			if err != nil {
				return nil, fmt.Errorf("rdpinputbof: embedded object missing: %w", err)
			}
			return data, nil
		default:
			return nil, fmt.Errorf("rdpinputbof: no object for windows/%s — "+
				"bof-src/rdpinput builds x64 COFF only", arch)
		}
	case "linux", "darwin", "macos", "mac", "osx", "":
		return nil, fmt.Errorf("rdpinputbof: %q has no input-injection BOF — it exists "+
			"for the RDP viewer, and RDP targets are Windows. Carrying a Linux object "+
			"would embed dead weight in every rascal", osOrLinux(os))
	default:
		return nil, fmt.Errorf("rdpinputbof: unsupported OS %q (want windows)", os)
	}
}

func osOrLinux(os string) string {
	if os == "" {
		return "linux"
	}
	return os
}

// Pack encodes a batch of events into the single binary argument rdpinput.c
// parses. It refuses an oversized batch rather than truncating it: a silently
// dropped key release leaves a modifier stuck down on the target, which is
// worse than a caller that has to split its batch.
func Pack(events []Event) ([]byte, error) {
	if len(events) == 0 {
		return nil, fmt.Errorf("rdpinputbof: no events to pack")
	}
	if len(events) > MaxBatch {
		return nil, fmt.Errorf("rdpinputbof: %d events exceeds the batch limit of %d; "+
			"split the batch — truncating it would drop a key release and leave a "+
			"modifier stuck down on the target", len(events), MaxBatch)
	}
	blob := make([]byte, 0, len(events)*8)
	var rec [8]byte
	for _, e := range events {
		rec[0] = e.Kind
		rec[1] = e.Arg
		binary.LittleEndian.PutUint16(rec[2:4], e.Code)
		binary.LittleEndian.PutUint16(rec[4:6], e.X)
		binary.LittleEndian.PutUint16(rec[6:8], e.Y)
		blob = append(blob, rec[:]...)
	}
	return bof.PackArgs(blob), nil
}
