package phantombof

// Tests for the dispatch half. The TECHNIQUE is verified in
// bof-src/phantom/selftest.sh, which compiles the site selector natively and
// runs it against real PE files; what is checked here is everything that could
// make a correct BOF do the wrong thing: an argument order that disagrees with
// the C, a mode the object does not implement, and the contradictions that
// should be refused rather than silently normalised.

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/bof"
)

func TestObjectIsEmbeddedAndWindowsX64Only(t *testing.T) {
	obj, err := Object("windows", "x64")
	if err != nil {
		t.Fatalf("Object(windows,x64): %v", err)
	}
	if len(obj) < 4096 {
		t.Errorf("the embedded object is %d bytes, which is too small to be the built BOF — "+
			"build.sh probably was not re-run after a source change", len(obj))
	}
	// A COFF object for x86-64 starts with IMAGE_FILE_MACHINE_AMD64.
	if len(obj) < 2 || obj[0] != 0x64 || obj[1] != 0x86 {
		t.Errorf("the embedded object does not start with the amd64 COFF machine type "+
			"(got %02x %02x)", obj[0], obj[1])
	}

	// The externals the loader has to resolve must all be ones it CAN resolve.
	// A bare symbol such as __chkstk_ms loads fine and then faults on the first
	// call, which is why build.sh passes -mno-stack-arg-probe and why this is
	// asserted here rather than trusted.
	if bytes.Contains(obj, []byte("__chkstk")) {
		t.Error("the object references __chkstk — the COFF loader cannot resolve that symbol, " +
			"so the BOF would load and then fault. build.sh must keep -mno-stack-arg-probe.")
	}
	for _, sym := range []string{
		"BeaconDataParse", "BeaconDataExtract", "BeaconPrintf",
		"NTDLL$NtCreateSection", "NTDLL$NtMapViewOfSection",
		"NTDLL$NtCreateTransaction", "KERNEL32$CreateFileTransactedW",
	} {
		if !bytes.Contains(obj, []byte(sym)) {
			t.Errorf("the object does not reference %s; either the technique changed or the "+
				"embedded object is stale", sym)
		}
	}

	for _, bad := range [][2]string{
		{"linux", "x64"}, {"darwin", "arm64"}, {"windows", "arm64"}, {"windows", "386"},
	} {
		if _, err := Object(bad[0], bad[1]); err == nil {
			t.Errorf("Object(%s,%s) succeeded; every non-Windows-x64 target must be an honest "+
				"error rather than a silent no-op", bad[0], bad[1])
		}
	}
}

// The arg layout is a contract with the C, which reads
// mode(string), payload(binary), exec(int). A reordering here produces a BOF
// that runs with a payload where it expected a mode — so it is pinned by
// decoding the packed buffer back.
func TestArgsPackInTheOrderTheCReads(t *testing.T) {
	payload := []byte{0x90, 0x90, 0xCC}
	packed := Args(ModeTxF, payload, true, "")

	// Mirror of pkg/bof.PackArgs's framing: a total length, then
	// length-prefixed strings/blobs and raw little-endian ints.
	if len(packed) < 4 {
		t.Fatal("packed args are truncated")
	}
	body := packed[4:]
	readLP := func() []byte {
		n := int(uint32(body[0]) | uint32(body[1])<<8 | uint32(body[2])<<16 | uint32(body[3])<<24)
		body = body[4:]
		v := body[:n]
		body = body[n:]
		return v
	}
	gotMode := readLP()
	// Strings are NUL-terminated by PackArgs.
	if string(bytes.TrimRight(gotMode, "\x00")) != ModeTxF {
		t.Errorf("first argument = %q, want the MODE %q", gotMode, ModeTxF)
	}
	gotPayload := readLP()
	if !bytes.Equal(gotPayload, payload) {
		t.Errorf("second argument = %x, want the payload %x", gotPayload, payload)
	}
	if len(body) < 4 {
		t.Fatalf("%d bytes left after mode+payload, want at least the 4-byte exec int", len(body))
	}
	if body[0] != 1 {
		t.Errorf("exec int = %d, want 1", body[0])
	}
	// The host-DLL argument must ALWAYS be present, empty or not:
	// BeaconDataExtract reads a length-prefixed blob at the cursor either way,
	// so an omitted argument is read from whatever follows it.
	body = body[4:]
	if len(body) < 4 {
		t.Fatal("the host-DLL argument is missing; BeaconDataExtract would read past the end")
	}
	withHost := Args(ModeTxF, payload, true, `C:\Stage\signed.dll`)
	if len(withHost) <= len(packed) {
		t.Error("naming a host DLL did not make the packed args longer")
	}

	// exec=false must be a real 0, not an absent argument: BeaconDataInt reads
	// 4 bytes at the cursor either way, so a missing int reads whatever follows.
	off := Args(ModeMap, payload, false, "")
	if len(off) != len(packed) {
		t.Errorf("exec=false packed %d bytes and exec=true packed %d — the int must always be "+
			"present or BeaconDataInt reads past the end", len(off), len(packed))
	}
}

func TestBuildPayloadRefusesContradictions(t *testing.T) {
	if _, err := BuildPayload("windows", "x64", "hollow-it", []byte{0x90}, false, ""); err == nil {
		t.Error("an unknown mode was accepted")
	}
	if _, err := BuildPayload("windows", "x64", ModeMap, nil, false, ""); err == nil {
		t.Error("mode map was accepted with no payload — the BOF would refuse at runtime, and " +
			"refusing here costs the operator one round trip less")
	}
	if _, err := BuildPayload("windows", "x64", ModeTxF, []byte{}, false, ""); err == nil {
		t.Error("mode txf was accepted with an empty payload")
	}
	// probe + exec is a contradiction, not a no-op: probe maps nothing, so
	// there is no address to start a thread at.
	if _, err := BuildPayload("windows", "x64", ModeProbe, nil, true, ""); err == nil {
		t.Error("probe was accepted with exec=true; probe creates no mapping, so there is " +
			"nothing to execute and silently ignoring the flag would mislead")
	}
	// probe with no payload IS legal — its size is then a default, which the
	// doc comment warns about.
	if _, err := BuildPayload("windows", "x64", ModeProbe, nil, false, ""); err != nil {
		t.Errorf("probe with no payload was refused: %v", err)
	}
}

func TestBuildPayloadIsADispatchableBofCommand(t *testing.T) {
	cmd, err := BuildPayload("windows", "x64", ModeMap, []byte{0x90, 0xC3}, true, "")
	if err != nil {
		t.Fatalf("BuildPayload: %v", err)
	}
	parts := strings.Fields(cmd)
	if len(parts) != 4 || parts[0] != "bof" || parts[2] != "go" {
		t.Fatalf("command shape = %q; want `bof <b64obj> go <b64args>`",
			strings.Join(append(parts[:min(2, len(parts))], "…"), " "))
	}
	obj, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("object is not valid base64: %v", err)
	}
	want, _ := Object("windows", "x64")
	if !bytes.Equal(obj, want) {
		t.Error("the dispatched object is not the embedded one")
	}
	args, err := base64.StdEncoding.DecodeString(parts[3])
	if err != nil {
		t.Fatalf("args are not valid base64: %v", err)
	}
	if !bytes.Equal(args, Args(ModeMap, []byte{0x90, 0xC3}, true, "")) {
		t.Error("the dispatched args differ from Args(), so the two can drift")
	}
	// And the packing must be the loader's own, not a local reimplementation.
	if !bytes.Equal(Args(ModeProbe, nil, false, ""), bof.PackArgs(ModeProbe, []byte(nil), int32(0), "")) {
		t.Error("Args() does not use pkg/bof.PackArgs's framing")
	}
}

// The rest-gaps are how this package states what it has NOT proven. Each entry
// corresponds to a real decision, and losing one means the package started
// overclaiming — particularly the first, which is the runtime-verification
// status the honesty contract turns on.
func TestRestGapsStateTheVerificationStatusAndTheKnownArtifacts(t *testing.T) {
	gaps := RestGaps()
	if len(gaps) < 6 {
		t.Fatalf("only %d rest-gaps; this technique has more limits than that", len(gaps))
	}
	joined := strings.ToLower(strings.Join(gaps, " "))
	for frag, why := range map[string]string{
		"emulation":      "that the detonation was under x64-on-ARM64, not native",
		"machine type":   "that the host DLL's architecture must match the process",
		"peb loader":     "that the mapping is orphaned from the loader lists, which is itself an artifact",
		"private":        "that mode map leaves a copy-on-write page",
		"write handle":   "that txf needs write access to the host DLL",
		"deprecated":     "that TxF may be removed or restricted by a future Windows",
		"first suitable": "that the host DLL is not the best one, just the first",
		"cleartext":      "that this hides where the code lives, not what it is",
	} {
		if !strings.Contains(joined, frag) {
			t.Errorf("the rest-gaps no longer mention %q — it is how this package states %s",
				frag, why)
		}
	}
	// The first gap must be the verification status: it is the one a reader
	// needs before any of the others matter. It used to say UNVERIFIED; it now
	// says DETONATED with the host and the evidence, and either way the status
	// has to LEAD.
	lead := strings.ToUpper(gaps[0])
	if !strings.Contains(lead, "DETONATED") && !strings.Contains(lead, "UNVERIFIED") {
		t.Errorf("the first rest-gap is %q; the runtime-verification status has to lead, "+
			"because every other claim is read in its light", gaps[0])
	}
	// And a DETONATED claim must carry WHERE and WHAT, or it is just a louder
	// assertion than UNVERIFIED was.
	if strings.Contains(lead, "DETONATED") {
		for _, must := range []string{"MEM_IMAGE", "UNCHANGED"} {
			if !strings.Contains(gaps[0], must) {
				t.Errorf("the DETONATED claim does not mention %q — the two things that were "+
					"actually measured are the region type and the on-disk hash", must)
			}
		}
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
