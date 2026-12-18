package command

// A minimal PE, built byte by byte, so two PE readers can be compared on
// identical bytes.
//
// WHY THIS BUILDER EXISTS AND WHY IT MATTERS MORE THAN THE MACH-O ONE. There is
// NO WINDOWS HOST for this work. A vector pointing at a real DLL would need a
// Windows machine to produce and would record whatever that machine's SDK
// happened to emit. These bytes are committed, so the Go reference's `pegraph`
// and the Rust port's `object` are held to the same file — which is the only
// way anything about the PE reading can be ESTABLISHED rather than argued.
//
// WHAT THE FIRST VERSION GOT WRONG, kept as a comment because it is the trap:
// THE NAME AND ORDINAL TABLES ARE SIZED BY NumberOfNames, NOT
// NumberOfFunctions. An export can be ordinal-only, so the two counts differ —
// and sizing by the wrong one shifts every string RVA. The symptom was targets
// truncated by exactly the difference (`e.dll.Fn0` for `genuine.dll.Fn0`),
// which a reader reports without complaint because the bytes it finds are a
// valid NUL-terminated string.

import (
	"bytes"
	"encoding/binary"
	"testing"
)

const (
	peMachineAMD64 = 0x8664
	peMachineARM64 = 0xaa64
	peMachineI386  = 0x014c
)

// minimalPE builds a PE32+ DLL with an export directory carrying `forwards`,
// and optionally one extra section.
//
// `names` are the exported NAMES, in order, associated with the first
// len(names) forwards by the ordinal table. A forward beyond that is
// ordinal-only, which is the `MODULE.#42` shape — and the reason the module
// decomposition has two branches.
func minimalPE(machine uint16, sectName string, sectData []byte,
	dllName string, forwards []string, names []string) []byte {
	const (
		dosLen     = 0x40
		peSigOff   = dosLen
		coffLen    = 20
		optLen     = 240 // PE32+ with 16 data directories
		sectHdrLen = 40
		fileAlign  = 0x200
		sectAlign  = 0x1000
		expDirLen  = 40
	)
	nsect := 1
	if sectName != "" && len(sectData) > 0 {
		nsect = 2
	}
	headersEnd := peSigOff + 4 + coffLen + optLen + sectHdrLen*nsect
	rawHdrSize := ((headersEnd + fileAlign - 1) / fileAlign) * fileAlign

	expRVA := uint32(sectAlign)
	nfun := uint32(len(forwards))
	nnam := uint32(len(names))
	addrTabOff := uint32(expDirLen)
	nameTabOff := addrTabOff + 4*nfun
	ordTabOff := nameTabOff + 4*nnam
	stringsOff := ordTabOff + 2*nnam

	var strs bytes.Buffer
	strRVA := map[string]uint32{}
	put := func(s string) uint32 {
		if r, ok := strRVA[s]; ok {
			return r
		}
		r := expRVA + stringsOff + uint32(strs.Len())
		strs.WriteString(s)
		strs.WriteByte(0)
		strRVA[s] = r
		return r
	}
	dllNameRVA := put(dllName)
	fwdRVAs := make([]uint32, len(forwards))
	for i, f := range forwards {
		fwdRVAs[i] = put(f)
	}
	nameRVAs := make([]uint32, len(names))
	for i, n := range names {
		nameRVAs[i] = put(n)
	}

	var blob bytes.Buffer
	w := func(v any) { _ = binary.Write(&blob, binary.LittleEndian, v) }
	w(uint32(0))  // Characteristics
	w(uint32(0))  // TimeDateStamp
	w(uint16(0))  // MajorVersion
	w(uint16(0))  // MinorVersion
	w(dllNameRVA) // Name
	w(uint32(1))  // Base
	w(nfun)       // NumberOfFunctions
	w(nnam)       // NumberOfNames
	w(expRVA + addrTabOff)
	w(expRVA + nameTabOff)
	w(expRVA + ordTabOff)
	// THE ADDRESS TABLE HOLDS THE FORWARDER STRINGS' RVAs. That is what makes
	// an export a FORWARDER rather than a function: its address falls inside
	// the export directory itself, and the reader then treats it as a string.
	for _, r := range fwdRVAs {
		w(r)
	}
	for _, r := range nameRVAs {
		w(r)
	}
	for i := range names {
		w(uint16(i))
	}
	blob.Write(strs.Bytes())
	expSize := uint32(blob.Len())

	out := make([]byte, rawHdrSize)
	copy(out, []byte("MZ"))
	binary.LittleEndian.PutUint32(out[0x3c:], uint32(peSigOff))
	copy(out[peSigOff:], []byte("PE\x00\x00"))
	c := out[peSigOff+4:]
	binary.LittleEndian.PutUint16(c[0:], machine)
	binary.LittleEndian.PutUint16(c[2:], uint16(nsect))
	binary.LittleEndian.PutUint16(c[16:], optLen)
	binary.LittleEndian.PutUint16(c[18:], 0x2002) // EXECUTABLE_IMAGE|DLL

	o := c[coffLen:]
	binary.LittleEndian.PutUint16(o[0:], 0x20b) // PE32+
	binary.LittleEndian.PutUint32(o[28:], uint32(sectAlign))
	binary.LittleEndian.PutUint32(o[32:], uint32(fileAlign))
	binary.LittleEndian.PutUint32(o[56:], uint32(sectAlign*(1+uint32(nsect))))
	binary.LittleEndian.PutUint32(o[60:], uint32(rawHdrSize))
	binary.LittleEndian.PutUint32(o[108:], 16) // NumberOfRvaAndSizes
	binary.LittleEndian.PutUint32(o[112:], expRVA)
	binary.LittleEndian.PutUint32(o[116:], expSize)

	s := o[optLen:]
	sect := func(i int, name string, rva, vsize, off, rsize, chars uint32) {
		h := s[i*sectHdrLen:]
		copy(h[:8], name)
		binary.LittleEndian.PutUint32(h[8:], vsize)
		binary.LittleEndian.PutUint32(h[12:], rva)
		binary.LittleEndian.PutUint32(h[16:], rsize)
		binary.LittleEndian.PutUint32(h[20:], off)
		binary.LittleEndian.PutUint32(h[36:], chars)
	}
	expOff := uint32(rawHdrSize)
	expRaw := ((expSize + fileAlign - 1) / fileAlign) * fileAlign

	// BOTH SECTION HEADERS ARE WRITTEN BEFORE ANYTHING IS APPENDED, and that is
	// not tidiness. `s` is a VIEW into out's backing array; the first append
	// reallocates it, after which a write through `s` lands in the old array and
	// is silently lost. The first version of this builder wrote the second
	// header after the first append and produced a PE whose second section
	// header was all zeroes — which `debug/pe` reports without complaint as a
	// section with an empty name and no data, so the marker simply read as
	// absent.
	sect(0, ".rdata", expRVA, expSize, expOff, expRaw, 0x40000040)
	mRaw := uint32(0)
	if nsect == 2 {
		mRVA := expRVA + sectAlign
		mOff := expOff + expRaw
		mRaw = ((uint32(len(sectData)) + fileAlign - 1) / fileAlign) * fileAlign
		sect(1, sectName, mRVA, uint32(len(sectData)), mOff, mRaw, 0x40000040)
	}

	body := make([]byte, expRaw)
	copy(body, blob.Bytes())
	out = append(out, body...)
	if nsect == 2 {
		mbody := make([]byte, mRaw)
		copy(mbody, sectData)
		out = append(out, mbody...)
	}
	return out
}

// peWithNoExports is a PE whose export data directory is empty — a library that
// forwards nothing, which is a DIFFERENT fact from one whose export table could
// not be read.
func peWithNoExports(machine uint16, sectName string, sectData []byte) []byte {
	out := minimalPE(machine, sectName, sectData, "proxy.dll", nil, nil)
	// Zero the export data directory, leaving the section in place.
	peOff := binary.LittleEndian.Uint32(out[0x3c:])
	o := int(peOff) + 4 + 20
	binary.LittleEndian.PutUint32(out[o+112:], 0)
	binary.LittleEndian.PutUint32(out[o+116:], 0)
	return out
}

// TestTheMinimalPEIsReadableByTheReferencesOwnReader is what makes the fixtures
// worth anything: if `pegraph` cannot read them they are not PEs, and neither
// implementation is being tested on one. It runs before any recorded fact about
// them is trusted.
func TestTheMinimalPEIsReadableByTheReferencesOwnReader(t *testing.T) {
	for _, tc := range []struct {
		name     string
		data     []byte
		machine  string
		forwards int
	}{
		{"amd64-two-forwards",
			minimalPE(peMachineAMD64, "", nil, "proxy.dll",
				[]string{"genuine.dll.Fn0", "genuine.dll.#42"}, []string{"Fn0"}),
			"amd64", 2},
		{"arm64-one-forward",
			minimalPE(peMachineARM64, "", nil, "proxy.dll",
				[]string{"genuine.dll.Fn0"}, []string{"Fn0"}),
			"arm64", 1},
		{"no-forwards", peWithNoExports(peMachineAMD64, "", nil), "amd64", 0},
	} {
		lib, err := peParseBytesForVectors(tc.data)
		if err != nil {
			t.Errorf("%s: the reference's own reader refused it: %v", tc.name, err)
			continue
		}
		if lib.machine != tc.machine {
			t.Errorf("%s machine: %q, want %q", tc.name, lib.machine, tc.machine)
		}
		if len(lib.forwards) != tc.forwards {
			t.Errorf("%s forwards: %d, want %d (%v)",
				tc.name, len(lib.forwards), tc.forwards, lib.forwards)
		}
		if note := dllProxyExportTableNote(lib.notes); note != "" {
			t.Errorf("%s: the reference reported an export-table note on a fixture that should "+
				"read cleanly: %q", tc.name, note)
		}
	}
}
