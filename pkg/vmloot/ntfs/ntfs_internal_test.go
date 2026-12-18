package ntfs

import (
	"bytes"
	"testing"
)

// TestDecodeRuns exercises the mapping-pairs decoder — the single trickiest NTFS
// primitive: variable-width lengths/offsets, SIGNED LCN deltas (including a
// backwards jump), and a sparse run (offset field absent).
func TestDecodeRuns(t *testing.T) {
	// Run 1: length=0x30 clusters, LCN delta +0x60  -> lcn 0x60
	// Run 2: sparse, length=0x10 (no offset byte)   -> sparse
	// Run 3: length=0x20, LCN delta -0x20 (0xE0)     -> lcn 0x40
	b := []byte{
		0x11, 0x30, 0x60, // hdr 0x11: 1 len byte, 1 off byte
		0x01, 0x10, // hdr 0x01: 1 len byte, 0 off bytes (sparse)
		0x11, 0x20, 0xE0, // hdr 0x11: delta -0x20 (signed 0xE0)
		0x00, // terminator
	}
	runs := decodeRuns(b)
	if len(runs) != 3 {
		t.Fatalf("got %d runs, want 3: %+v", len(runs), runs)
	}
	want := []run{
		{vcn: 0x00, length: 0x30, lcn: 0x60, sparse: false},
		{vcn: 0x30, length: 0x10, lcn: 0, sparse: true},
		{vcn: 0x40, length: 0x20, lcn: 0x40, sparse: false},
	}
	for i, w := range want {
		g := runs[i]
		if g.vcn != w.vcn || g.length != w.length || g.sparse != w.sparse || (!w.sparse && g.lcn != w.lcn) {
			t.Fatalf("run %d = %+v, want %+v", i, g, w)
		}
	}
}

// TestDecodeRunsMultiByte checks a 2-byte length and 2-byte offset field.
func TestDecodeRunsMultiByte(t *testing.T) {
	// hdr 0x22: 2 len bytes (0x0100 = 256), 2 off bytes (0x0002 = 512)
	runs := decodeRuns([]byte{0x22, 0x00, 0x01, 0x00, 0x02, 0x00})
	if len(runs) != 1 {
		t.Fatalf("got %d runs, want 1", len(runs))
	}
	if runs[0].length != 256 || runs[0].lcn != 512 {
		t.Fatalf("run = %+v, want length 256 lcn 512", runs[0])
	}
}

// TestApplyFixup verifies Update-Sequence-Array reassembly: the last two bytes of
// each sector are restored from the USA and the USN placeholders are replaced.
func TestApplyFixup(t *testing.T) {
	const bps = 512
	v := &Volume{bytesPerSec: bps}

	rec := make([]byte, 2*bps)
	copy(rec[0:4], "FILE")
	// USA at offset 0x30, count 3 (1 USN + 2 fixups for a 2-sector record).
	usaOff := 0x30
	rec[4], rec[5] = byte(usaOff), byte(usaOff>>8)
	rec[6], rec[7] = 3, 0
	// USN = 0xBEEF.
	rec[usaOff], rec[usaOff+1] = 0xEF, 0xBE
	// Fixup values that belong at the end of sectors 0 and 1.
	rec[usaOff+2], rec[usaOff+3] = 0x11, 0x22 // sector 0 tail
	rec[usaOff+4], rec[usaOff+5] = 0x33, 0x44 // sector 1 tail
	// The sector tails currently hold the USN placeholder (as on disk).
	rec[bps-2], rec[bps-1] = 0xEF, 0xBE
	rec[2*bps-2], rec[2*bps-1] = 0xEF, 0xBE

	if err := v.applyFixup(rec); err != nil {
		t.Fatalf("applyFixup: %v", err)
	}
	if !bytes.Equal(rec[bps-2:bps], []byte{0x11, 0x22}) {
		t.Fatalf("sector 0 tail = %x, want 1122", rec[bps-2:bps])
	}
	if !bytes.Equal(rec[2*bps-2:2*bps], []byte{0x33, 0x44}) {
		t.Fatalf("sector 1 tail = %x, want 3344", rec[2*bps-2:2*bps])
	}
}

// TestReadSignedLE covers the sign-extension helper used for LCN deltas.
func TestReadSignedLE(t *testing.T) {
	cases := []struct {
		in   []byte
		want int64
	}{
		{[]byte{0x60}, 0x60},
		{[]byte{0xE0}, -0x20},
		{[]byte{0x00, 0x01}, 0x100},
		{[]byte{0x00, 0xFF}, -256}, // 0xFF00 (LE) signed-16 = -256
	}
	for _, c := range cases {
		if got := readSignedLE(c.in); got != c.want {
			t.Fatalf("readSignedLE(%x) = %d, want %d", c.in, got, c.want)
		}
	}
}
