package vdisk

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

// patternBytes returns n bytes of a deterministic, position-dependent pattern so
// a misread (wrong offset / wrong block) is detectable, not masked by zeros.
func patternBytes(seed byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = seed ^ byte(i*7+13)
	}
	return b
}

// --- dynamic VHD ---------------------------------------------------------------

// buildDynamicVHD lays down a minimal but spec-faithful dynamic VHD:
//
//	off 0     : dynamic disk header ("cxsparse", 1024 B) — dataOffset points here
//	off 1024  : BAT (BE uint32 sector numbers)
//	off 1536  : block 0 = 512 B bitmap + blockSize B data (block 1 is sparse)
//	tail 512  : hard-disk footer ("conectix", diskType=3)
//
// It returns the raw image plus the logical bytes the disk must reconstruct.
func buildDynamicVHD(t *testing.T) (image, wantLogical []byte) {
	t.Helper()
	const (
		blockSize   = 4096
		sectorSize  = 512
		bitmapLen   = 512 // ceil(8 sectors/8)=1 B → rounded up to one sector
		hdrOff      = 0
		batOff      = 1024
		block0Sec   = 3 // sector number stored in the BAT for block 0
		block0Phys  = block0Sec * sectorSize
		numEntries  = 2
		logicalSize = 2 * blockSize
	)
	fileLen := block0Phys + bitmapLen + blockSize + 512 // + trailing footer
	img := make([]byte, fileLen)

	// Dynamic disk header.
	copy(img[hdrOff:], "cxsparse")
	binary.BigEndian.PutUint64(img[hdrOff+0x10:], uint64(batOff)) // tableOffset
	binary.BigEndian.PutUint32(img[hdrOff+0x1C:], numEntries)     // maxTableEntries
	binary.BigEndian.PutUint32(img[hdrOff+0x20:], blockSize)      // blockSize

	// BAT: block0 present at sector block0Sec, block1 unallocated.
	binary.BigEndian.PutUint32(img[batOff+0:], block0Sec)
	binary.BigEndian.PutUint32(img[batOff+4:], 0xFFFFFFFF)

	// Block 0 bitmap (all present) + data.
	for i := 0; i < bitmapLen; i++ {
		img[block0Phys+i] = 0xFF
	}
	block0Data := patternBytes(0xA5, blockSize)
	copy(img[block0Phys+bitmapLen:], block0Data)

	// Trailing footer.
	foot := img[fileLen-512:]
	copy(foot, "conectix")
	binary.BigEndian.PutUint64(foot[0x10:], uint64(hdrOff)) // dataOffset → dynamic header
	binary.BigEndian.PutUint64(foot[0x30:], logicalSize)    // currentSize
	binary.BigEndian.PutUint32(foot[0x3C:], 3)              // diskType = dynamic

	want := make([]byte, logicalSize)
	copy(want, block0Data) // block 0
	// block 1 stays zero (sparse)
	return img, want
}

func TestDynamicVHD(t *testing.T) {
	img, want := buildDynamicVHD(t)
	d, err := Open(bytes.NewReader(img), int64(len(img)), "disk.vhd")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if d.Format() != "vhd-dynamic" {
		t.Fatalf("Format = %q, want vhd-dynamic", d.Format())
	}
	if d.Size() != int64(len(want)) {
		t.Fatalf("Size = %d, want %d", d.Size(), len(want))
	}
	assertDiskReads(t, d, want)
}

// --- monolithicSparse VMDK -----------------------------------------------------

// buildSparseVMDK lays down a minimal monolithicSparse VMDK with 512-byte grains:
//
//	sector 0 : SparseExtentHeader ("KDMV")
//	sector 1 : grain directory (1 entry → sector 2)
//	sector 2 : grain table (4 entries)
//	sector 3 : grain 0 data ; sector 4 : grain 2 data ; grains 1,3 sparse
func buildSparseVMDK(t *testing.T) (image, wantLogical []byte) {
	t.Helper()
	const (
		sectorSize   = 512
		grainSectors = 1 // 512-byte grains
		numGTEsPerGT = 4
		capacitySecs = 4 // 4 grains → 2048 B logical
		gdSector     = 1
		gtSector     = 2
		grain0Sec    = 3
		grain2Sec    = 4
	)
	fileLen := (grain2Sec + 1) * sectorSize
	img := make([]byte, fileLen)

	binary.LittleEndian.PutUint32(img[0:], 0x564d444b)    // "KDMV"
	binary.LittleEndian.PutUint32(img[8:], 0)             // flags (uncompressed)
	binary.LittleEndian.PutUint64(img[12:], capacitySecs) // capacity (sectors)
	binary.LittleEndian.PutUint64(img[20:], grainSectors) // grainSize (sectors)
	binary.LittleEndian.PutUint32(img[44:], numGTEsPerGT) // numGTEsPerGT
	binary.LittleEndian.PutUint64(img[56:], gdSector)     // gdOffset (sectors)

	// Grain directory: one grain table.
	binary.LittleEndian.PutUint32(img[gdSector*sectorSize:], gtSector)

	// Grain table: grain0→grain0Sec, grain1→0 (sparse), grain2→grain2Sec, grain3→0.
	gt := img[gtSector*sectorSize:]
	binary.LittleEndian.PutUint32(gt[0:], grain0Sec)
	binary.LittleEndian.PutUint32(gt[4:], 0)
	binary.LittleEndian.PutUint32(gt[8:], grain2Sec)
	binary.LittleEndian.PutUint32(gt[12:], 0)

	grain0 := patternBytes(0x3C, sectorSize)
	grain2 := patternBytes(0xE1, sectorSize)
	copy(img[grain0Sec*sectorSize:], grain0)
	copy(img[grain2Sec*sectorSize:], grain2)

	want := make([]byte, capacitySecs*sectorSize)
	copy(want[0:], grain0) // grain 0
	// grain 1 sparse (zeros)
	copy(want[2*sectorSize:], grain2) // grain 2
	// grain 3 sparse (zeros)
	return img, want
}

func TestSparseVMDK(t *testing.T) {
	img, want := buildSparseVMDK(t)
	d, err := Open(bytes.NewReader(img), int64(len(img)), "disk.vmdk")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if d.Format() != "vmdk-sparse" {
		t.Fatalf("Format = %q, want vmdk-sparse", d.Format())
	}
	if d.Size() != int64(len(want)) {
		t.Fatalf("Size = %d, want %d", d.Size(), len(want))
	}
	assertDiskReads(t, d, want)
}

// assertDiskReads verifies full-disk, partial, cross-boundary and past-EOF reads
// all reconstruct want exactly and honour the io.ReaderAt contract.
func assertDiskReads(t *testing.T, d Disk, want []byte) {
	t.Helper()

	// Full read.
	got := make([]byte, len(want))
	n, err := d.ReadAt(got, 0)
	if err != nil && err != io.EOF {
		t.Fatalf("full ReadAt: %v", err)
	}
	if n != len(want) || !bytes.Equal(got, want) {
		t.Fatalf("full read mismatch: n=%d\n got=%x\nwant=%x", n, got, want)
	}

	// Every sub-range (odd sizes to cross block/grain boundaries).
	for _, sz := range []int{1, 3, 512, 513, 1000} {
		for off := 0; off < len(want); off += 257 {
			end := off + sz
			if end > len(want) {
				end = len(want)
			}
			buf := make([]byte, end-off)
			if _, err := d.ReadAt(buf, int64(off)); err != nil && err != io.EOF {
				t.Fatalf("ReadAt(off=%d sz=%d): %v", off, sz, err)
			}
			if !bytes.Equal(buf, want[off:end]) {
				t.Fatalf("range [%d:%d] mismatch:\n got=%x\nwant=%x", off, end, buf, want[off:end])
			}
		}
	}

	// Read straddling EOF must return io.EOF.
	buf := make([]byte, 16)
	if _, err := d.ReadAt(buf, d.Size()-4); err != io.EOF {
		t.Fatalf("straddle-EOF ReadAt err = %v, want io.EOF", err)
	}
	// Read fully past EOF must return io.EOF.
	if _, err := d.ReadAt(buf, d.Size()); err != io.EOF {
		t.Fatalf("past-EOF ReadAt err = %v, want io.EOF", err)
	}
}
