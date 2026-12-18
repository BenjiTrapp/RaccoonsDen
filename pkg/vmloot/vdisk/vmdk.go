package vdisk

import (
	"encoding/binary"
	"fmt"
	"io"
)

// VMDK monolithicSparse ("KDMV") support.
//
// The SparseExtentHeader (512 bytes, all fields LITTLE-endian) describes a
// two-level grain map:
//   - capacity        : logical size in 512-byte sectors
//   - grainSize       : grain size in sectors (default 128 = 64 KiB)
//   - numGTEsPerGT    : grain-table entries per grain table (default 512)
//   - gdOffset        : grain-directory offset in sectors
//
// The grain directory is an array of LE uint32 sector offsets, each pointing at a
// grain table; a grain table is numGTEsPerGT LE uint32 sector offsets, each
// pointing at one grain's data (0 = unallocated → reads as zeros).
//
// NOT handled (documented rest-gaps): streamOptimized (compressed) extents,
// ESXi-hosted multi-extent/2GbMaxExtentSparse layouts, and delta/snapshot chains
// (a childless base is required). Those cannot be reconstructed from one
// monolithicSparse file.
type vmdkDisk struct {
	src          io.ReaderAt
	size         int64
	grainBytes   int64
	numGTEsPerGT int64
	gd           []uint32 // grain-directory: sector offset of each grain table
	warnings     []string
}

const vmdkSectorSize = 512

func openVMDKSparse(src io.ReaderAt, size int64) (Disk, error) {
	hdr := make([]byte, 512)
	if _, err := src.ReadAt(hdr, 0); err != nil {
		return nil, fmt.Errorf("vmdk: read header: %w", err)
	}
	flags := binary.LittleEndian.Uint32(hdr[8:12])
	capacity := int64(binary.LittleEndian.Uint64(hdr[12:20]))
	grainSize := int64(binary.LittleEndian.Uint64(hdr[20:28]))
	numGTEsPerGT := int64(binary.LittleEndian.Uint32(hdr[44:48]))
	gdOffset := int64(binary.LittleEndian.Uint64(hdr[56:64]))

	if grainSize <= 0 || numGTEsPerGT <= 0 {
		return nil, fmt.Errorf("vmdk: invalid grain geometry (grainSize=%d gtes=%d)", grainSize, numGTEsPerGT)
	}
	d := &vmdkDisk{
		src:          src,
		size:         capacity * vmdkSectorSize,
		grainBytes:   grainSize * vmdkSectorSize,
		numGTEsPerGT: numGTEsPerGT,
	}
	// Bit 16 of flags marks compressed grains (streamOptimized) — unsupported.
	if flags&0x10000 != 0 {
		return nil, fmt.Errorf("vmdk: compressed/streamOptimized grains are not supported (extract the extent uncompressed)")
	}

	numGrains := (capacity + grainSize - 1) / grainSize
	numGTs := (numGrains + numGTEsPerGT - 1) / numGTEsPerGT
	gdBytes := make([]byte, numGTs*4)
	if _, err := src.ReadAt(gdBytes, gdOffset*vmdkSectorSize); err != nil && err != io.EOF {
		return nil, fmt.Errorf("vmdk: read grain directory: %w", err)
	}
	d.gd = make([]uint32, numGTs)
	for i := range d.gd {
		d.gd[i] = binary.LittleEndian.Uint32(gdBytes[i*4:])
	}
	return d, nil
}

func (d *vmdkDisk) Size() int64        { return d.size }
func (d *vmdkDisk) Format() string     { return "vmdk-sparse" }
func (d *vmdkDisk) Warnings() []string { return d.warnings }

func (d *vmdkDisk) ReadAt(p []byte, off int64) (int, error) {
	return readMapped(p, off, d.size, func(logical int64, buf []byte) (int, error) {
		grain := logical / d.grainBytes
		within := logical % d.grainBytes
		n := int64(len(buf))
		if within+n > d.grainBytes {
			n = d.grainBytes - within
		}
		gdIdx := grain / d.numGTEsPerGT
		gtIdx := grain % d.numGTEsPerGT
		if gdIdx >= int64(len(d.gd)) || d.gd[gdIdx] == 0 {
			zero(buf[:n])
			return int(n), nil
		}
		// Read the one grain-table entry we need.
		var gte [4]byte
		gtEntryOff := int64(d.gd[gdIdx])*vmdkSectorSize + gtIdx*4
		if _, err := d.src.ReadAt(gte[:], gtEntryOff); err != nil && err != io.EOF {
			return 0, err
		}
		grainSector := binary.LittleEndian.Uint32(gte[:])
		if grainSector == 0 {
			zero(buf[:n])
			return int(n), nil
		}
		phys := int64(grainSector)*vmdkSectorSize + within
		if _, err := d.src.ReadAt(buf[:n], phys); err != nil && err != io.EOF {
			return 0, err
		}
		return int(n), nil
	})
}
