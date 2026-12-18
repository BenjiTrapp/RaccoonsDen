package vdisk

import (
	"encoding/binary"
	"fmt"
	"io"
)

// VHD (Microsoft Virtual Hard Disk, "conectix") support: fixed and dynamic.
//
// Layout recap (all multi-byte fields BIG-endian):
//   - A 512-byte HARD DISK FOOTER at the end of the file (cookie "conectix").
//     DiskType at footer+0x3C: 2=fixed, 3=dynamic, 4=differencing.
//     CurrentSize at footer+0x30 is the logical disk size in bytes.
//   - Fixed: the payload is the whole file before the footer, stored raw — a
//     logical read is a direct passthrough.
//   - Dynamic: a 1024-byte DYNAMIC DISK HEADER (cookie "cxsparse") at the footer's
//     DataOffset. It gives the Block Allocation Table (BAT) offset, the max number
//     of blocks, and the block size. The BAT is an array of BIG-endian uint32
//     sector numbers (0xFFFFFFFF = unallocated → reads as zeros). Each allocated
//     block is preceded by a per-block sector bitmap; the payload follows it.
//
// Differencing disks (type 4) reference a parent and are NOT merged here — that
// is a documented rest-gap (reported as a warning).
type vhdDisk struct {
	src       io.ReaderAt
	size      int64 // logical size
	dynamic   bool
	blockSize int64
	bitmapLen int64    // per-block bitmap length in bytes (sector-aligned)
	bat       []uint32 // sector offset of each block, 0xFFFFFFFF = unallocated
	warnings  []string
}

const vhdSectorSize = 512

func openVHD(src io.ReaderAt, size int64, footer []byte) (Disk, error) {
	diskType := binary.BigEndian.Uint32(footer[0x3C:0x40])
	current := int64(binary.BigEndian.Uint64(footer[0x30:0x38]))
	if current <= 0 {
		current = size - vhdSectorSize // fall back to file-minus-footer
	}

	d := &vhdDisk{src: src, size: current}

	switch diskType {
	case 2: // fixed
		return d, nil
	case 3, 4: // dynamic / differencing
		d.dynamic = true
		if diskType == 4 {
			d.warnings = append(d.warnings, "VHD is a differencing disk; parent chain is NOT merged (reads reflect this delta only)")
		}
		dataOffset := int64(binary.BigEndian.Uint64(footer[0x10:0x18]))
		if err := d.loadDynamic(dataOffset); err != nil {
			return nil, err
		}
		return d, nil
	default:
		return nil, fmt.Errorf("vhd: unsupported disk type %d", diskType)
	}
}

func (d *vhdDisk) loadDynamic(headerOffset int64) error {
	hdr := make([]byte, 1024)
	if _, err := d.src.ReadAt(hdr, headerOffset); err != nil {
		return fmt.Errorf("vhd: read dynamic header: %w", err)
	}
	if string(hdr[0:8]) != "cxsparse" {
		return fmt.Errorf("vhd: bad dynamic-header cookie %q", hdr[0:8])
	}
	tableOffset := int64(binary.BigEndian.Uint64(hdr[0x10:0x18]))
	maxEntries := binary.BigEndian.Uint32(hdr[0x1C:0x20])
	d.blockSize = int64(binary.BigEndian.Uint32(hdr[0x20:0x24]))
	if d.blockSize <= 0 {
		return fmt.Errorf("vhd: invalid block size %d", d.blockSize)
	}
	// The per-block bitmap is ceil(blockSize/sector/8) bytes, rounded up to a
	// whole sector.
	sectorsPerBlock := d.blockSize / vhdSectorSize
	bm := (sectorsPerBlock + 7) / 8
	d.bitmapLen = ((bm + vhdSectorSize - 1) / vhdSectorSize) * vhdSectorSize

	batBytes := make([]byte, int64(maxEntries)*4)
	if _, err := d.src.ReadAt(batBytes, tableOffset); err != nil && err != io.EOF {
		return fmt.Errorf("vhd: read BAT: %w", err)
	}
	d.bat = make([]uint32, maxEntries)
	for i := range d.bat {
		d.bat[i] = binary.BigEndian.Uint32(batBytes[i*4:])
	}
	return nil
}

func (d *vhdDisk) Size() int64        { return d.size }
func (d *vhdDisk) Warnings() []string { return d.warnings }
func (d *vhdDisk) Format() string {
	if d.dynamic {
		return "vhd-dynamic"
	}
	return "vhd-fixed"
}

func (d *vhdDisk) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("vhd: negative offset")
	}
	if off >= d.size {
		return 0, io.EOF
	}
	if !d.dynamic {
		return readClamped(d.src, p, off, d.size)
	}
	return readMapped(p, off, d.size, func(logical int64, buf []byte) (int, error) {
		block := logical / d.blockSize
		within := logical % d.blockSize
		n := int64(len(buf))
		if within+n > d.blockSize {
			n = d.blockSize - within
		}
		if block >= int64(len(d.bat)) || d.bat[block] == 0xFFFFFFFF {
			zero(buf[:n])
			return int(n), nil
		}
		phys := int64(d.bat[block])*vhdSectorSize + d.bitmapLen + within
		_, err := d.src.ReadAt(buf[:n], phys)
		if err != nil && err != io.EOF {
			return 0, err
		}
		return int(n), nil
	})
}
