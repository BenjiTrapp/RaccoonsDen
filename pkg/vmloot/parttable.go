package vmloot

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"internal/sync-mesh/pkg/vmloot/vdisk"
)

// lbaSize is the logical sector size assumed for MBR/GPT LBA arithmetic. Virtual
// disks that expose 4K logical sectors are rare for Windows guests; 512 is the
// near-universal value and matches what these backups carry.
const lbaSize = 512

// ntfsOEM is the OEM identifier at offset 3 of an NTFS boot sector.
var ntfsOEM = []byte("NTFS    ")

// partition is one located volume on the guest disk.
type partition struct {
	offset int64 // byte offset of the volume within the logical disk
	size   int64 // volume size in bytes
}

// FindNTFS locates the (largest) NTFS volume on a guest disk and returns an
// io.ReaderAt anchored at that volume's start, plus its size. It reads MBR and
// GPT partition tables, and also handles a partitionless ("super-floppy") NTFS
// image. The largest NTFS volume is chosen so a small "System Reserved" volume
// never shadows the OS volume that actually carries the registry hives.
//
// Rest-gap: MBR extended/logical partitions (type 0x05/0x0F) are not descended.
func FindNTFS(d vdisk.Disk) (io.ReaderAt, int64, error) {
	parts, err := scanPartitions(d)
	if err != nil {
		return nil, 0, err
	}
	var best *partition
	for i := range parts {
		if isNTFSVolume(d, parts[i].offset) {
			if best == nil || parts[i].size > best.size {
				best = &parts[i]
			}
		}
	}
	// A partitionless NTFS image (boot sector at LBA 0).
	if best == nil && isNTFSVolume(d, 0) {
		best = &partition{offset: 0, size: d.Size()}
	}
	if best == nil {
		return nil, 0, fmt.Errorf("vmloot: no NTFS volume found on the disk (found %d partitions; BitLocker/ReFS/other filesystems not supported)", len(parts))
	}
	if best.size <= 0 || best.offset+best.size > d.Size() {
		best.size = d.Size() - best.offset
	}
	return io.NewSectionReader(d, best.offset, best.size), best.size, nil
}

// scanPartitions returns every primary partition described by the MBR (or the
// GPT it points to). It does not filter by type — the caller checks each for an
// NTFS boot sector, which is more reliable than trusting the type byte.
func scanPartitions(d vdisk.Disk) ([]partition, error) {
	mbr := make([]byte, lbaSize)
	if _, err := d.ReadAt(mbr, 0); err != nil && err != io.EOF {
		return nil, fmt.Errorf("read MBR: %w", err)
	}
	if mbr[510] != 0x55 || mbr[511] != 0xAA {
		return nil, nil // no MBR; caller falls back to partitionless NTFS
	}

	var parts []partition
	gpt := false
	for i := 0; i < 4; i++ {
		e := mbr[446+i*16 : 446+i*16+16]
		typ := e[4]
		start := int64(binary.LittleEndian.Uint32(e[8:12]))
		count := int64(binary.LittleEndian.Uint32(e[12:16]))
		if typ == 0xEE { // GPT protective
			gpt = true
			break
		}
		if start > 0 && count > 0 {
			parts = append(parts, partition{offset: start * lbaSize, size: count * lbaSize})
		}
	}
	if gpt {
		return scanGPT(d)
	}
	return parts, nil
}

// scanGPT reads the primary GPT header + entry array and returns each partition.
func scanGPT(d vdisk.Disk) ([]partition, error) {
	hdr := make([]byte, lbaSize)
	if _, err := d.ReadAt(hdr, lbaSize); err != nil && err != io.EOF {
		return nil, fmt.Errorf("read GPT header: %w", err)
	}
	if !bytes.Equal(hdr[0:8], []byte("EFI PART")) {
		return nil, fmt.Errorf("GPT protective MBR but no EFI PART header")
	}
	entryLBA := int64(binary.LittleEndian.Uint64(hdr[72:80]))
	numEntries := int64(binary.LittleEndian.Uint32(hdr[80:84]))
	entrySize := int64(binary.LittleEndian.Uint32(hdr[84:88]))
	if entrySize < 128 || numEntries <= 0 || numEntries > 512 {
		return nil, fmt.Errorf("GPT header has implausible entry geometry")
	}

	buf := make([]byte, numEntries*entrySize)
	if _, err := d.ReadAt(buf, entryLBA*lbaSize); err != nil && err != io.EOF {
		return nil, fmt.Errorf("read GPT entries: %w", err)
	}
	var parts []partition
	for i := int64(0); i < numEntries; i++ {
		e := buf[i*entrySize : i*entrySize+entrySize]
		if allZeroBytes(e[0:16]) { // empty entry (zero type GUID)
			continue
		}
		first := int64(binary.LittleEndian.Uint64(e[32:40]))
		last := int64(binary.LittleEndian.Uint64(e[40:48]))
		if last < first {
			continue
		}
		parts = append(parts, partition{offset: first * lbaSize, size: (last - first + 1) * lbaSize})
	}
	return parts, nil
}

// isNTFSVolume reads the boot sector at off and checks the NTFS OEM identifier.
func isNTFSVolume(d vdisk.Disk, off int64) bool {
	bs := make([]byte, 16)
	if _, err := d.ReadAt(bs, off); err != nil && err != io.EOF {
		return false
	}
	return bytes.Equal(bs[3:11], ntfsOEM)
}

func allZeroBytes(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}
