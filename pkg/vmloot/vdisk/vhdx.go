package vdisk

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
)

// VHDX ("vhdxfile") support — dynamic base disks.
//
// Structure recap:
//   - File Identifier at 0 ("vhdxfile").
//   - Two 4 KiB Headers at 64 KiB and 128 KiB ("head"); the one with the highest
//     SequenceNumber wins. Its LogGuid, when non-zero, means the write-ahead log
//     is DIRTY and would need replaying — we do NOT replay it (rest-gap → warn).
//   - Two 64 KiB Region Tables at 192 KiB and 256 KiB ("regi") map well-known
//     GUIDs to the BAT and Metadata regions.
//   - The Metadata region ("metadata") carries Block Size, Logical Sector Size,
//     Virtual Disk Size, and File Parameters (HasParent flag).
//   - The BAT is an array of 64-bit entries: state = low 3 bits, and the payload
//     file offset = (entry >> 20) in MiB. State 6 = FULLY_PRESENT. Sector-bitmap
//     BAT entries are interleaved every chunkRatio payload entries.
//
// Differencing (HasParent) disks are not merged (rest-gap → warn).
type vhdxDisk struct {
	src        io.ReaderAt
	size       int64
	blockSize  int64
	chunkRatio int64
	bat        []uint64
	warnings   []string
}

// On-disk (mixed-endian) GUIDs for the regions/metadata items we consume.
var (
	guidBAT       = []byte{0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42, 0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08}
	guidMetadata  = []byte{0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B, 0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E}
	guidFileParam = []byte{0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D, 0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B}
	guidDiskSize  = []byte{0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48, 0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8}
	guidSectorSz  = []byte{0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47, 0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F}
)

const (
	vhdxHeader1Off = 64 * 1024
	vhdxHeader2Off = 128 * 1024
	vhdxRegion1Off = 192 * 1024
	vhdxRegion2Off = 256 * 1024
	vhdxMiB        = 1024 * 1024
)

func openVHDX(src io.ReaderAt, size int64) (Disk, error) {
	d := &vhdxDisk{src: src}

	// Pick the current header (highest sequence number among the valid ones).
	logDirty := false
	var bestSeq uint64
	haveHeader := false
	for _, off := range []int64{vhdxHeader1Off, vhdxHeader2Off} {
		h := make([]byte, 4096)
		if _, err := src.ReadAt(h, off); err != nil {
			continue
		}
		if string(h[0:4]) != "head" {
			continue
		}
		seq := binary.LittleEndian.Uint64(h[8:16])
		if !haveHeader || seq >= bestSeq {
			bestSeq = seq
			haveHeader = true
			logDirty = !allZero(h[48:64]) // LogGuid non-zero => dirty log
		}
	}
	if !haveHeader {
		return nil, fmt.Errorf("vhdx: no valid header found")
	}
	if logDirty {
		d.warnings = append(d.warnings, "VHDX log is dirty (non-zero LogGuid); the write-ahead log was NOT replayed — recent writes may be missing")
	}

	// Locate the BAT and Metadata regions via the region table.
	batOff, metaOff, metaLen, err := d.readRegionTable()
	if err != nil {
		return nil, err
	}

	// Parse the metadata we need (block size, sector size, disk size, parent).
	if err := d.readMetadata(metaOff, metaLen); err != nil {
		return nil, err
	}
	if d.blockSize <= 0 || d.size <= 0 {
		return nil, fmt.Errorf("vhdx: metadata missing block/disk size")
	}

	// Load the BAT.
	numBlocks := (d.size + d.blockSize - 1) / d.blockSize
	// Total BAT entries include the interleaved sector-bitmap entries.
	totalEntries := numBlocks + (numBlocks-1)/d.chunkRatio + 1
	batBytes := make([]byte, totalEntries*8)
	if _, err := src.ReadAt(batBytes, batOff); err != nil && err != io.EOF {
		return nil, fmt.Errorf("vhdx: read BAT: %w", err)
	}
	d.bat = make([]uint64, totalEntries)
	for i := range d.bat {
		d.bat[i] = binary.LittleEndian.Uint64(batBytes[i*8:])
	}
	return d, nil
}

func (d *vhdxDisk) readRegionTable() (batOff, metaOff int64, metaLen int64, err error) {
	for _, off := range []int64{vhdxRegion1Off, vhdxRegion2Off} {
		rt := make([]byte, 64*1024)
		if _, e := d.src.ReadAt(rt, off); e != nil && e != io.EOF {
			continue
		}
		if string(rt[0:4]) != "regi" {
			continue
		}
		count := binary.LittleEndian.Uint32(rt[8:12])
		var foundBAT, foundMeta bool
		for i := uint32(0); i < count; i++ {
			base := 16 + int(i)*32
			if base+32 > len(rt) {
				break
			}
			guid := rt[base : base+16]
			fileOff := int64(binary.LittleEndian.Uint64(rt[base+16 : base+24]))
			length := int64(binary.LittleEndian.Uint32(rt[base+24 : base+28]))
			switch {
			case bytes.Equal(guid, guidBAT):
				batOff = fileOff
				foundBAT = true
			case bytes.Equal(guid, guidMetadata):
				metaOff = fileOff
				metaLen = length
				foundMeta = true
			}
		}
		if foundBAT && foundMeta {
			return batOff, metaOff, metaLen, nil
		}
	}
	return 0, 0, 0, fmt.Errorf("vhdx: region table missing BAT/Metadata")
}

func (d *vhdxDisk) readMetadata(metaOff, metaLen int64) error {
	if metaLen <= 0 || metaLen > 8*vhdxMiB {
		metaLen = 64 * 1024
	}
	region := make([]byte, metaLen)
	if _, err := d.src.ReadAt(region, metaOff); err != nil && err != io.EOF {
		return fmt.Errorf("vhdx: read metadata region: %w", err)
	}
	if string(region[0:8]) != "metadata" {
		return fmt.Errorf("vhdx: bad metadata signature")
	}
	entryCount := int(binary.LittleEndian.Uint16(region[10:12]))
	var logicalSectorSize int64 = 512
	for i := 0; i < entryCount; i++ {
		base := 32 + i*32
		if base+32 > len(region) {
			break
		}
		guid := region[base : base+16]
		itemOff := int64(binary.LittleEndian.Uint32(region[base+16 : base+20]))
		itemLen := int64(binary.LittleEndian.Uint32(region[base+20 : base+24]))
		if itemOff < 0 || itemOff+itemLen > int64(len(region)) {
			continue
		}
		item := region[itemOff : itemOff+itemLen]
		switch {
		case bytes.Equal(guid, guidFileParam):
			if len(item) >= 8 {
				d.blockSize = int64(binary.LittleEndian.Uint32(item[0:4]))
				flags := binary.LittleEndian.Uint32(item[4:8])
				if flags&0x2 != 0 { // HasParent
					d.warnings = append(d.warnings, "VHDX is a differencing disk (HasParent); parent chain is NOT merged")
				}
			}
		case bytes.Equal(guid, guidDiskSize):
			if len(item) >= 8 {
				d.size = int64(binary.LittleEndian.Uint64(item[0:8]))
			}
		case bytes.Equal(guid, guidSectorSz):
			if len(item) >= 4 {
				if v := int64(binary.LittleEndian.Uint32(item[0:4])); v > 0 {
					logicalSectorSize = v
				}
			}
		}
	}
	if d.blockSize > 0 {
		// chunkRatio = (2^23 * logicalSectorSize) / blockSize
		d.chunkRatio = (int64(1) << 23) * logicalSectorSize / d.blockSize
		if d.chunkRatio <= 0 {
			d.chunkRatio = 1
		}
	}
	return nil
}

func (d *vhdxDisk) Size() int64        { return d.size }
func (d *vhdxDisk) Format() string     { return "vhdx" }
func (d *vhdxDisk) Warnings() []string { return d.warnings }

func (d *vhdxDisk) ReadAt(p []byte, off int64) (int, error) {
	return readMapped(p, off, d.size, func(logical int64, buf []byte) (int, error) {
		block := logical / d.blockSize
		within := logical % d.blockSize
		n := int64(len(buf))
		if within+n > d.blockSize {
			n = d.blockSize - within
		}
		// Payload BAT index skips the interleaved sector-bitmap entries.
		batIdx := block + block/d.chunkRatio
		if batIdx >= int64(len(d.bat)) {
			zero(buf[:n])
			return int(n), nil
		}
		entry := d.bat[batIdx]
		state := entry & 0x7
		if state != 6 && state != 7 { // not FULLY/PARTIALLY present → zeros
			zero(buf[:n])
			return int(n), nil
		}
		phys := int64(entry>>20)*vhdxMiB + within
		if _, err := d.src.ReadAt(buf[:n], phys); err != nil && err != io.EOF {
			return 0, err
		}
		return int(n), nil
	})
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}
