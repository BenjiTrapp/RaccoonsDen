// Package vdisk presents a logical, random-access view of a guest virtual disk
// regardless of its on-disk container format (VHD fixed/dynamic, VHDX, VMDK
// flat/monolithicSparse). Every reader exposes an io.ReaderAt over the flat
// guest LBA space plus the disk Size, so the higher layers (partition table,
// NTFS, registry hive) never learn which container carried the bytes.
//
// The whole package is portable pure-Go with no cgo and no build tags: the
// parsers are byte-format decoders, not OS calls, so they run identically on the
// operator's host and inside a rascal on any platform. Reads are surgical — only
// the sectors actually touched cross the wire when the backing io.ReaderAt is a
// remote SMB file (the "no-mount" primitive). Nothing is written back.
package vdisk

import (
	"errors"
	"fmt"
	"io"
	"strings"
)

// Disk is a logical view of a guest virtual disk: random-access reads over the
// flat guest LBA space, whatever the container format was.
type Disk interface {
	io.ReaderAt
	// Size is the logical guest-disk size in bytes.
	Size() int64
	// Format identifies the container ("vhd-fixed", "vhd-dynamic", "vhdx",
	// "vmdk-sparse", "raw").
	Format() string
	// Warnings lists non-fatal caveats discovered while opening (e.g. a dirty
	// VHDX log that was not replayed, or a delta/differencing parent that is not
	// merged). Empty when the image is a clean base disk.
	Warnings() []string
}

// ErrUnknownFormat is returned when the source does not look like any supported
// virtual-disk container (and has no partition table to treat as a raw image).
var ErrUnknownFormat = errors.New("vdisk: unrecognised virtual-disk format")

// Open sniffs the container format of src (an io.ReaderAt of exactly size bytes)
// and returns a logical Disk. nameHint is the source filename/extension; it is
// only an advisory tie-breaker — the magic bytes decide.
//
// Detection order (by magic, most specific first):
//   - VHDX   : "vhdxfile" at offset 0
//   - VMDK   : "KDMV" (0x564d444b LE) at offset 0  (monolithicSparse)
//   - VHD    : "conectix" footer in the last 512 bytes (fixed or dynamic)
//   - raw    : anything else that carries an MBR/GPT partition table
func Open(src io.ReaderAt, size int64, nameHint string) (Disk, error) {
	if size <= 0 {
		return nil, fmt.Errorf("vdisk: non-positive source size %d", size)
	}

	head := make([]byte, 16)
	if _, err := src.ReadAt(head, 0); err != nil && err != io.EOF {
		return nil, fmt.Errorf("vdisk: read header: %w", err)
	}

	switch {
	case hasPrefix(head, []byte("vhdxfile")):
		return openVHDX(src, size)
	case hasPrefix(head, []byte("KDMV")):
		return openVMDKSparse(src, size)
	}

	// VHD carries its cookie in a trailing 512-byte footer.
	if size >= 512 {
		foot := make([]byte, 512)
		if _, err := src.ReadAt(foot, size-512); err == nil {
			if hasPrefix(foot, []byte("conectix")) {
				return openVHD(src, size, foot)
			}
		}
	}

	// A VMDK descriptor pointing at a separate -flat extent cannot be read from
	// this single file alone — say so instead of silently mis-parsing.
	if hasPrefix(head, []byte("# Disk")) || strings.Contains(strings.ToLower(nameHint), ".vmdk") && looksLikeText(head) {
		return nil, fmt.Errorf("vdisk: %q is a VMDK descriptor, not an extent — point at the '-flat.vmdk' extent (multi-extent/streamOptimized not merged)", nameHint)
	}

	// Fall back to treating the source as a raw disk image if it has a partition
	// table (dd image, VMDK -flat extent, exported RAW).
	if hasPartitionTable(src) {
		return &rawDisk{src: src, size: size}, nil
	}
	return nil, ErrUnknownFormat
}

// rawDisk is a passthrough Disk over an already-flat image.
type rawDisk struct {
	src  io.ReaderAt
	size int64
}

func (d *rawDisk) ReadAt(p []byte, off int64) (int, error) { return d.src.ReadAt(p, off) }
func (d *rawDisk) Size() int64                             { return d.size }
func (d *rawDisk) Format() string                          { return "raw" }
func (d *rawDisk) Warnings() []string                      { return nil }

// hasPartitionTable reports whether src begins with an MBR (0x55AA signature) or
// a GPT protective/primary layout — the cheap test used to accept a raw image.
func hasPartitionTable(src io.ReaderAt) bool {
	mbr := make([]byte, 512)
	if _, err := src.ReadAt(mbr, 0); err != nil && err != io.EOF {
		return false
	}
	if mbr[510] == 0x55 && mbr[511] == 0xAA {
		return true
	}
	gpt := make([]byte, 8)
	if _, err := src.ReadAt(gpt, 512); err == nil && hasPrefix(gpt, []byte("EFI PART")) {
		return true
	}
	return false
}

func hasPrefix(b, prefix []byte) bool {
	if len(b) < len(prefix) {
		return false
	}
	for i := range prefix {
		if b[i] != prefix[i] {
			return false
		}
	}
	return true
}

// looksLikeText is a coarse "is this ASCII text" check for the descriptor sniff.
func looksLikeText(b []byte) bool {
	for _, c := range b {
		if c == 0 {
			return false
		}
		if c < 9 || (c > 13 && c < 32) {
			return false
		}
	}
	return true
}
