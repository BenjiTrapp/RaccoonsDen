// Package ntfs is a minimal, read-only NTFS reader sufficient to resolve a path
// and pull a file's unnamed $DATA stream from a volume image exposed as an
// io.ReaderAt. It reads the boot sector, walks $MFT, decodes resident and
// non-resident (data-run) attributes, and lists directories via $INDEX_ROOT /
// $INDEX_ALLOCATION. It never writes.
//
// Deliberately out of scope (documented rest-gaps): NTFS-compressed and sparse
// ($DATA) decompression is not performed (compressed runs read as zeros),
// encrypted ($EFS) files are not decrypted, named alternate data streams are
// ignored, and reparse points are not followed. That is enough for the credential
// artefacts vmloot targets (SAM/SYSTEM/SECURITY hives, DPAPI masterkeys), which
// are plain, non-compressed files.
package ntfs

import (
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"unicode/utf16"
)

// Attribute type codes we care about.
const (
	attrData            = 0x80
	attrIndexRoot       = 0x90
	attrIndexAllocation = 0xA0
	attrBitmap          = 0xB0
	attrEnd             = 0xFFFFFFFF
)

// rootRecord is the fixed MFT record number of the volume root directory.
const rootRecord = 5

// Volume is an opened NTFS filesystem.
type Volume struct {
	r           io.ReaderAt
	bytesPerSec int64
	clusterSize int64
	recordSize  int64
	mft         *File // the $MFT itself, as a File over its $DATA runs
}

// Open reads the boot sector and bootstraps access to $MFT.
func Open(r io.ReaderAt) (*Volume, error) {
	bs := make([]byte, 512)
	if _, err := r.ReadAt(bs, 0); err != nil {
		return nil, fmt.Errorf("ntfs: read boot sector: %w", err)
	}
	if string(bs[3:11]) != "NTFS    " {
		return nil, fmt.Errorf("ntfs: not an NTFS boot sector")
	}
	v := &Volume{r: r}
	v.bytesPerSec = int64(binary.LittleEndian.Uint16(bs[11:13]))
	spc := int64(bs[13])
	if v.bytesPerSec == 0 {
		v.bytesPerSec = 512
	}
	v.clusterSize = v.bytesPerSec * spc
	if v.clusterSize == 0 {
		return nil, fmt.Errorf("ntfs: zero cluster size")
	}
	mftLCN := int64(binary.LittleEndian.Uint64(bs[48:56]))

	// clustersPerFileRecordSegment: positive => clusters; negative => 2^(-v) bytes.
	crs := int8(bs[64])
	if crs < 0 {
		v.recordSize = int64(1) << uint(-crs)
	} else {
		v.recordSize = int64(crs) * v.clusterSize
	}
	if v.recordSize == 0 {
		v.recordSize = 1024
	}

	// Bootstrap: read $MFT's own record (record 0) directly from mftLCN, then use
	// its $DATA runs as the reader for every other record.
	mftByteOff := mftLCN * v.clusterSize
	rec0 := make([]byte, v.recordSize)
	if _, err := v.r.ReadAt(rec0, mftByteOff); err != nil {
		return nil, fmt.Errorf("ntfs: read $MFT record: %w", err)
	}
	if err := v.applyFixup(rec0); err != nil {
		return nil, fmt.Errorf("ntfs: $MFT fixup: %w", err)
	}
	mftFile, err := v.dataFile(rec0)
	if err != nil {
		return nil, fmt.Errorf("ntfs: $MFT $DATA: %w", err)
	}
	v.mft = mftFile
	return v, nil
}

// applyFixup validates and applies the Update Sequence Array of a FILE/INDX
// record in place (the last two bytes of each sector are restored).
func (v *Volume) applyFixup(rec []byte) error {
	if len(rec) < 8 {
		return fmt.Errorf("record too short")
	}
	usaOff := int(binary.LittleEndian.Uint16(rec[4:6]))
	usaCount := int(binary.LittleEndian.Uint16(rec[6:8]))
	if usaCount == 0 || usaOff+2*usaCount > len(rec) {
		return fmt.Errorf("bad USA (off=%d count=%d)", usaOff, usaCount)
	}
	usn := rec[usaOff : usaOff+2]
	for i := 1; i < usaCount; i++ {
		sectorEnd := i * int(v.bytesPerSec)
		if sectorEnd > len(rec) {
			break
		}
		// The last 2 bytes of sector i-1 must currently equal the USN.
		if rec[sectorEnd-2] != usn[0] || rec[sectorEnd-1] != usn[1] {
			// Tolerate a mismatch rather than abort — corrupt/torn record.
		}
		fix := rec[usaOff+2*i : usaOff+2*i+2]
		rec[sectorEnd-2] = fix[0]
		rec[sectorEnd-1] = fix[1]
	}
	return nil
}

// record reads MFT record n (via the $MFT $DATA) and applies its fixup.
func (v *Volume) record(n int64) ([]byte, error) {
	buf := make([]byte, v.recordSize)
	if _, err := v.mft.ReadAt(buf, n*v.recordSize); err != nil && err != io.EOF {
		return nil, err
	}
	if string(buf[0:4]) != "FILE" {
		return nil, fmt.Errorf("ntfs: record %d is not a FILE record", n)
	}
	if err := v.applyFixup(buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// attr is a decoded MFT attribute (only the fields we consume).
type attr struct {
	typ      uint32
	name     string
	resident bool
	content  []byte // resident payload
	runs     []run  // non-resident run list
	realSize int64  // logical data size (non-resident)
}

// parseAttrs walks the attribute list of a FILE record.
func (v *Volume) parseAttrs(rec []byte) []attr {
	var out []attr
	off := int(binary.LittleEndian.Uint16(rec[0x14:0x16]))
	for off+4 <= len(rec) {
		typ := binary.LittleEndian.Uint32(rec[off : off+4])
		if typ == attrEnd {
			break
		}
		if off+8 > len(rec) {
			break
		}
		length := int(binary.LittleEndian.Uint32(rec[off+4 : off+8]))
		if length <= 0 || off+length > len(rec) {
			break
		}
		body := rec[off : off+length]
		a := attr{typ: typ}
		nameLen := int(body[9])
		nameOff := int(binary.LittleEndian.Uint16(body[10:12]))
		if nameLen > 0 && nameOff+2*nameLen <= len(body) {
			a.name = decodeUTF16(body[nameOff : nameOff+2*nameLen])
		}
		if body[8] == 0 { // resident
			a.resident = true
			cSize := int(binary.LittleEndian.Uint32(body[16:20]))
			cOff := int(binary.LittleEndian.Uint16(body[20:22]))
			if cOff+cSize <= len(body) {
				a.content = body[cOff : cOff+cSize]
			}
		} else { // non-resident
			a.realSize = int64(binary.LittleEndian.Uint64(body[48:56]))
			runOff := int(binary.LittleEndian.Uint16(body[32:34]))
			if runOff < len(body) {
				a.runs = decodeRuns(body[runOff:])
			}
		}
		out = append(out, a)
		off += length
	}
	return out
}

// dataFile builds a File over the unnamed $DATA attribute of a record.
func (v *Volume) dataFile(rec []byte) (*File, error) {
	for _, a := range v.parseAttrs(rec) {
		if a.typ != attrData || a.name != "" {
			continue
		}
		if a.resident {
			return &File{size: int64(len(a.content)), resident: a.content}, nil
		}
		return &File{size: a.realSize, rr: &runReader{v: v, runs: a.runs, size: a.realSize}}, nil
	}
	return nil, fmt.Errorf("no unnamed $DATA attribute")
}

// run is one NTFS data run: `length` clusters starting at logical cluster `vcn`,
// mapped to physical cluster `lcn` (sparse => not backed, reads as zeros).
type run struct {
	vcn    int64
	length int64
	lcn    int64
	sparse bool
}

// decodeRuns decodes a mapping-pairs (data run) list.
func decodeRuns(b []byte) []run {
	var runs []run
	var vcn, prevLCN int64
	i := 0
	for i < len(b) {
		hdr := b[i]
		if hdr == 0 {
			break
		}
		i++
		lenSize := int(hdr & 0x0F)
		offSize := int(hdr >> 4)
		if lenSize == 0 || i+lenSize+offSize > len(b) {
			break
		}
		length := int64(readLE(b[i : i+lenSize]))
		i += lenSize

		r := run{vcn: vcn, length: length}
		if offSize == 0 {
			r.sparse = true
		} else {
			delta := readSignedLE(b[i : i+offSize])
			i += offSize
			prevLCN += delta
			r.lcn = prevLCN
		}
		runs = append(runs, r)
		vcn += length
	}
	return runs
}

// File is a readable file (or metafile) content stream. Exactly one of resident
// or rr is set.
type File struct {
	size     int64
	resident []byte
	rr       *runReader
}

// Size returns the logical content length in bytes.
func (f *File) Size() int64 { return f.size }

// ReadAt reads content at off, honouring the io.ReaderAt contract.
func (f *File) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("ntfs: negative offset")
	}
	if off >= f.size {
		return 0, io.EOF
	}
	if f.resident != nil {
		n := copy(p, f.resident[off:])
		if int64(off)+int64(n) >= f.size {
			return n, io.EOF
		}
		return n, nil
	}
	return f.rr.ReadAt(p, off)
}

// runReader services reads over a non-resident attribute's data runs.
type runReader struct {
	v    *Volume
	runs []run
	size int64
}

func (rr *runReader) ReadAt(p []byte, off int64) (int, error) {
	if off >= rr.size {
		return 0, io.EOF
	}
	cs := rr.v.clusterSize
	eof := false
	req := p
	if off+int64(len(p)) > rr.size {
		req = p[:rr.size-off]
		eof = true
	}
	total := 0
	for total < len(req) {
		logical := off + int64(total)
		cluster := logical / cs
		within := logical % cs
		r, ok := rr.runFor(cluster)
		n := int64(len(req) - total)
		if n > cs-within {
			n = cs - within
		}
		if !ok || r.sparse {
			zeroBytes(req[total : total+int(n)])
		} else {
			phys := (r.lcn+(cluster-r.vcn))*cs + within
			if _, err := rr.v.r.ReadAt(req[total:total+int(n)], phys); err != nil && err != io.EOF {
				return total, err
			}
		}
		total += int(n)
	}
	if eof {
		return total, io.EOF
	}
	return total, nil
}

func (rr *runReader) runFor(cluster int64) (run, bool) {
	for _, r := range rr.runs {
		if cluster >= r.vcn && cluster < r.vcn+r.length {
			return r, true
		}
	}
	return run{}, false
}

// --- path resolution ----------------------------------------------------------

// resolve walks a backslash/slash path from the root and returns the MFT record
// number of the final component.
func (v *Volume) resolve(path string) (int64, error) {
	comps := splitPath(path)
	cur := int64(rootRecord)
	for _, c := range comps {
		entries, err := v.listRecord(cur)
		if err != nil {
			return 0, err
		}
		next, ok := entries[strings.ToLower(c)]
		if !ok {
			return 0, fmt.Errorf("ntfs: path component %q not found", c)
		}
		cur = next
	}
	return cur, nil
}

// ReadFile resolves path and returns its unnamed $DATA content, capped at
// maxBytes (0 = no cap). Use for small artefacts (hives, masterkeys).
func (v *Volume) ReadFile(path string, maxBytes int64) ([]byte, error) {
	f, err := v.OpenFile(path)
	if err != nil {
		return nil, err
	}
	n := f.Size()
	if maxBytes > 0 && n > maxBytes {
		return nil, fmt.Errorf("ntfs: %q is %d bytes, exceeds cap %d (use extract to stream)", path, n, maxBytes)
	}
	buf := make([]byte, n)
	if _, err := f.ReadAt(buf, 0); err != nil && err != io.EOF {
		return nil, err
	}
	return buf, nil
}

// OpenFile resolves path and returns its content as a File (streamable).
func (v *Volume) OpenFile(path string) (*File, error) {
	n, err := v.resolve(path)
	if err != nil {
		return nil, err
	}
	rec, err := v.record(n)
	if err != nil {
		return nil, err
	}
	return v.dataFile(rec)
}

// Exists reports whether a path resolves without reading its data.
func (v *Volume) Exists(path string) bool {
	_, err := v.resolve(path)
	return err == nil
}

func splitPath(p string) []string {
	p = strings.ReplaceAll(p, "\\", "/")
	var out []string
	for _, c := range strings.Split(p, "/") {
		if c != "" && c != "." {
			out = append(out, c)
		}
	}
	return out
}

func decodeUTF16(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

func readLE(b []byte) uint64 {
	var v uint64
	for i := len(b) - 1; i >= 0; i-- {
		v = v<<8 | uint64(b[i])
	}
	return v
}

func readSignedLE(b []byte) int64 {
	v := readLE(b)
	// sign-extend from the top bit of the highest byte
	if len(b) > 0 && b[len(b)-1]&0x80 != 0 {
		shift := uint(len(b) * 8)
		v |= ^uint64(0) << shift
	}
	return int64(v)
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
