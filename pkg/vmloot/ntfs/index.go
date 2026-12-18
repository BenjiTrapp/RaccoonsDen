package ntfs

import (
	"encoding/binary"
	"io"
	"strings"
)

// DirEntry is one child of a directory.
type DirEntry struct {
	Name  string
	IsDir bool
	Size  int64
}

// fileAttrDirectory is the FILE_NAME flag bit marking a directory.
const fileAttrDirectory = 0x10000000

// indexName is the standard directory-index name ("$I30" == the $FILE_NAME
// attribute type indexed as UTF-16).
const indexName = "$I30"

// fileFromAttr wraps any non-resident/resident attribute as a readable File.
func (v *Volume) fileFromAttr(a attr) *File {
	if a.resident {
		return &File{size: int64(len(a.content)), resident: a.content}
	}
	return &File{size: a.realSize, rr: &runReader{v: v, runs: a.runs, size: a.realSize}}
}

// walkIndex enumerates the child entries of directory record n, invoking fn for
// each (non-DOS-namespace) entry. It parses both the resident $INDEX_ROOT and,
// when present, every allocated $INDEX_ALLOCATION (INDX) block.
func (v *Volume) walkIndex(n int64, fn func(name string, ref int64, isDir bool, size int64)) error {
	rec, err := v.record(n)
	if err != nil {
		return err
	}
	attrs := v.parseAttrs(rec)

	var indexBlockSize int64 = 4096
	for _, a := range attrs {
		if a.typ == attrIndexRoot && a.name == indexName && a.resident && len(a.content) >= 16 {
			indexBlockSize = int64(binary.LittleEndian.Uint32(a.content[8:12]))
			// Node header begins at content+16.
			parseIndexNode(a.content, 16, fn)
		}
	}
	if indexBlockSize <= 0 {
		indexBlockSize = 4096
	}

	// Optional bitmap of allocated INDX blocks.
	var bitmap []byte
	for _, a := range attrs {
		if a.typ == attrBitmap && a.name == indexName {
			f := v.fileFromAttr(a)
			bitmap = make([]byte, f.Size())
			f.ReadAt(bitmap, 0)
		}
	}

	for _, a := range attrs {
		if a.typ != attrIndexAllocation || a.name != indexName {
			continue
		}
		f := v.fileFromAttr(a)
		total := f.Size()
		buf := make([]byte, indexBlockSize)
		for blk := int64(0); blk*indexBlockSize < total; blk++ {
			if bitmap != nil && !bitSet(bitmap, blk) {
				continue
			}
			if _, err := f.ReadAt(buf, blk*indexBlockSize); err != nil && err != io.EOF {
				break
			}
			if string(buf[0:4]) != "INDX" {
				continue
			}
			block := make([]byte, len(buf))
			copy(block, buf)
			if err := v.applyFixup(block); err != nil {
				continue
			}
			// The INDX node header sits at offset 0x18.
			parseIndexNode(block, 0x18, fn)
		}
	}
	return nil
}

// parseIndexNode walks the index entries of a node whose header starts at
// nodeHdr within buf.
func parseIndexNode(buf []byte, nodeHdr int, fn func(name string, ref int64, isDir bool, size int64)) {
	if nodeHdr+16 > len(buf) {
		return
	}
	entriesOff := int(binary.LittleEndian.Uint32(buf[nodeHdr : nodeHdr+4]))
	entriesEnd := nodeHdr + int(binary.LittleEndian.Uint32(buf[nodeHdr+4:nodeHdr+8]))
	if entriesEnd > len(buf) {
		entriesEnd = len(buf)
	}
	p := nodeHdr + entriesOff
	for p+16 <= entriesEnd {
		entryLen := int(binary.LittleEndian.Uint16(buf[p+8 : p+10]))
		streamLen := int(binary.LittleEndian.Uint16(buf[p+10 : p+12]))
		flags := binary.LittleEndian.Uint16(buf[p+12 : p+14])
		if entryLen < 16 {
			break
		}
		if flags&0x2 == 0 && streamLen >= 0x42 && p+16+0x42 <= len(buf) {
			ref := int64(binary.LittleEndian.Uint64(buf[p:p+8]) & 0x0000FFFFFFFFFFFF)
			fnAttr := buf[p+16:]
			nameLen := int(fnAttr[0x40])
			namespace := fnAttr[0x41]
			nameStart := 0x42
			if namespace != 2 && nameStart+2*nameLen <= len(fnAttr) { // skip DOS 8.3
				name := decodeUTF16(fnAttr[nameStart : nameStart+2*nameLen])
				fileFlags := binary.LittleEndian.Uint32(fnAttr[0x38:0x3C])
				size := int64(binary.LittleEndian.Uint64(fnAttr[0x30:0x38]))
				fn(name, ref, fileFlags&fileAttrDirectory != 0, size)
			}
		}
		if flags&0x2 != 0 {
			break // last entry in this node
		}
		p += entryLen
	}
}

// listRecord returns a name(lowercased) → child-record map for directory n.
func (v *Volume) listRecord(n int64) (map[string]int64, error) {
	out := make(map[string]int64)
	err := v.walkIndex(n, func(name string, ref int64, _ bool, _ int64) {
		out[strings.ToLower(name)] = ref
	})
	return out, err
}

// ListDir resolves a directory path and returns its immediate children.
func (v *Volume) ListDir(path string) ([]DirEntry, error) {
	n, err := v.resolve(path)
	if err != nil {
		return nil, err
	}
	var out []DirEntry
	seen := make(map[string]bool)
	err = v.walkIndex(n, func(name string, _ int64, isDir bool, size int64) {
		if name == "" || seen[strings.ToLower(name)] {
			return
		}
		seen[strings.ToLower(name)] = true
		out = append(out, DirEntry{Name: name, IsDir: isDir, Size: size})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func bitSet(bitmap []byte, i int64) bool {
	byteIdx := i / 8
	if byteIdx >= int64(len(bitmap)) {
		return true // no bitmap coverage → assume present
	}
	return bitmap[byteIdx]&(1<<uint(i%8)) != 0
}
