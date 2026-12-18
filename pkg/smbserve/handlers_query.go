package smbserve

import (
	"encoding/binary"
	"os"
)

// readAt reads up to length bytes at offset from a file handle. A read starting
// at/after EOF returns STATUS_END_OF_FILE (matching Windows behaviour).
func (c *conn) readAt(h *openHandle, offset int64, length int) ([]byte, uint32) {
	if offset >= h.info.Size() {
		return nil, statusEndOfFile
	}
	f, err := os.Open(h.absPath)
	if err != nil {
		return nil, statusAccessDenied
	}
	defer f.Close()
	remaining := h.info.Size() - offset
	if int64(length) > remaining {
		length = int(remaining)
	}
	buf := make([]byte, length)
	n, err := f.ReadAt(buf, offset)
	if err != nil && n == 0 {
		return nil, statusEndOfFile
	}
	return buf[:n], statusSuccess
}

func (c *conn) handleQueryDirectory(msg []byte, req *smb2Request) []byte {
	// QUERY_DIRECTORY request fixed part is 33 bytes. InfoClass [2], Flags [3],
	// FileId [8:24], FileNameOffset [24:26], FileNameLength [26:28],
	// OutputBufferLength [28:32].
	if len(req.body) < 32 {
		return buildErrorResponse(smb2CmdQueryDirectory, req.msgID, req.treeID, c.sessionID, statusInvalidParameter)
	}
	infoClass := req.body[2]
	flags := req.body[3]
	var id [16]byte
	copy(id[:], req.body[8:24])
	outLen := int(binary.LittleEndian.Uint32(req.body[28:32]))

	h := c.tree.lookup(id)
	if h == nil || !h.isDir {
		return buildErrorResponse(smb2CmdQueryDirectory, req.msgID, req.treeID, c.sessionID, statusInvalidParameter)
	}
	if infoClass != fileIDBothDirectoryInformation {
		// We only implement the class macOS/Windows request for a plain listing.
		return buildErrorResponse(smb2CmdQueryDirectory, req.msgID, req.treeID, c.sessionID, statusNotSupported)
	}
	if flags&smb2RestartScans != 0 || flags&smb2Reopen != 0 {
		h.dirDone = false
	}
	if h.dirDone {
		return buildErrorResponse(smb2CmdQueryDirectory, req.msgID, req.treeID, c.sessionID, statusNoMoreFiles)
	}

	entries := c.tree.list(h)
	buf := encodeFileIDBothDirInfo(entries, flags&smb2ReturnSingleEntry != 0, outLen)
	h.dirDone = true
	if len(buf) == 0 {
		return buildErrorResponse(smb2CmdQueryDirectory, req.msgID, req.treeID, c.sessionID, statusNoMoreFiles)
	}

	body := make([]byte, 8)
	binary.LittleEndian.PutUint16(body[0:2], 9)                // StructureSize (+1 variable part)
	binary.LittleEndian.PutUint16(body[2:4], smb2HeaderLen+8)  // OutputBufferOffset
	binary.LittleEndian.PutUint32(body[4:8], uint32(len(buf))) // OutputBufferLength
	out := append(buildSMB2Header(smb2CmdQueryDirectory, statusSuccess, req.msgID, req.treeID, c.sessionID), body...)
	return append(out, buf...)
}

// encodeFileIDBothDirInfo builds a FILE_ID_BOTH_DIR_INFORMATION (class 0x25)
// buffer. Each entry is 8-byte aligned; NextEntryOffset chains them, 0 ends.
// Entries that would overflow outLen are dropped (best-effort, single response).
func encodeFileIDBothDirInfo(entries []dirEntry, single bool, outLen int) []byte {
	const fixed = 104 // fixed part before FileName
	var buf []byte
	written := 0
	for _, e := range entries {
		nameU16 := utf16le(e.name)
		entryLen := fixed + len(nameU16)
		padded := (entryLen + 7) &^ 7
		if outLen > 0 && written+padded > outLen {
			break
		}
		rec := make([]byte, padded)
		// NextEntryOffset [0:4] patched after we know if another follows.
		// FileIndex [4:8]=0
		ft := toFiletime(e.info.ModTime())
		binary.LittleEndian.PutUint64(rec[8:16], ft)
		binary.LittleEndian.PutUint64(rec[16:24], ft)
		binary.LittleEndian.PutUint64(rec[24:32], ft)
		binary.LittleEndian.PutUint64(rec[32:40], ft)
		var eof uint64
		if !e.info.IsDir() {
			eof = uint64(e.info.Size())
		}
		binary.LittleEndian.PutUint64(rec[40:48], eof)               // EndOfFile
		binary.LittleEndian.PutUint64(rec[48:56], (eof+511)/512*512) // AllocationSize
		binary.LittleEndian.PutUint32(rec[56:60], fileAttrsFor(e.info))
		binary.LittleEndian.PutUint32(rec[60:64], uint32(len(nameU16))) // FileNameLength
		// EaSize [64:68]=0, ShortNameLength [68]=0, Reserved1 [69]=0
		// ShortName [70:94]=0, Reserved2 [94:96]=0
		// FileId [96:104] — reuse the name hash-free index is fine; leave 0.
		copy(rec[fixed:], nameU16)
		buf = append(buf, rec...)
		written += padded
		if single {
			break
		}
	}
	// Patch NextEntryOffset chain: walk records by their padded lengths.
	patchNextEntryOffsets(buf)
	return buf
}

// patchNextEntryOffsets rewrites the NextEntryOffset field of each record so the
// client can walk the chain. It recomputes each record length from its
// FileNameLength (fixed 104 + name, padded to 8).
func patchNextEntryOffsets(buf []byte) {
	const fixed = 104
	pos := 0
	for pos+fixed <= len(buf) {
		nameLen := int(binary.LittleEndian.Uint32(buf[pos+60 : pos+64]))
		entryLen := fixed + nameLen
		padded := (entryLen + 7) &^ 7
		next := pos + padded
		if next >= len(buf) {
			binary.LittleEndian.PutUint32(buf[pos:pos+4], 0) // last entry
			break
		}
		binary.LittleEndian.PutUint32(buf[pos:pos+4], uint32(padded))
		pos = next
	}
}

func (c *conn) handleQueryInfo(req *smb2Request) []byte {
	// QUERY_INFO request fixed part is 41 bytes. InfoType [2], FileInfoClass [3],
	// OutputBufferLength [4:8], FileId [24:40].
	if len(req.body) < 40 {
		return buildErrorResponse(smb2CmdQueryInfo, req.msgID, req.treeID, c.sessionID, statusInvalidParameter)
	}
	infoType := req.body[2]
	infoClass := req.body[3]
	var id [16]byte
	copy(id[:], req.body[24:40])

	h := c.tree.lookup(id)
	if h == nil {
		return buildErrorResponse(smb2CmdQueryInfo, req.msgID, req.treeID, c.sessionID, statusFileClosed)
	}
	if infoType != smb2InfoFile {
		return buildErrorResponse(smb2CmdQueryInfo, req.msgID, req.treeID, c.sessionID, statusNotSupported)
	}

	var info []byte
	switch infoClass {
	case fileStandardInformation:
		info = encodeFileStandardInfo(h)
	case fileBasicInformation:
		info = encodeFileBasicInfo(h)
	default:
		return buildErrorResponse(smb2CmdQueryInfo, req.msgID, req.treeID, c.sessionID, statusNotSupported)
	}

	body := make([]byte, 8)
	binary.LittleEndian.PutUint16(body[0:2], 9)                 // StructureSize (+1 variable part)
	binary.LittleEndian.PutUint16(body[2:4], smb2HeaderLen+8)   // OutputBufferOffset
	binary.LittleEndian.PutUint32(body[4:8], uint32(len(info))) // OutputBufferLength
	out := append(buildSMB2Header(smb2CmdQueryInfo, statusSuccess, req.msgID, req.treeID, c.sessionID), body...)
	return append(out, info...)
}

// encodeFileStandardInfo builds FILE_STANDARD_INFORMATION (24 bytes).
func encodeFileStandardInfo(h *openHandle) []byte {
	b := make([]byte, 24)
	var eof uint64
	if !h.isDir {
		eof = uint64(h.info.Size())
	}
	binary.LittleEndian.PutUint64(b[0:8], (eof+511)/512*512) // AllocationSize
	binary.LittleEndian.PutUint64(b[8:16], eof)              // EndOfFile
	binary.LittleEndian.PutUint32(b[16:20], 1)               // NumberOfLinks
	// DeletePending [20]=0
	if h.isDir {
		b[21] = 1 // Directory
	}
	return b
}

// encodeFileBasicInfo builds FILE_BASIC_INFORMATION (40 bytes).
func encodeFileBasicInfo(h *openHandle) []byte {
	b := make([]byte, 40)
	ft := toFiletime(h.info.ModTime())
	binary.LittleEndian.PutUint64(b[0:8], ft)
	binary.LittleEndian.PutUint64(b[8:16], ft)
	binary.LittleEndian.PutUint64(b[16:24], ft)
	binary.LittleEndian.PutUint64(b[24:32], ft)
	binary.LittleEndian.PutUint32(b[32:36], fileAttrsFor(h.info))
	return b
}
