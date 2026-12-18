package smbserve

import (
	"encoding/binary"
)

// Per-command handlers. Each returns a fully-framed SMB2 response message
// (64-byte header + body). Every field parsed off the wire is bounds-checked;
// malformed requests yield an SMB2 ERROR response, never a panic.

// bufSliceFromHeaderOffset returns msg[off:off+length] where off is expressed
// relative to the START of the SMB2 header (as all SMB2 buffer offsets are),
// bounds-checked against the whole message.
func bufSliceFromHeaderOffset(msg []byte, off, length int) ([]byte, bool) {
	if length == 0 {
		return nil, true
	}
	if off < smb2HeaderLen || length < 0 || off+length > len(msg) {
		return nil, false
	}
	return msg[off : off+length], true
}

func (c *conn) handleNegotiate(req *smb2Request) []byte {
	secbuf := spnegoNegTokenInit()
	body := make([]byte, 64)
	binary.LittleEndian.PutUint16(body[0:2], 65) // StructureSize (+1 variable part)
	binary.LittleEndian.PutUint16(body[2:4], smb2CapSecMode)
	binary.LittleEndian.PutUint16(body[4:6], smb2Dialect0202)
	// NegotiateContextCount [6:8]=0, ServerGuid [8:24]=0
	binary.LittleEndian.PutUint32(body[28:32], 0x00100000)       // MaxTransactSize
	binary.LittleEndian.PutUint32(body[32:36], 0x00100000)       // MaxReadSize
	binary.LittleEndian.PutUint32(body[36:40], 0x00100000)       // MaxWriteSize
	binary.LittleEndian.PutUint16(body[56:58], smb2HeaderLen+64) // SecurityBufferOffset
	binary.LittleEndian.PutUint16(body[58:60], uint16(len(secbuf)))
	out := append(buildSMB2Header(smb2CmdNegotiate, statusSuccess, req.msgID, 0, 0), body...)
	return append(out, secbuf...)
}

func (c *conn) handleSessionSetup(msg []byte, req *smb2Request) []byte {
	// SESSION_SETUP request fixed part is 24 bytes; SecurityBufferOffset [12:14],
	// SecurityBufferLength [14:16] are relative to the header start.
	if len(req.body) < 24 {
		return buildErrorResponse(smb2CmdSessionSetup, req.msgID, 0, req.sessionID, statusInvalidParameter)
	}
	secOff := int(binary.LittleEndian.Uint16(req.body[12:14]))
	secLen := int(binary.LittleEndian.Uint16(req.body[14:16]))
	secbuf, ok := bufSliceFromHeaderOffset(msg, secOff, secLen)
	if !ok || len(secbuf) == 0 {
		return buildErrorResponse(smb2CmdSessionSetup, req.msgID, 0, req.sessionID, statusInvalidParameter)
	}

	ntlm := scanNTLM(secbuf)
	if ntlm == nil {
		return buildErrorResponse(smb2CmdSessionSetup, req.msgID, 0, req.sessionID, statusInvalidParameter)
	}

	switch ntlmMessageType(ntlm) {
	case ntlmMsgNegotiate: // Type-1 → challenge
		if c.sessionID == 0 {
			c.sessionID = c.s.nextSessionID()
		}
		resp := spnegoNegTokenResp(spnegoAcceptIncomplete, true, buildNTLMChallenge())
		return c.buildSessionSetupResp(req.msgID, statusMoreProcessing, 0, resp)

	case ntlmMsgAuthenticate: // Type-3 → accept as guest (no verification)
		if c.sessionID == 0 {
			c.sessionID = c.s.nextSessionID()
		}
		c.authed = true
		resp := spnegoNegTokenResp(spnegoAcceptCompleted, false, nil)
		return c.buildSessionSetupResp(req.msgID, statusSuccess, smb2SessionFlagIsGuest, resp)

	default:
		return buildErrorResponse(smb2CmdSessionSetup, req.msgID, 0, req.sessionID, statusInvalidParameter)
	}
}

func (c *conn) buildSessionSetupResp(msgID uint64, status uint32, sessionFlags uint16, secbuf []byte) []byte {
	body := make([]byte, 8)
	binary.LittleEndian.PutUint16(body[0:2], 9) // StructureSize (+1 variable part)
	binary.LittleEndian.PutUint16(body[2:4], sessionFlags)
	binary.LittleEndian.PutUint16(body[4:6], smb2HeaderLen+8) // SecurityBufferOffset
	binary.LittleEndian.PutUint16(body[6:8], uint16(len(secbuf)))
	out := append(buildSMB2Header(smb2CmdSessionSetup, status, msgID, 0, c.sessionID), body...)
	return append(out, secbuf...)
}

func (c *conn) handleTreeConnect(req *smb2Request) []byte {
	// Accept any share path; grant read-only disk share.
	c.treeID = 1
	c.treeOK = true
	body := make([]byte, 16)
	binary.LittleEndian.PutUint16(body[0:2], 16) // StructureSize (fixed, no variable part)
	body[2] = smb2ShareTypeDisk
	// ShareFlags [4:8]=0 (manual caching), Capabilities [8:12]=0
	// MaximalAccess [12:16]: read/list/read-attributes.
	binary.LittleEndian.PutUint32(body[12:16], 0x00000089) // FILE_READ_DATA|FILE_READ_ATTRIBUTES|FILE_READ_EA
	return append(buildSMB2Header(smb2CmdTreeConnect, statusSuccess, req.msgID, c.treeID, c.sessionID), body...)
}

func (c *conn) handleTreeDisconnect(req *smb2Request) []byte {
	c.treeOK = false
	body := make([]byte, 4)
	binary.LittleEndian.PutUint16(body[0:2], 4)
	return append(buildSMB2Header(smb2CmdTreeDisconnect, statusSuccess, req.msgID, req.treeID, c.sessionID), body...)
}

func (c *conn) handleLogoff(req *smb2Request) []byte {
	body := make([]byte, 4)
	binary.LittleEndian.PutUint16(body[0:2], 4)
	return append(buildSMB2Header(smb2CmdLogoff, statusSuccess, req.msgID, 0, c.sessionID), body...)
}

func (c *conn) handleCreate(msg []byte, req *smb2Request) []byte {
	// CREATE request fixed part is 57 bytes. NameOffset [44:46], NameLength
	// [46:48] are relative to the header start.
	if len(req.body) < 56 {
		return buildErrorResponse(smb2CmdCreate, req.msgID, req.treeID, c.sessionID, statusInvalidParameter)
	}
	nameOff := int(binary.LittleEndian.Uint16(req.body[44:46]))
	nameLen := int(binary.LittleEndian.Uint16(req.body[46:48]))
	var name string
	if nameLen > 0 {
		raw, ok := bufSliceFromHeaderOffset(msg, nameOff, nameLen)
		if !ok {
			return buildErrorResponse(smb2CmdCreate, req.msgID, req.treeID, c.sessionID, statusInvalidParameter)
		}
		s, ok := decodeUTF16le(raw)
		if !ok {
			return buildErrorResponse(smb2CmdCreate, req.msgID, req.treeID, c.sessionID, statusInvalidParameter)
		}
		name = s
	}

	h, status := c.tree.open(name)
	if status != statusSuccess {
		return buildErrorResponse(smb2CmdCreate, req.msgID, req.treeID, c.sessionID, status)
	}

	body := make([]byte, 88)
	binary.LittleEndian.PutUint16(body[0:2], 89) // StructureSize (+1 variable part)
	// OplockLevel [2]=0, Flags [3]=0
	binary.LittleEndian.PutUint32(body[4:8], 1) // CreateAction = FILE_OPENED
	ft := toFiletime(h.info.ModTime())
	binary.LittleEndian.PutUint64(body[8:16], ft)  // CreationTime
	binary.LittleEndian.PutUint64(body[16:24], ft) // LastAccessTime
	binary.LittleEndian.PutUint64(body[24:32], ft) // LastWriteTime
	binary.LittleEndian.PutUint64(body[32:40], ft) // ChangeTime
	var eof uint64
	if !h.isDir {
		eof = uint64(h.info.Size())
	}
	binary.LittleEndian.PutUint64(body[40:48], (eof+511)/512*512) // AllocationSize (rounded)
	binary.LittleEndian.PutUint64(body[48:56], eof)               // EndOfFile
	binary.LittleEndian.PutUint32(body[56:60], fileAttrsFor(h.info))
	copy(body[64:80], h.fileID[:])
	// CreateContextsOffset [80:84]=0, CreateContextsLength [84:88]=0
	return append(buildSMB2Header(smb2CmdCreate, statusSuccess, req.msgID, req.treeID, c.sessionID), body...)
}

func (c *conn) handleClose(req *smb2Request) []byte {
	if len(req.body) < 24 {
		return buildErrorResponse(smb2CmdClose, req.msgID, req.treeID, c.sessionID, statusInvalidParameter)
	}
	var id [16]byte
	copy(id[:], req.body[8:24])
	h := c.tree.lookup(id)
	c.tree.close(id)

	body := make([]byte, 60)
	binary.LittleEndian.PutUint16(body[0:2], 60) // StructureSize
	if h != nil {
		ft := toFiletime(h.info.ModTime())
		binary.LittleEndian.PutUint64(body[8:16], ft)
		binary.LittleEndian.PutUint64(body[16:24], ft)
		binary.LittleEndian.PutUint64(body[24:32], ft)
		binary.LittleEndian.PutUint64(body[32:40], ft)
		var eof uint64
		if !h.isDir {
			eof = uint64(h.info.Size())
		}
		binary.LittleEndian.PutUint64(body[40:48], (eof+511)/512*512)
		binary.LittleEndian.PutUint64(body[48:56], eof)
		binary.LittleEndian.PutUint32(body[56:60], fileAttrsFor(h.info))
	}
	return append(buildSMB2Header(smb2CmdClose, statusSuccess, req.msgID, req.treeID, c.sessionID), body...)
}

func (c *conn) handleRead(req *smb2Request) []byte {
	// READ request fixed part is 49 bytes. Length [4:8], Offset [8:16], FileId
	// [16:32].
	if len(req.body) < 48 {
		return buildErrorResponse(smb2CmdRead, req.msgID, req.treeID, c.sessionID, statusInvalidParameter)
	}
	length := int(binary.LittleEndian.Uint32(req.body[4:8]))
	offset := int64(binary.LittleEndian.Uint64(req.body[8:16]))
	var id [16]byte
	copy(id[:], req.body[16:32])

	h := c.tree.lookup(id)
	if h == nil {
		return buildErrorResponse(smb2CmdRead, req.msgID, req.treeID, c.sessionID, statusFileClosed)
	}
	if h.isDir {
		return buildErrorResponse(smb2CmdRead, req.msgID, req.treeID, c.sessionID, statusInvalidParameter)
	}
	if length < 0 || offset < 0 {
		return buildErrorResponse(smb2CmdRead, req.msgID, req.treeID, c.sessionID, statusInvalidParameter)
	}
	if length > maxSMB2Msg-smb2HeaderLen-16 {
		length = maxSMB2Msg - smb2HeaderLen - 16
	}

	data, status := c.readAt(h, offset, length)
	if status != statusSuccess {
		return buildErrorResponse(smb2CmdRead, req.msgID, req.treeID, c.sessionID, status)
	}

	body := make([]byte, 16)
	binary.LittleEndian.PutUint16(body[0:2], 17) // StructureSize (+1 variable part)
	body[2] = smb2HeaderLen + 16                 // DataOffset (from header start)
	binary.LittleEndian.PutUint32(body[4:8], uint32(len(data)))
	out := append(buildSMB2Header(smb2CmdRead, statusSuccess, req.msgID, req.treeID, c.sessionID), body...)
	return append(out, data...)
}
