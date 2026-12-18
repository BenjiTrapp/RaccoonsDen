package smbserve

import (
	"encoding/binary"
	"errors"
	"io"
	"time"
)

// SMB2 wire primitives for the minimal read-only file server. These mirror the
// framing used by the relay capture front-end (pkg/relay/smb2_capture.go) but
// are reimplemented here so this package stands alone — package relay keeps them
// unexported and this server has no business importing relay internals.

var smb2ProtocolID = []byte{0xFE, 'S', 'M', 'B'}

const (
	smb2CmdNegotiate      uint16 = 0x0000
	smb2CmdSessionSetup   uint16 = 0x0001
	smb2CmdLogoff         uint16 = 0x0002
	smb2CmdTreeConnect    uint16 = 0x0003
	smb2CmdTreeDisconnect uint16 = 0x0004
	smb2CmdCreate         uint16 = 0x0005
	smb2CmdClose          uint16 = 0x0006
	smb2CmdRead           uint16 = 0x0008
	smb2CmdQueryDirectory uint16 = 0x000E
	smb2CmdQueryInfo      uint16 = 0x0010
)

const (
	smb2FlagServerToRedir uint32 = 0x00000001 // SMB2_FLAGS_SERVER_TO_REDIR (response)

	// NTSTATUS values we emit.
	statusSuccess            uint32 = 0x00000000
	statusPending            uint32 = 0x00000103
	statusMoreProcessing     uint32 = 0xC0000016 // STATUS_MORE_PROCESSING_REQUIRED
	statusNoMoreFiles        uint32 = 0x80000006 // STATUS_NO_MORE_FILES
	statusEndOfFile          uint32 = 0xC0000011 // STATUS_END_OF_FILE
	statusObjectNameNotFnd   uint32 = 0xC0000034 // STATUS_OBJECT_NAME_NOT_FOUND
	statusObjectPathNotFnd   uint32 = 0xC000003A // STATUS_OBJECT_PATH_NOT_FOUND
	statusAccessDenied       uint32 = 0xC0000022 // STATUS_ACCESS_DENIED
	statusNotSupported       uint32 = 0xC00000BB // STATUS_NOT_SUPPORTED
	statusInvalidParameter   uint32 = 0xC000000D // STATUS_INVALID_PARAMETER
	statusFileClosed         uint32 = 0xC0000128 // STATUS_FILE_CLOSED
	statusInfoLengthMismatch uint32 = 0xC0000004 // STATUS_INFO_LENGTH_MISMATCH

	smb2HeaderLen   = 64
	smb2Dialect0202 = 0x0202
	smb2CapSecMode  = 0x0001 // SIGNING_ENABLED (not required)

	// SESSION_SETUP response SessionFlags.
	smb2SessionFlagIsGuest uint16 = 0x0001

	// TREE_CONNECT ShareType.
	smb2ShareTypeDisk byte = 0x01

	// File attributes.
	fileAttrDirectory uint32 = 0x00000010
	fileAttrArchive   uint32 = 0x00000020
	fileAttrNormal    uint32 = 0x00000080

	// QUERY_DIRECTORY flags.
	smb2RestartScans      byte = 0x01
	smb2ReturnSingleEntry byte = 0x02
	smb2Reopen            byte = 0x10

	// QUERY_INFO InfoType.
	smb2InfoFile byte = 0x01
	// File information classes.
	fileBasicInformation           byte = 0x04
	fileStandardInformation        byte = 0x05
	fileIDBothDirectoryInformation byte = 0x25

	maxSMB2Msg = 1 << 20 // 1 MiB cap on a single Direct-TCP message
)

var errBadSMB2 = errors.New("smbserve: malformed SMB2 message")

// readNetBIOS reads one SMB2 Direct-TCP message (4-byte header: 1 zero byte +
// 24-bit big-endian length, then the SMB2 message).
func readNetBIOS(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
	if n < smb2HeaderLen || n > maxSMB2Msg {
		return nil, errBadSMB2
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(r, msg); err != nil {
		return nil, err
	}
	return msg, nil
}

// writeNetBIOS frames and writes an SMB2 message onto the Direct-TCP transport.
func writeNetBIOS(w io.Writer, payload []byte) error {
	n := len(payload)
	if n > maxSMB2Msg {
		return errBadSMB2
	}
	hdr := []byte{0x00, byte(n >> 16), byte(n >> 8), byte(n)}
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

// smb2Request is a parsed SMB2 request header plus its body slice.
type smb2Request struct {
	cmd       uint16
	msgID     uint64
	treeID    uint32
	sessionID uint64
	body      []byte // everything after the 64-byte header
}

// parseSMB2Header validates the SMB2 header and returns the parsed request.
func parseSMB2Header(msg []byte) (*smb2Request, error) {
	if len(msg) < smb2HeaderLen {
		return nil, errBadSMB2
	}
	if string(msg[0:4]) != string(smb2ProtocolID) {
		return nil, errBadSMB2
	}
	return &smb2Request{
		cmd:       binary.LittleEndian.Uint16(msg[12:14]),
		msgID:     binary.LittleEndian.Uint64(msg[24:32]),
		treeID:    binary.LittleEndian.Uint32(msg[36:40]),
		sessionID: binary.LittleEndian.Uint64(msg[40:48]),
		body:      msg[smb2HeaderLen:],
	}, nil
}

// buildSMB2Header builds a 64-byte response header (sync form) with the given
// TreeId and SessionId.
func buildSMB2Header(cmd uint16, status uint32, msgID uint64, treeID uint32, sessionID uint64) []byte {
	h := make([]byte, smb2HeaderLen)
	copy(h[0:4], smb2ProtocolID)
	binary.LittleEndian.PutUint16(h[4:6], smb2HeaderLen) // StructureSize
	binary.LittleEndian.PutUint32(h[8:12], status)
	binary.LittleEndian.PutUint16(h[12:14], cmd)
	binary.LittleEndian.PutUint16(h[14:16], 1) // CreditResponse
	binary.LittleEndian.PutUint32(h[16:20], smb2FlagServerToRedir)
	binary.LittleEndian.PutUint64(h[24:32], msgID)
	binary.LittleEndian.PutUint32(h[36:40], treeID)
	binary.LittleEndian.PutUint64(h[40:48], sessionID)
	return h
}

// buildErrorResponse builds a minimal SMB2 ERROR response with the given status.
func buildErrorResponse(cmd uint16, msgID uint64, treeID uint32, sessionID uint64, status uint32) []byte {
	// ERROR response: StructureSize(2)=9, ErrorContextCount(1), Reserved(1),
	// ByteCount(4)=0, ErrorData(1, present because StructureSize is odd).
	body := make([]byte, 9)
	binary.LittleEndian.PutUint16(body[0:2], 9)
	return append(buildSMB2Header(cmd, status, msgID, treeID, sessionID), body...)
}

// ── FILETIME helpers ──

// filetimeEpochDelta is the number of 100ns intervals between 1601-01-01 (the
// Windows FILETIME epoch) and 1970-01-01 (the Unix epoch).
const filetimeEpochDelta = 116444736000000000

// toFiletime converts a Go time to a Windows FILETIME (100ns since 1601).
func toFiletime(t time.Time) uint64 {
	if t.IsZero() {
		return 0
	}
	return uint64(t.UnixNano()/100) + filetimeEpochDelta
}

// utf16le encodes s as little-endian UTF-16 (no BOM, no NUL terminator).
func utf16le(s string) []byte {
	runes := []rune(s)
	out := make([]byte, 0, len(runes)*2)
	for _, r := range runes {
		if r > 0xFFFF {
			r = 0xFFFD // outside the BMP: emit the replacement char (server-side names are ASCII in practice)
		}
		out = append(out, byte(r), byte(r>>8))
	}
	return out
}

// decodeUTF16le decodes little-endian UTF-16 bytes to a Go string. Odd-length
// input is rejected (returns false) rather than silently truncated.
func decodeUTF16le(b []byte) (string, bool) {
	if len(b)%2 != 0 {
		return "", false
	}
	runes := make([]rune, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		runes = append(runes, rune(uint16(b[i])|uint16(b[i+1])<<8))
	}
	return string(runes), true
}
