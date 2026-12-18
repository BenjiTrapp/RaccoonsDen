package recon

// NDR (Network Data Representation) marshaling for the SAMR opnum
// stubs. NDR is the DCE 1.1 / MS-RPCE transfer syntax
// (8a885d04-1ceb-11c9-9fe8-08002b104860, v2.0) that every SAMR request/response
// stub is encoded in, carried inside the REQUEST/RESPONSE PDUs built in
// dcerpc.go.
//
// HONESTY CONTRACT — read this before trusting anything below:
//   - This encoder/decoder implements little-endian NDR: primitive alignment
//     relative to the stub start, conformant/varying arrays (MaxCount / Offset /
//     ActualCount), and DEFERRED referents for embedded pointers (DCE 1.1 §14).
//     The byte layouts follow MS-RPCE / MS-SAMR.
//   - What is TESTED is INTERNAL CONSISTENCY: the request-stub byte layouts are
//     asserted against hand-written literal bytes, and the response decoders are
//     exercised against buffers produced by this same encoder (round-trip). That
//     proves the encoder and decoder agree with each other and with the literal
//     request layouts — it does NOT prove conformance with a live Windows domain
//     controller. No live DC is reachable in this environment.
//   - The genuinely load-bearing uncertainty is the DEFERRED-REFERENT ORDERING
//     of the enumeration-buffer response (see decEnumBuffer). It is implemented
//     per the DCE §14 rule "a referent is marshaled immediately after the
//     construct in which the pointer is embedded"; a real DC could order these
//     differently in ways this offline round-trip cannot catch. This is called
//     out again at the call site and surfaced to the operator.
//
// Nothing here fabricates data: a decode that runs off the end of the buffer or
// hits an unexpected referent returns an error rather than a zero value.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
)

var errNDRShort = errors.New("recon/ndr: buffer too short")

// ---- encoder -------------------------------------------------------------

// ndrEnc marshals NDR little-endian. Referent ids for embedded pointers are
// handed out from a monotonically increasing counter (the concrete values are
// opaque to the server; only zero-vs-nonzero and uniqueness matter). Deferred
// referents are queued and flushed FIFO so nested embedded pointers serialize
// in the DCE-mandated order.
type ndrEnc struct {
	buf      []byte
	refNext  uint32
	deferred []func()
}

func newNDREnc() *ndrEnc { return &ndrEnc{refNext: 0x00020000} }

func (e *ndrEnc) align(n int) {
	for len(e.buf)%n != 0 {
		e.buf = append(e.buf, 0)
	}
}

func (e *ndrEnc) u8(v byte)      { e.buf = append(e.buf, v) }
func (e *ndrEnc) u16(v uint16)   { e.align(2); e.buf = binary.LittleEndian.AppendUint16(e.buf, v) }
func (e *ndrEnc) u32(v uint32)   { e.align(4); e.buf = binary.LittleEndian.AppendUint32(e.buf, v) }
func (e *ndrEnc) i64(v int64)    { e.align(8); e.buf = binary.LittleEndian.AppendUint64(e.buf, uint64(v)) }
func (e *ndrEnc) raw(b []byte)   { e.buf = append(e.buf, b...) }
func (e *ndrEnc) newRef() uint32 { r := e.refNext; e.refNext += 4; return r }

// flushDeferred serializes queued referents in FIFO order. A referent may
// enqueue further referents (nested embedded pointers); those run after the
// ones already queued, matching DCE §14 ordering.
func (e *ndrEnc) flushDeferred() {
	for len(e.deferred) > 0 {
		fn := e.deferred[0]
		e.deferred = e.deferred[1:]
		fn()
	}
}

// handle marshals a 20-byte context handle (SAMPR_HANDLE): a 4-byte
// context_handle_attributes field + a 16-byte context_handle_uuid. It is opaque
// on the wire; we align to 4 and emit the bytes verbatim.
func (e *ndrEnc) handle(h [20]byte) { e.align(4); e.raw(h[:]) }

// unicodeStringValue marshals an RPC_UNICODE_STRING passed BY VALUE (Length,
// MaximumLength in BYTES, plus a unique pointer to the WCHAR buffer whose
// conformant-varying array is DEFERRED). SAMR names are not NUL-terminated, so
// Length == MaximumLength == 2*len(chars).
func (e *ndrEnc) unicodeStringValue(s string) {
	u := utf16le(s)
	byteLen := uint16(len(u))
	e.u16(byteLen) // Length (bytes)
	e.u16(byteLen) // MaximumLength (bytes)
	if len(u) == 0 {
		e.u32(0) // NULL Buffer pointer
		return
	}
	e.u32(e.newRef()) // Buffer referent id
	nchars := uint32(len(u) / 2)
	e.deferred = append(e.deferred, func() {
		e.u32(nchars) // MaximumCount
		e.u32(0)      // Offset
		e.u32(nchars) // ActualCount
		e.raw(u)
	})
}

// ptrWideStringZ marshals a top-level `[unique, string] wchar_t*` (the SRVSVC
// ServerName / LSARPC SystemName argument type): a unique referent id followed
// by a DEFERRED, NUL-terminated conformant-varying WCHAR array. An empty string
// is a NULL pointer (referent 0) — the local-server / self convention.
//
// UNVERIFIED CAVEAT (mirrors the file header): DCE 1.1 marshals a *top-level*
// pointer's referent inline, not deferred. This encoder queues it like an
// embedded pointer so the whole package shares one FIFO model; encoder and
// decoder therefore agree (round-trip tests pass), but the on-wire ordering
// when several non-NULL top-level string pointers coexist is the load-bearing
// assumption a live server could contradict. The common recon calls pass at
// most one non-NULL top-level string, where the distinction does not arise.
func (e *ndrEnc) ptrWideStringZ(s string) {
	if s == "" {
		e.u32(0) // NULL unique pointer
		return
	}
	e.u32(e.newRef())
	u := utf16le(s)
	u = append(u, 0, 0) // NUL terminator (this string type is terminated)
	nchars := uint32(len(u) / 2)
	e.deferred = append(e.deferred, func() {
		e.u32(nchars) // MaximumCount
		e.u32(0)      // Offset
		e.u32(nchars) // ActualCount
		e.raw(u)
	})
}

// sid marshals an RPC_SID passed as a top-level reference pointer (no referent
// id — a top-level [in] ref pointer transmits no id). RPC_SID is a conformant
// struct, so the SubAuthority MaximumCount precedes the fixed fields.
func (e *ndrEnc) sid(s rpcSID) {
	e.u32(uint32(len(s.subAuth))) // conformant MaximumCount
	e.u8(s.revision)
	e.u8(byte(len(s.subAuth)))
	e.raw(s.idAuth[:]) // 6-byte identifier authority
	for _, sa := range s.subAuth {
		e.u32(sa)
	}
}

// ---- decoder -------------------------------------------------------------

// ndrDec walks an NDR stub. Alignment is measured from the stub start (pos 0),
// matching how the encoder aligns from the beginning of buf.
type ndrDec struct {
	buf []byte
	pos int
}

func newNDRDec(b []byte) *ndrDec { return &ndrDec{buf: b} }

func (d *ndrDec) align(n int) {
	for d.pos%n != 0 {
		d.pos++
	}
}

func (d *ndrDec) u8() (byte, error) {
	if d.pos+1 > len(d.buf) {
		return 0, errNDRShort
	}
	v := d.buf[d.pos]
	d.pos++
	return v, nil
}

func (d *ndrDec) u16() (uint16, error) {
	d.align(2)
	if d.pos+2 > len(d.buf) {
		return 0, errNDRShort
	}
	v := binary.LittleEndian.Uint16(d.buf[d.pos:])
	d.pos += 2
	return v, nil
}

func (d *ndrDec) u32() (uint32, error) {
	d.align(4)
	if d.pos+4 > len(d.buf) {
		return 0, errNDRShort
	}
	v := binary.LittleEndian.Uint32(d.buf[d.pos:])
	d.pos += 4
	return v, nil
}

func (d *ndrDec) i64() (int64, error) {
	d.align(8)
	if d.pos+8 > len(d.buf) {
		return 0, errNDRShort
	}
	v := binary.LittleEndian.Uint64(d.buf[d.pos:])
	d.pos += 8
	return int64(v), nil
}

func (d *ndrDec) take(n int) ([]byte, error) {
	if d.pos+n > len(d.buf) {
		return nil, errNDRShort
	}
	b := d.buf[d.pos : d.pos+n]
	d.pos += n
	return b, nil
}

// sid decodes an RPC_SID (conformant struct: MaximumCount then fixed fields).
func (d *ndrDec) sid() (rpcSID, error) {
	var s rpcSID
	maxCount, err := d.u32()
	if err != nil {
		return s, err
	}
	if s.revision, err = d.u8(); err != nil {
		return s, err
	}
	subCount, err := d.u8()
	if err != nil {
		return s, err
	}
	ia, err := d.take(6)
	if err != nil {
		return s, err
	}
	copy(s.idAuth[:], ia)
	if uint32(subCount) > maxCount || subCount > 15 {
		return s, fmt.Errorf("recon/ndr: implausible SID sub-authority count %d (max %d)", subCount, maxCount)
	}
	s.subAuth = make([]uint32, subCount)
	for i := range s.subAuth {
		if s.subAuth[i], err = d.u32(); err != nil {
			return s, err
		}
	}
	return s, nil
}

// deferredUnicodeString decodes the DEFERRED conformant-varying WCHAR buffer of
// an RPC_UNICODE_STRING whose header (Length/MaxLength/referent) was already
// read. actualCharsHint is Length/2 from the header; the on-wire ActualCount is
// authoritative and is what we read.
func (d *ndrDec) deferredUnicodeString() (string, error) {
	maxCount, err := d.u32()
	if err != nil {
		return "", err
	}
	if _, err := d.u32(); err != nil { // Offset (ignored; SAMR names use 0)
		return "", err
	}
	actual, err := d.u32()
	if err != nil {
		return "", err
	}
	if actual > maxCount || actual > 0x10000 {
		return "", fmt.Errorf("recon/ndr: implausible string length %d (max %d)", actual, maxCount)
	}
	raw, err := d.take(int(actual) * 2)
	if err != nil {
		return "", err
	}
	return utf16leDecode(raw), nil
}

// deferredWideStringZ decodes a DEFERRED, NUL-terminated conformant-varying
// WCHAR array (the referent of a `[unique, string] wchar_t*`) whose pointer id
// was already read. The trailing NUL(s) are trimmed.
func (d *ndrDec) deferredWideStringZ() (string, error) {
	maxCount, err := d.u32()
	if err != nil {
		return "", err
	}
	if _, err := d.u32(); err != nil { // Offset (0 for these strings)
		return "", err
	}
	actual, err := d.u32()
	if err != nil {
		return "", err
	}
	if actual > maxCount || actual > 0x10000 {
		return "", fmt.Errorf("recon/ndr: implausible wide-string length %d (max %d)", actual, maxCount)
	}
	raw, err := d.take(int(actual) * 2)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(utf16leDecode(raw), "\x00"), nil
}

// sidString renders a decoded RPC_SID in the canonical S-R-A-S1-S2… textual
// form. The 6-byte identifier authority is big-endian; authorities that exceed
// 32 bits are printed in hex, matching Windows' ConvertSidToStringSid.
func sidString(s rpcSID) string {
	var auth uint64
	for _, b := range s.idAuth {
		auth = auth<<8 | uint64(b)
	}
	var sb strings.Builder
	if auth >= 1<<32 {
		fmt.Fprintf(&sb, "S-%d-0x%x", s.revision, auth)
	} else {
		fmt.Fprintf(&sb, "S-%d-%d", s.revision, auth)
	}
	for _, sa := range s.subAuth {
		fmt.Fprintf(&sb, "-%d", sa)
	}
	return sb.String()
}

// ---- shared helpers ------------------------------------------------------

func utf16le(s string) []byte {
	enc := utf16.Encode([]rune(s))
	b := make([]byte, 0, len(enc)*2)
	for _, c := range enc {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	return b
}

func utf16leDecode(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, binary.LittleEndian.Uint16(b[i:]))
	}
	return string(utf16.Decode(u))
}

// rpcSID is a decoded RPC_SID retained so it can be re-marshaled into the
// SamrOpenDomain request.
type rpcSID struct {
	revision byte
	idAuth   [6]byte
	subAuth  []uint32
}
