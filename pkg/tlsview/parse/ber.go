package parse

import (
	"errors"
	"fmt"
)

// Minimal BER/DER reader, scoped to what LDAP needs: definite lengths, no
// indefinite form, no real/bitstring handling.

var errBER = errors.New("ber: malformed")

// BER tag classes.
const (
	classUniversal   = 0x00
	classApplication = 0x40
	classContext     = 0x80
)

const tagConstructed = 0x20

// Universal tag numbers we care about.
const (
	tagBoolean  = 0x01
	tagInteger  = 0x02
	tagOctetStr = 0x04
	tagNull     = 0x05
	tagEnum     = 0x0a
	tagSequence = 0x10
	tagSet      = 0x11
)

// berHeader reads a tag and length from the front of b. It returns the length
// of the content and the length of the header, so callers can slice out the
// element. ok is false when the header is incomplete or malformed.
func berHeader(b []byte) (contentLen int, headerLen int, ok bool) {
	if len(b) < 2 {
		return 0, 0, false
	}
	i := 1 // tag byte; LDAP never uses multi-byte tags

	l := b[i]
	i++
	if l < 0x80 {
		return int(l), i, true
	}
	if l == 0x80 {
		// Indefinite length is not allowed in LDAP's DER-ish encoding.
		return 0, 0, false
	}
	n := int(l & 0x7f)
	if n > 4 {
		// A length needing more than 4 bytes exceeds anything we will accept.
		return 0, 0, false
	}
	if len(b) < i+n {
		return 0, 0, false
	}
	v := 0
	for k := 0; k < n; k++ {
		v = v<<8 | int(b[i+k])
	}
	i += n
	if v < 0 {
		return 0, 0, false
	}
	return v, i, true
}

// element is one decoded TLV.
type element struct {
	tag     byte
	content []byte
}

func (e element) class() byte       { return e.tag & 0xc0 }
func (e element) number() byte      { return e.tag & 0x1f }
func (e element) constructed() bool { return e.tag&tagConstructed != 0 }

// berReader walks a sequence of elements inside one content buffer.
type berReader struct {
	b   []byte
	off int
	err error
}

func newBER(b []byte) *berReader { return &berReader{b: b} }

func (r *berReader) more() bool { return r.err == nil && r.off < len(r.b) }

func (r *berReader) next() (element, bool) {
	if r.err != nil || r.off >= len(r.b) {
		return element{}, false
	}
	clen, hlen, ok := berHeader(r.b[r.off:])
	if !ok || r.off+hlen+clen > len(r.b) {
		r.err = errBER
		return element{}, false
	}
	e := element{
		tag:     r.b[r.off],
		content: r.b[r.off+hlen : r.off+hlen+clen],
	}
	r.off += hlen + clen
	return e, true
}

// berInt decodes a signed INTEGER or ENUMERATED payload.
func berInt(content []byte) (int, error) {
	if len(content) == 0 || len(content) > 8 {
		return 0, errBER
	}
	v := int64(int8(content[0]))
	for _, c := range content[1:] {
		v = v<<8 | int64(c)
	}
	return int(v), nil
}

func berBool(content []byte) bool {
	return len(content) > 0 && content[0] != 0
}

// printable renders an octet string for display, falling back to hex when the
// bytes are not text. LDAP carries plenty of binary attributes such as
// objectSid and objectGUID.
func printable(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	textish := 0
	for _, c := range b {
		if c == '\t' || c == '\n' || c == '\r' || (c >= 0x20 && c < 0x7f) {
			textish++
		}
	}
	// Mostly-text values print as text; anything else is shown as hex so the
	// operator is not looking at mojibake and guessing.
	if textish*10 >= len(b)*9 {
		return string(b)
	}
	return "0x" + hexString(b, 64)
}

func hexString(b []byte, limit int) string {
	const digits = "0123456789abcdef"
	clip := false
	if limit > 0 && len(b) > limit {
		b = b[:limit]
		clip = true
	}
	out := make([]byte, 0, len(b)*2+3)
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&0x0f])
	}
	if clip {
		out = append(out, '.', '.', '.')
	}
	return string(out)
}

func fmtInt(v int) string { return fmt.Sprintf("%d", v) }
