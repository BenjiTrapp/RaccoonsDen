package parse

// HPACK header decompression, RFC 7541.
//
// This is the piece that makes HTTP/2 captures readable. Without it a HEADERS
// frame is an opaque blob, which on a modern HTTPS connection means the request
// line, the host, the cookies and the status are all invisible.
//
// The dynamic table is per connection and per direction, and it is stateful in a
// way that punishes mistakes: every HEADERS frame updates it, so a frame that is
// skipped or decoded twice desynchronises every frame after it. That is why the
// decoder lives on the connection rather than being created per frame.

import (
	"errors"
	"fmt"
)

// MaxDynamicTableSize is the default SETTINGS_HEADER_TABLE_SIZE. A peer may
// lower it with a table size update; raising it beyond this needs our SETTINGS
// to say so, which we never send because we only observe.
const MaxDynamicTableSize = 4096

// MaxHeaderListSize caps the decoded header block. An HPACK bomb is a small
// frame that expands into an enormous header list, so the decoder needs a
// ceiling of its own.
const MaxHeaderListSize = 1 << 20

var (
	errHPACKIndex    = errors.New("hpack: index out of range")
	errHPACKTruncate = errors.New("hpack: truncated field")
	errHPACKTooLarge = errors.New("hpack: header list exceeds the cap")
	errHPACKHuffman  = errors.New("hpack: invalid huffman sequence")
)

// staticTable is RFC 7541 appendix A. Index 0 is unused so the slice index
// matches the wire index directly.
var staticTable = []Header{
	{"", ""},
	{":authority", ""},
	{":method", "GET"},
	{":method", "POST"},
	{":path", "/"},
	{":path", "/index.html"},
	{":scheme", "http"},
	{":scheme", "https"},
	{":status", "200"},
	{":status", "204"},
	{":status", "206"},
	{":status", "304"},
	{":status", "400"},
	{":status", "404"},
	{":status", "500"},
	{"accept-charset", ""},
	{"accept-encoding", "gzip, deflate"},
	{"accept-language", ""},
	{"accept-ranges", ""},
	{"accept", ""},
	{"access-control-allow-origin", ""},
	{"age", ""},
	{"allow", ""},
	{"authorization", ""},
	{"cache-control", ""},
	{"content-disposition", ""},
	{"content-encoding", ""},
	{"content-language", ""},
	{"content-length", ""},
	{"content-location", ""},
	{"content-range", ""},
	{"content-type", ""},
	{"cookie", ""},
	{"date", ""},
	{"etag", ""},
	{"expect", ""},
	{"expires", ""},
	{"from", ""},
	{"host", ""},
	{"if-match", ""},
	{"if-modified-since", ""},
	{"if-none-match", ""},
	{"if-range", ""},
	{"if-unmodified-since", ""},
	{"last-modified", ""},
	{"link", ""},
	{"location", ""},
	{"max-forwards", ""},
	{"proxy-authenticate", ""},
	{"proxy-authorization", ""},
	{"range", ""},
	{"referer", ""},
	{"refresh", ""},
	{"retry-after", ""},
	{"server", ""},
	{"set-cookie", ""},
	{"strict-transport-security", ""},
	{"transfer-encoding", ""},
	{"user-agent", ""},
	{"vary", ""},
	{"via", ""},
	{"www-authenticate", ""},
}

// hpackDecoder holds one direction's dynamic table.
type hpackDecoder struct {
	// dyn is newest first, which is the order the wire index expects.
	dyn     []Header
	size    int
	maxSize int
	// broken latches once the table state is no longer trustworthy. Continuing
	// to decode after a desync produces confident nonsense, so we stop instead.
	broken bool
}

func newHPACKDecoder() *hpackDecoder {
	return &hpackDecoder{maxSize: MaxDynamicTableSize}
}

// entrySize is the accounting rule from RFC 7541 section 4.1.
func entrySize(h Header) int { return len(h.Name) + len(h.Value) + 32 }

func (d *hpackDecoder) evictTo(limit int) {
	for d.size > limit && len(d.dyn) > 0 {
		last := len(d.dyn) - 1
		d.size -= entrySize(d.dyn[last])
		d.dyn = d.dyn[:last]
	}
}

func (d *hpackDecoder) add(h Header) {
	sz := entrySize(h)
	// An entry larger than the whole table clears it and is not stored.
	if sz > d.maxSize {
		d.dyn = d.dyn[:0]
		d.size = 0
		return
	}
	d.evictTo(d.maxSize - sz)
	d.dyn = append([]Header{h}, d.dyn...)
	d.size += sz
}

func (d *hpackDecoder) at(idx int) (Header, error) {
	if idx <= 0 {
		return Header{}, errHPACKIndex
	}
	if idx < len(staticTable) {
		return staticTable[idx], nil
	}
	i := idx - len(staticTable)
	if i >= len(d.dyn) {
		return Header{}, errHPACKIndex
	}
	return d.dyn[i], nil
}

// bitReader walks a header block. HPACK mixes byte-aligned integers with
// Huffman-coded strings, so the reader tracks both.
type hpackReader struct {
	b   []byte
	off int
}

func (r *hpackReader) more() bool { return r.off < len(r.b) }

func (r *hpackReader) byte() (byte, error) {
	if r.off >= len(r.b) {
		return 0, errHPACKTruncate

	}
	v := r.b[r.off]
	r.off++
	return v, nil
}

// integer decodes the prefix-coded integer of RFC 7541 section 5.1. The first
// byte's low `bits` are the prefix; 0x7f-style saturation continues in
// continuation bytes.
func (r *hpackReader) integer(first byte, bits uint) (int, error) {
	mask := byte((1 << bits) - 1)
	v := int(first & mask)
	if v < int(mask) {
		return v, nil
	}
	m := 0
	for {
		c, err := r.byte()
		if err != nil {
			return 0, err
		}
		v += int(c&0x7f) << m
		if v < 0 || v > MaxHeaderListSize {
			return 0, errHPACKTooLarge
		}
		if c&0x80 == 0 {
			return v, nil
		}
		m += 7
		if m > 28 {
			return 0, errHPACKTooLarge
		}
	}
}

func (r *hpackReader) string() (string, error) {
	first, err := r.byte()
	if err != nil {
		return "", err
	}
	huff := first&0x80 != 0
	n, err := r.integer(first, 7)
	if err != nil {
		return "", err
	}
	if r.off+n > len(r.b) {
		return "", errHPACKTruncate
	}
	raw := r.b[r.off : r.off+n]
	r.off += n

	if !huff {
		return string(raw), nil
	}
	return huffmanDecode(raw)
}

/*
 * Decode turns one header block into a header list, updating the dynamic table.
 *
 * On error the table is marked broken: HPACK state carries forward, so once we
 * have lost the thread every later frame on this connection would decode into
 * plausible-looking rubbish. Reporting one failure honestly beats emitting a
 * stream of invented headers.
 */
func (d *hpackDecoder) Decode(block []byte) ([]Header, error) {
	if d.broken {
		return nil, errors.New("hpack: decoder desynchronised earlier on this connection")
	}

	r := &hpackReader{b: block}
	var out []Header
	total := 0

	fail := func(err error) ([]Header, error) {
		d.broken = true
		return out, err
	}

	for r.more() {
		first, err := r.byte()
		if err != nil {
			return fail(err)
		}

		switch {
		case first&0x80 != 0:
			// Indexed header field.
			idx, err := r.integer(first, 7)
			if err != nil {
				return fail(err)
			}
			h, err := d.at(idx)
			if err != nil {
				return fail(fmt.Errorf("indexed field %d: %w", idx, err))
			}
			out = append(out, h)
			total += entrySize(h)

		case first&0xc0 == 0x40:
			// Literal with incremental indexing.
			h, err := d.literal(r, first, 6)
			if err != nil {
				return fail(err)
			}
			d.add(h)
			out = append(out, h)
			total += entrySize(h)

		case first&0xe0 == 0x20:
			// Dynamic table size update.
			sz, err := r.integer(first, 5)
			if err != nil {
				return fail(err)
			}
			if sz > MaxDynamicTableSize {
				return fail(fmt.Errorf("hpack: table size update to %d exceeds %d",
					sz, MaxDynamicTableSize))
			}
			d.maxSize = sz
			d.evictTo(sz)

		default:
			// Literal without indexing (0x00) or never indexed (0x10). Both
			// leave the table untouched; the distinction only matters to
			// intermediaries deciding what they may store.
			h, err := d.literal(r, first, 4)
			if err != nil {
				return fail(err)
			}
			out = append(out, h)
			total += entrySize(h)
		}

		if total > MaxHeaderListSize {
			return fail(errHPACKTooLarge)
		}
	}

	return out, nil
}

// literal reads a name, either indexed or inline, followed by a value.
func (d *hpackDecoder) literal(r *hpackReader, first byte, bits uint) (Header, error) {
	nameIdx, err := r.integer(first, bits)
	if err != nil {
		return Header{}, err
	}

	var name string
	if nameIdx == 0 {
		name, err = r.string()
		if err != nil {
			return Header{}, err
		}
	} else {
		h, err := d.at(nameIdx)
		if err != nil {
			return Header{}, fmt.Errorf("literal name index %d: %w", nameIdx, err)
		}
		name = h.Name
	}

	value, err := r.string()
	if err != nil {
		return Header{}, err
	}
	return Header{Name: name, Value: value}, nil
}
