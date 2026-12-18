package vdisk

import "io"

// zero clears a buffer (used to service reads of sparse/unallocated regions,
// which read back as zeros just as a real disk would).
func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// readClamped reads from a flat source but clamps the request to the logical
// disk size and reports io.EOF at the end, honouring the io.ReaderAt contract.
func readClamped(src io.ReaderAt, p []byte, off, size int64) (int, error) {
	if off >= size {
		return 0, io.EOF
	}
	eof := false
	if off+int64(len(p)) > size {
		p = p[:size-off]
		eof = true
	}
	n, err := src.ReadAt(p, off)
	if err == io.EOF && eof {
		// expected; fall through
	} else if err != nil {
		return n, err
	}
	if eof {
		return n, io.EOF
	}
	return n, nil
}

// readMapped services a ReadAt over a block/grain-mapped (possibly sparse) disk.
// fetch fills buf beginning at logical offset `logical`, returning how many bytes
// it wrote — it may write fewer than len(buf) when it hits a block/grain
// boundary. readMapped loops until the (size-clamped) request is satisfied.
func readMapped(p []byte, off, size int64, fetch func(logical int64, buf []byte) (int, error)) (int, error) {
	if off >= size {
		return 0, io.EOF
	}
	eof := false
	req := p
	if off+int64(len(p)) > size {
		req = p[:size-off]
		eof = true
	}
	total := 0
	for total < len(req) {
		logical := off + int64(total)
		n, err := fetch(logical, req[total:])
		if n > 0 {
			total += n
		}
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrUnexpectedEOF
		}
	}
	if eof {
		return total, io.EOF
	}
	return total, nil
}
