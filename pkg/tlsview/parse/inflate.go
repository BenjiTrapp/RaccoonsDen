package parse

import (
	"compress/flate"
	"errors"
	"io"
)

// MaxInflated bounds one decompressed WebSocket message. permessage-deflate is
// a compression oracle for anyone who can send us data, so a 1 KB frame that
// expands to gigabytes has to be cut off rather than trusted.
const MaxInflated = 16 << 20

// deflateTail is the empty stored block that terminates a permessage-deflate
// message. The extension strips it on the wire, so we append it back before
// handing the payload to the DEFLATE decoder.
var deflateTail = []byte{0x00, 0x00, 0xff, 0xff}

// flateSrc feeds bytes to a flate.Reader and tracks exactly how many were
// consumed.
//
// Implementing ReadByte matters: flate.NewReader wraps any source that is not
// an io.ByteReader in a bufio.Reader, which would read ahead past the end of
// the current message and make "has the decoder consumed my input yet"
// unanswerable. With exact consumption we can stop reading at the flush point
// and keep the decoder, and therefore its LZ77 window, alive for the next
// message.
type flateSrc struct {
	buf []byte
	off int
}

func (f *flateSrc) Read(p []byte) (int, error) {
	if f.off >= len(f.buf) {
		return 0, io.EOF
	}
	n := copy(p, f.buf[f.off:])
	f.off += n
	return n, nil
}

func (f *flateSrc) ReadByte() (byte, error) {
	if f.off >= len(f.buf) {
		return 0, io.EOF

	}
	b := f.buf[f.off]
	f.off++
	return b, nil
}

func (f *flateSrc) remaining() int { return len(f.buf) - f.off }

func (f *flateSrc) push(b []byte) {
	if f.off > 0 {
		f.buf = f.buf[:copy(f.buf, f.buf[f.off:])]
		f.off = 0
	}
	f.buf = append(f.buf, b...)
}

// inflater decompresses a sequence of permessage-deflate messages that share
// one compression context.
type inflater struct {
	src *flateSrc
	fr  io.ReadCloser
}

func newInflater() *inflater {
	src := &flateSrc{}
	return &inflater{src: src, fr: flate.NewReader(src)}
}

func (in *inflater) close() {
	if in.fr != nil {
		_ = in.fr.Close()
	}
}

// inflate decompresses one message payload. The returned bool reports whether
// output was clipped at MaxInflated.
func (in *inflater) inflate(payload []byte) ([]byte, bool, error) {
	in.src.push(payload)
	in.src.push(deflateTail)

	var out []byte
	tmp := make([]byte, 32<<10)
	clipped := false

	for in.src.remaining() > 0 {
		n, err := in.fr.Read(tmp)
		if n > 0 {
			if len(out)+n > MaxInflated {
				out = append(out, tmp[:MaxInflated-len(out)]...)
				clipped = true
				break
			}
			out = append(out, tmp[:n]...)
		}
		if err != nil {
			// Hitting the flush point looks like EOF to the decoder. That is
			// the expected end of a message, not a failure.
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
			return out, clipped, err
		}
		if n == 0 {
			// No progress and input still pending: the stream is corrupt.
			// Bail out instead of spinning.
			break
		}
	}

	return out, clipped, nil
}
