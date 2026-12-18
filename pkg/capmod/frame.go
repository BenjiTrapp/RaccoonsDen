package capmod

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// MaxFrame is the largest body a frame may carry. It is the same 2 MiB as
// pkg/protocol's maxStreamMessage on purpose: a second codec with its own cap
// would be a second number to keep in step, and a module stream and a protocol
// stream must agree on what "too big" means.
const MaxFrame = 2 << 20

var (
	// ErrFrameTooLarge: a frame is over MaxFrame. On read it is returned from
	// the header alone, before any body byte is read or any buffer is made.
	ErrFrameTooLarge = errors.New("capmod: frame exceeds the 2 MiB cap")
	// ErrShortFrame: the stream ended inside a frame, so what arrived is a
	// fragment and must not be mistaken for a whole module.
	ErrShortFrame = errors.New("capmod: short frame")
)

// WriteFrame sends b as a 4-byte big-endian length followed by the body — the
// wire shape of pkg/protocol's writeFramed. An empty b is a valid frame: the
// envelope layer accepts an operator-signed empty payload, so the transport
// must carry one rather than treat it as an error.
//
// The size is checked before the first byte is written. Refusing after the
// header would leave the peer holding a length it will wait on forever.
func WriteFrame(w io.Writer, b []byte) error {
	if len(b) > MaxFrame {
		return fmt.Errorf("%w: %d bytes", ErrFrameTooLarge, len(b))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(b)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(b) == 0 {
		// Skipped, not written: a zero-byte Write is a no-op on a file or socket
		// but blocks on net.Pipe until someone reads, which would hang an empty
		// frame (a valid one) against a synchronous pipe.
		return nil
	}
	_, err := w.Write(b)
	return err
}

// ReadFrame reads one frame. It is meant to sit on a network stream, so the
// length in the header is untrusted input: it is compared to MaxFrame before
// anything else happens, and even a header that passes that check is never
// turned into an allocation. The body is accumulated as bytes actually arrive,
// so memory use tracks what the peer really sent, not what it claimed. A peer
// that sends only headers claiming 2 MiB costs a few hundred bytes each.
//
// A stream that ends cleanly before a header returns io.EOF, so a caller can
// tell "peer is done" from "peer was cut off", which returns ErrShortFrame.
func ReadFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("%w: header cut off", ErrShortFrame)
		}
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > MaxFrame {
		return nil, fmt.Errorf("%w: header declares %d bytes", ErrFrameTooLarge, n)
	}
	if n == 0 {
		return []byte{}, nil
	}
	var body bytes.Buffer
	if got, err := io.CopyN(&body, r, int64(n)); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("%w: header declared %d bytes, stream ended after %d", ErrShortFrame, n, got)
		}
		return nil, err
	}
	return body.Bytes(), nil
}
