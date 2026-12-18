package ioring

import (
	"errors"
	"io"
	"unsafe"

	"golang.org/x/sys/unix"
)

// AtCwd is AT_FDCWD for path-relative ops (openat / statx from the cwd).
const AtCwd = unix.AT_FDCWD

// errnoResult turns a CQE result into (n, err): the kernel returns a negative
// errno in res, a non-negative byte/fd count otherwise.
func errnoResult(res int32) (int, error) {
	if res < 0 {
		return 0, unix.Errno(-res)
	}
	return int(res), nil
}

// cstr returns a NUL-terminated copy of s for handing a path to the kernel.
func cstr(s string) []byte {
	b := make([]byte, len(s)+1)
	copy(b, s)
	return b
}

// Openat opens a path via IORING_OP_OPENAT and returns the new fd. dirfd is
// AtCwd for absolute/cwd-relative paths.
func (r *Ring) Openat(dirfd int, path string, flags, mode uint32) (int, error) {
	p := cstr(path)
	s := sqe{
		opcode:  opOpenat,
		fd:      int32(dirfd),
		addr:    bytePtr(p),
		length:  mode,
		opFlags: flags,
	}
	res, err := r.submit(&s, p)
	if err != nil {
		return -1, err
	}
	return errnoResult(res)
}

// Read reads up to len(buf) bytes at file offset off via IORING_OP_READ.
func (r *Ring) Read(fd int, buf []byte, off uint64) (int, error) {
	s := sqe{opcode: opRead, fd: int32(fd), addr: bytePtr(buf), length: uint32(len(buf)), off: off}
	res, err := r.submit(&s, buf)
	if err != nil {
		return 0, err
	}
	return errnoResult(res)
}

// Write writes buf at file offset off via IORING_OP_WRITE.
func (r *Ring) Write(fd int, buf []byte, off uint64) (int, error) {
	s := sqe{opcode: opWrite, fd: int32(fd), addr: bytePtr(buf), length: uint32(len(buf)), off: off}
	res, err := r.submit(&s, buf)
	if err != nil {
		return 0, err
	}
	return errnoResult(res)
}

// Close closes fd via IORING_OP_CLOSE.
func (r *Ring) Close_(fd int) error {
	s := sqe{opcode: opClose, fd: int32(fd)}
	res, err := r.submit(&s)
	if err != nil {
		return err
	}
	_, err = errnoResult(res)
	return err
}

// Statx stats a path via IORING_OP_STATX. mask is the STATX_* field mask;
// flags is AT_* (e.g. AT_SYMLINK_NOFOLLOW).
func (r *Ring) Statx(dirfd int, path string, flags, mask uint32) (*unix.Statx_t, error) {
	p := cstr(path)
	var stx unix.Statx_t
	s := sqe{
		opcode:  opStatx,
		fd:      int32(dirfd),
		addr:    bytePtr(p),
		length:  mask,
		off:     uint64(uintptr(unsafe.Pointer(&stx))),
		opFlags: flags,
	}
	res, err := r.submit(&s, p, &stx)
	if err != nil {
		return nil, err
	}
	if _, err := errnoResult(res); err != nil {
		return nil, err
	}
	return &stx, nil
}

// Send / Recv drive IORING_OP_SEND / IORING_OP_RECV on a connected socket.
func (r *Ring) Send(fd int, buf []byte, flags uint32) (int, error) {
	s := sqe{opcode: opSend, fd: int32(fd), addr: bytePtr(buf), length: uint32(len(buf)), opFlags: flags}
	res, err := r.submit(&s, buf)
	if err != nil {
		return 0, err
	}
	return errnoResult(res)
}

func (r *Ring) Recv(fd int, buf []byte, flags uint32) (int, error) {
	s := sqe{opcode: opRecv, fd: int32(fd), addr: bytePtr(buf), length: uint32(len(buf)), opFlags: flags}
	res, err := r.submit(&s, buf)
	if err != nil {
		return 0, err
	}
	return errnoResult(res)
}

// Connect connects a socket fd to a raw sockaddr via IORING_OP_CONNECT. The
// classic connect(2) never fires — only io_uring_enter does.
func (r *Ring) Connect(fd int, sa unsafe.Pointer, salen uint32) error {
	s := sqe{opcode: opConnect, fd: int32(fd), addr: uint64(uintptr(sa)), off: uint64(salen)}
	res, err := r.submit(&s)
	if err != nil {
		return err
	}
	_, err = errnoResult(res)
	return err
}

// ── high-level convenience ──────────────────────────────────────────────────

// ReadFile reads a whole file through the ring (openat → looped read → close).
// A cap of 0 means "no limit"; otherwise reading stops after cap bytes.
func (r *Ring) ReadFile(path string, cap int) ([]byte, error) {
	fd, err := r.Openat(AtCwd, path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer r.Close_(fd)

	var out []byte
	buf := make([]byte, 64*1024)
	var off uint64
	for {
		n, err := r.Read(fd, buf, off)
		if err != nil {
			if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
				continue
			}
			return out, err
		}
		if n == 0 {
			break
		}
		out = append(out, buf[:n]...)
		off += uint64(n)
		if cap > 0 && len(out) >= cap {
			return out[:cap], nil
		}
	}
	return out, nil
}

// WriteFile writes data to path through the ring (openat O_CREAT|O_TRUNC →
// looped write → close).
func (r *Ring) WriteFile(path string, data []byte, mode uint32) error {
	fd, err := r.Openat(AtCwd, path, unix.O_WRONLY|unix.O_CREAT|unix.O_TRUNC|unix.O_CLOEXEC, mode)
	if err != nil {
		return err
	}
	defer r.Close_(fd)

	var off uint64
	for len(data) > 0 {
		n, err := r.Write(fd, data, off)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
		off += uint64(n)
	}
	return nil
}

// DialTCP4 creates a socket (socket(2) — not a hooked data-plane call) and
// connects it to ip:port entirely via io_uring. It returns the connected fd.
func (r *Ring) DialTCP4(ip [4]byte, port uint16) (int, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	sa := unix.RawSockaddrInet4{Family: unix.AF_INET}
	sa.Addr = ip
	// Port is network byte order (big-endian) in the sockaddr.
	sa.Port = (port>>8)&0xff | (port&0xff)<<8
	if err := r.Connect(fd, unsafe.Pointer(&sa), uint32(unsafe.Sizeof(sa))); err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}
