// Package ioring is a dependency-free, pure-Go io_uring engine for Linux.
//
// Its reason to exist is evasion, not throughput: many host-based sensors
// (auditd, eBPF tracers, seccomp-notify shims, EDR syscall hooks) build their
// telemetry by intercepting the classic data-plane syscalls — read(2),
// write(2), recvfrom(2), sendto(2), connect(2), openat(2), statx(2). io_uring
// submits those operations through a shared ring buffer instead, so from the
// kernel-tracing point of view the many data syscalls collapse into a single
// io_uring_enter(2). A sensor that is not io_uring-aware sees a process that
// "never reads or writes anything".
//
// HONEST SCOPE (see RestGaps): this hides the *operations routed through the
// ring* — the file reads, the socket sends. It does NOT hide the Go runtime's
// own syscalls (scheduler, GC, netpoller), nor io_uring_setup(2)/
// io_uring_enter(2) themselves, which a modern sensor can and increasingly does
// watch. It is a telemetry-gap technique, not invisibility.
//
// The engine is intentionally minimal and submit-one/complete-one: every op
// pushes exactly one SQE and waits for exactly one CQE. That trades peak
// batching throughput for clarity and correctness, and still yields the evasion
// property (each op is one io_uring_enter, never a read/write). No liburing, no
// cgo — the kernel ABI structs are declared here and the two ring syscalls go
// through x/sys/unix.
package ioring

import (
	"fmt"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Available reports whether the io_uring engine is compiled in on this platform.
const Available = true

// ── kernel ABI: io_uring opcodes (subset we drive) ──────────────────────────
const (
	opNop     uint8 = 0
	opConnect uint8 = 16
	opClose   uint8 = 19
	opStatx   uint8 = 21
	opRead    uint8 = 22
	opWrite   uint8 = 23
	opSend    uint8 = 26
	opRecv    uint8 = 27
	opOpenat  uint8 = 18
)

// mmap offsets for the three ring regions, and enter/feature flags.
const (
	offSQRing = 0
	offCQRing = 0x8000000
	offSQEs   = 0x10000000

	enterGetEvents = 1
	featSingleMmap = 1 // IORING_FEAT_SINGLE_MMAP
)

// sqe is struct io_uring_sqe (64 bytes, exact kernel layout). The op-specific
// flag word at offset 28 is a union in C (rw_flags / statx_flags / open_flags /
// msg_flags); we expose it as one uint32.
type sqe struct {
	opcode      uint8     // 0
	flags       uint8     // 1
	ioprio      uint16    // 2
	fd          int32     // 4
	off         uint64    // 8  (off / addr2)
	addr        uint64    // 16 (addr / splice_off_in)
	length      uint32    // 24
	opFlags     uint32    // 28
	userData    uint64    // 32
	bufIndex    uint16    // 40
	personality uint16    // 42
	spliceFdIn  int32     // 44 (splice_fd_in / file_index)
	pad2        [2]uint64 // 48..64
}

// cqe is struct io_uring_cqe (16 bytes).
type cqe struct {
	userData uint64 // 0
	res      int32  // 8
	flags    uint32 // 12
}

// sqringOffsets / cqringOffsets / uringParams mirror the setup(2) ABI.
type sqringOffsets struct {
	head, tail, ringMask, ringEntries, flags, dropped, array, resv1 uint32
	resv2                                                           uint64
}
type cqringOffsets struct {
	head, tail, ringMask, ringEntries, overflow, cqes, flags, resv1 uint32
	resv2                                                           uint64
}
type uringParams struct {
	sqEntries, cqEntries, flags, sqThreadCPU, sqThreadIdle, features, wqFd uint32
	resv                                                                   [3]uint32
	sqOff                                                                  sqringOffsets
	cqOff                                                                  cqringOffsets
}

// Compile-time guards: if any struct drifts from the kernel ABI, the build
// fails here rather than corrupting the ring at runtime.
const (
	_ = uint8(unsafe.Sizeof(sqe{}) - 64) // must be 64
	_ = uint8(64 - unsafe.Sizeof(sqe{}))
	_ = uint8(unsafe.Sizeof(cqe{}) - 16) // must be 16
	_ = uint8(16 - unsafe.Sizeof(cqe{}))
	_ = uint8(unsafe.Sizeof(uringParams{}) - 120) // must be 120
	_ = uint8(120 - unsafe.Sizeof(uringParams{}))
)

// Ring is one submission/completion ring. Not safe for concurrent use; guard it
// with the embedded mutex via the exported ops, which serialize submit→complete.
type Ring struct {
	fd int

	sqRing []byte // mmap of the SQ ring
	cqRing []byte // mmap of the CQ ring (== sqRing when FEAT_SINGLE_MMAP)
	sqesMM []byte // mmap of the SQE array

	sqes    []sqe
	sqArray []uint32
	cqes    []cqe

	sqHead, sqTail *uint32
	cqHead, cqTail *uint32
	sqMask, cqMask uint32

	mu sync.Mutex
	ud uint64 // monotonically increasing user_data tag
}

// New sets up an io_uring with `entries` slots (rounded up to a power of two by
// the kernel) and maps its three regions. A tiny ring (8) is plenty for the
// submit-one/complete-one model.
func New(entries uint32) (*Ring, error) {
	if entries == 0 {
		entries = 8
	}
	var p uringParams
	fd, _, errno := unix.Syscall(unix.SYS_IO_URING_SETUP, uintptr(entries), uintptr(unsafe.Pointer(&p)), 0)
	if errno != 0 {
		return nil, fmt.Errorf("io_uring_setup: %w", errno)
	}
	r := &Ring{fd: int(fd)}

	sqSize := int(p.sqOff.array) + int(p.sqEntries)*int(unsafe.Sizeof(uint32(0)))
	cqSize := int(p.cqOff.cqes) + int(p.cqEntries)*int(unsafe.Sizeof(cqe{}))
	single := p.features&featSingleMmap != 0
	if single {
		if cqSize > sqSize {
			sqSize = cqSize
		}
		cqSize = sqSize
	}

	var err error
	r.sqRing, err = mmapRing(r.fd, offSQRing, sqSize)
	if err != nil {
		unix.Close(r.fd)
		return nil, fmt.Errorf("mmap SQ ring: %w", err)
	}
	if single {
		r.cqRing = r.sqRing
	} else {
		r.cqRing, err = mmapRing(r.fd, offCQRing, cqSize)
		if err != nil {
			r.Close()
			return nil, fmt.Errorf("mmap CQ ring: %w", err)
		}
	}
	r.sqesMM, err = mmapRing(r.fd, offSQEs, int(p.sqEntries)*int(unsafe.Sizeof(sqe{})))
	if err != nil {
		r.Close()
		return nil, fmt.Errorf("mmap SQEs: %w", err)
	}

	base := unsafe.Pointer(&r.sqRing[0])
	r.sqHead = (*uint32)(unsafe.Add(base, p.sqOff.head))
	r.sqTail = (*uint32)(unsafe.Add(base, p.sqOff.tail))
	r.sqMask = *(*uint32)(unsafe.Add(base, p.sqOff.ringMask))
	r.sqArray = unsafe.Slice((*uint32)(unsafe.Add(base, p.sqOff.array)), p.sqEntries)

	cbase := unsafe.Pointer(&r.cqRing[0])
	r.cqHead = (*uint32)(unsafe.Add(cbase, p.cqOff.head))
	r.cqTail = (*uint32)(unsafe.Add(cbase, p.cqOff.tail))
	r.cqMask = *(*uint32)(unsafe.Add(cbase, p.cqOff.ringMask))
	r.cqes = unsafe.Slice((*cqe)(unsafe.Add(cbase, p.cqOff.cqes)), p.cqEntries)

	r.sqes = unsafe.Slice((*sqe)(unsafe.Pointer(&r.sqesMM[0])), p.sqEntries)
	return r, nil
}

// Close unmaps the rings and closes the ring fd. Safe to call more than once.
func (r *Ring) Close() error {
	if r == nil {
		return nil
	}
	if r.sqesMM != nil {
		unix.Munmap(r.sqesMM)
		r.sqesMM = nil
	}
	if r.cqRing != nil && &r.cqRing[0] != &r.sqRing[0] {
		unix.Munmap(r.cqRing)
	}
	r.cqRing = nil
	if r.sqRing != nil {
		unix.Munmap(r.sqRing)
		r.sqRing = nil
	}
	if r.fd != 0 {
		err := unix.Close(r.fd)
		r.fd = 0
		return err
	}
	return nil
}

// submit writes one prepared SQE into the ring, rings the doorbell with a single
// io_uring_enter(2), and returns the CQE result (kernel returns a negative errno
// as res). keep is kept alive across the enter so the GC cannot reclaim any Go
// buffer whose address was handed to the kernel.
func (r *Ring) submit(s *sqe, keep ...interface{}) (int32, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.ud++
	s.userData = r.ud

	tail := loadRelaxed(r.sqTail)
	idx := tail & r.sqMask
	r.sqes[idx] = *s
	r.sqArray[idx] = idx
	storeRelease(r.sqTail, tail+1)

	_, _, errno := unix.Syscall6(unix.SYS_IO_URING_ENTER,
		uintptr(r.fd), 1, 1, enterGetEvents, 0, 0)
	runtime.KeepAlive(keep)
	if errno != 0 {
		return 0, fmt.Errorf("io_uring_enter: %w", errno)
	}

	head := loadAcquire(r.cqHead)
	c := r.cqes[head&r.cqMask]
	res := c.res
	storeRelease(r.cqHead, head+1)
	return res, nil
}
