package ioring

import (
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
)

// mmapRing maps one io_uring region. MAP_POPULATE pre-faults the pages so the
// first submit does not take a minor fault mid-hot-path.
func mmapRing(fd, offset, length int) ([]byte, error) {
	return unix.Mmap(fd, int64(offset), length,
		unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_POPULATE)
}

// Ring head/tail are shared with the kernel; access them atomically. The kernel
// ABI wants acquire on loads of the tail we consume and release on stores of the
// head/tail we produce. Go's atomic ops are sequentially consistent, which is a
// safe superset of acquire/release.
func loadAcquire(p *uint32) uint32     { return atomic.LoadUint32(p) }
func loadRelaxed(p *uint32) uint32     { return atomic.LoadUint32(p) }
func storeRelease(p *uint32, v uint32) { atomic.StoreUint32(p, v) }

// bytePtr returns the address of the first byte of b as a uint64 for an SQE addr
// field, or 0 for an empty slice.
func bytePtr(b []byte) uint64 {
	if len(b) == 0 {
		return 0
	}
	return uint64(uintptr(unsafe.Pointer(&b[0])))
}
