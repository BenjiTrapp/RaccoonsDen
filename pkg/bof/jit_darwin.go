//go:build darwin && cgo

package bof

/*
#include <pthread.h>

// pthread_jit_write_protect_np toggles the calling thread's MAP_JIT pages
// between writable (arg 0) and executable (arg 1). It exists on Apple-Silicon
// macOS 11+; on Intel it is a no-op (Intel MAP_JIT is plain RWX-capable), so we
// guard on the arch to keep the Intel build linking.
static void jit_write_enable(void) {
#if defined(__arm64__) || defined(__aarch64__)
    pthread_jit_write_protect_np(0);
#endif
}
static void jit_write_protect(void) {
#if defined(__arm64__) || defined(__aarch64__)
    pthread_jit_write_protect_np(1);
#endif
}
*/
import "C"

import (
	"fmt"
	"sync"

	"golang.org/x/sys/unix"
)

// jitProbe caches the one-time capability check.
var (
	jitProbeOnce sync.Once
	jitOK        bool
	jitReason    string
)

// jitAvailable reports whether this process can create MAP_JIT executable
// memory — i.e. whether it holds the com.apple.security.cs.allow-jit
// entitlement (required on Apple-Silicon hardened runtime).
//
// The probe only ATTEMPTS a MAP_JIT mmap and immediately unmaps it; it NEVER
// executes from the region. That is deliberate and load-bearing for honesty:
// executing from non-entitled JIT memory does not return an error — it faults
// uncatchably (SIGBUS / EXC_BAD_ACCESS / task kill), which Go cannot recover
// from. mmap(MAP_JIT) returning EPERM when the entitlement is absent is the
// safe, non-executing capability signal we key on instead.
//
// Result semantics used by Run(): available → attempt the in-memory load;
// unavailable → return a clean load-phase error so runbof degrades to
// DirectExec and busybof surfaces the honest reason (no crash, no silent
// black-hole).
func jitAvailable() (bool, string) {
	jitProbeOnce.Do(func() {
		m, err := unix.Mmap(-1, 0, 4096,
			unix.PROT_READ|unix.PROT_WRITE|unix.PROT_EXEC,
			unix.MAP_PRIVATE|unix.MAP_ANON|unix.MAP_JIT)
		if err != nil {
			jitOK = false
			jitReason = fmt.Sprintf("MAP_JIT mmap denied (%v): this build lacks the "+
				"com.apple.security.cs.allow-jit entitlement / hardened-runtime JIT permission "+
				"— in-memory Mach-O BOF execution is unavailable here", err)
			return
		}
		_ = unix.Munmap(m)
		jitOK = true
	})
	return jitOK, jitReason
}

func jitWriteEnable()  { C.jit_write_enable() }
func jitWriteProtect() { C.jit_write_protect() }
