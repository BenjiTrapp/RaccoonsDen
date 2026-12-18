//go:build linux

package evasion

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// setProcessName sets the kernel-visible thread/process name via prctl(PR_SET_NAME).
// This changes what appears in /proc/self/comm and in tools that read comm (top,
// ps -o comm). It does NOT rewrite /proc/self/cmdline — scrubArgv handles that,
// and when given the same name keeps comm and cmdline[0] consistent.
//
// Detection guidance: even with comm and cmdline aligned, a process whose name
// impersonates a real daemon ("systemd-udevd") but whose executable path
// (/proc/self/exe) or parent lineage does not match that daemon's is a strong
// masquerade signal — those residuals are not portable-Go fixable.
func setProcessName(name string) error {
	if name == "" {
		return fmt.Errorf("empty process name")
	}
	// PR_SET_NAME truncates to 15 bytes + NUL; keep it realistic.
	if len(name) > 15 {
		name = name[:15]
	}
	buf := append([]byte(name), 0)
	return unix.Prctl(unix.PR_SET_NAME, uintptr(unsafe.Pointer(&buf[0])), 0, 0, 0)
}

// scrubArgv overwrites the process argument vector in place so that a listing of
// /proc/self/cmdline (and thus `ps`, EDR command-line capture, and forensic
// triage) no longer reveals the invocation flags. On Linux the Go runtime builds
// os.Args as string headers that point directly into the original, writable,
// contiguous argv memory, so overwriting the backing bytes clears the real
// cmdline.
//
// When procName is non-empty, argv[0] is rewritten to procName (truncated to fit
// the original argv region and NUL-padded) so that /proc/self/cmdline agrees with
// the comm set by setProcessName — a comm that disagrees with cmdline[0] is itself
// a masquerade tell. When procName is empty the original argv[0] is preserved and
// only argv[1:] is zeroed.
//
// Detection guidance: EDR command-line telemetry is typically captured at process
// creation (ETW/auditd exec events), BEFORE a self-scrub runs — so a cmdline that
// disagrees with the recorded exec arguments is itself an anomaly worth alerting
// on, regardless of comm/cmdline internal consistency.
func scrubArgv(procName string) error {
	if len(os.Args) == 0 {
		return nil
	}

	if procName == "" {
		// Preserve argv[0]; zero only the arguments.
		for i := 1; i < len(os.Args); i++ {
			s := os.Args[i]
			if len(s) == 0 {
				continue
			}
			b := unsafe.Slice(unsafe.StringData(s), len(s))
			for j := range b {
				b[j] = 0
			}
		}
		return nil
	}

	// procName set: rewrite the whole contiguous argv block (argv[0] through the
	// last argument) so cmdline[0] matches comm and no original argument bytes
	// survive. The kernel exposes /proc/self/cmdline over exactly this region.
	first := os.Args[0]
	last := os.Args[len(os.Args)-1]
	start := unsafe.Pointer(unsafe.StringData(first))
	end := uintptr(unsafe.Pointer(unsafe.StringData(last))) + uintptr(len(last))
	span := int(end - uintptr(start))
	if span <= 0 {
		return nil
	}
	region := unsafe.Slice((*byte)(start), span)
	for i := range region {
		region[i] = 0
	}
	copy(region, procName) // NUL-padded remainder from the zeroing above
	return nil
}
