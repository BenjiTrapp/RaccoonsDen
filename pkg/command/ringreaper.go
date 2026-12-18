package command

import (
	"context"
	"fmt"
	"strings"
)

// RingReaperCommand is an io_uring-backed host-recon command for Linux. Every
// data-plane operation it performs — file reads/writes, /proc parsing, SUID
// stat scans — is submitted through an io_uring (pkg/ioring) instead of the
// classic openat/read/statx syscalls, so syscall-hook / eBPF / auditd sensors
// that are not io_uring-aware never observe the individual operations; they see
// only io_uring_enter(2). See pkg/ioring for the honest scope of that gap.
//
// Sub-commands (RingReaper parity, io_uring data plane):
//
//	get <path> [maxbytes]   read a file through the ring (text or base64)
//	put <path> <base64>     write a file through the ring
//	users                   active login sessions from /var/run/utmp
//	ss                      TCP sockets from /proc/net/tcp[,6]
//	ps                      processes from /proc/<pid>/stat
//	privesc                 SUID-root binaries via ring statx
//	killbpf [--force]       enumerate eBPF/EDR tracer processes (--force signals)
//
// It needs no node: it operates purely on the local host of the executing
// rascal. On non-Linux hosts, and on hosts where io_uring is unavailable
// (old kernel, or disabled by seccomp/sysctl — Docker's default seccomp blocks
// io_uring_setup), it returns an honest unsupported error rather than silently
// falling back to hooked syscalls.
type RingReaperCommand struct{}

// NewRingReaperCommand constructs the command. Registered on every platform;
// the Linux-only io_uring work lives behind runRingReaper (build-split).
func NewRingReaperCommand() *RingReaperCommand { return &RingReaperCommand{} }

func (c *RingReaperCommand) Name() string { return "ringreaper" }

func (c *RingReaperCommand) Description() string {
	return "io_uring host recon (get/put/users/ss/ps/privesc/killbpf) — data plane bypasses hooked syscalls"
}

const ringReaperUsage = "usage: ringreaper <get|put|users|ss|ps|privesc|killbpf> [args]\n" +
	"  get <path> [maxbytes]   read a file through io_uring\n" +
	"  put <path> <base64>     write a file through io_uring\n" +
	"  users                   active login sessions (/var/run/utmp)\n" +
	"  ss                      TCP sockets (/proc/net/tcp[,6])\n" +
	"  ps                      processes (/proc/<pid>/stat)\n" +
	"  privesc                 SUID-root binaries (ring statx)\n" +
	"  killbpf [--force]       enumerate eBPF/EDR tracers (--force signals; scope-gated)"

// Execute parses the sub-command and dispatches to the platform implementation.
func (c *RingReaperCommand) Execute(ctx context.Context, rawArgs string) (string, error) {
	toks := strings.Fields(rawArgs)
	if len(toks) == 0 {
		return "", fmt.Errorf(ringReaperUsage)
	}
	sub := strings.ToLower(toks[0])
	args := toks[1:]
	return runRingReaper(ctx, sub, args)
}
