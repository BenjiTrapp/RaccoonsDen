//go:build linux

package rlysibling

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// stageImage puts the kit in an anonymous in-memory file (memfd_create) and
// returns /proc/self/fd/3 as the exec path — the child's fd 3 is where
// ExtraFiles pins the backing descriptor.
//
// This is deliberately NOT a call into pkg/command's reflectiveExec, which does
// the same staging for `runrefl`. That function RUNS TO COMPLETION: it wraps
// the child in a 30-second context, captures its whole output and returns when
// the process exits. Every one of those is wrong for a tunnel, which must
// outlive both the deadline and the command. Sharing the code would mean
// parameterising all three away, leaving a function whose two callers have
// nothing in common but memfd_create — four lines of it.
//
// A memfd is exempt from deny-write-on-exec, so an O_RDWR memfd execs without
// the read-only reopen the O_TMPFILE path in pkg/command needs. MFD_CLOEXEC is
// safe: os/exec dup2's the fd into the child, which clears CLOEXEC on the
// child's copy.
//
// The three un-hideable IOCs are in ProcessShape, not here, because they are
// what the paired rule keys on and belong where the rule's author reads.
func stageImage(bin []byte, label string) (staged, error) {
	fd, err := unix.MemfdCreate(label, unix.MFD_CLOEXEC)
	if err != nil {
		return staged{}, fmt.Errorf("sibling: memfd_create: %w", err)
	}
	f := os.NewFile(uintptr(fd), label)
	if _, err := f.Write(bin); err != nil {
		_ = f.Close()
		return staged{}, fmt.Errorf("sibling: write memfd: %w", err)
	}
	return staged{
		execPath: "/proc/self/fd/3",
		file:     f,
		fileless: true,
	}, nil
}
