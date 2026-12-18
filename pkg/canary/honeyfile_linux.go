//go:build linux

package canary

import (
	"os"
	"syscall"
)

// accessTimeImpl extracts atime (unix seconds) from a Linux stat. Whether it
// advances on read depends on the mount (noatime/relatime suppress it) — see the
// honeyTrips rest-gap note.
func accessTimeImpl(fi os.FileInfo) int64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st != nil {
		return int64(st.Atim.Sec)
	}
	return 0
}
