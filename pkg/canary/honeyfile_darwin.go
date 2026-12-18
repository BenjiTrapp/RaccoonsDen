//go:build darwin

package canary

import (
	"os"
	"syscall"
)

// accessTimeImpl extracts atime (unix seconds) from a Darwin stat.
func accessTimeImpl(fi os.FileInfo) int64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st != nil {
		return st.Atimespec.Sec
	}
	return 0
}
