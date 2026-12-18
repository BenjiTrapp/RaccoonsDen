//go:build !linux && !darwin

package canary

import "os"

// accessTimeImpl has no portable atime source on this platform (e.g. Windows,
// where os.FileInfo.Sys() is a *syscall.Win32FileAttributeData whose LastAccessTime
// is unreliable under NTFS last-access disabling). Honeyfile read-detection is
// therefore unavailable here; modify/delete/replace detection still works.
func accessTimeImpl(fi os.FileInfo) int64 { return 0 }
