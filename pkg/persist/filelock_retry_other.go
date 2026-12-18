//go:build !unix && !windows

package persist

import "os"

// lockHeld for the platforms that are neither unix nor Windows (plan9, js,
// wasip1). It keeps unix's narrow classification rather than Windows'
// wider one, deliberately: Windows' extra two conditions were measured on
// a real Windows host (see filelock_retry_windows.go, Ruling R89), and
// widening a retry on a platform nobody has run this on would be the same
// unmeasured generalisation that R73 existed to stop.
//
// The console is not built for these platforms today. This file exists so
// that lockFileBySpin, which carries no build tag on purpose, still
// compiles everywhere.
func lockHeld(err error) bool { return os.IsExist(err) }
