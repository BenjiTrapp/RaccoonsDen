//go:build unix

package persist

import "os"

// lockHeld reports whether an O_CREATE|O_EXCL create failed because some
// other holder has the lock, which means wait and retry, rather than
// because the path itself is unusable, which means stop.
//
// On unix there is exactly one such error: the file already exists. A
// permission failure here is a property of the DIRECTORY, not of another
// holder, and retrying it for the full lockSpinBound would turn an
// immediate, accurate "this path is unusable" into a five-second wait
// before the same answer.
//
// The non-unix halves are deliberately different and say why in their own
// files — that asymmetry was measured on a real Windows host, not assumed.
func lockHeld(err error) bool { return os.IsExist(err) }
