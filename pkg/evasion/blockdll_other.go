//go:build !windows

package evasion

import (
	"fmt"
	"runtime"
)

// blockNonMicrosoftDLLs has no counterpart off Windows. Image-load signature
// enforcement is a kernel policy with no POSIX equivalent — the nearest things
// (macOS library validation, Linux's lack of any such thing) are not the same
// mechanism and pretending otherwise would hide a no-op behind a tick box.
func blockNonMicrosoftDLLs(_ bool) error {
	return fmt.Errorf("image-load signature policy is Windows-only; this build targets %s",
		runtime.GOOS)
}
