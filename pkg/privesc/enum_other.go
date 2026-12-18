//go:build !linux

package privesc

import (
	"context"
	"os"
	"runtime"
)

// enumerate is unavailable off Linux: every check reads Linux-specific paths
// (/etc/shadow semantics, /proc, file capabilities) and the VFS group model. We
// degrade honestly instead of returning an empty report that reads as "clean".
func enumerate(_ context.Context, _ Options) *Report {
	rep := &Report{Platform: runtime.GOOS}
	rep.Hostname, _ = os.Hostname()
	rep.Gaps = []string{
		"privesc enumeration is Linux-only; this rascal runs on " + runtime.GOOS,
	}
	rep.Summary = "unsupported platform"
	return rep
}
