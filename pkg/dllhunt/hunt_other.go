//go:build !windows

package dllhunt

// The non-Windows build. It REFUSES rather than returning an empty report:
// "no findings" and "this check cannot run here" are different answers, and
// conflating them is how a clean-looking scan comes to mean nothing.
//
// Everything in this package that is portable — the HijackLibs correlation, the
// severity model, the renderer — stays available, so the dataset and the report
// shape can be exercised and tested on any host.

import (
	"context"
	"runtime"
)

func hunt(_ context.Context, _ Options) *Report {
	rep := &Report{ChecksRun: 0}
	rep.Gaps = []string{
		"DLL hijack hunting is Windows-only; this rascal runs on " + runtime.GOOS +
			". Nothing was enumerated — read this as UNKNOWN, not as clean.",
		"The DLL search order, KnownDLLs, AppInit/AppCert, .local redirection and NTFS DACLs " +
			"are Windows constructs with no counterpart here. For macOS dylib hijacking use " +
			"`dylibscan`; for Linux LD_PRELOAD and writable-path vectors use `privesc`.",
	}
	rep.Summary = "unsupported platform — nothing enumerated"
	return rep
}

// TriggerDirectories mirrors hunt's own refusal above: the registry and
// task-XML enumeration it wraps (collectTriggers, hunt_windows.go) is
// Windows-only, so there is no trigger-derived directory set to return
// here. An empty, nil-gap result would read to a caller (persist's
// dll-proxy scan) as "enumerated, found nothing" — exactly the "no
// findings" vs "cannot run here" conflation this file already refuses
// to make for Hunt itself.
func TriggerDirectories(_ Options) (dirs []string, gaps []string) {
	return nil, []string{
		"DLL hijack hunting is Windows-only; this rascal runs on " + runtime.GOOS +
			". No trigger-derived directories were enumerated — read this as UNKNOWN, not as clean.",
	}
}
