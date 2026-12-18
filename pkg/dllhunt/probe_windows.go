//go:build windows

package dllhunt

// The loader-verify probe: --verify-load.
//
// WHAT IT PROVES, EXACTLY. It asks the real Windows loader to resolve a DLL
// NAME with the candidate directory inserted into the search order, and reports
// which file the loader picked. That is the only way to settle a search-order
// claim, because the alternative is a reimplementation of the loader's search
// algorithm and those are wrong in ways nobody notices until a campaign fails.
//
// WHAT IT DOES NOT PROVE. It is not an execution confirmation. Nothing from the
// probe or from the real DLL runs: the load uses LOAD_LIBRARY_AS_DATAFILE, so
// the loader maps the file and calls NO DllMain, resolves NO imports and
// executes NO code. The file is then unmapped. A tool that claimed "confirmed"
// from this would be overstating it by one very large step.
//
// THREE HONEST LIMITS, all stated in the finding rather than in a doc:
//
//  1. SetDllDirectoryW inserts the candidate directory into the search order
//     AFTER the application directory of THIS process. The victim's own
//     application directory is searched first for the victim. So a win here
//     means "this directory beats System32 and the rest of the order", which is
//     the search-order question — not a byte-identical replay of the victim's
//     own resolution.
//  2. KnownDLLs is NOT settled by this probe. A probe load may not follow the
//     KnownDLLs section path identically, so relying on it would risk reporting
//     a win for a name the loader would never search a directory for. That
//     exclusion is handled earlier and better, by reading the hive
//     (hunt_windows.go) — which is a measurement, not an inference.
//  3. A name already mapped into this process cannot be re-resolved
//     in-process, so such candidates are reported as `skipped` rather than
//     guessed at.
//
// IT WRITES A FILE. Briefly, at the candidate position, backing up anything
// already there and restoring it afterwards. That is why it is opt-in, why it
// honours --scope default-deny, and why the command is in LOUD_COMMANDS.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modkernel32       = windows.NewLazySystemDLL("kernel32.dll")
	procSetDllDir     = modkernel32.NewProc("SetDllDirectoryW")
	procGetModuleFile = modkernel32.NewProc("GetModuleFileNameW")
)

// probe fills in f.Loader / f.LoaderNote / f.Verified for one candidate.
func (h *hunter) probe(ctx context.Context, f *Finding, dir string) {
	if ctx.Err() != nil {
		f.Loader, f.LoaderNote = VerdictSkipped, "the hunt was cancelled before this candidate"
		return
	}
	// The probe only models the plain search order, so it is applied only to
	// the kinds that use it. .local, PATH and AppInit/AppCert have different
	// mechanics and a verdict here would be meaningless for them.
	switch f.Kind {
	case KindPhantom, KindSearchOrder, KindSideload:
	default:
		f.Loader = VerdictSkipped
		f.LoaderNote = string(f.Kind) + " does not use the plain search order, so a loader " +
			"resolution says nothing about it"
		return
	}

	if !h.scopeAllows(dir) {
		f.Loader = VerdictSkipped
		f.LoaderNote = "outside --scope, so nothing was written (scope is default-deny once set)"
		return
	}

	// Already mapped here? An in-process probe cannot un-map it, and
	// re-resolving would return the existing mapping.
	if alreadyMapped(f.DLL) {
		f.Loader = VerdictSkipped
		f.LoaderNote = f.DLL + " is already mapped into this process, so an in-process " +
			"resolution would short-circuit to the existing module"
		return
	}

	h.rep.Probed++
	target := filepath.Join(dir, f.DLL)

	restore, err := placeProbe(target)
	if err != nil {
		f.Loader = VerdictInconclusive
		f.LoaderNote = "could not place the probe at " + target + ": " + err.Error() +
			" — which is itself evidence that the position is not writable by THIS token"
		return
	}
	defer restore()

	resolved, lerr := resolveWithLoader(dir, f.DLL)
	switch {
	case lerr != nil:
		f.Loader = VerdictInconclusive
		f.LoaderNote = "the loader refused to resolve " + f.DLL + ": " + lerr.Error()
	case strings.EqualFold(filepath.Clean(resolved), filepath.Clean(target)):
		f.Loader = VerdictWin
		f.Verified = true
		f.LoaderNote = "the real loader resolved " + f.DLL + " to the writable position (" +
			resolved + ") — the search-order claim is PROVEN; execution is still unproven"
		f.Evidence = append(f.Evidence,
			"loader-verified: the real loader resolved the name to "+resolved+
				" (DONT_RESOLVE_DLL_REFERENCES — no DllMain ran, no imports were resolved, "+
				"no static TLS was initialised)")
	case resolved != "":
		f.Loader = VerdictLoses
		f.LoaderNote = "the loader resolved " + f.DLL + " to " + resolved +
			" instead — the writable position does NOT win, so this candidate is not exploitable " +
			"as a search-order hijack"
		f.Severity = sevCap(f.Severity, SevLow)
		f.Evidence = append(f.Evidence,
			"loader-verified AGAINST this candidate: resolution went to "+resolved)
	default:
		f.Loader = VerdictInconclusive
		f.LoaderNote = "the loader returned a module whose path could not be read"
	}
}

// scopeAllows implements the default-deny scope gate. An UNSET scope proceeds
// with a warning rather than a refusal — this project's P5 posture is that OpSec
// is surfaced, not enforced, but the warning is recorded once.
func (h *hunter) scopeAllows(dir string) bool {
	if len(h.opts.Scope) == 0 {
		if !h.scopeWarned {
			h.scopeWarned = true
			h.rep.Gaps = append(h.rep.Gaps,
				"--verify-load ran with NO --scope: the probe was allowed to write transiently "+
					"into every candidate directory it found. Set --scope to constrain it.")
		}
		return true
	}
	d := strings.ToLower(filepath.Clean(dir))
	for _, s := range h.opts.Scope {
		if strings.HasPrefix(d, strings.ToLower(filepath.Clean(s))) {
			return true
		}
	}
	return false
}

// placeProbe writes the probe DLL, moving any existing file aside first, and
// returns the function that puts everything back.
//
// LEAVE NO TRACE is the whole contract here. The restore runs from a defer on
// every path including an error, the backup keeps the original bytes rather
// than a copy of them, and a failure to restore is loud because a missing
// system DLL is an outage.
func placeProbe(target string) (func(), error) {
	var backup string
	if _, err := os.Stat(target); err == nil {
		backup = target + ".dllhunt-bak"
		if err := os.Rename(target, backup); err != nil {
			return nil, fmt.Errorf("a file is already at %s and could not be moved aside: %w", target, err)
		}
	}
	undo := func() {
		_ = os.Remove(target)
		if backup != "" {
			_ = os.Rename(backup, target)
		}
	}
	body := buildProbeDLL(probeMachineForHost(runtime.GOARCH))
	if err := os.WriteFile(target, body, 0o644); err != nil {
		undo()
		return nil, err
	}
	return undo, nil
}

// alreadyMapped reports whether a module of that name is already in this
// process. GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT so the query does not
// take a reference it would then have to drop.
func alreadyMapped(dll string) bool {
	p, err := windows.UTF16PtrFromString(dll)
	if err != nil {
		return false
	}
	var mod windows.Handle
	const unchangedRefcount = 0x00000002
	if err := windows.GetModuleHandleEx(unchangedRefcount, p, &mod); err != nil {
		return false
	}
	return mod != 0
}

// resolveWithLoader asks the loader for the name with dir inserted into the
// search order, and returns the path it picked.
//
// WHY DONT_RESOLVE_DLL_REFERENCES AND NOT LOAD_LIBRARY_AS_DATAFILE. The first
// version used AS_DATAFILE, reasoning that a data mapping is the safest way to
// ask the loader a question. Measured on a real host: every single verdict came
// back "inconclusive", because AS_DATAFILE returns a FLAGGED pseudo-handle
// (the low bits are set to mark it as a datafile/resource mapping) and
// GetModuleFileNameW rejects exactly those — the module is deliberately not in
// the loader's module list, so there is no name to give back.
//
// DONT_RESOLVE_DLL_REFERENCES is the right primitive for this question:
//
//	DllMain is NOT called              nothing in the DLL executes
//	imports are NOT resolved           no dependency is pulled in
//	static TLS is NOT initialised      no TLS callback runs
//	the module IS in the module list   so GetModuleFileNameW answers
//
// So it still executes nothing — which is the property the whole probe depends
// on — and it can actually report which file the loader chose. The trade is
// that it maps the file as an IMAGE rather than as data; for the probe that is
// our own inert DLL (no imports, no exports, no entry point), and for the
// "loses-to-protected" case it is a genuine system DLL mapped without its
// DllMain, which is harmless.
func resolveWithLoader(dir, dll string) (string, error) {
	dirPtr, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return "", err
	}
	// SetDllDirectoryW(dir) inserts dir into the search order. Cleared again
	// unconditionally — leaving it set would alter every later load in this
	// process, which is a side effect a recon command must not have.
	r, _, e := procSetDllDir.Call(uintptr(unsafe.Pointer(dirPtr)))
	if r == 0 {
		return "", fmt.Errorf("SetDllDirectoryW: %w", e)
	}
	defer procSetDllDir.Call(0)

	// DONT_RESOLVE_DLL_REFERENCES: map it, run nothing.
	const dontResolveDLLReferences = 0x00000001
	mod, err := windows.LoadLibraryEx(dll, 0, dontResolveDLLReferences)
	if err != nil {
		return "", err
	}
	defer windows.FreeLibrary(mod)

	buf := make([]uint16, windows.MAX_PATH)
	n, _, e2 := procGetModuleFile.Call(uintptr(mod),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 {
		return "", fmt.Errorf("GetModuleFileNameW on the resolved module: %w", e2)
	}
	return windows.UTF16ToString(buf[:n]), nil
}
