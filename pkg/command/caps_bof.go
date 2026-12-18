//go:build !nocap_bof

package command

import "internal/sync-mesh/pkg/bof"

// The object/PE loader surface: COFF/ELF/Mach-O BOFs, the 64 embedded BusyBOF
// tools, the reflective PE path of `run --reflect` and the transfer-once BOF
// cache. This is the implant's EXTENSION mechanism (armory delivery, see
// BUILD_PROFILES_BLUEPRINT.md §9.3) and simultaneously its loudest static
// surface: pkg/bof/loader_windows.go carries OpenProcess, VirtualAllocEx,
// WriteProcessMemory, CreateRemoteThread, ImpersonateLoggedOnUser et al. as
// plaintext NewProc strings. Hence the `minimal` (keeps bof) vs `sleeper`
// (drops it) split.

func registerCapBof(e *Executor) {
	e.Register(NewBofCommand())
	e.Register(NewRunBofCommand())
	e.Register(NewBusyBofCommand())
	e.Register(NewBofPreloadCommand())
	e.Register(NewBofRunCommand())
	e.Register(NewBofListCommand())
	e.Register(NewBofFlushCommand())
	e.Register(NewGetSystemCommand())
}

// bofLoaderActive feeds the `info` command's BOFLoader line: whether the
// in-memory object loader is compiled into THIS build (linux+cgo / darwin+cgo /
// windows). Mirrored by a false-returning variant in caps_bof_off.go so `info`
// stays profile-independent.
func bofLoaderActive() bool { return bof.LoaderActive }
