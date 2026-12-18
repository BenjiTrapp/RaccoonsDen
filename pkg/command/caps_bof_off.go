//go:build nocap_bof

package command

// Capability "bof" is NOT compiled into this build (-tags nocap_bof) — the
// `sleeper` profile. Its commands are still registered, as capStubs that name the
// capability and the way out (--via to a peer that has it, or a wider profile) —
// never "unknown command".
//
// Dropping this group removes pkg/bof and its four embedded-object packages from
// the link, and with them the process-injection API cluster that
// pkg/bof/loader_windows.go carries as plaintext NewProc strings (OpenProcess,
// VirtualAllocEx, WriteProcessMemory, CreateRemoteThread, VirtualProtect,
// LoadLibraryA, GetProcAddress, ImpersonateLoggedOnUser, CheckTokenMembership).
// The trade-off is deliberate and documented: no BOF means no runtime extension
// path at all (docs/BUILD_PROFILES_BLUEPRINT.md §9.3).
//
// The policy setter stays available as a no-op so rascal/main.go's
// --require-signed-bofs wiring compiles unchanged for every profile.

func registerCapBof(e *Executor) {
	registerStubs(e, "bof",
		"bof", "runbof", "busybof",
		"bof-preload", "bof-run", "bof-list", "bof-flush", "getsystem")
}

// SetRequireSignedBOFs is a no-op without the BOF capability: there is no loader
// to police. Kept so the flag wiring is profile-independent.
func SetRequireSignedBOFs(bool) {}

// RequireSignedBOFs reports true without the BOF capability — the safest answer
// for any caller that asks "would an unsigned object be refused here?".
func RequireSignedBOFs() bool { return true }

// bofLoaderActive feeds the `info` command's BOFLoader line. Always false here:
// the loader is not compiled in, which is exactly what the controller needs to
// know before offering a BOF action for this peer.
func bofLoaderActive() bool { return false }
