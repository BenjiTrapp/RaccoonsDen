package evasion

// LaunchConfig.Apply — the half of the launch section that can be applied IN
// PROCESS, by us, right now.
//
// WHY THIS FILE EXISTS. Until now every knob under `launch` was declarative:
// the profile carried it, RestGaps() explained that a BOF or the loader would
// honour it, and nothing in the rascal ever read it. That is defensible for
// process_ghosting and ppid_spoof, which are decisions made BEFORE a process
// exists and therefore belong to whatever started it. It was not defensible for
// block_non_ms_signed_dlls, which is a policy a running process sets on itself
// — a tick box that did nothing, with a comment claiming it was "portable via
// syscall".
//
// So this applies what is applicable and reports the rest, in the same shape
// DisguiseConfig.Apply() already uses, so the rascal prints one coherent
// summary instead of two.

import "fmt"

// Apply sets the in-process launch mitigations described by the config.
//
// It is safe to call on any platform and never aborts the process: anything
// that cannot be done here lands in Skipped with the reason.
//
// ORDER MATTERS AND IT IS DELIBERATE. The signature policy goes LAST, because
// it is irreversible and it blocks later non-Microsoft image loads — including
// ones this framework might itself want. Anything that needs to load a library
// must therefore have done so already.
func (l LaunchConfig) Apply() ApplyResult {
	var res ApplyResult

	// These three are properties of how the process was CREATED. By the time
	// this runs the process exists, so they cannot be applied retroactively —
	// stated explicitly rather than silently ignored, because a tick box that
	// reads as applied is worse than one that reads as skipped.
	if l.ProcessGhosting {
		res.skip("process_ghosting", "a launch-time decision — the image is already mapped, so "+
			"this can only be honoured by whatever STARTS the process (the loader BOF)")
	}
	if l.PPIDSpoof {
		res.skip("ppid_spoof", "a launch-time decision — our parent is already recorded; "+
			"honoured by the loader BOF when it creates the process")
	}
	if l.DLLSideload {
		res.skip("dll_sideload", "a delivery decision, not a runtime one — honoured by the "+
			"kit/loader that stages the signed host binary")
	}

	if l.PhantomDLLHollow {
		// The BOF does the work; what is reported here is whether the profile
		// and the build agree, because a profile asking for a technique the
		// build cannot perform is the drift worth catching.
		res.skip("phantom_dll_hollow", "performed on demand by bof-src/phantom (modes "+
			"probe/map/txf), not at startup — the profile records the INTENT so the operator "+
			"and the report agree on it")
	}

	if l.BlockNonMSSignedDLLs {
		audit := l.BlockDLLsAuditOnly
		if err := blockNonMicrosoftDLLs(audit); err != nil {
			res.skip("block_non_ms_signed_dlls", err.Error())
		} else if audit {
			res.apply("block_non_ms_signed_dlls (AUDIT ONLY — nothing is blocked; the kernel " +
				"logs what would have been)")
		} else {
			res.apply("block_non_ms_signed_dlls (IRREVERSIBLE for this process; a " +
				"non-Microsoft-signed DLL can no longer load here, INCLUDING ones this " +
				"framework delivers)")
		}
	}

	return res
}

// Validate checks the launch section for combinations that cannot work. Called
// from Profile.Validate.
func (l LaunchConfig) validate() error {
	if l.PPIDSpoof && l.PPIDSpoofTarget == "" {
		return fmt.Errorf("launch.ppid_spoof requires launch.ppid_spoof_target")
	}
	if l.BlockDLLsAuditOnly && !l.BlockNonMSSignedDLLs {
		return fmt.Errorf("launch.blockdlls_audit_only has no meaning without " +
			"launch.block_non_ms_signed_dlls")
	}
	if l.PhantomDLLMode != "" {
		switch l.PhantomDLLMode {
		case "probe", "map", "txf":
		default:
			return fmt.Errorf("launch.phantom_dll_mode %q is not one of probe, map, txf",
				l.PhantomDLLMode)
		}
	}
	if l.PhantomDLLMode != "" && !l.PhantomDLLHollow {
		return fmt.Errorf("launch.phantom_dll_mode is set but launch.phantom_dll_hollow is off")
	}
	return nil
}
