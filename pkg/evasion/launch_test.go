package evasion

// Tests for the launch section — specifically the two knobs that changed from
// declarative to real, and the two that are new.
//
// WHY THESE AND NOT THE WHOLE SECTION. process_ghosting, ppid_spoof and
// dll_sideload are decisions made BEFORE a process exists, so there is nothing
// in-process to assert beyond "Apply() does not claim to have done it" — which
// is exactly what the first test checks. block_non_ms_signed_dlls is different:
// it is a policy a running process sets on ITSELF, it was a tick box that
// nothing read, and it is irreversible once it works. That combination is worth
// pinning.

import (
	"runtime"
	"strings"
	"testing"
)

// A knob that cannot be applied here must be reported as SKIPPED, never as
// applied. A profile that reads back "process_ghosting: applied" when the
// process was started normally is the kind of claim this repository treats as a
// bug rather than a cosmetic issue.
func TestLaunchApplyNeverClaimsALaunchTimeKnobWasApplied(t *testing.T) {
	l := LaunchConfig{
		ProcessGhosting:  true,
		PPIDSpoof:        true,
		PPIDSpoofTarget:  "explorer.exe",
		DLLSideload:      true,
		PhantomDLLHollow: true,
	}
	res := l.Apply()

	if len(res.Applied) != 0 {
		t.Errorf("Apply() reported %v as APPLIED. None of these can be done to a process that "+
			"already exists, so every one of them must land in Skipped", res.Applied)
	}
	joined := strings.Join(res.Skipped, " | ")
	for _, knob := range []string{
		"process_ghosting", "ppid_spoof", "dll_sideload", "phantom_dll_hollow",
	} {
		if !strings.Contains(joined, knob) {
			t.Errorf("%s was neither applied nor skipped — it vanished, which reads as "+
				"'nothing to report' rather than 'not done here'", knob)
		}
	}
	// And each skip must carry a REASON, not just a name.
	for _, s := range res.Skipped {
		parts := strings.SplitN(s, ": ", 2)
		if len(parts) != 2 || len(strings.TrimSpace(parts[1])) < 20 {
			t.Errorf("skip %q has no usable reason", s)
		}
	}
}

// The signature policy is the one knob Apply() can really act on. On Windows it
// should succeed or fail with a reason; everywhere else it must refuse honestly
// rather than silently doing nothing.
func TestBlockNonMSSignedDLLsIsAppliedOrHonestlyRefused(t *testing.T) {
	l := LaunchConfig{BlockNonMSSignedDLLs: true}
	res := l.Apply()

	if runtime.GOOS != "windows" {
		if len(res.Applied) != 0 {
			t.Errorf("the policy was reported as applied on %s, where it does not exist: %v",
				runtime.GOOS, res.Applied)
		}
		if len(res.Skipped) != 1 {
			t.Fatalf("expected exactly one skip, got %v", res.Skipped)
		}
		low := strings.ToLower(res.Skipped[0])
		if !strings.Contains(low, "windows") {
			t.Errorf("the refusal does not say it is Windows-only: %q", res.Skipped[0])
		}
		return
	}
	// On Windows: either applied (with the consequence stated) or skipped with
	// a reason. A silent empty result is the one unacceptable outcome.
	if len(res.Applied) == 0 && len(res.Skipped) == 0 {
		t.Fatal("Apply() reported neither success nor failure for the signature policy")
	}
	if len(res.Applied) == 1 && !strings.Contains(res.Applied[0], "IRREVERSIBLE") {
		t.Errorf("the success message does not say the policy is irreversible: %q", res.Applied[0])
	}
}

// Audit mode must be distinguishable from the real thing in the OUTPUT, because
// the difference is whether the process is protected at all.
func TestBlockDLLsAuditModeSaysNothingIsBlocked(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the audit/enforce distinction is only observable where the policy exists")
	}
	res := LaunchConfig{BlockNonMSSignedDLLs: true, BlockDLLsAuditOnly: true}.Apply()
	for _, a := range res.Applied {
		if strings.Contains(a, "block_non_ms_signed_dlls") {
			if !strings.Contains(strings.ToUpper(a), "AUDIT") {
				t.Errorf("audit mode reported as %q — it must say that NOTHING is blocked, or an "+
					"operator reads a measurement step as protection", a)
			}
			return
		}
	}
}

func TestLaunchValidateCatchesTheCombinationsThatCannotWork(t *testing.T) {
	for _, tc := range []struct {
		name string
		l    LaunchConfig
		want string
	}{
		{"audit without the policy", LaunchConfig{BlockDLLsAuditOnly: true},
			"blockdlls_audit_only"},
		{"unknown phantom mode",
			LaunchConfig{PhantomDLLHollow: true, PhantomDLLMode: "hollow-it"},
			"phantom_dll_mode"},
		{"mode without the knob", LaunchConfig{PhantomDLLMode: "map"},
			"phantom_dll_hollow"},
		{"ppid spoof without a target", LaunchConfig{PPIDSpoof: true},
			"ppid_spoof_target"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.l.validate()
			if err == nil {
				t.Fatalf("validate() accepted %+v", tc.l)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not name the offending field %q", err, tc.want)
			}
		})
	}

	// And the valid combinations must pass.
	for _, l := range []LaunchConfig{
		{},
		{BlockNonMSSignedDLLs: true},
		{BlockNonMSSignedDLLs: true, BlockDLLsAuditOnly: true},
		{PhantomDLLHollow: true},
		{PhantomDLLHollow: true, PhantomDLLMode: "probe"},
		{PhantomDLLHollow: true, PhantomDLLMode: "map"},
		{PhantomDLLHollow: true, PhantomDLLMode: "txf"},
		{PPIDSpoof: true, PPIDSpoofTarget: "explorer.exe"},
	} {
		if err := l.validate(); err != nil {
			t.Errorf("validate() rejected a valid config %+v: %v", l, err)
		}
	}
}

// RestGaps is the honesty surface, and these two knobs changed what they have to
// say: block_non_ms_signed_dlls went from "nothing reads this" to the
// consequences of it working, and phantom_dll_hollow has to lead with its
// verification status.
func TestRestGapsForTheNewLaunchKnobsStateTheConsequences(t *testing.T) {
	p := &Profile{Name: "t", Launch: LaunchConfig{
		BlockNonMSSignedDLLs: true,
		PhantomDLLHollow:     true,
		PhantomDLLMode:       "map",
	}}
	win := strings.Join(p.RestGaps("windows"), " | ")

	for frag, why := range map[string]string{
		"IRREVERSIBLE":                       "that the signature policy cannot be relaxed once set",
		"THIS framework later tries to load": "that it blocks our own later DLL loads too",
		"DETONATED":                          "phantom hollowing's verification status, which has to lead",
		"NATIVE":                             "that the detonation was under x64-on-ARM64 emulation, not native",
		"machine type":                       "that the host DLL's architecture must match the process",
		"PEB loader":                         "that the mapping is orphaned from the loader lists",
		"private copy-on-write":              "that mode map leaves the artifact the technique exists to avoid",
	} {
		if !strings.Contains(win, frag) {
			t.Errorf("the Windows rest-gaps no longer mention %q — it is how the profile states "+
				"%s\ngot: %s", frag, why, win)
		}
	}

	// txf has a different cost, and it must be named.
	p.Launch.PhantomDLLMode = "txf"
	txf := strings.Join(p.RestGaps("windows"), " | ")
	for _, frag := range []string{"WRITE handle", "deprecated"} {
		if !strings.Contains(txf, frag) {
			t.Errorf("the txf rest-gaps do not mention %q", frag)
		}
	}

	// Off Windows both must say N/A rather than describing a technique that
	// cannot run.
	other := strings.Join(p.RestGaps("linux"), " | ")
	if strings.Count(other, "N/A on linux") < 2 {
		t.Errorf("the Linux rest-gaps do not mark both knobs N/A: %s", other)
	}
	if strings.Contains(other, "IRREVERSIBLE") {
		t.Error("the Linux rest-gaps describe the policy's consequences, which cannot occur there")
	}
}

// Audit mode must change the rest-gap too, or the profile reads as protective
// when it is only measuring.
func TestRestGapsDistinguishAuditFromEnforce(t *testing.T) {
	enforce := strings.Join((&Profile{Name: "t", Launch: LaunchConfig{
		BlockNonMSSignedDLLs: true,
	}}).RestGaps("windows"), " ")
	audit := strings.Join((&Profile{Name: "t", Launch: LaunchConfig{
		BlockNonMSSignedDLLs: true, BlockDLLsAuditOnly: true,
	}}).RestGaps("windows"), " ")

	if !strings.Contains(audit, "AUDIT ONLY") || !strings.Contains(audit, "NOTHING is blocked") {
		t.Errorf("the audit rest-gap does not say nothing is blocked: %s", audit)
	}
	if strings.Contains(audit, "IRREVERSIBLE") {
		t.Error("the audit rest-gap claims irreversibility; audit mode is reversible precisely " +
			"because it does nothing")
	}
	if enforce == audit {
		t.Error("audit and enforce produce the same rest-gap, so the profile cannot be read to " +
			"tell whether the process is actually protected")
	}
}
