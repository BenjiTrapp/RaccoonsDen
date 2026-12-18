package canary

import (
	"fmt"
	"os"
	"runtime"
	"strings"

	"internal/sync-mesh/pkg/evasion"
)

// sandboxIndicators applies cheap, high-signal heuristics for an automated-analysis
// environment and returns the first hit with a short reason. It is deliberately
// conservative (opt-in via SelfCheck.Sandbox) and reuses the same platform detectors
// environmental keying uses, so it adds no new host-probing surface.
//
// Honesty: these are heuristics, not proof. A thin but legitimate VM (1 vCPU / low
// RAM) can false-positive; a well-provisioned sandbox will pass. This is the
// mesh-native, infra-free tier — the passive DNS/HTTP tokens (V1/V2) are the
// higher-confidence signal when external infra is available. See RestGaps.
func sandboxIndicators() (bool, string) {
	if runtime.NumCPU() <= 1 {
		return true, "single logical CPU"
	}
	if mb, ok := evasion.TotalMemoryMB(); ok && mb > 0 && mb < 1024 {
		return true, fmt.Sprintf("low RAM (%d MB)", mb)
	}
	if dbg, ok := evasion.DebuggerPresent(); ok && dbg {
		// A debugger is itself an analysis tell even when the dedicated Debugger
		// check is off; fold it into the sandbox verdict.
		return true, "debugger/tracer attached"
	}
	if hit, why := knownArtifact(); hit {
		return true, why
	}
	return false, ""
}

// knownArtifact matches well-known analyst/sandbox usernames and hostnames. The
// lists are small and framework-neutral (no attribution strings) — common public
// sandbox identities, not a comprehensive signature set.
func knownArtifact() (bool, string) {
	user := strings.ToLower(currentUser())
	for _, m := range sandboxUsers {
		if user == m {
			return true, "analysis-VM username"
		}
	}
	host, _ := os.Hostname()
	host = strings.ToLower(host)
	for _, m := range sandboxHosts {
		if strings.Contains(host, m) {
			return true, "analysis-VM hostname"
		}
	}
	return false, ""
}

// sandboxUsers are default account names shipped by public malware sandboxes and
// analyst images. Exact-match (not substring) to avoid false positives on real users.
var sandboxUsers = []string{
	"sandbox", "malware", "virus", "maltest", "currentuser", "john doe",
	"test user", "cuckoo", "vmware", "virtualbox", "wdagutilityaccount",
}

// sandboxHosts are substrings common to sandbox/analyst hostnames.
var sandboxHosts = []string{
	"sandbox", "cuckoo", "analysis", "malware", "vbox",
}
