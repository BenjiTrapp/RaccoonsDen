//go:build !linux

package command

// machineIDFact has no portable source on this platform. Reporting ""
// is the documented, first-class empty answer (persist.HostFacts' own
// doc: "any field may be empty"), never a guess at a platform-specific
// identifier (Windows' MachineGuid, macOS's IOPlatformUUID) this task
// does not implement — the dispatch's own instruction is "report what
// you have and leave the rest empty".
func machineIDFact() string {
	return ""
}
