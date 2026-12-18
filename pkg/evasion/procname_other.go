//go:build !linux && !darwin

package evasion

import "fmt"

// On platforms other than Linux and macOS, process-name masquerade and argv
// scrubbing are not implemented in portable Go. They are documented rest-gaps:
//   - Windows: rewrite the PEB ProcessParameters (ImagePathName/CommandLine) —
//     delivered as a loader BOF, not from managed Go.
// (Linux uses prctl+argv rewrite; macOS uses the argv rewrite — see
// procname_linux.go / procname_darwin.go.)
// Returning an error (rather than a silent success) keeps operator feedback honest
// via DisguiseConfig.Apply's Skipped list.

func setProcessName(string) error {
	return fmt.Errorf("process-name masquerade not implemented on this platform (rest-gap: Windows PEB / macOS cgo)")
}

func scrubArgv(string) error {
	return fmt.Errorf("argv scrub not implemented on this platform (rest-gap: Windows PEB ProcessParameters)")
}
