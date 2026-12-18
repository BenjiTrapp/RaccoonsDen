//go:build !nocap_tap && nocap_bof

package command

// interceptCaptureLib for a build that kept TAP but gated BOF out.
//
// `--caps tap` is a request an operator can make, and it resolves to a tag set
// that includes nocap_bof. Before this file existed that build FAILED TO
// COMPILE, because intercept.go reached straight into the BOF cache.
//
// The honest behaviour is not to pretend: TLS intercept works by running a
// capture BOF in the target, so without the BOF capability there is nothing to
// run. `intercept start` therefore refuses with a message that names the cause
// and the fix, while `intercept stop`/`status` and the rest of the tap
// capability — the forward-MITM proxy and the host-telemetry logtap — are
// untouched and work exactly as they do in a full build.

import "fmt"

func interceptCaptureLib(libID string) ([]byte, error) {
	return nil, fmt.Errorf("intercept: the capture library %q is a BOF, and this "+
		"binary was built without the bof capability — rebuild with bof in the "+
		"set (e.g. --caps tap,bof) to use TLS intercept. The forward proxy and "+
		"logtap in this build are unaffected", libID)
}
