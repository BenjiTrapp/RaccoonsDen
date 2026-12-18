//go:build !linux && !windows

package capmod

import "fmt"

// prepareModule: there is no runner here. The fileless path is Linux-only
// (memfd) and the file-staged one is Windows-only; on any other platform
// guessing at a third would mean writing a module to disk without anyone having
// decided that is acceptable.
//
// This is an error and never a quiet success: a no-op would read to the
// operator as "the module ran and found nothing".
//
// VERIFICATION: compiled on darwin, and TestUnsupportedPlatformSaysSo is the
// only runner test that executes there. The platforms this file also covers
// (the BSDs, and so on) have not been built by this plan.
func prepareModule(exe []byte, name string) (*preparedModule, error) {
	return nil, fmt.Errorf("%w", ErrUnsupportedPlatform)
}
