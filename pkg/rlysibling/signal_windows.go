//go:build windows

package rlysibling

import "fmt"

// signalStop has nothing to send on Windows: os.Process.Signal accepts only
// Kill there, so there is no graceful stop to attempt and Close falls straight
// through to the kill.
//
// THE COST IS NAMED RATHER THAN SILENTLY ABSORBED: a killed sibling does not
// release its relay allocation, so on Windows the allocation lapses on the
// server's own schedule instead of being handed back. That is a live relay
// reservation with no process behind it, for as long as the credential's
// remaining lifetime — which under the burst posture is short by construction
// and under a persistent one is not.
func (h *Handle) signalStop() error {
	return fmt.Errorf("sibling: no graceful stop on windows; the allocation lapses rather than being released")
}
