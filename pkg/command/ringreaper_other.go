//go:build !linux || nocap_ioring

package command

import (
	"context"
	"fmt"
)

// runRingReaper is unsupported off Linux: io_uring is a Linux-only kernel
// interface. We report the honest rest-gap rather than pretending.
func runRingReaper(_ context.Context, _ string, _ []string) (string, error) {
	return "", fmt.Errorf("ringreaper: io_uring is Linux-only; unsupported on this platform")
}
