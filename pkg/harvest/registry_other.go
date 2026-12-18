//go:build !windows

package harvest

import (
	"context"
	"fmt"
	"runtime"
)

// collectRegistry is a no-op on non-Windows platforms. It returns an error so
// the caller records that the (opt-in) registry collector was not applicable
// here, rather than silently producing nothing.
func collectRegistry(ctx context.Context, opt Options) ([]Finding, error) {
	return nil, fmt.Errorf("registry collector is Windows-only (host is %s)", runtime.GOOS)
}
