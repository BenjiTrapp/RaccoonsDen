//go:build !darwin && !linux && !windows && !nocap_tap

package command

import (
	"context"
	"fmt"
)

// No log-collection source on this platform. Reported honestly rather than faked.

func startLogSource(_ context.Context, _ logtapOpts) (*logSource, error) {
	return nil, fmt.Errorf("logtap: no log source implemented for this OS")
}

func logtapPlatformGaps() []string {
	return []string{"this OS has no logtap collector"}
}
