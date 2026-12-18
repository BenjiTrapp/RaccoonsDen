//go:build !meshalt

package node

import (
	"errors"
	"testing"

	"internal/sync-mesh/pkg/yggmesh"
)

// A build without the overlay compiles, and says so at startup.
func TestNewNode_OverlayNotCompiled(t *testing.T) {
	for _, mode := range overlayModes {
		err := newNodeErr(t, NodeConfig{Transport: mode, PSK: yggTestPSK})
		if !errors.Is(err, yggmesh.ErrNotCompiled) {
			t.Errorf("mode %s: err = %v, want ErrNotCompiled", transportNames[mode], err)
		}
	}
}
