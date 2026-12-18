//go:build !nocap_recon && !nocap_lateral

// The cross-command --via guard, and the SMB dialer hook it shares.
//
// THE TAG IS THE POINT. This table invokes commands from TWO capability groups:
// spray, recon and winrm are !nocap_recon, while netshare-search is
// !nocap_lateral. A test file must carry the constraints of EVERYTHING it
// touches, or gating one capability stops the package compiling instead of
// stopping one test — and a test binary that does not build runs nothing at
// all, silently.
//
// THE TRADE, stated rather than hidden: requiring both groups means a scoped
// build that keeps only one of them loses this guard entirely, instead of
// checking the commands it still has. Assembling the table from per-group
// contributions (an init() in a file per capability) would keep that coverage,
// and is the upgrade if it ever matters. It is not done here because the guard's
// claim is "every command that grew --via behaves identically", and in a build
// where half of them are capability stubs that claim is already only half
// testable — so the mechanism would buy less than it costs to understand.
//
// smbDialerFor lives in via_dialer_smb.go under `!nocap_recon || !nocap_lateral`,
// so it is present whenever either group is, and in particular whenever this
// file is.
package command

import (
	"context"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/reconcmd"
)

// TestSmbDialerFor_NilForDirect confirms the SMB dialer hook is nil for a direct
// dial, so the lateral engine falls back to its own net.Dialer.
func TestSmbDialerFor_NilForDirect(t *testing.T) {
	if d := smbDialerFor(nil, nil); d != nil {
		t.Error("smbDialerFor with no hops should return a nil dialer (direct dial)")
	}
}

// TestVia_NodeRequiredAcrossCommands confirms every command that grew a --via
// flag surfaces the same node-required error when invoked without a mesh node.
// This is the guard that keeps --via behaving identically across the surface.
func TestVia_NodeRequiredAcrossCommands(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		args string
		exec func(context.Context, string) (string, error)
	}{
		{"spray", "h u p --via 12D3KooWFake", reconcmd.NewSprayCommand(nil).Execute},
		{"recon", "smb h u p --via 12D3KooWFake", reconcmd.NewReconCommand(nil).Execute},
		{"netshare-search", "h u p --via 12D3KooWFake", NewNetshareSearchCommand(nil).Execute},
		{"winrm", "h u p --via 12D3KooWFake whoami", reconcmd.NewWinRMCommand(nil).Execute},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := c.exec(ctx, c.args)
			if err == nil || !strings.Contains(err.Error(), "mesh node") {
				t.Errorf("%s --via without node: err = %v, want a mesh-node error", c.name, err)
			}
		})
	}
}
