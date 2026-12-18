//go:build !nocap_recon || !nocap_lateral

package command

// smbDialerFor bridges --via into the SMB client. It is needed by BOTH the `recon`
// group (ldap/winrm/spray/recon) and the `lateral` group (smb/netshare), hence the
// OR build tag: it is compiled in when either capability is, and only disappears
// when both are gated out — at which point nothing references pkg/lateral and
// go-smb2 leaves the link.

import (
	"context"
	"net"

	"internal/sync-mesh/pkg/lateral"
	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/via"

	"github.com/libp2p/go-libp2p/core/peer"
)

// smbDialerFor builds a lateral.SMBDialer that tunnels each SMB connection
// through the mesh hops, or nil for a direct dial (empty hops). Each call dials
// a fresh stream, so it is safe for the multi-target spray/recon engines.
func smbDialerFor(n *node.Node, hops []peer.ID) lateral.SMBDialer {
	if len(hops) == 0 {
		return nil
	}
	return func(ctx context.Context, addr string) (net.Conn, error) {
		return via.Dial(ctx, n, hops, addr)
	}
}
