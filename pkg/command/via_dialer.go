package command

import (
	"fmt"

	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/via"

	"github.com/libp2p/go-libp2p/core/peer"
)

// parseVia resolves a `--via` comma-separated hop list into a mesh hop chain.
// It returns (nil, nil) when viaCSV is empty (direct connection), and an error
// when a hop list is supplied but no mesh node is available or an id is invalid.
// This is the shared entry point that makes --via behave identically across the
// ldap/winrm/spray/recon/netshare-search commands.
func parseVia(n *node.Node, viaCSV string) ([]peer.ID, error) {
	if viaCSV == "" {
		return nil, nil
	}
	if n == nil {
		return nil, fmt.Errorf("--via requires a mesh node context (unavailable here)")
	}
	return via.ParseHops(viaCSV)
}
