//go:build !nocap_recon

package command

// Network/AD/host reconnaissance: SMB+LDAP+SAMR+LSARPC+SRVSVC recon, WQL, WinRM
// exec, password spray, the Go-native BloodHound collector and the host security
// posture probes. Gating it also drops go-ldap, gokrb5 and goxpath from the link
// (pkg/recon -> masterzen/winrm), which is the single largest dependency win of
// the profile system.

import (
	"context"
	"net"
	"strings"

	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/reconcmd"
	"internal/sync-mesh/pkg/via"
)

// reconVia is the agent's answer to --via for the commands that moved to
// pkg/reconcmd: the node's libp2p host, behind the interface those commands
// take so that they need not import it. A nil node gives a nil *Via, which
// makes --via fail with the message the commands always gave without a mesh.
//
// Validate decodes the peer ids up front, so a bad id is refused before
// anything is dialled, as it was when the commands called via.ParseHops
// themselves.
func reconVia(n *node.Node) *reconcmd.Via {
	if n == nil {
		return nil
	}
	return &reconcmd.Via{
		Dial: func(ctx context.Context, hops []string, addr string) (net.Conn, error) {
			ids, err := via.ParseHops(strings.Join(hops, ","))
			if err != nil {
				return nil, err
			}
			return via.Dial(ctx, n, ids, addr)
		},
		Validate: func(hops []string) error {
			_, err := via.ParseHops(strings.Join(hops, ","))
			return err
		},
	}
}

func registerCapRecon(e *Executor, n *node.Node, fh *FileHandler) {
	v := reconVia(n)
	e.Register(reconcmd.NewSprayCommand(v))
	e.Register(reconcmd.NewReconCommand(v))
	e.Register(reconcmd.NewLDAPCommand(v))
	// bloodhound stays here: it streams its collection through the core's
	// FileHandler, which a delivered module has no equivalent of.
	e.Register(NewBloodHoundCommand(n, fh))
	e.Register(reconcmd.NewWinRMCommand(v))
	e.Register(reconcmd.NewWQLCommand())
	e.Register(reconcmd.NewSecurityCommand())
	// PE dependency + sideload-surface collection: reads files and parses
	// headers, writes nothing, no network — the same risk shape as the rest
	// of recon, which is why it is here rather than in a capset of its own.
	e.Register(reconcmd.NewPEGraphCommand())
	// The DLL-hijack hunter. Read-only by default — files, PE headers and
	// DACLs in, findings out — which is the same risk shape as pegraph. Its
	// --verify-load flag is the one exception and it is opt-in, scope-gated
	// and listed in the console's LOUD_COMMANDS.
	e.Register(reconcmd.NewDLLHuntCommand())
	// Web access-log discovery: reads server configurations and stats log
	// files. Same risk shape as pegraph — files in, nothing out.
	e.Register(reconcmd.NewWebLogsCommand())
	e.Register(reconcmd.NewTCCCommand())
	e.Register(reconcmd.NewDylibScanCommand())
	e.Register(reconcmd.NewRelayScanCommand())
}
