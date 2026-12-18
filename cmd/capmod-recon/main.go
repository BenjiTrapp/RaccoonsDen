// Command capmod-recon is the recon capability group as a Class II module: a
// separate signed executable the agent fetches on demand and runs as a
// short-lived child process, instead of carrying go-ldap, gokrb5 and goxpath in
// every implant (docs/BUILD_PROFILES_BLUEPRINT.md measures excluding the group
// at about 2.5 MB).
//
// It speaks the module contract on stdio and nothing else: one task in on
// stdin, host-service calls and one result out on stdout. Everything that is the
// same for every module (reading the task, the refuse list, the scope gate, the
// frame discipline) is pkg/capmod/modkit; this file is only the table of what
// recon serves.
//
// --via. spray, recon, ldap and winrm take it. In the agent it is a *node.Node
// dialling a chain of mesh peers; here it is the mesh.dial host service, which
// carries the whole chain (hops, in order) and asks the agent to make that same
// dial. The commands see a reconcmd.Via either way.
//
// WHAT IT DOES NOT SERVE: bloodhound. It streams its collection to the operator
// through the core's FileHandler instead of making discrete calls, and a
// collection does not fit a result frame. The manifest therefore does not assign
// it to this module, and the agent keeps it baked in (pkg/command's
// moduleExcluded; the reason is pinned in pkg/capmod/plan).
package main

import (
	"context"
	"net"

	"internal/sync-mesh/pkg/capmod"
	"internal/sync-mesh/pkg/capmod/modkit"
	"internal/sync-mesh/pkg/reconcmd"
)

const group = "recon"

// unserved are the manifest's recon commands this module does not answer yet.
// TestSpecCoversTheManifestExactly pins Commands ∪ unserved to the manifest.
// None at present: the one recon command that cannot be served (bloodhound) is
// not the manifest's to assign, so it is not listed here.
var unserved = map[string]string{}

// networkCommands reach other hosts; localCommands read this host only. A
// served command is in exactly one, so that adding a command forces someone to
// decide whether it touches the network.
//
// networkUngated names the network commands that are NOT scope-gated. None of
// these six was gated before it moved into this package: wql and relayscan
// gained a gate here, the other four did not. Gating them would make a
// delivered module refuse targets the agent allows, so it is a policy change
// for its own commit rather than something to slip in through this table.
// TestEveryNetworkCommandIsGated skips this set; TestNetworkUngatedIsPinned
// stops it growing quietly.
var (
	networkCommands = map[string]bool{"wql": true, "relayscan": true, "recon": true, "ldap": true, "winrm": true, "spray": true}
	networkUngated  = map[string]bool{"recon": true, "ldap": true, "winrm": true, "spray": true}
	localCommands   = map[string]bool{"security": true, "pegraph": true, "dllhunt": true, "weblogs": true, "tcc": true, "dylibscan": true}
)

// spec builds the module's table. gate is the scope.check host service.
// via is how --via reaches the mesh; nil makes --via refuse.
func spec(gate reconcmd.Gate, via *reconcmd.Via) modkit.Spec {
	wql := reconcmd.NewWQLCommand()
	wql.Gate = gate
	relay := reconcmd.NewRelayScanCommand()
	relay.Gate = gate

	return modkit.Spec{
		Group: group,
		Commands: map[string]modkit.Command{
			"wql":       wql,
			"relayscan": relay,
			"spray":     reconcmd.NewSprayCommand(via),
			"recon":     reconcmd.NewReconCommand(via),
			"ldap":      reconcmd.NewLDAPCommand(via),
			"winrm":     reconcmd.NewWinRMCommand(via),
			"security":  reconcmd.NewSecurityCommand(),
			"pegraph":   reconcmd.NewPEGraphCommand(),
			"dllhunt":   reconcmd.NewDLLHuntCommand(),
			"weblogs":   reconcmd.NewWebLogsCommand(),
			"tcc":       reconcmd.NewTCCCommand(),
			"dylibscan": reconcmd.NewDylibScanCommand(),
		},
		Unserved: unserved,
		Refused:  modkit.RefusedFor(group),
	}
}

// meshVia is --via through the agent's mesh.dial service. It has no Validate:
// a module cannot decode peer ids without libp2p, so a bad id is reported by the
// agent in answer to the first dial, before the target is contacted.
func meshVia(agent *capmod.Agent) *reconcmd.Via {
	return &reconcmd.Via{
		Dial: func(ctx context.Context, hops []string, addr string) (net.Conn, error) {
			return agent.MeshDial(ctx, hops, addr)
		},
	}
}

func main() {
	modkit.Main("capmod-recon", func(gate func(targets ...string) error, agent *capmod.Agent) modkit.Spec {
		return spec(gate, meshVia(agent))
	})
}
