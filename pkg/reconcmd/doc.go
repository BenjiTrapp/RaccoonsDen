// Package reconcmd holds the recon commands that can run without the agent's
// mesh node: wql, security, pegraph, dllhunt, weblogs, tcc, dylibscan,
// relayscan, and spray, recon, ldap and winrm, which reach the mesh through a
// Via instead of a *node.Node.
//
// They used to live in pkg/command, where they were compiled into the agent and
// gated by the nocap_recon tag. They moved here so the recon module
// (cmd/capmod-recon) can link them WITHOUT linking pkg/command, which imports
// the mesh node and with it libp2p and the executor: a plugin that carries the
// whole agent saves nobody anything. The commands themselves are unchanged. The
// gating is still the agent's: pkg/command/caps_recon.go registers them and
// caps_recon_off.go registers stubs instead, so a nocap_recon agent never
// imports this package and links none of it.
//
// What did NOT move: bloodhound. It streams its result to the operator over the
// core's FileHandler, which a child process does not have and no host service
// replaces. It stays in pkg/command and is excluded from the module (see
// pkg/command's moduleExcluded and the exclusion table in pkg/capmod/plan).
//
// The four --via commands take a *Via (via.go): in the agent it is the node's
// libp2p dial, in the module it is the mesh.dial host service. They do not know
// which.
//
// Commands that reach other hosts accept a Gate: a function called with every
// host the command is about to touch, before it touches any. The agent leaves it
// nil, as before. The module sets it to the scope.check host service, so the
// agent's allowlist is asked and never copied.
package reconcmd

import "internal/sync-mesh/pkg/capmod/modkit"

// Gate is called with every host a command is about to contact, before the
// first contact. A non-nil error stops the command with that error. Nil means
// no gate, which is the agent's behaviour: there, scope is the operator's.
type Gate func(hosts ...string) error

// flagIs is modkit.FlagIs: one definition shared with the module's refuse list,
// and held equal to pkg/command's by a test there.
func flagIs(tok, name string) bool { return modkit.FlagIs(tok, name) }
