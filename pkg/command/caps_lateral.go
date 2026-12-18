//go:build !nocap_lateral

package command

// Lateral movement + the SMB client surface: the stateful smbclient-style `smb`
// command, share search, SSH deploy, credential validation and host discovery
// (pkg/lateral) — plus `rly`, which delivers the relay transport to THIS host as
// a sibling process. Gating it drops go-smb2 from the link — but only together
// with `recon`, which shares the --via SMB dialer (see via_dialer_smb.go).
//
// `rly` is here because the group's real subject is DELIVERY: `rly deliver` is
// `deploy`'s shape aimed at the local host (operator-supplied bytes, a
// default-deny scope allowlist, a rascal launched into the same mesh), and
// gating the two together is what makes a narrow kit narrow in the way that
// matters. It is also what stops the shape P5 forbids, as far as a BUILD can:
// a sibling built to rlysibling.BuildRecipe ships on the `sleeper` capset, so
// it cannot deliver a sibling. That is build discipline and not a check — the
// launcher validates magic bytes and cannot read the capset of an image it is
// handed — and the ENFORCED half is the mandatory default-deny --scope
// allowlist on every hop. See rly.go's header for both, and for the cost of the
// placement.
//
// The scope guard these commands enforce lives in pkg/scope, NOT here, so a build
// without this capability still enforces P5 everywhere else.

import "internal/sync-mesh/pkg/node"

func registerCapLateral(e *Executor, n *node.Node, fh *FileHandler) {
	e.Register(NewSMBCommand(n, fh))
	e.Register(NewNetshareSearchCommand(n))
	e.Register(NewDeployCommand())
	e.Register(NewValidateCommand())
	e.Register(NewDiscoverCommand())
	e.Register(NewRlyCommand(n, fh))
}
