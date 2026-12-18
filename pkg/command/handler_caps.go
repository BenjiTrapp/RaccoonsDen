package command

import "internal/sync-mesh/pkg/node"

// registerOptional wires every gated capability group into the executor. Each
// group has a `caps_<group>.go` (//go:build !nocap_<group>) with the real
// registrations and a `caps_<group>_off.go` (//go:build nocap_<group>) that
// registers honest capStubs instead, so a gated command never degrades to
// "unknown command". See docs/BUILD_PROFILES_BLUEPRINT.md §5.
//
// Core registrations stay in NewHandler: mesh/transport, crypto, IPC, the
// lifecycle verbs and the cheap situational-awareness commands are never gated.
func registerOptional(e *Executor, n *node.Node, fh *FileHandler) {
	registerCapRecon(e, n, fh)
	registerCapBof(e)
	registerCapMedia(e, n)
	registerCapTap(e, n)
	registerCapCreds(e)
	registerCapCloud(e)
	registerCapVmloot(e, n)
	registerCapMail(e)
	registerCapNetintel(e)
	registerCapIoring(e)
	registerCapPrivesc(e)
	registerCapLateral(e, n, fh)
	registerCapRelay(e)
}
