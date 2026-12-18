//go:build nocap_tap

package command

// Capability "tap" is NOT compiled into this build (-tags nocap_tap). Its commands
// are still registered, as capStubs that name the capability and the way out
// (--via to a peer that has it, or a wider profile) — never "unknown command".
//
// This file additionally provides the no-op relay types that the rascal's IPC
// layer references unconditionally (rascal/main.go wires an InterceptRelay and a
// LogtapRelay whenever an IPC server exists). Keeping their shape here means
// rascal/main.go compiles unchanged for every profile: nothing registers a
// stream handler, so a target can never push a capture/telemetry stream into a
// build that has no tap capability, and the downward verbs fail honestly.

import (
	"fmt"

	"internal/sync-mesh/pkg/node"
)

func registerCapTap(e *Executor, _ *node.Node) {
	registerStubs(e, "tap", "intercept", "proxy", "logtap")
}

// InterceptCmdIDPrefix / LogtapCmdIDPrefix keep their values so the controller's
// IPC subscription keys stay identical across profiles.
const (
	InterceptCmdIDPrefix = "intercept-"
	LogtapCmdIDPrefix    = "logtap-"
)

// InterceptRelay is the compiled-out stand-in for the operator-side half of the
// TLS-intercept plane. It registers no stream handler and rejects the downward
// verbs with the capability error.
type InterceptRelay struct{}

func NewInterceptRelay(_ *node.Node, _ func(text, cmdID string)) *InterceptRelay {
	return &InterceptRelay{}
}

func (r *InterceptRelay) WriteRules(string, []byte) error   { return errTapUnavailable("rules") }
func (r *InterceptRelay) WriteResolve(string, []byte) error { return errTapUnavailable("resolve") }
func (r *InterceptRelay) WriteReplay(string, []byte) error  { return errTapUnavailable("replay") }

// LogtapRelay is the compiled-out stand-in for the host-telemetry plane. One-way
// by design, so it has no downward verbs to reject.
type LogtapRelay struct{}

func NewLogtapRelay(_ *node.Node, _ func(text, cmdID string)) *LogtapRelay {
	return &LogtapRelay{}
}

func errTapUnavailable(verb string) error {
	return fmt.Errorf("%s intercept-%s needs capability %q, which is not compiled into this build",
		CapUnavailablePrefix, verb, "tap")
}
