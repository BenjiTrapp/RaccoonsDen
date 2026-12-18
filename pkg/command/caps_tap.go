//go:build !nocap_tap

package command

// The three producers of the operator-side tap planes: the inline TLS intercept
// hook, the forward-MITM proxy (both feed the Traffic Bender card over the same
// TLS1 relay) and the host-telemetry logtap. Gating removes the ETW consumer
// cluster (StartTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, ControlTraceW,
// CloseTrace) from the string table. The relay types the rascal's IPC layer
// needs are stubbed in caps_tap_off.go so rascal/main.go compiles unchanged.

import "internal/sync-mesh/pkg/node"

func registerCapTap(e *Executor, n *node.Node) {
	e.Register(NewInterceptCommand(n))
	e.Register(NewProxyCommand(n))
	e.Register(NewLogtapCommand(n))
}
