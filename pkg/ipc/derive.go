package ipc

import (
	"os"

	"internal/sync-mesh/pkg/keyderiv"
)

// ipcToken returns a per-deployment token used to name the local IPC endpoint.
// It is derived from $MESH_PSK — the same mesh key the rascal and the operator
// CLI both read from the environment — so the two processes on one host agree on
// the path while it is no longer the byte-identical string that every deployment
// used before (blueprint M9: a fixed control-channel path is a host IOC and lets
// forensics correlate deployments). An empty PSK yields "" and the platform
// default builders fall back to a deterministic per-user name so no-PSK mode still
// rendezvous (mirrors the mDNS DefaultServiceTag fallback).
func ipcToken() string {
	psk := os.Getenv("MESH_PSK")
	if psk == "" {
		return ""
	}
	return keyderiv.IDHex(psk, "ipc", 0)
}
