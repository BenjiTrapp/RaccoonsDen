//go:build !linux && !darwin && !nocap_tap

package command

import (
	"context"
	"fmt"

	"internal/sync-mesh/pkg/node"
)

// startInterceptSession is unsupported off Linux/macOS. Windows targets usually
// speak TLS through Schannel, not a preloadable OpenSSL/GnuTLS/NSS/mbedTLS/wolfSSL
// library, and there is no LD_PRELOAD/DYLD equivalent — a Schannel hook is a
// separate, ground-up project (documented rest-gap).
func startInterceptSession(ctx context.Context, n *node.Node, sourcePeer string, lib []byte, token string, dbg bool, argv []string) (string, error) {
	return "", fmt.Errorf("intercept: unsupported on this OS (Linux/macOS only; Windows Schannel hook is a documented rest-gap)")
}
