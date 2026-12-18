//go:build !linux

package command

import (
	"context"
	"net"
)

// synScan is only implemented on Linux (raw sockets). Elsewhere it reports
// the honest rest-gap so the caller falls back to a connect scan.
func synScan(ctx context.Context, ips []net.IP, ports []int, opts scanOptions) ([]ScanResult, error) {
	return nil, errSynUnsupported
}
