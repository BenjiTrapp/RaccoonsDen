//go:build linux

package lateral

import "os"

// collectConns reads the host's established TCP connections from /proc — the
// hosts this box is already talking to are prime lateral targets.
func collectConns() []Target {
	data, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		return nil
	}
	return parseProcNetTCP(string(data))
}
