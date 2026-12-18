//go:build !linux

package lateral

import (
	"context"
	"os/exec"
	"time"
)

// collectConns shells out to `netstat -n` on platforms without /proc/net/tcp
// (macOS, Windows) and extracts the foreign endpoints of ESTABLISHED
// connections.
func collectConns() []Target {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "netstat", "-n").Output()
	if err != nil {
		return nil
	}
	return parseNetstat(string(out))
}
