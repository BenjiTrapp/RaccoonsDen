//go:build linux

package lateral

import "os"

// collectARP reads the kernel ARP cache directly from /proc — no external
// process, no syscall visible as a command execution.
func collectARP() []Target {
	data, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return nil
	}
	return parseARPProc(string(data))
}
