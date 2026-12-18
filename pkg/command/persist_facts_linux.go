//go:build linux

package command

import (
	"os"
	"strings"
)

// machineIDPath is /etc/machine-id, as a variable so the live-host test
// (persist_facts_linux_test.go) can point this at a fixture instead of
// whatever the real file on that host happens to contain — production
// never changes it.
var machineIDPath = "/etc/machine-id"

// machineIDFact reads machineIDPath: the one portable, persistent machine
// identifier Linux provides (systemd's own; present as a plain file on
// most distros even without systemd running). A container without one is
// the documented empty case (persist.HostFacts' own doc: "a container has
// no machine-id"), never an error — os.ReadFile's own failure (missing
// file, permission denied) is reported the same honest way the rest of
// this family already reports "could not tell": empty, never a guess.
func machineIDFact() string {
	b, err := os.ReadFile(machineIDPath)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
