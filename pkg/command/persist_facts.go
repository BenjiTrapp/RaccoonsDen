package command

import (
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"

	"internal/sync-mesh/pkg/persistwire"
)

// persistFactsVerb reports the host facts persist.Fingerprint
// (pkg/persist/fingerprint.go) hashes a host by, so the console can derive
// a fingerprint that is not keyed on hostname alone (Ruling R53). Before
// this verb existed, gatherHostFacts (controller/persist.go) had no other
// source for ANY of these four fields, so every install's ledger row was
// keyed on "fp1:hostname:…" forever — and two hosts that happen to share a
// hostname (two containers built from the same image is the common case)
// collide under that key, so `remove` acting on the colliding fingerprint
// can delete the OTHER host's artefact. That is this project's anti-goal
// — teardown touching something it did not create — reached without the
// operator doing anything wrong.
//
// It takes no params: unlike apply/revert/verify/probe-locator, this is a
// question about the HOST, not about a technique or a family.
func persistFactsVerb(raw string) (string, error) {
	flags, err := parseKVFlags(raw)
	if err != nil {
		return "", fmt.Errorf("persist facts: %w", err)
	}
	if len(flags) > 0 {
		return "", fmt.Errorf("persist facts: takes no params, got %v", flags)
	}
	hostname, _ := os.Hostname()
	return persistwire.EncodeFactsReply(machineIDFact(), hostname, bootPlatformFact(), primaryMACFact()), nil
}

// bootPlatformFact is persist.HostFacts' BootPlatform: GOOS/GOARCH. It is
// stable across every reboot of a given machine running a given binary —
// "boot" names what the implant was built for, not anything that varies
// at boot time — and is always available, on every platform, with no
// failure mode to report.
func bootPlatformFact() string {
	return runtime.GOOS + "/" + runtime.GOARCH
}

// primaryMACFact answers persist.HostFacts' PrimaryMAC.
//
// "Primary" has to mean something STABLE ACROSS REBOOTS, or the
// fingerprint it feeds changes on every restart and every ledger row
// keyed on it silently orphans — a MAC that moves between boots is worse
// than no MAC at all (Ruling R53). The rule chosen here is the lowest
// interface NAME, ASCII-sorted, among non-loopback interfaces that carry
// a hardware address — see primaryMACFromInterfaces for why NAME and not
// Index.
//
// The returned string is net.HardwareAddr's own String() form: lowercase
// hex octets joined by ':'. That separator is fixed at THIS one point of
// collection, deliberately — persist.Fingerprint lower-cases every value
// it hashes but never rewrites a separator, so a MAC collected with '-'
// on one call and ':' on another would hash as two different hosts.
// net.Interface.HardwareAddr renders through the same String() method on
// every platform regardless of how that OS itself displays the address
// (Windows' own ipconfig uses '-'), so this is the one canonical form
// every caller of this function ever sees.
func primaryMACFact() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	return primaryMACFromInterfaces(ifaces)
}

// primaryMACFromInterfaces is primaryMACFact's pure half: the selection
// rule, tested against fixed fixtures rather than whatever network
// hardware happens to be attached to the machine running the test.
//
// NAME, not Index, decides the winner among what is left after the
// denylist below: Interface.Index is assigned by the OS in registration
// order at each boot and is NOT guaranteed to repeat for the same
// physical device — a USB NIC enumerated before the onboard one on one
// boot and after it on the next is enough to change it. A NAME is closer
// to the OS's own persistent handle for a device — Linux's predictable
// network interface naming derives it from PCI bus topology, not boot
// order — but name order ALONE is not enough: this function was first
// shipped with no denylist, and a real pass on a real Mac picked
// "anpi0" over "en0", and on a Linux host with any container runtime
// running, "br-…"/"bridge0"/"cni0"/"docker0" all sort ahead of
// "enp0s1"/"eth0"/"wlp*" — none of which is a hardware identity: they
// appear and disappear with a DAEMON, not with hardware, and macOS's own
// AWDL/AirPort pseudo-interfaces ("awdl0", "ap1") carry a address that
// ROTATES, which is exactly the "changes between boots" failure Ruling
// R53 named as worse than no MAC at all. virtualInterfacePrefixes is the
// fix: deny the known-virtual name families first, then pick the lowest
// NAME among what is left. (Legacy, non-predictable Linux naming — bare
// eth0/eth1 — can still drift on hotplug-heavy hardware even after the
// denylist; that is a pre-existing platform limitation this function
// cannot fix, not one it introduces.)
//
// Returning "" when nothing survives the denylist is deliberate, not an
// oversight: it is the SAME first-class empty answer persist.HostFacts'
// own doc already gives machine-id on a container, and a virtual
// interface's unstable address would be a worse answer than none.
func primaryMACFromInterfaces(ifaces []net.Interface) string {
	bestName, bestMAC := "", ""
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagLoopback != 0 || len(ifc.HardwareAddr) == 0 {
			continue
		}
		if looksVirtual(ifc.Name) {
			continue
		}
		if bestName == "" || ifc.Name < bestName {
			bestName = ifc.Name
			bestMAC = ifc.HardwareAddr.String()
		}
	}
	return bestMAC
}

// virtualInterfacePrefixes names the interface families known to be
// virtual, ephemeral, or (for AWDL/the AirPort pseudo-interface, and for
// "dummy" — a kernel-synthesised interface whose MAC is generated fresh at
// module load, confirmed live: Task 17's own round trip elected a dummy0
// MAC as this host's "primary" before this prefix was added, demonstrating
// the exact failure this denylist exists to prevent rather than merely
// anticipating it) deliberately randomised — none of them a stable
// physical identity, and several of them (container networking in
// particular) created and destroyed by a DAEMON rather than by hardware
// changing. The match is a prefix, case-insensitive, because the trailing
// digits/hex suffix on most of these (docker0, veth3f2a91c,
// br-f00dcafef00d) vary per instance.
var virtualInterfacePrefixes = []string{
	"docker", "br-", "bridge", "veth", "virbr", "vmnet", "vmenet",
	"anpi", "ap", "awdl", "llw", "utun", "tap", "cni", "flannel",
	"zt", "tailscale", "dummy",
}

func looksVirtual(name string) bool {
	lower := strings.ToLower(name)
	for _, prefix := range virtualInterfacePrefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}
