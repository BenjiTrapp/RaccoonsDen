package command

import (
	"net"
	"runtime"
	"testing"

	"internal/sync-mesh/pkg/persistwire"
)

// persist_facts_test.go runs on every platform, including linux: the
// MAC-rule tests in particular must run where real network families
// (bridges, container veths, Apple's AWDL/anpi pseudo-interfaces) can
// actually exist, not only on whichever platform this file happened to
// be gated to. The one genuinely platform-specific case — machineIDFact
// having no implemented source outside linux — has its own file,
// persist_facts_other_test.go, gated the same way persist_facts_other.go
// itself is.

func TestPersistFactsVerbTakesNoParams(t *testing.T) {
	if _, err := persistFactsVerb("--exec=anything"); err == nil {
		t.Fatal("persist facts accepted a flag; it is a host-level question, not a technique one")
	}
}

// TestPersistFactsVerbOutputRoundTripsThroughTheRealParser is the R52
// pattern applied to the new verb: the REAL persistFactsVerb output,
// through the REAL persistwire parser, not a hand-rolled assertion on a
// hardcoded string. machine-id and primary-mac are both legitimately
// platform- and host-dependent (empty is a first-class answer on many
// hosts), so this test does not constrain either beyond "it parses" —
// their own platform-specific behaviour is pinned elsewhere
// (persist_facts_linux_test.go, persist_facts_other_test.go, and the
// primaryMACFromInterfaces fixtures below).
func TestPersistFactsVerbOutputRoundTripsThroughTheRealParser(t *testing.T) {
	out, err := persistFactsVerb("")
	if err != nil {
		t.Fatalf("persist facts: %v", err)
	}
	_, hostname, bootPlatform, primaryMAC, ok := persistwire.ParseFactsReply(out)
	if !ok {
		t.Fatalf("persist facts output %q does not parse as a facts reply", out)
	}
	if bootPlatform != runtime.GOOS+"/"+runtime.GOARCH {
		t.Errorf("boot-platform = %q, want %q", bootPlatform, runtime.GOOS+"/"+runtime.GOARCH)
	}
	_ = hostname
	_ = primaryMAC
}

func TestBootPlatformFactMatchesRuntimeGOOSAndGOARCH(t *testing.T) {
	if got := bootPlatformFact(); got != runtime.GOOS+"/"+runtime.GOARCH {
		t.Errorf("got %q, want %q", got, runtime.GOOS+"/"+runtime.GOARCH)
	}
}

func mustMAC(t *testing.T, s string) net.HardwareAddr {
	t.Helper()
	mac, err := net.ParseMAC(s)
	if err != nil {
		t.Fatalf("ParseMAC(%q): %v", s, err)
	}
	return mac
}

func TestPrimaryMACFromInterfacesSkipsLoopbackAndInterfacesWithNoHardwareAddr(t *testing.T) {
	ifaces := []net.Interface{
		// Named so it would win on NAME ALONE if the loopback skip were
		// ever removed — "aa-lo" sorts before "eth0", so a test that
		// cannot tell the skip apart from ordinary name-ordering would
		// pass either way; this fixture cannot.
		{Name: "aa-lo", Flags: net.FlagLoopback | net.FlagUp, HardwareAddr: mustMAC(t, "00:00:00:00:00:00")},
		{Name: "ab-tun0", Flags: net.FlagUp, HardwareAddr: nil}, // tunnel: no hardware address at all
		{Name: "eth0", Flags: net.FlagUp, HardwareAddr: mustMAC(t, "02:42:ac:11:00:02")},
	}
	got := primaryMACFromInterfaces(ifaces)
	if got != "02:42:ac:11:00:02" {
		t.Errorf("got %q, want the only eligible interface's MAC", got)
	}
}

// TestPrimaryMACFromInterfacesPicksTheLowestInterfaceNameNotIndex is
// Ruling R53's stability requirement: Index is assigned in registration
// order at each boot and is not guaranteed to repeat, so this pins that
// the selection is NAME-ordered — a higher Index with an
// alphabetically-earlier name must still win.
func TestPrimaryMACFromInterfacesPicksTheLowestInterfaceNameNotIndex(t *testing.T) {
	ifaces := []net.Interface{
		{Index: 2, Name: "eth1", Flags: net.FlagUp, HardwareAddr: mustMAC(t, "aa:aa:aa:aa:aa:aa")},
		{Index: 9, Name: "eth0", Flags: net.FlagUp, HardwareAddr: mustMAC(t, "bb:bb:bb:bb:bb:bb")}, // higher index, earlier name
	}
	got := primaryMACFromInterfaces(ifaces)
	if got != "bb:bb:bb:bb:bb:bb" {
		t.Errorf("got %q, want eth0's MAC (lower name, despite the higher index)", got)
	}
}

func TestPrimaryMACFromInterfacesRendersTheColonLowercaseForm(t *testing.T) {
	// net.HardwareAddr.String() always renders this way regardless of how
	// the OS itself might display the same bytes (Windows' ipconfig uses
	// '-') — the ONE canonical separator persist.Fingerprint's hash must
	// see on every call, or a MAC collected two different ways would hash
	// as two different hosts.
	ifaces := []net.Interface{{Name: "eth0", Flags: net.FlagUp, HardwareAddr: mustMAC(t, "AA:BB:CC:DD:EE:FF")}}
	got := primaryMACFromInterfaces(ifaces)
	if got != "aa:bb:cc:dd:ee:ff" {
		t.Errorf("got %q, want lowercase colon-separated", got)
	}
}

func TestPrimaryMACFromInterfacesReturnsEmptyWithNothingEligible(t *testing.T) {
	ifaces := []net.Interface{
		{Name: "lo", Flags: net.FlagLoopback | net.FlagUp, HardwareAddr: mustMAC(t, "00:00:00:00:00:00")},
	}
	if got := primaryMACFromInterfaces(ifaces); got != "" {
		t.Errorf("got %q, want empty: no eligible interface", got)
	}
	if got := primaryMACFromInterfaces(nil); got != "" {
		t.Errorf("got %q, want empty for no interfaces at all", got)
	}
}

// TestPrimaryMACFromInterfacesDeniesKnownVirtualInterfaceNames is the
// Important-1 fix: a name-only rule with no denylist picks whatever
// sorts first alphabetically, and plenty of non-physical interfaces sort
// ahead of a real NIC's usual name — "anpi0"/"ap1"/"awdl0" on macOS,
// "br-…"/"bridge0"/"cni0"/"docker0" on Linux, and "dummy0" (any platform
// with the `dummy` kernel module loaded — confirmed live, Task 17's own
// round trip elected a dummy0 MAC as "primary" in a container before this
// prefix was added: a dummy interface's MAC is generated at module load,
// which is exactly the "changes between boots" failure Ruling R53 already
// names as worse than no MAC at all, now demonstrated rather than merely
// anticipated). Those are virtual (appear and disappear with a daemon, not
// with hardware) or, worse, carry a RANDOMISED address that rotates (AWDL,
// the AirPort pseudo-interface, and dummy) — exactly the "changes between
// boots" case Ruling R53 named as worse than no MAC at all. This fixture
// deliberately contains denylisted names that sort before the one real
// interface, so the test fails against a rule with no denylist.
func TestPrimaryMACFromInterfacesDeniesKnownVirtualInterfaceNames(t *testing.T) {
	ifaces := []net.Interface{
		{Name: "docker0", Flags: net.FlagUp, HardwareAddr: mustMAC(t, "02:42:aa:aa:aa:aa")},
		{Name: "awdl0", Flags: net.FlagUp, HardwareAddr: mustMAC(t, "02:42:bb:bb:bb:bb")},
		{Name: "dummy0", Flags: net.FlagUp, HardwareAddr: mustMAC(t, "02:42:cc:cc:cc:cc")},
		{Name: "en0", Flags: net.FlagUp, HardwareAddr: mustMAC(t, "aa:bb:cc:dd:ee:ff")},
	}
	got := primaryMACFromInterfaces(ifaces)
	if got != "aa:bb:cc:dd:ee:ff" {
		t.Errorf("got %q, want en0's MAC: docker0, awdl0 and dummy0 all sort before it by name alone but are virtual, randomised, or kernel-synthesised, not a stable physical identity", got)
	}
}

// TestPrimaryMACFromInterfacesReturnsEmptyWhenOnlyVirtualInterfacesQualify
// is Ruling R53's own anti-case, reached through the denylist rather than
// an empty interface list: when every non-loopback, hardware-addressed
// interface is denylisted, the honest answer is "" (the same first-class
// empty persist.HostFacts' own doc already names), never a virtual
// interface's unstable address.
func TestPrimaryMACFromInterfacesReturnsEmptyWhenOnlyVirtualInterfacesQualify(t *testing.T) {
	ifaces := []net.Interface{
		{Name: "docker0", Flags: net.FlagUp, HardwareAddr: mustMAC(t, "02:42:aa:aa:aa:aa")},
		{Name: "veth1234", Flags: net.FlagUp, HardwareAddr: mustMAC(t, "02:42:bb:bb:bb:bb")},
		{Name: "br-f00dcafef00d", Flags: net.FlagUp, HardwareAddr: mustMAC(t, "02:42:cc:cc:cc:cc")},
	}
	if got := primaryMACFromInterfaces(ifaces); got != "" {
		t.Errorf("got %q, want empty: nothing plausibly physical qualified", got)
	}
}
