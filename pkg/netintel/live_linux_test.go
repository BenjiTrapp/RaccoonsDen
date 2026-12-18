//go:build linux

package netintel_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/netintel"
)

// TestLiveCapture exercises the REAL AF_PACKET capture path — the one the macOS
// host can never run, and the seam-free unit tests can only stub. It is gated
// behind RD_LIVE=1 so a normal `go test ./...` skips it; run it inside a Linux
// container with CAP_NET_RAW (see scripts/test/live-test-sprint6.sh).
//
// It starts the passive collector on an interface while deterministically
// emitting ARP (dialing neighbour IPs) and DNS (querying an explicit resolver)
// frames on that same interface, then asserts the collector captured them.
// AF_PACKET sees OUTGOING frames too, so this is deterministic even offline:
// our own ARP sender-binding and DNS query frames are always observed.
func TestLiveCapture(t *testing.T) {
	if os.Getenv("RD_LIVE") != "1" {
		t.Skip("live test: set RD_LIVE=1 and run inside a Linux container with CAP_NET_RAW")
	}
	iface := os.Getenv("RD_LIVE_IFACE")
	if iface == "" {
		iface = "eth0"
	}

	stop := make(chan struct{})
	go generateTraffic(iface, stop)
	defer close(stop)

	rep, err := netintel.Run(netintel.Options{
		Interface: iface,
		Duration:  6 * time.Second,
		ARP:       true,
		DNS:       true,
		LLDP:      true,
		CDP:       true,
		DTP:       true,
		VLAN:      true,
		Dot1X:     true,
	})
	if errors.Is(err, netintel.ErrUnsupported) {
		t.Skipf("capture unsupported here (needs CAP_NET_RAW): %v", err)
	}
	if err != nil {
		t.Fatalf("netintel.Run: %v", err)
	}

	t.Logf("captured on %s: %d frames, %d ARP hosts, %d DNS, %d LLDP, %d CDP, %d DTP, %d VLANs",
		iface, rep.Frames, len(rep.Hosts), len(rep.DNS), len(rep.Neighbors),
		len(rep.CDP), len(rep.DTP), len(rep.VLANs))
	t.Logf("report:\n%s", rep.String())

	if rep.Frames == 0 {
		t.Fatal("zero frames captured — AF_PACKET socket saw nothing")
	}
	if len(rep.Hosts) == 0 {
		t.Fatal("no ARP hosts parsed (expected at least our own IP↔MAC binding)")
	}

	// The one thing no unit test can establish: that the kernel actually accepted
	// PACKET_AUXDATA on this socket. Without it, Linux strips the 802.1Q tag and
	// the VLAN collector is blind — so if this regresses, `netintel vlan` would
	// quietly report "no tags" on a trunk. The collector degrades honestly either
	// way (the report says which path it had), but on any supported kernel the
	// out-of-band path is the one we expect.
	if rep.VLANTagSource != "kernel-auxdata" {
		t.Errorf("VLAN tag source = %q, want kernel-auxdata — PACKET_AUXDATA was refused, "+
			"so stripped VLAN tags would be invisible to the 802.1Q collector", rep.VLANTagSource)
	}

	// CDP/DTP/802.1X/LLDP need a real switch, which a docker bridge is not, so
	// they are informative here rather than asserted. DNS likewise depends on
	// egress. What IS asserted above is that enabling them cannot break the
	// capture loop or the frame parser.
	if len(rep.DNS) == 0 {
		t.Logf("note: no DNS observations (query frames may not have egressed %s)", iface)
	}
	if len(rep.CDP) == 0 && len(rep.DTP) == 0 && len(rep.Neighbors) == 0 {
		t.Logf("note: no switch-protocol frames (expected on a docker bridge — needs real L2 gear)")
	}
	if rep.NAC == nil {
		t.Logf("note: no EAPOL seen (expected: no 802.1X authenticator on a docker bridge)")
	}
}

// generateTraffic emits ARP requests (by dialing neighbour IPs in the iface's
// /24) and DNS queries (to an explicit external resolver) until stop closes.
func generateTraffic(iface string, stop <-chan struct{}) {
	base := ifaceIPv4Base(iface)
	res := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 800 * time.Millisecond}
			return d.DialContext(ctx, "udp", "1.1.1.1:53")
		},
	}
	for n := 1; ; n++ {
		select {
		case <-stop:
			return
		default:
		}
		if base != "" {
			// Dial an as-yet-uncached neighbour → forces an ARP request broadcast.
			if c, err := net.DialTimeout("tcp", fmt.Sprintf("%s%d:9", base, (n%20)+2), 250*time.Millisecond); err == nil {
				c.Close()
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
		_, _ = res.LookupHost(ctx, fmt.Sprintf("host%d.example.com", n))
		cancel()
		time.Sleep(200 * time.Millisecond)
	}
}

// ifaceIPv4Base returns the "A.B.C." prefix of the interface's first IPv4, or "".
func ifaceIPv4Base(name string) string {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return ""
	}
	addrs, _ := ifi.Addrs()
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok {
			if v4 := ipnet.IP.To4(); v4 != nil {
				return fmt.Sprintf("%d.%d.%d.", v4[0], v4[1], v4[2])
			}
		}
	}
	return ""
}

// TestLiveVLANTrunk exercises the 802.1Q collector and the per-VLAN host
// attribution against a REAL trunk — tagged frames produced by a peer with
// several VLAN legs on the same L2 segment. scripts/test/live-test-vlan-trunk.sh
// builds that lab; this test is the assertion half.
//
// WHY IT EARNS ITS KEEP. The unit tests build their own frames, so they can only
// prove that the parser agrees with my reading of the wire format. Two things
// here are facts about the KERNEL that no fixture can establish, and the first
// one decides whether the collector works at all:
//
//   - Linux delivers the VLAN tag OUT OF BAND. Measured here: every tag arrives
//     via PACKET_AUXDATA and the frame carries no Dot1Q layer at all, so the
//     in-band parse finds nothing. A collector written the obvious way — parse
//     Dot1Q out of the frame — reports "untagged" for a trunk carrying three
//     VLANs. That is why vlanFromAuxdata exists and why this test asserts the
//     SOURCE, not just the IDs.
//   - Broadcast traffic from every VLAN reaches this one socket, so hosts in all
//     of them are discoverable with nothing sent and no VLAN interface created.
//
// Set RD_LIVE_VLANS to the VLAN IDs the lab tags with (default 10,20,30).
func TestLiveVLANTrunk(t *testing.T) {
	if os.Getenv("RD_LIVE") != "1" {
		t.Skip("live test: set RD_LIVE=1 and run via scripts/test/live-test-vlan-trunk.sh")
	}
	iface := os.Getenv("RD_LIVE_IFACE")
	if iface == "" {
		iface = "eth0"
	}
	want := []uint16{10, 20, 30}
	if v := os.Getenv("RD_LIVE_VLANS"); v != "" {
		want = nil
		for _, s := range strings.Split(v, ",") {
			n, err := strconv.Atoi(strings.TrimSpace(s))
			if err != nil || n <= 0 || n > 4094 {
				t.Fatalf("bad RD_LIVE_VLANS entry %q", s)
			}
			want = append(want, uint16(n))
		}
	}

	rep, err := netintel.Run(netintel.Options{
		Interface: iface,
		Duration:  10 * time.Second,
		VLAN:      true,
		ARP:       true,
		CDP:       true,
	})
	if errors.Is(err, netintel.ErrUnsupported) {
		t.Skipf("capture unsupported here (needs CAP_NET_RAW): %v", err)
	}
	if err != nil {
		t.Fatalf("netintel.Run: %v", err)
	}
	t.Logf("report:\n%s", rep.String())

	if rep.VLANTagSource != "kernel-auxdata" {
		t.Fatalf("VLAN tag source = %q, want kernel-auxdata", rep.VLANTagSource)
	}

	seen := make(map[uint16]netintel.VLANSighting, len(rep.VLANs))
	for _, v := range rep.VLANs {
		seen[v.ID] = v
	}
	for _, id := range want {
		v, ok := seen[id]
		if !ok {
			t.Errorf("VLAN %d carried tagged frames in the lab but was not inventoried "+
				"(got %+v) — the 802.1Q collector is blind on a real trunk", id, rep.VLANs)
			continue
		}
		// The source is the load-bearing assertion: "kernel" proves the tag was
		// stripped and recovered out of band, which is the whole reason the
		// auxdata path exists.
		if !strings.Contains(v.Source, "kernel") {
			t.Errorf("VLAN %d was seen via %q, not the kernel auxdata path — if Linux stopped "+
				"stripping tags that is fine, but the comments in sniff_linux.go are then wrong",
				id, v.Source)
		}
	}

	// Per-VLAN attribution: the point of a trunk position. A host must be filed
	// under the VLAN its frames arrived on, not into one flat list.
	byVLAN := map[uint16]int{}
	for _, h := range rep.Hosts {
		byVLAN[h.VLAN]++
	}
	t.Logf("hosts per VLAN: %v", byVLAN)
	for _, id := range want {
		if byVLAN[id] == 0 {
			t.Errorf("no host attributed to VLAN %d — tags were seen but ARP inside them was "+
				"not correlated, so the trunk tells you WHICH vlans exist and not WHO is in them", id)
		}
	}
}
