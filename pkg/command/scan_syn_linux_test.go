//go:build linux

package command

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
)

// TestBuildSYN_HeaderFields checks the constructed packet has a well-formed
// IPv4 + TCP SYN header with the expected ports, flags, and length.
func TestBuildSYN_HeaderFields(t *testing.T) {
	src := net.ParseIP("192.0.2.10")
	dst := net.ParseIP("198.51.100.20")
	const sp, dp = uint16(40000), uint16(443)

	pkt := buildSYN(src, dst, sp, dp)
	if len(pkt) != 40 {
		t.Fatalf("packet length = %d, want 40", len(pkt))
	}

	// IP header.
	if pkt[0] != 0x45 {
		t.Errorf("version/IHL = %#x, want 0x45", pkt[0])
	}
	if total := binary.BigEndian.Uint16(pkt[2:4]); total != 40 {
		t.Errorf("total length = %d, want 40", total)
	}
	if pkt[9] != 6 { // IPPROTO_TCP
		t.Errorf("protocol = %d, want 6 (TCP)", pkt[9])
	}
	if !net.IP(pkt[12:16]).Equal(src.To4()) {
		t.Errorf("src IP = %v, want %v", net.IP(pkt[12:16]), src)
	}
	if !net.IP(pkt[16:20]).Equal(dst.To4()) {
		t.Errorf("dst IP = %v, want %v", net.IP(pkt[16:20]), dst)
	}

	// TCP header.
	tcp := pkt[20:]
	if got := binary.BigEndian.Uint16(tcp[0:2]); got != sp {
		t.Errorf("TCP src port = %d, want %d", got, sp)
	}
	if got := binary.BigEndian.Uint16(tcp[2:4]); got != dp {
		t.Errorf("TCP dst port = %d, want %d", got, dp)
	}
	if tcp[12] != 0x50 {
		t.Errorf("data offset byte = %#x, want 0x50", tcp[12])
	}
	if tcp[13] != 0x02 {
		t.Errorf("flags = %#x, want 0x02 (SYN)", tcp[13])
	}
}

// TestBuildSYN_Checksums verifies both the IP and TCP checksums are valid: a
// correct one's complement checksum re-summed over the header (with the
// checksum field in place) folds back to zero.
func TestBuildSYN_Checksums(t *testing.T) {
	src := net.ParseIP("10.1.2.3")
	dst := net.ParseIP("10.9.8.7")
	pkt := buildSYN(src, dst, 12345, 80)

	if sum := icmpChecksum(pkt[:20]); sum != 0 {
		t.Errorf("IP header checksum verification = %#x, want 0", sum)
	}

	// Re-derive the TCP checksum over the pseudo-header + segment; with the
	// checksum field already populated the verification sum must be zero.
	if sum := tcpChecksum(src, dst, pkt[20:]); sum != 0 {
		t.Errorf("TCP checksum verification = %#x, want 0", sum)
	}
}

// TestParseIPv4TCP_RoundTrip feeds a self-built SYN back through the parser and
// confirms the source IP, source port, and flags survive the round trip.
func TestParseIPv4TCP_RoundTrip(t *testing.T) {
	src := net.ParseIP("172.16.0.5")
	dst := net.ParseIP("172.16.0.9")
	const sp, dp = uint16(51000), uint16(8443)
	pkt := buildSYN(src, dst, sp, dp)

	gotSrc, gotSrcPort, gotDst, flags, ok := parseIPv4TCP(pkt)
	if !ok {
		t.Fatal("parseIPv4TCP returned ok=false for a valid packet")
	}
	if !gotSrc.Equal(src.To4()) {
		t.Errorf("src IP = %v, want %v", gotSrc, src)
	}
	if !gotDst.Equal(dst.To4()) {
		t.Errorf("dst IP = %v, want %v", gotDst, dst)
	}
	if gotSrcPort != sp {
		t.Errorf("src port = %d, want %d", gotSrcPort, sp)
	}
	if flags != 0x02 {
		t.Errorf("flags = %#x, want 0x02", flags)
	}

	// replyDstPort reads the same header's ports.
	rSrc, rDst, rOK := replyDstPort(pkt)
	if !rOK {
		t.Fatal("replyDstPort ok=false")
	}
	if rSrc != sp || rDst != dp {
		t.Errorf("replyDstPort = (%d,%d), want (%d,%d)", rSrc, rDst, sp, dp)
	}
}

// TestBuildSYN6_HeaderFields checks the bare IPv6 TCP SYN segment: correct
// ports, flags, data offset, length, and a zeroed checksum field (the kernel
// fills it via IPV6_CHECKSUM).
func TestBuildSYN6_HeaderFields(t *testing.T) {
	const sp, dp = uint16(41000), uint16(8443)
	seg := buildSYN6(sp, dp)

	if len(seg) != 20 {
		t.Fatalf("segment length = %d, want 20", len(seg))
	}
	if got := binary.BigEndian.Uint16(seg[0:2]); got != sp {
		t.Errorf("src port = %d, want %d", got, sp)
	}
	if got := binary.BigEndian.Uint16(seg[2:4]); got != dp {
		t.Errorf("dst port = %d, want %d", got, dp)
	}
	if seg[12] != 0x50 {
		t.Errorf("data offset byte = %#x, want 0x50", seg[12])
	}
	if seg[13] != 0x02 {
		t.Errorf("flags = %#x, want 0x02 (SYN)", seg[13])
	}
	if sum := binary.BigEndian.Uint16(seg[16:18]); sum != 0 {
		t.Errorf("checksum field = %#x, want 0 (kernel fills it)", sum)
	}

	// parseTCPSegment / replyTCPPorts read the same header back.
	gotSP, flags, ok := parseTCPSegment(seg)
	if !ok || gotSP != sp || flags != 0x02 {
		t.Errorf("parseTCPSegment = (%d,%#x,%v), want (%d,0x02,true)", gotSP, flags, ok, sp)
	}
	rSP, rDP, rOK := replyTCPPorts(seg)
	if !rOK || rSP != sp || rDP != dp {
		t.Errorf("replyTCPPorts = (%d,%d,%v), want (%d,%d,true)", rSP, rDP, rOK, sp, dp)
	}
	if _, _, ok := parseTCPSegment(make([]byte, 4)); ok {
		t.Error("parseTCPSegment ok=true for a too-short segment")
	}
	if _, _, ok := replyTCPPorts(make([]byte, 3)); ok {
		t.Error("replyTCPPorts ok=true for a too-short segment")
	}
}

// TestPartitionByFamily splits a mixed target list into v4 and v6 buckets and
// drops unparseable entries.
func TestPartitionByFamily(t *testing.T) {
	ips := []net.IP{
		net.ParseIP("192.0.2.1"),
		net.ParseIP("2001:db8::1"),
		net.ParseIP("10.0.0.5"),
		net.ParseIP("fe80::1"),
		nil, // dropped
	}
	v4, v6 := partitionByFamily(ips)
	if len(v4) != 2 {
		t.Errorf("v4 count = %d, want 2 (%v)", len(v4), v4)
	}
	if len(v6) != 2 {
		t.Errorf("v6 count = %d, want 2 (%v)", len(v6), v6)
	}
	for _, ip := range v4 {
		if ip.To4() == nil {
			t.Errorf("v4 bucket holds non-v4 %v", ip)
		}
	}
	for _, ip := range v6 {
		if ip.To4() != nil {
			t.Errorf("v6 bucket holds v4-mapped %v", ip)
		}
	}
}

// TestNftRSTDropArgs verifies the generated nft argument vectors create the
// scoped table/chain and a source-port-matched RST drop rule.
func TestNftRSTDropArgs(t *testing.T) {
	args := nftRSTDropArgs("rd_synscan", 40000)
	if len(args) != 3 {
		t.Fatalf("got %d arg vectors, want 3", len(args))
	}
	joined := make([]string, len(args))
	for i, a := range args {
		joined[i] = strings.Join(a, " ")
	}
	if joined[0] != "add table inet rd_synscan" {
		t.Errorf("table cmd = %q", joined[0])
	}
	if !strings.Contains(joined[1], "hook output") {
		t.Errorf("chain cmd missing output hook: %q", joined[1])
	}
	rule := joined[2]
	for _, want := range []string{"sport 40000", "flags & rst == rst", "drop", "inet rd_synscan"} {
		if !strings.Contains(rule, want) {
			t.Errorf("rule %q missing %q", rule, want)
		}
	}
}

// TestParseIPv4TCP_Rejects covers malformed / non-TCP inputs.
func TestParseIPv4TCP_Rejects(t *testing.T) {
	cases := map[string][]byte{
		"too short":       make([]byte, 10),
		"bad IHL":         {0x40, 0, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		"truncated TCP":   {0x45, 0, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		"non-TCP payload": func() []byte { b := make([]byte, 40); b[0] = 0x45; b[9] = 17; /*UDP*/ return b }(),
	}
	for name, b := range cases {
		if _, _, _, _, ok := parseIPv4TCP(b); ok {
			t.Errorf("%s: ok = true, want false", name)
		}
	}
}
