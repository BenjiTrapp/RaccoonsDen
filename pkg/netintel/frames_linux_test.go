//go:build linux

package netintel

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

// Frame-level tests for the L2 collectors. These build REAL on-wire frames and
// push them through the same frameParser the AF_PACKET loop uses, so the
// gopacket plumbing is exercised — the SNAP OUI/PID match for DTP, CDP's
// LLC/SNAP decode chain, EAPOL direction inference and the in-band Dot1Q path.
//
// They are Linux-only because the parser lives next to the AF_PACKET backend
// (keeping gopacket out of the link on platforms that can never capture — see
// sniff_other.go). Run them with:
//
//	docker run --rm -v "$PWD":/src -w /src golang:1 go test ./pkg/netintel/
//
// Nothing here opens a socket or sends a packet; the frames are byte slices.

const (
	testDstCisco  = "01:00:0c:cc:cc:cc" // the CDP/DTP multicast address
	testSwitchMAC = "00:11:22:33:44:55"
)

func mac(t *testing.T, s string) net.HardwareAddr {
	t.Helper()
	m, err := net.ParseMAC(s)
	if err != nil {
		t.Fatalf("bad test MAC %q: %v", s, err)
	}
	return m
}

// ethLLCSNAP wraps a payload in the 802.3 + LLC + SNAP encapsulation that CDP
// and DTP both ride on. The Ethernet length field (not an ethertype) is what
// routes gopacket into the LLC decoder.
func ethLLCSNAP(t *testing.T, src net.HardwareAddr, pid uint16, payload []byte) []byte {
	t.Helper()
	body := []byte{0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0c, byte(pid >> 8), byte(pid)}
	body = append(body, payload...)

	frame := make([]byte, 0, 14+len(body))
	frame = append(frame, mac(t, testDstCisco)...)
	frame = append(frame, src...)
	frame = append(frame, byte(len(body)>>8), byte(len(body))) // 802.3 length
	return append(frame, body...)
}

// ethType wraps a payload in a plain Ethernet II frame.
func ethType(t *testing.T, src net.HardwareAddr, etherType uint16, payload []byte) []byte {
	t.Helper()
	frame := make([]byte, 0, 14+len(payload))
	frame = append(frame, mac(t, "01:80:c2:00:00:03")...) // EAPOL group address
	frame = append(frame, src...)
	frame = append(frame, byte(etherType>>8), byte(etherType))
	return append(frame, payload...)
}

// tlv builds a type/length/value record in the convention CDP and DTP share:
// the length field COVERS its own 4-byte header.
func tlv(typ uint16, val []byte) []byte {
	b := make([]byte, 4+len(val))
	binary.BigEndian.PutUint16(b[0:2], typ)
	binary.BigEndian.PutUint16(b[2:4], uint16(len(val)+4))
	copy(b[4:], val)
	return b
}

func cdpBody(tlvs ...[]byte) []byte {
	body := []byte{0x02, 0xb4, 0x00, 0x00} // version 2, TTL 180, checksum (unchecked)
	for _, t := range tlvs {
		body = append(body, t...)
	}
	return body
}

func u32(v uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}

func u16(v uint16) []byte {
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, v)
	return b
}

// cdpAddressTLVValue encodes one IPv4 address in CDP's address-TLV format.
func cdpAddressTLVValue(ip net.IP) []byte {
	v := u32(1)                     // one address
	v = append(v, 0x01, 0x01, 0xcc) // proto type NLPID, len 1, IPv4 (0xcc)
	v = append(v, u16(4)...)        // address length
	return append(v, ip.To4()...)
}

func TestParseCDP_HarvestsNativeVLANAndVTPDomain(t *testing.T) {
	// The two facts CDP gives that LLDP does not, which is the whole reason the
	// collector exists.
	body := cdpBody(
		tlv(0x0001, []byte("core-sw.corp.local")),                       // device ID
		tlv(0x0003, []byte("GigabitEthernet1/0/24")),                    // port ID
		tlv(0x0004, u32(0x0008)),                                        // capabilities: switch
		tlv(0x0005, []byte("Cisco IOS Software, C3750E\nCopyright...")), // version banner
		tlv(0x0006, []byte("cisco WS-C3750X-24")),                       // platform
		tlv(0x0009, []byte("CORP")),                                     // VTP domain
		tlv(0x000a, u16(10)),                                            // NATIVE VLAN
		tlv(0x0016, cdpAddressTLVValue(net.ParseIP("10.1.1.1"))),        // mgmt address
	)
	frame := ethLLCSNAP(t, mac(t, testSwitchMAC), 0x2000, body)

	agg := newAggregator()
	newFrameParser().parse(frame, 0, Options{CDP: true}, agg)

	rep := agg.report(Options{CDP: true}, time.Second)
	if len(rep.CDP) != 1 {
		t.Fatalf("want 1 CDP neighbour, got %d — the LLC/SNAP decode chain did not reach CDP", len(rep.CDP))
	}
	n := rep.CDP[0]
	if n.NativeVLAN != 10 {
		t.Errorf("native VLAN = %d, want 10", n.NativeVLAN)
	}
	if n.VTPDomain != "CORP" {
		t.Errorf("VTP domain = %q, want CORP", n.VTPDomain)
	}
	if n.DeviceID != "core-sw.corp.local" {
		t.Errorf("device ID = %q", n.DeviceID)
	}
	if n.PortID != "GigabitEthernet1/0/24" {
		t.Errorf("port ID = %q", n.PortID)
	}
	if n.Platform != "cisco WS-C3750X-24" {
		t.Errorf("platform = %q", n.Platform)
	}
	if !n.IsSwitch {
		t.Error("capability bits did not decode a switch")
	}
	if n.SourceMAC != testSwitchMAC {
		t.Errorf("source MAC = %q, want %s", n.SourceMAC, testSwitchMAC)
	}
	if len(n.MgmtIPs) != 1 || n.MgmtIPs[0] != "10.1.1.1" {
		t.Errorf("mgmt IPs = %v, want [10.1.1.1]", n.MgmtIPs)
	}
	// The IOS banner is multi-line; a report that embeds all of it is unreadable.
	if strings.Contains(n.Version, "\n") || !strings.Contains(n.Version, "C3750E") {
		t.Errorf("version banner not reduced to one line: %q", n.Version)
	}
}

func TestParseDTPFrame_DecodesThroughSNAP(t *testing.T) {
	body := buildDTP(1,
		dtpTLV(dtpTLVDomain, append([]byte("CORP"), 0x00)),
		dtpTLV(dtpTLVTrStatus, []byte{0x03}), // Access / Desirable
		dtpTLV(dtpTLVTrType, []byte{0xa5}),
		dtpTLV(dtpTLVSenderID, mac(t, testSwitchMAC)),
	)
	frame := ethLLCSNAP(t, mac(t, testSwitchMAC), snapTypeDTP, body)

	agg := newAggregator()
	newFrameParser().parse(frame, 0, Options{DTP: true}, agg)

	rep := agg.report(Options{DTP: true}, time.Second)
	if len(rep.DTP) != 1 {
		t.Fatalf("want 1 DTP neighbour, got %d — the SNAP PID 0x2004 match failed", len(rep.DTP))
	}
	d := rep.DTP[0]
	if d.Domain != "CORP" || d.SenderID != testSwitchMAC {
		t.Errorf("DTP fields wrong: %+v", d)
	}
	if !d.Negotiable() {
		t.Error("a Desirable port did not read as negotiable through the frame path")
	}
}

// A frame on a DIFFERENT SNAP PID must not be mistaken for DTP. CDP rides the
// same encapsulation one PID away, so this is the realistic confusion.
func TestParseDTPFrame_IgnoresOtherSNAPProtocols(t *testing.T) {
	frame := ethLLCSNAP(t, mac(t, testSwitchMAC), 0x2000, cdpBody(tlv(0x0001, []byte("sw1"))))

	agg := newAggregator()
	newFrameParser().parse(frame, 0, Options{DTP: true}, agg)

	if rep := agg.report(Options{DTP: true}, time.Second); len(rep.DTP) != 0 {
		t.Fatalf("a CDP frame was parsed as DTP: %+v", rep.DTP)
	}
}

// And a non-Cisco OUI on the DTP PID must be rejected too, so the OUI check is
// not dead code.
func TestParseDTPFrame_RequiresCiscoOUI(t *testing.T) {
	body := buildDTP(1, dtpTLV(dtpTLVTrStatus, []byte{0x03}))
	inner := []byte{0xAA, 0xAA, 0x03, 0xde, 0xad, 0xbe, byte(snapTypeDTP >> 8), byte(snapTypeDTP & 0xff)}
	inner = append(inner, body...)

	frame := append([]byte{}, mac(t, testDstCisco)...)
	frame = append(frame, mac(t, testSwitchMAC)...)
	frame = append(frame, byte(len(inner)>>8), byte(len(inner)))
	frame = append(frame, inner...)

	agg := newAggregator()
	newFrameParser().parse(frame, 0, Options{DTP: true}, agg)

	if rep := agg.report(Options{DTP: true}, time.Second); len(rep.DTP) != 0 {
		t.Fatalf("a foreign OUI was accepted as DTP: %+v", rep.DTP)
	}
}

func TestParseDot1Q_InBandTagIsInventoried(t *testing.T) {
	// VID 20 in the TCI, inner ethertype ARP. This is the path that works when
	// the driver leaves the tag in the frame (the kernel usually strips it).
	payload := append(u16(20), u16(0x0806)...)
	payload = append(payload, make([]byte, 28)...) // ARP-sized filler
	frame := ethType(t, mac(t, "aa:bb:cc:dd:ee:ff"), 0x8100, payload)

	agg := newAggregator()
	newFrameParser().parse(frame, 0, Options{VLAN: true}, agg)

	rep := agg.report(Options{VLAN: true}, time.Second)
	if len(rep.VLANs) != 1 || rep.VLANs[0].ID != 20 {
		t.Fatalf("in-band VLAN tag not inventoried: %+v", rep.VLANs)
	}
	if rep.VLANs[0].Source != vlanSourceInBand {
		t.Errorf("source = %q, want %q", rep.VLANs[0].Source, vlanSourceInBand)
	}
}

func TestParseEAPOL_IdentityAndDirection(t *testing.T) {
	identity := "host/pc1.corp.local"

	// EAP Response/Identity from the supplicant. The EAP length covers the
	// 4-byte header plus the type byte plus the identity.
	eap := []byte{0x02, 0x01} // code Response, id 1
	eap = append(eap, u16(uint16(5+len(identity)))...)
	eap = append(eap, 0x01) // type Identity
	eap = append(eap, identity...)

	eapol := []byte{0x01, 0x00} // version 1, type EAP
	eapol = append(eapol, u16(uint16(len(eap)))...)
	eapol = append(eapol, eap...)
	// Ethernet frames are padded to 60 bytes on the wire, so the identity
	// arrives followed by NULs — the parser must stop at the first one.
	eapol = append(eapol, make([]byte, 20)...)

	supplicant := "aa:bb:cc:00:11:22"
	frame := ethType(t, mac(t, supplicant), 0x888e, eapol)

	agg := newAggregator()
	newFrameParser().parse(frame, 0, Options{Dot1X: true}, agg)

	rep := agg.report(Options{Dot1X: true}, time.Second)
	if rep.NAC == nil || rep.NAC.Frames == 0 {
		t.Fatal("EAPOL frame produced no NAC observation")
	}
	if len(rep.NAC.Identities) != 1 || rep.NAC.Identities[0] != identity {
		t.Fatalf("identities = %v, want [%s] (trailing frame padding must be trimmed)",
			rep.NAC.Identities, identity)
	}
	// A Response comes FROM the supplicant, so the MAC must land there and not
	// be filed as the authenticator.
	if len(rep.NAC.Supplicants) != 1 || rep.NAC.Supplicants[0] != supplicant {
		t.Errorf("supplicants = %v, want [%s]", rep.NAC.Supplicants, supplicant)
	}
	if len(rep.NAC.Authenticators) != 0 {
		t.Errorf("a Response was filed as an authenticator: %v", rep.NAC.Authenticators)
	}
}

func TestParseEAPOL_RequestIsTheAuthenticator(t *testing.T) {
	eap := []byte{0x01, 0x01} // code Request, id 1
	eap = append(eap, u16(5)...)
	eap = append(eap, 0x01) // type Identity

	eapol := []byte{0x01, 0x00}
	eapol = append(eapol, u16(uint16(len(eap)))...)
	eapol = append(eapol, eap...)

	switchMAC := "00:0c:aa:bb:cc:dd"
	agg := newAggregator()
	newFrameParser().parse(ethType(t, mac(t, switchMAC), 0x888e, eapol), 0, Options{Dot1X: true}, agg)

	rep := agg.report(Options{Dot1X: true}, time.Second)
	if rep.NAC == nil {
		t.Fatal("no NAC observation")
	}
	if len(rep.NAC.Authenticators) != 1 || rep.NAC.Authenticators[0] != switchMAC {
		t.Errorf("authenticators = %v, want [%s]", rep.NAC.Authenticators, switchMAC)
	}
	if len(rep.NAC.Supplicants) != 0 {
		t.Errorf("a Request was filed as a supplicant: %v", rep.NAC.Supplicants)
	}
}

func TestParseEAPOL_StartHasNoEAPLayer(t *testing.T) {
	// EAPOL-Start carries no EAP packet at all and always comes from a supplicant.
	eapol := []byte{0x01, 0x01, 0x00, 0x00}
	agg := newAggregator()
	newFrameParser().parse(ethType(t, mac(t, "aa:bb:cc:00:11:22"), 0x888e, eapol), 0, Options{Dot1X: true}, agg)

	rep := agg.report(Options{Dot1X: true}, time.Second)
	if rep.NAC == nil {
		t.Fatal("EAPOL-Start produced no NAC observation")
	}
	if len(rep.NAC.EAPOLTypes) != 1 || rep.NAC.EAPOLTypes[0] != "Start" {
		t.Errorf("eapol types = %v, want [Start]", rep.NAC.EAPOLTypes)
	}
	if len(rep.NAC.Supplicants) != 1 {
		t.Errorf("supplicants = %v, want the sender", rep.NAC.Supplicants)
	}
}

// A collector that was not asked for must stay silent, so an operator who runs
// `netintel lldp` cannot be surprised by L2 findings they did not request.
func TestFrameParser_HonoursCollectorSelection(t *testing.T) {
	cdp := ethLLCSNAP(t, mac(t, testSwitchMAC), 0x2000,
		cdpBody(tlv(0x0001, []byte("sw1")), tlv(0x000a, u16(10))))
	dtp := ethLLCSNAP(t, mac(t, testSwitchMAC), snapTypeDTP,
		buildDTP(1, dtpTLV(dtpTLVTrStatus, []byte{0x03})))
	eapol := ethType(t, mac(t, "aa:bb:cc:00:11:22"), 0x888e, []byte{0x01, 0x01, 0x00, 0x00})

	agg := newAggregator()
	p := newFrameParser()
	only := Options{LLDP: true} // everything else off
	p.parse(cdp, 0, only, agg)
	p.parse(dtp, 0, only, agg)
	p.parse(eapol, 0, only, agg)

	rep := agg.report(only, time.Second)
	if len(rep.CDP) != 0 || len(rep.DTP) != 0 || rep.NAC != nil {
		t.Fatalf("collectors ran without being selected: cdp=%d dtp=%d nac=%v",
			len(rep.CDP), len(rep.DTP), rep.NAC)
	}
}
