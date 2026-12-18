//go:build linux

package netintel

import (
	"fmt"
	"net"
	"strings"
	"time"
	"unsafe"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"golang.org/x/sys/unix"
)

// captureBufSize bounds a single frame read. Jumbo frames aside, 65536 covers
// any Ethernet payload we care to parse.
const captureBufSize = 65536

// capture opens a pure-Go AF_PACKET raw socket (no libpcap/cgo), reads frames
// for opts.Duration, and parses LLDP/CDP/DTP/802.1Q/EAPOL/ARP/DNS out of them
// with gopacket. It only ever reads — the socket is never used to transmit.
func capture(opts Options) (*Report, error) {
	// ETH_P_ALL in network byte order: capture every ethertype so one socket
	// feeds all the collectors.
	proto := int(htons(unix.ETH_P_ALL))
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, proto)
	if err != nil {
		if err == unix.EPERM {
			return nil, fmt.Errorf("%w: %v (CAP_NET_RAW required)", ErrUnsupported, err)
		}
		return nil, fmt.Errorf("open AF_PACKET socket: %w", err)
	}
	defer unix.Close(fd)

	// Optionally bind to a single interface; otherwise capture on all.
	if opts.Interface != "" {
		iface, err := net.InterfaceByName(opts.Interface)
		if err != nil {
			return nil, fmt.Errorf("interface %q: %w", opts.Interface, err)
		}
		sll := &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: iface.Index}
		if err := unix.Bind(fd, sll); err != nil {
			return nil, fmt.Errorf("bind %q: %w", opts.Interface, err)
		}
	}

	// PACKET_AUXDATA is what makes the 802.1Q collector work at all.
	//
	// Linux strips the VLAN tag out of a frame before delivering it to an
	// AF_PACKET socket (the NIC or the kernel's VLAN-acceleration path removes
	// it), and hands it back OUT OF BAND in a tpacket_auxdata control message
	// instead. A collector that only parses the frame bytes therefore sees NO
	// Dot1Q layer on a segment that is full of tagged frames — it would report
	// "untagged" for a trunk, which is worse than reporting nothing. So we ask
	// for the auxiliary data and read the tag from the cmsg; the in-band parse
	// stays as a second path for the drivers that do leave the tag in place.
	//
	// MEASURED, not assumed (scripts/test/live-test-vlan-trunk.sh, Linux 6.x in
	// a container against a peer with three tagged VLAN legs): all three VLANs
	// arrived via this cmsg and NONE of them had a Dot1Q layer in the frame. The
	// in-band path contributed nothing. So on a real trunk the obvious
	// implementation reports an empty VLAN inventory, and the live test asserts
	// the SOURCE of each sighting for exactly that reason.
	//
	// If the setsockopt fails we carry on with the in-band path only and SAY SO
	// in the report rather than silently degrade.
	auxOK := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_AUXDATA, 1) == nil

	// A read timeout lets the loop check the overall deadline instead of
	// blocking forever on a quiet segment.
	tv := unix.Timeval{Sec: 1}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)

	agg := newAggregator()
	if auxOK {
		agg.vlanTagSource = vlanSourceKernelAux
	} else {
		agg.vlanTagSource = vlanSourceInBandOnly
	}

	buf := make([]byte, captureBufSize)
	// Room for the tpacket_auxdata cmsg (plus header slack).
	oob := make([]byte, unix.CmsgSpace(int(unsafe.Sizeof(unix.TpacketAuxdata{})))+64)
	parser := newFrameParser()

	deadline := time.Now().Add(opts.Duration)
	for time.Now().Before(deadline) {
		n, oobn, _, _, err := unix.Recvmsg(fd, buf, oob, 0)
		if err != nil {
			if err == unix.EAGAIN || err == unix.EWOULDBLOCK || err == unix.EINTR {
				continue // timeout tick or interrupted read — re-check the deadline
			}
			return nil, fmt.Errorf("recv: %w", err)
		}
		if n <= 0 {
			continue
		}
		agg.frames++
		// Recover the VLAN the kernel stripped, once per frame: it feeds both the
		// tag inventory and the per-VLAN attribution of everything else in the
		// frame, and those two must agree.
		var vlanID uint16
		if oobn > 0 {
			if vid, ok := vlanFromAuxdata(oob[:oobn]); ok {
				vlanID = vid
				if opts.VLAN {
					agg.addVLAN(vid, vlanSourceKernel)
				}
			}
		}
		parser.parse(buf[:n], vlanID, opts, agg)
	}

	return agg.report(opts, opts.Duration), nil
}

// vlanFromAuxdata recovers the VLAN ID the kernel stripped from a frame, out of
// the PACKET_AUXDATA control message. It reports false when the message is
// absent, malformed, or explicitly marks the tag as not valid — the kernel sets
// TP_STATUS_VLAN_VALID precisely so that "tci == 0" cannot be confused with
// "there was no tag".
func vlanFromAuxdata(oob []byte) (uint16, bool) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return 0, false
	}
	for _, m := range msgs {
		if m.Header.Level != unix.SOL_PACKET || m.Header.Type != unix.PACKET_AUXDATA {
			continue
		}
		if len(m.Data) < int(unsafe.Sizeof(unix.TpacketAuxdata{})) {
			continue
		}
		aux := (*unix.TpacketAuxdata)(unsafe.Pointer(&m.Data[0]))
		if aux.Status&unix.TP_STATUS_VLAN_VALID == 0 {
			continue
		}
		// The low 12 bits of the TCI are the VLAN ID; the rest is PCP/DEI.
		return aux.Vlan_tci & 0x0FFF, true
	}
	return 0, false
}

// frameParser reuses a gopacket DecodingLayerParser-free path: we build a fresh
// packet per frame with lazy, no-copy decoding, which is simplest and correct
// for a low-rate passive collector (LLDP/CDP/DTP/ARP/SRV are sparse).
type frameParser struct{}

func newFrameParser() *frameParser { return &frameParser{} }

// parse decodes one frame. vlanID is the tag the kernel reported out of band (0
// if none), and is used to ATTRIBUTE the frame's contents to a VLAN. When the
// kernel reported nothing but the tag is still in the frame, the in-band tag is
// used instead, so both delivery paths attribute identically.
func (p *frameParser) parse(frame []byte, vlanID uint16, opts Options, agg *aggregator) {
	pkt := gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.DecodeOptions{Lazy: true, NoCopy: true})

	if opts.VLAN {
		parseDot1Q(pkt, agg)
	}
	// Attribution falls back to the outermost in-band tag. Measured on Linux
	// 6.x: with PACKET_AUXDATA enabled the kernel path is the one that fires and
	// the frame arrives with NO Dot1Q layer, so this branch is for the drivers
	// and configurations where that is not true — not the common case.
	if vlanID == 0 {
		vlanID = firstInBandVLAN(pkt)
	}

	if opts.LLDP {
		parseLLDP(pkt, agg)
	}
	if opts.CDP {
		parseCDP(pkt, agg)
	}
	if opts.DTP {
		parseDTPFrame(pkt, agg)
	}
	if opts.Dot1X {
		parseEAPOL(pkt, agg)
	}
	if opts.ARP {
		parseARP(pkt, vlanID, agg)
	}
	if opts.DNS {
		parseDNS(pkt, agg)
	}
}

// firstInBandVLAN returns the outermost 802.1Q tag still present in the frame,
// or 0. With QinQ the outer tag is the one the kernel strips, so when we get
// here the first in-band tag is whatever the kernel left us.
func firstInBandVLAN(pkt gopacket.Packet) uint16 {
	for _, l := range pkt.Layers() {
		if q, ok := l.(*layers.Dot1Q); ok {
			return q.VLANIdentifier
		}
	}
	return 0
}

func parseLLDP(pkt gopacket.Packet, agg *aggregator) {
	disc, _ := pkt.Layer(layers.LayerTypeLinkLayerDiscovery).(*layers.LinkLayerDiscovery)
	if disc == nil {
		return
	}
	n := LLDPNeighbor{
		PortID:     string(disc.PortID.ID),
		TTLSeconds: disc.TTL,
	}
	if eth, ok := pkt.Layer(layers.LayerTypeEthernet).(*layers.Ethernet); ok {
		n.SourceMAC = eth.SrcMAC.String()
	}
	// The organizationally-decoded info carries the human-friendly fields.
	if info, ok := pkt.Layer(layers.LayerTypeLinkLayerDiscoveryInfo).(*layers.LinkLayerDiscoveryInfo); ok {
		n.SysName = info.SysName
		n.SysDesc = info.SysDescription
		n.PortDesc = info.PortDescription
		if len(info.MgmtAddress.Address) > 0 {
			n.MgmtIP = decodeMgmtAddr(info.MgmtAddress)
		}
		if v8021, err := info.Decode8021(); err == nil {
			n.VLAN = v8021.PVID
		}
	}
	agg.addNeighbor(n)
}

// decodeMgmtAddr renders an LLDP management-address TLV as an IP when it is one
// (IANA address family 1 = IPv4, 2 = IPv6); otherwise it returns "".
func decodeMgmtAddr(m layers.LLDPMgmtAddress) string {
	switch m.Subtype {
	case layers.IANAAddressFamilyIPV4:
		if len(m.Address) == 4 {
			return net.IP(m.Address).String()
		}
	case layers.IANAAddressFamilyIPV6:
		if len(m.Address) == 16 {
			return net.IP(m.Address).String()
		}
	}
	return ""
}

// parseCDP harvests a Cisco Discovery Protocol advertisement. gopacket decodes
// CDP for free out of the 802.3 LLC/SNAP path (SNAP PID 0x2000), so this only
// has to pick the fields that matter and keep the version banner to one line —
// the IOS banner is several lines of copyright notice and would wreck the
// report's layout.
func parseCDP(pkt gopacket.Packet, agg *aggregator) {
	info, _ := pkt.Layer(layers.LayerTypeCiscoDiscoveryInfo).(*layers.CiscoDiscoveryInfo)
	if info == nil {
		return
	}
	n := CDPNeighbor{
		DeviceID:   cleanASCII([]byte(info.DeviceID)),
		PortID:     cleanASCII([]byte(info.PortID)),
		Platform:   cleanASCII([]byte(info.Platform)),
		Version:    firstLine(info.Version),
		NativeVLAN: info.NativeVLAN,
		VTPDomain:  cleanASCII([]byte(info.VTPDomain)),
		IsSwitch:   info.Capabilities.L2Switch || info.Capabilities.TBBridge || info.Capabilities.SPBridge,
		IsRouter:   info.Capabilities.L3Router,
		IsPhone:    info.Capabilities.IsPhone,
	}
	for _, ip := range info.MgmtAddresses {
		n.MgmtIPs = append(n.MgmtIPs, ip.String())
	}
	// Fall back to the plain address TLV when no explicit management address was
	// advertised — on most switches these are the same SVI anyway.
	if len(n.MgmtIPs) == 0 {
		for _, ip := range info.Addresses {
			n.MgmtIPs = append(n.MgmtIPs, ip.String())
		}
	}
	if eth, ok := pkt.Layer(layers.LayerTypeEthernet).(*layers.Ethernet); ok {
		n.SourceMAC = eth.SrcMAC.String()
	}
	if cdp, ok := pkt.Layer(layers.LayerTypeCiscoDiscovery).(*layers.CiscoDiscovery); ok {
		n.TTLSeconds = cdp.TTL
	}
	agg.addCDPNeighbor(n)
}

// parseDTPFrame recovers a DTP advertisement. gopacket has no DTP layer and does
// not know SNAP PID 0x2004, so the SNAP layer decodes but its payload is left
// undecoded — which is all we need: we check the Cisco OUI and the PID ourselves
// and hand the payload to the hand-written parser in dtp.go.
func parseDTPFrame(pkt gopacket.Packet, agg *aggregator) {
	snap, _ := pkt.Layer(layers.LayerTypeSNAP).(*layers.SNAP)
	if snap == nil || uint16(snap.Type) != snapTypeDTP {
		return
	}
	if len(snap.OrganizationalCode) != 3 ||
		snap.OrganizationalCode[0] != snapOUICisco0 ||
		snap.OrganizationalCode[1] != snapOUICisco1 ||
		snap.OrganizationalCode[2] != snapOUICisco2 {
		return
	}
	n, ok := parseDTP(snap.LayerPayload())
	if !ok {
		return
	}
	if eth, ok := pkt.Layer(layers.LayerTypeEthernet).(*layers.Ethernet); ok {
		n.SourceMAC = eth.SrcMAC.String()
	}
	agg.addDTPNeighbor(n)
}

// parseDot1Q records 802.1Q tags that were left IN the frame. On most Linux
// setups the kernel has already stripped the tag and reported it out of band
// (see vlanFromAuxdata) — this path covers the drivers that do not, and QinQ,
// where only the outer tag is stripped and the inner one arrives in the bytes.
func parseDot1Q(pkt gopacket.Packet, agg *aggregator) {
	for _, l := range pkt.Layers() {
		if q, ok := l.(*layers.Dot1Q); ok {
			agg.addVLAN(q.VLANIdentifier, vlanSourceInBand)
		}
	}
}

// parseEAPOL observes 802.1X. The finding is primarily the PRESENCE of EAPOL —
// admission control is in the path — plus the supplicant identities, which are
// ordinary recon material (typically host/<fqdn> for machine auth, or a
// username) rather than a secret: EAP-Identity is sent in the clear by design,
// before any tunnel exists.
func parseEAPOL(pkt gopacket.Packet, agg *aggregator) {
	eapol, _ := pkt.Layer(layers.LayerTypeEAPOL).(*layers.EAPOL)
	if eapol == nil {
		return
	}

	var srcMAC string
	if eth, ok := pkt.Layer(layers.LayerTypeEthernet).(*layers.Ethernet); ok {
		srcMAC = eth.SrcMAC.String()
	}

	var eapCode, identity, supplicant, authenticator string
	if eap, ok := pkt.Layer(layers.LayerTypeEAP).(*layers.EAP); ok {
		eapCode = eapCodeString(eap.Code)
		// Direction tells us which MAC is which: the authenticator (the switch)
		// sends Requests, the supplicant answers them.
		switch eap.Code {
		case layers.EAPCodeRequest, layers.EAPCodeSuccess, layers.EAPCodeFailure:
			authenticator = srcMAC
		case layers.EAPCodeResponse:
			supplicant = srcMAC
			if eap.Type == layers.EAPTypeIdentity {
				identity = cleanASCII(eap.TypeData)
			}
		}
	} else {
		// EAPOL-Start/Logoff carry no EAP packet and always come from a supplicant.
		supplicant = srcMAC
	}

	agg.addNAC(eapolTypeString(eapol.Type), eapCode, identity, supplicant, authenticator)
}

func eapolTypeString(t layers.EAPOLType) string {
	switch t {
	case layers.EAPOLTypeEAP:
		return "EAP"
	case layers.EAPOLTypeStart:
		return "Start"
	case layers.EAPOLTypeLogOff:
		return "Logoff"
	case layers.EAPOLTypeKey:
		return "Key"
	case layers.EAPOLTypeASFAlert:
		return "ASF-Alert"
	}
	return fmt.Sprintf("Type%d", uint8(t))
}

func eapCodeString(c layers.EAPCode) string {
	switch c {
	case layers.EAPCodeRequest:
		return "Request"
	case layers.EAPCodeResponse:
		return "Response"
	case layers.EAPCodeSuccess:
		return "Success"
	case layers.EAPCodeFailure:
		return "Failure"
	}
	return fmt.Sprintf("Code%d", uint8(c))
}

// firstLine keeps the first non-empty line of a multi-line banner (the CDP
// version TLV is the full IOS banner) and sanitises it for terminal output.
func firstLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if v := cleanASCII([]byte(line)); v != "" {
			return v
		}
	}
	return ""
}

func parseARP(pkt gopacket.Packet, vlanID uint16, agg *aggregator) {
	arp, _ := pkt.Layer(layers.LayerTypeARP).(*layers.ARP)
	if arp == nil {
		return
	}
	// The source binding is trustworthy for both requests and replies: the
	// sender advertises its own IP↔MAC. That is host discovery for free.
	if len(arp.SourceProtAddress) == 4 && len(arp.SourceHwAddress) == 6 {
		ip := net.IP(arp.SourceProtAddress).String()
		mac := net.HardwareAddr(arp.SourceHwAddress).String()
		agg.addHost(ip, mac, vlanID)
	}
}

func parseDNS(pkt gopacket.Packet, agg *aggregator) {
	dns, _ := pkt.Layer(layers.LayerTypeDNS).(*layers.DNS)
	if dns == nil {
		return
	}
	for _, q := range dns.Questions {
		agg.addDNS(DNSObservation{Name: string(q.Name), Type: dnsTypeString(q.Type)})
	}
	for _, ans := range dns.Answers {
		obs := DNSObservation{Name: string(ans.Name), Type: dnsTypeString(ans.Type)}
		if ans.Type == layers.DNSTypeSRV {
			obs.SRVTarget = fmt.Sprintf("%s:%d", string(ans.SRV.Name), ans.SRV.Port)
		}
		agg.addDNS(obs)
	}
}

func dnsTypeString(t layers.DNSType) string {
	switch t {
	case layers.DNSTypeA:
		return "A"
	case layers.DNSTypeAAAA:
		return "AAAA"
	case layers.DNSTypeSRV:
		return "SRV"
	case layers.DNSTypePTR:
		return "PTR"
	case layers.DNSTypeCNAME:
		return "CNAME"
	case layers.DNSTypeTXT:
		return "TXT"
	case layers.DNSTypeMX:
		return "MX"
	case layers.DNSTypeNS:
		return "NS"
	default:
		return fmt.Sprintf("TYPE%d", uint16(t))
	}
}

// htons converts a uint16 from host to network byte order for the AF_PACKET
// protocol field. AF_PACKET wants the ethertype byte-swapped on little-endian
// hosts; this swap is correct on any architecture Go targets for Linux.
func htons(v uint16) uint16 { return v<<8 | v>>8 }
