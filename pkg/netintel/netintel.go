// Package netintel is the passive network-intelligence collector (blueprint
// Sprint 6.2). It listens on a local interface and harvests topology and
// host-discovery signals WITHOUT emitting a single probe:
//
//   - LLDP: switch name / port / VLAN / management IP from the switch's own
//     periodic advertisements (a wired implant learns its uplink for free).
//   - CDP:  the same for Cisco gear, which commonly runs CDP and NOT LLDP — and
//     which leaks two facts LLDP does not: the port's NATIVE VLAN and the VTP
//     domain, plus the platform and IOS version banner.
//   - DTP:  Dynamic Trunking Protocol advertisements. Their mere presence means
//     trunk negotiation is enabled on this port, and the Trunk-Status TLV says
//     whether it is Desirable/Auto (would negotiate) or Off (`nonegotiate`).
//   - VLAN: the 802.1Q VLAN IDs actually observed arriving on the port. On an
//     access port that should be none — tagged frames mean the port already
//     trunks, or is mis-tagged.
//   - 802.1X: EAPOL/EAP activity, i.e. whether NAC admission control is enforced
//     on this segment, which supplicants are authenticating and under which
//     identities.
//   - ARP:  IP↔MAC host discovery from broadcast ARP traffic — the segment's
//     live hosts, with no scan and no packets sent.
//   - DNS:  observed queries/answers, and SRV records that betray infrastructure
//     (e.g. _ldap._tcp / _kerberos._tcp → domain controllers).
//
// Everything here is receive-only. The collector opens a raw capture socket
// (Linux AF_PACKET, pure Go — no libpcap/cgo) and never transmits, so it adds
// zero on-wire footprint of its own. It requires CAP_NET_RAW and is Linux-only;
// other platforms return ErrUnsupported (honest degradation, see sniff_other.go).
//
// WHAT THE L2 SIGNALS ARE AND ARE NOT. The DTP and 802.1X collectors answer
// FEASIBILITY questions ("is trunk negotiation even on?", "is NAC in the way?")
// and nothing else. This package contains no trunk negotiation, no VLAN hopping
// and no 802.1X bypass — it reads the wire and reports what the switch chose to
// say. A negative reading is not a guarantee either: see DTPNeighbor.Negotiable
// and Report.NAC for the limits written next to each one.
package netintel

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// ErrUnsupported is returned by Run on platforms without a raw-capture backend.
var ErrUnsupported = errors.New("passive network intelligence is only supported on Linux (needs AF_PACKET + CAP_NET_RAW)")

// Options controls a capture run.
type Options struct {
	Interface string        // interface to capture on ("" = all interfaces)
	Duration  time.Duration // how long to listen (0 → DefaultDuration)
	LLDP      bool          // harvest LLDP neighbour advertisements
	CDP       bool          // harvest CDP neighbour advertisements (native VLAN, VTP domain)
	DTP       bool          // harvest DTP advertisements (trunk-negotiation feasibility)
	VLAN      bool          // inventory the 802.1Q VLAN IDs observed on the port
	Dot1X     bool          // observe EAPOL/EAP (802.1X NAC presence + supplicant identities)
	ARP       bool          // harvest ARP host discovery
	DNS       bool          // harvest DNS queries/answers + SRV infra hints
}

// collectors is the set of collector flags, used to decide whether a bare
// invocation should turn everything on and to keep that decision in one place as
// collectors are added.
func (o *Options) anyCollector() bool {
	return o.LLDP || o.CDP || o.DTP || o.VLAN || o.Dot1X || o.ARP || o.DNS
}

func (o *Options) enableAllCollectors() {
	o.LLDP, o.CDP, o.DTP, o.VLAN, o.Dot1X, o.ARP, o.DNS = true, true, true, true, true, true, true
}

// DefaultDuration is used when Options.Duration is zero. LLDP frames are only
// emitted every ~30s by most switches, so a useful passive window is at least
// that long.
const DefaultDuration = 35 * time.Second

// LLDPNeighbor is one upstream device learned from an LLDP advertisement.
type LLDPNeighbor struct {
	SysName    string `json:"sys_name,omitempty"`
	PortID     string `json:"port_id,omitempty"`
	PortDesc   string `json:"port_desc,omitempty"`
	MgmtIP     string `json:"mgmt_ip,omitempty"`
	VLAN       uint16 `json:"vlan,omitempty"`
	SysDesc    string `json:"sys_desc,omitempty"`
	SourceMAC  string `json:"source_mac,omitempty"`
	TTLSeconds uint16 `json:"ttl_seconds,omitempty"`
}

// CDPNeighbor is one upstream device learned from a Cisco Discovery Protocol
// advertisement. CDP is kept separate from LLDP rather than merged into it
// because it is a different protocol with a different (and for L2 purposes
// richer) TLV set, and because "this switch speaks CDP" is itself a fact worth
// reporting — Cisco gear frequently runs CDP with LLDP disabled, which is why a
// LLDP-only collector can come back empty on a perfectly chatty switch port.
//
// NativeVLAN is the load-bearing field: it is the VLAN the port places untagged
// frames in, and it is the one CDP hands out for free.
type CDPNeighbor struct {
	DeviceID   string   `json:"device_id,omitempty"`
	PortID     string   `json:"port_id,omitempty"`
	Platform   string   `json:"platform,omitempty"`
	Version    string   `json:"version,omitempty"` // IOS banner; first line only (it is multi-line)
	NativeVLAN uint16   `json:"native_vlan,omitempty"`
	VTPDomain  string   `json:"vtp_domain,omitempty"`
	MgmtIPs    []string `json:"mgmt_ips,omitempty"`
	IsSwitch   bool     `json:"is_switch,omitempty"`
	IsRouter   bool     `json:"is_router,omitempty"`
	IsPhone    bool     `json:"is_phone,omitempty"`
	SourceMAC  string   `json:"source_mac,omitempty"`
	TTLSeconds uint8    `json:"ttl_seconds,omitempty"`
}

// DTPNeighbor is one Dynamic Trunking Protocol advertisement observed on the
// port. See dtp.go for what the fields mean, where their semantics come from,
// and — importantly — the limits of reading Negotiable() as "this will work".
//
// StatusByte/TypeByte are retained raw alongside the decoded labels because the
// bit layout is reverse-engineered, not specified: a reader who distrusts our
// interpretation should still be able to see the measurement.
type DTPNeighbor struct {
	Version    uint8  `json:"version"`
	Domain     string `json:"domain,omitempty"` // VTP domain ("" = unset on the switch)
	SenderID   string `json:"sender_id,omitempty"`
	SourceMAC  string `json:"source_mac,omitempty"`
	StatusByte uint8  `json:"status_byte"`
	HasStatus  bool   `json:"has_status"`
	TypeByte   uint8  `json:"type_byte"`
	HasType    bool   `json:"has_type"`
	Frames     int    `json:"frames"`
}

// VLANSighting is an 802.1Q VLAN ID observed arriving on the capture interface.
//
// Source records HOW the tag was recovered, which matters for interpreting an
// empty result: Linux normally STRIPS the VLAN tag from frames delivered to an
// AF_PACKET socket and reports it out-of-band instead, so a collector that only
// looks at the frame bytes sees nothing on a tagged segment. See sniff_linux.go.
type VLANSighting struct {
	ID     uint16 `json:"id"`
	Frames int    `json:"frames"`
	Source string `json:"source"` // "kernel" (PACKET_AUXDATA) or "in-band" (tag left in the frame)
}

// NACObservation records 802.1X activity on the segment: whether admission
// control is in the path at all, who is authenticating, and how it is going.
//
// The honest reading of a NON-empty result is strong ("802.1X is enforced here")
// and of an EMPTY one is weak: EAPOL is exchanged at link-up, so a port that
// authenticated before the collector started is silent for the whole window.
// Absence of EAPOL is absence of evidence, which is why Report.String says so
// rather than printing a clean bill of health.
type NACObservation struct {
	Frames      int      `json:"frames"`
	EAPOLTypes  []string `json:"eapol_types,omitempty"` // Start, Logoff, EAP, Key, ...
	EAPCodes    []string `json:"eap_codes,omitempty"`   // Request, Response, Success, Failure
	Identities  []string `json:"identities,omitempty"`  // EAP-Identity values (often host/… or a username)
	Supplicants []string `json:"supplicants,omitempty"` // MACs observed speaking EAPOL
	// Authenticators are the MACs observed sending EAP Requests — i.e. the switch
	// port enforcing admission control.
	Authenticators []string `json:"authenticators,omitempty"`
}

// ARPHost is one live host observed via ARP (IP↔MAC binding), attributed to the
// VLAN its frames arrived on.
//
// WHY THE VLAN FIELD IS THE POINT. On a trunk port, every VLAN's broadcast
// traffic arrives on the same interface, so a flat host list answers "who is
// alive" but throws away "where" — and on a trunk "where" is the whole reason
// you are looking. Two hosts can also legitimately carry the SAME IP in
// different VLANs (overlapping address space per segment is normal), which a
// list keyed on IP alone silently collapses into one.
//
// VLAN == 0 means the frame arrived UNTAGGED. On a trunk that is the native
// VLAN, whose ID the switch gives away over CDP — so the report says which,
// labelled as the inference it is, rather than merging the two cases.
type ARPHost struct {
	IP   string `json:"ip"`
	MAC  string `json:"mac"`
	VLAN uint16 `json:"vlan,omitempty"` // 0 = arrived untagged (native VLAN on a trunk)
}

// DNSObservation is a domain (and optional SRV target) seen in DNS traffic.
type DNSObservation struct {
	Name      string `json:"name"`
	Type      string `json:"type"`                 // "A", "SRV", ...
	SRVTarget string `json:"srv_target,omitempty"` // for SRV: host:port the record points to
}

// Report is the aggregated, de-duplicated result of a capture run.
type Report struct {
	Interface string           `json:"interface"`
	Duration  string           `json:"duration"`
	Frames    int              `json:"frames_seen"`
	Neighbors []LLDPNeighbor   `json:"lldp_neighbors,omitempty"`
	CDP       []CDPNeighbor    `json:"cdp_neighbors,omitempty"`
	DTP       []DTPNeighbor    `json:"dtp_neighbors,omitempty"`
	VLANs     []VLANSighting   `json:"vlans,omitempty"`
	NAC       *NACObservation  `json:"nac,omitempty"`
	Hosts     []ARPHost        `json:"arp_hosts,omitempty"`
	DNS       []DNSObservation `json:"dns,omitempty"`
	// VLANTagSource names how VLAN tags were recoverable during this run, so an
	// empty VLANs list can be read correctly. "kernel-auxdata" means the
	// out-of-band path was available; "in-band-only" means it was not and only
	// frames that kept their tag could be seen.
	VLANTagSource string `json:"vlan_tag_source,omitempty"`
}

// Run performs a passive capture per opts and returns the aggregated report.
// It blocks for opts.Duration (or until ctx is cancelled). Receive-only.
func Run(opts Options) (*Report, error) {
	if opts.Duration <= 0 {
		opts.Duration = DefaultDuration
	}
	// If no collector was selected, enable all of them (a bare invocation
	// should just tell the operator everything it can passively learn).
	if !opts.anyCollector() {
		opts.enableAllCollectors()
	}
	return capture(opts)
}

// String renders a human-readable summary of the report.
func (r *Report) String() string {
	var b strings.Builder
	iface := r.Interface
	if iface == "" {
		iface = "all"
	}
	fmt.Fprintf(&b, "Passive network intel (iface=%s, %s, %d frames):\n", iface, r.Duration, r.Frames)

	if len(r.Neighbors) > 0 {
		b.WriteString("\nLLDP neighbours (upstream switches):\n")
		for _, n := range r.Neighbors {
			fmt.Fprintf(&b, "  - %s", firstNonEmpty(n.SysName, n.SourceMAC, "unknown"))
			if n.PortID != "" {
				fmt.Fprintf(&b, " port=%s", n.PortID)
			}
			if n.VLAN != 0 {
				fmt.Fprintf(&b, " vlan=%d", n.VLAN)
			}
			if n.MgmtIP != "" {
				fmt.Fprintf(&b, " mgmt=%s", n.MgmtIP)
			}
			b.WriteString("\n")
		}
	}

	// The L2 segmentation sections sit next to LLDP: they answer the same
	// question (what is this port attached to) with more of the facts.
	r.writeL2(&b)

	if len(r.Hosts) > 0 {
		r.writeHosts(&b)
	}
	if len(r.DNS) > 0 {
		b.WriteString("\nDNS observations:\n")
		for _, d := range r.DNS {
			if d.Type == "SRV" && d.SRVTarget != "" {
				fmt.Fprintf(&b, "  - [SRV] %s -> %s\n", d.Name, d.SRVTarget)
			} else {
				fmt.Fprintf(&b, "  - [%s] %s\n", d.Type, d.Name)
			}
		}
	}
	if r.empty() {
		b.WriteString("\n(no passive signals observed in the capture window)\n")
	}
	return b.String()
}

// writeHosts renders passively discovered hosts, GROUPED BY VLAN when any were
// tagged. On a trunk that grouping is the finding: a flat list says who is
// alive, the grouping says which segment each one is in, which is what the
// trunk position was worth in the first place.
//
// Hosts that arrived untagged are reported as such. If CDP told us the port's
// native VLAN, the report names it — as an INFERENCE, because an untagged frame
// does not carry the ID and we are reading it off a different protocol's
// advertisement.
func (r *Report) writeHosts(b *strings.Builder) {
	tagged := false
	for _, h := range r.Hosts {
		if h.VLAN != 0 {
			tagged = true
			break
		}
	}

	// No VLAN information at all: the original flat rendering, unchanged.
	if !tagged {
		fmt.Fprintf(b, "\nARP hosts (%d live on segment):\n", len(r.Hosts))
		for _, h := range r.Hosts {
			fmt.Fprintf(b, "  - %-15s  %s\n", h.IP, h.MAC)
		}
		return
	}

	fmt.Fprintf(b, "\nARP hosts (%d live, grouped by the VLAN their frames arrived on):\n", len(r.Hosts))
	// r.Hosts is sorted by (VLAN, IP), so a single pass groups it.
	var cur uint16
	first := true
	for _, h := range r.Hosts {
		if first || h.VLAN != cur {
			cur, first = h.VLAN, false
			if h.VLAN == 0 {
				if nv := r.nativeVLANFromCDP(); nv != 0 {
					fmt.Fprintf(b, "  untagged  (native VLAN %d, inferred from CDP):\n", nv)
				} else {
					b.WriteString("  untagged  (the native VLAN; its ID was not advertised):\n")
				}
			} else {
				fmt.Fprintf(b, "  vlan %d:\n", h.VLAN)
			}
		}
		fmt.Fprintf(b, "    - %-15s  %s\n", h.IP, h.MAC)
	}
	b.WriteString("    Reached without sending a packet: on a trunk every VLAN's broadcast\n")
	b.WriteString("    traffic arrives here, so this needs no VLAN interface and no address.\n")
}

// nativeVLANFromCDP returns the native VLAN a CDP neighbour advertised, or 0.
// Several neighbours disagreeing is not resolved — we only use a unanimous
// answer, because naming one switch's view as "the" native VLAN when another
// said otherwise would be a guess dressed as a fact.
func (r *Report) nativeVLANFromCDP() uint16 {
	var seen uint16
	for _, n := range r.CDP {
		if n.NativeVLAN == 0 {
			continue
		}
		if seen != 0 && seen != n.NativeVLAN {
			return 0
		}
		seen = n.NativeVLAN
	}
	return seen
}

// writeL2 renders the segmentation-intelligence sections: CDP neighbours,
// trunk-negotiation state, the observed 802.1Q tag inventory and 802.1X/NAC.
// Each one carries the limit of what it establishes, because all four are read
// as feasibility answers and three of them are easy to over-read.
func (r *Report) writeL2(b *strings.Builder) {
	if len(r.CDP) > 0 {
		b.WriteString("\nCDP neighbours (Cisco gear — carries native VLAN + VTP domain):\n")
		for _, n := range r.CDP {
			fmt.Fprintf(b, "  - %s", firstNonEmpty(n.DeviceID, n.SourceMAC, "unknown"))
			if n.PortID != "" {
				fmt.Fprintf(b, " port=%s", n.PortID)
			}
			if n.NativeVLAN != 0 {
				fmt.Fprintf(b, " native-vlan=%d", n.NativeVLAN)
			}
			if n.VTPDomain != "" {
				fmt.Fprintf(b, " vtp=%s", n.VTPDomain)
			}
			if len(n.MgmtIPs) > 0 {
				fmt.Fprintf(b, " mgmt=%s", strings.Join(n.MgmtIPs, ","))
			}
			if n.Platform != "" {
				fmt.Fprintf(b, " platform=%q", n.Platform)
			}
			if n.Version != "" {
				fmt.Fprintf(b, " version=%q", n.Version)
			}
			b.WriteString("\n")
		}
	}

	if len(r.DTP) > 0 {
		b.WriteString("\nDTP (trunk negotiation is ENABLED on this port — it emits DTP at all):\n")
		for _, d := range r.DTP {
			fmt.Fprintf(b, "  - %s", firstNonEmpty(d.SenderID, d.SourceMAC, "unknown"))
			if d.Domain != "" {
				fmt.Fprintf(b, " domain=%s", d.Domain)
			} else {
				b.WriteString(" domain=<unset>")
			}
			if s := d.OperStatus(); s != "" {
				fmt.Fprintf(b, " status=%s", s)
			}
			if s := d.AdminStatus(); s != "" {
				fmt.Fprintf(b, "/%s", s)
			}
			if t := d.OperType(); t != "" {
				fmt.Fprintf(b, " type=%s", t)
			}
			if t := d.AdminType(); t != "" {
				fmt.Fprintf(b, "/%s", t)
			}
			fmt.Fprintf(b, " raw=0x%02x/0x%02x frames=%d\n", d.StatusByte, d.TypeByte, d.Frames)
			if d.Negotiable() {
				fmt.Fprintf(b, "      ^ admin status %q WOULD negotiate a trunk with a peer that asked.\n",
					d.AdminStatus())
			}
		}
		b.WriteString("    NOTE: this is a reading of the switch's own advertisement, not a result.\n")
		b.WriteString("    Nothing was sent. It does not account for 802.1X/NAC, port security, or a\n")
		b.WriteString("    VTP-domain mismatch, and the status bit layout is reverse-engineered\n")
		b.WriteString("    (Wireshark packet-dtp.c) — hence the raw bytes above.\n")
	}

	if len(r.VLANs) > 0 {
		b.WriteString("\n802.1Q tags observed arriving on this port:\n")
		for _, v := range r.VLANs {
			fmt.Fprintf(b, "  - vlan %-4d  frames=%-6d via=%s\n", v.ID, v.Frames, v.Source)
		}
		b.WriteString("    Tagged frames on an ACCESS port mean the port already trunks or is\n")
		b.WriteString("    mis-tagged; on a trunk this is the VLAN inventory the port carries.\n")
	} else if r.VLANTagSource == vlanSourceInBandOnly {
		b.WriteString("\n802.1Q: no tags seen — and the kernel's out-of-band tag path was NOT\n")
		b.WriteString("    available on this socket, so a stripped tag would have been invisible.\n")
		b.WriteString("    Read this as \"unknown\", not as \"untagged\".\n")
	}

	if r.NAC != nil && r.NAC.Frames > 0 {
		fmt.Fprintf(b, "\n802.1X / NAC: ENFORCED on this segment (%d EAPOL %s)\n",
			r.NAC.Frames, plural(r.NAC.Frames, "frame", "frames"))
		if len(r.NAC.EAPOLTypes) > 0 {
			fmt.Fprintf(b, "  eapol:         %s\n", strings.Join(r.NAC.EAPOLTypes, ", "))
		}
		if len(r.NAC.EAPCodes) > 0 {
			fmt.Fprintf(b, "  eap:           %s\n", strings.Join(r.NAC.EAPCodes, ", "))
		}
		if len(r.NAC.Identities) > 0 {
			fmt.Fprintf(b, "  identities:    %s\n", strings.Join(r.NAC.Identities, ", "))
		}
		if len(r.NAC.Supplicants) > 0 {
			fmt.Fprintf(b, "  supplicants:   %s\n", strings.Join(r.NAC.Supplicants, ", "))
		}
		if len(r.NAC.Authenticators) > 0 {
			fmt.Fprintf(b, "  authenticator: %s\n", strings.Join(r.NAC.Authenticators, ", "))
		}
		b.WriteString("    Nothing in this repo bypasses admission control — `route doctrine`\n")
		b.WriteString("    says so. Knowing it is here BEFORE touching the port is the point.\n")
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// empty reports whether the run produced no signal at all, so String can say so
// instead of printing a bare header that reads like a clean result.
func (r *Report) empty() bool {
	return len(r.Neighbors) == 0 && len(r.CDP) == 0 && len(r.DTP) == 0 &&
		len(r.VLANs) == 0 && (r.NAC == nil || r.NAC.Frames == 0) &&
		len(r.Hosts) == 0 && len(r.DNS) == 0
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// hostKey identifies an observed host by the VLAN it was seen in as well as its
// address, because an IP is only unique WITHIN a segment.
type hostKey struct {
	vlan uint16
	ip   string
}

// aggregator collects de-duplicated findings during a capture. The platform
// backend feeds it; Run reads the finished Report out of it. It is used from a
// single capture goroutine, so it needs no locking.
type aggregator struct {
	neighbors map[string]LLDPNeighbor
	cdp       map[string]CDPNeighbor
	dtp       map[string]DTPNeighbor
	vlans     map[uint16]*VLANSighting
	nac       NACObservation
	nacSeen   map[string]bool    // de-dup set for the NAC string lists
	hosts     map[hostKey]string // (vlan,ip) -> mac
	dns       map[string]DNSObservation
	frames    int
	// vlanTagSource records whether the kernel's out-of-band tag path was
	// available, so an empty VLAN inventory can be reported honestly.
	vlanTagSource string
}

// vlanTagSource values. They are reported verbatim, so they are constants.
const (
	vlanSourceKernel     = "kernel"
	vlanSourceInBand     = "in-band"
	vlanSourceKernelAux  = "kernel-auxdata"
	vlanSourceInBandOnly = "in-band-only"
)

func newAggregator() *aggregator {
	return &aggregator{
		neighbors: make(map[string]LLDPNeighbor),
		cdp:       make(map[string]CDPNeighbor),
		dtp:       make(map[string]DTPNeighbor),
		vlans:     make(map[uint16]*VLANSighting),
		nacSeen:   make(map[string]bool),
		hosts:     make(map[hostKey]string),
		dns:       make(map[string]DNSObservation),
	}
}

func (a *aggregator) addNeighbor(n LLDPNeighbor) {
	key := n.SysName + "|" + n.PortID + "|" + n.SourceMAC
	// Prefer the richer record if we see the same neighbour twice.
	if prev, ok := a.neighbors[key]; ok {
		if n.MgmtIP == "" {
			n.MgmtIP = prev.MgmtIP
		}
		if n.VLAN == 0 {
			n.VLAN = prev.VLAN
		}
		if n.SysDesc == "" {
			n.SysDesc = prev.SysDesc
		}
	}
	a.neighbors[key] = n
}

// addCDPNeighbor merges repeat sightings the same way addNeighbor does: CDP TLV
// sets vary between advertisements, so a later frame that omits the native VLAN
// must not erase one an earlier frame carried.
func (a *aggregator) addCDPNeighbor(n CDPNeighbor) {
	key := n.DeviceID + "|" + n.PortID + "|" + n.SourceMAC
	if prev, ok := a.cdp[key]; ok {
		if n.NativeVLAN == 0 {
			n.NativeVLAN = prev.NativeVLAN
		}
		if n.VTPDomain == "" {
			n.VTPDomain = prev.VTPDomain
		}
		if n.Platform == "" {
			n.Platform = prev.Platform
		}
		if n.Version == "" {
			n.Version = prev.Version
		}
		if len(n.MgmtIPs) == 0 {
			n.MgmtIPs = prev.MgmtIPs
		}
		// Capability bits are sticky: a device that ever claimed to be a switch is one.
		n.IsSwitch = n.IsSwitch || prev.IsSwitch
		n.IsRouter = n.IsRouter || prev.IsRouter
		n.IsPhone = n.IsPhone || prev.IsPhone
	}
	a.cdp[key] = n
}

// addDTPNeighbor counts repeat advertisements rather than replacing them: the
// frame COUNT is part of the finding (a port emitting DTP steadily is a stronger
// reading than one stray frame), and the status bytes are what we keep.
func (a *aggregator) addDTPNeighbor(n DTPNeighbor) {
	key := n.SenderID + "|" + n.SourceMAC + "|" + n.Domain
	if prev, ok := a.dtp[key]; ok {
		n.Frames = prev.Frames + 1
		if !n.HasStatus && prev.HasStatus {
			n.StatusByte, n.HasStatus = prev.StatusByte, true
		}
		if !n.HasType && prev.HasType {
			n.TypeByte, n.HasType = prev.TypeByte, true
		}
	} else {
		n.Frames = 1
	}
	a.dtp[key] = n
}

// addVLAN records a sighting of an 802.1Q VLAN ID. VLAN 0 is the "priority-tag
// only" encoding and carries no VLAN membership, so it is not a sighting.
func (a *aggregator) addVLAN(id uint16, source string) {
	if id == 0 || id > 4094 {
		return
	}
	if v, ok := a.vlans[id]; ok {
		v.Frames++
		// A tag recovered out-of-band and in-band is still one VLAN; name both
		// rather than letting whichever arrived first win silently.
		if v.Source != source && !strings.Contains(v.Source, source) {
			v.Source += "+" + source
		}
		return
	}
	a.vlans[id] = &VLANSighting{ID: id, Frames: 1, Source: source}
}

// addNAC records one EAPOL/EAP observation. The string lists are de-duplicated
// through nacSeen so a long authentication exchange does not produce a hundred
// identical "Response" entries.
func (a *aggregator) addNAC(eapolType, eapCode, identity, supplicant, authenticator string) {
	a.nac.Frames++
	add := func(bucket string, val string, dst *[]string) {
		if val == "" {
			return
		}
		k := bucket + "|" + val
		if a.nacSeen[k] {
			return
		}
		a.nacSeen[k] = true
		*dst = append(*dst, val)
	}
	add("et", eapolType, &a.nac.EAPOLTypes)
	add("ec", eapCode, &a.nac.EAPCodes)
	add("id", identity, &a.nac.Identities)
	add("sup", supplicant, &a.nac.Supplicants)
	add("auth", authenticator, &a.nac.Authenticators)
}

func (a *aggregator) addHost(ip, mac string, vlan uint16) {
	if ip == "" || ip == "0.0.0.0" || mac == "" {
		return
	}
	// Keyed on VLAN *and* IP: the same address in two VLANs is two hosts, and
	// collapsing them would invent a single host that does not exist.
	a.hosts[hostKey{vlan: vlan, ip: ip}] = mac
}

func (a *aggregator) addDNS(o DNSObservation) {
	if o.Name == "" {
		return
	}
	a.dns[o.Type+"|"+o.Name+"|"+o.SRVTarget] = o
}

func (a *aggregator) report(opts Options, elapsed time.Duration) *Report {
	r := &Report{
		Interface: opts.Interface,
		Duration:  elapsed.Round(time.Second).String(),
		Frames:    a.frames,
	}
	for _, n := range a.neighbors {
		r.Neighbors = append(r.Neighbors, n)
	}
	for _, n := range a.cdp {
		r.CDP = append(r.CDP, n)
	}
	for _, d := range a.dtp {
		r.DTP = append(r.DTP, d)
	}
	for _, v := range a.vlans {
		r.VLANs = append(r.VLANs, *v)
	}
	for k, mac := range a.hosts {
		r.Hosts = append(r.Hosts, ARPHost{IP: k.ip, MAC: mac, VLAN: k.vlan})
	}
	for _, d := range a.dns {
		r.DNS = append(r.DNS, d)
	}
	if a.nac.Frames > 0 {
		nac := a.nac
		sort.Strings(nac.EAPOLTypes)
		sort.Strings(nac.EAPCodes)
		sort.Strings(nac.Identities)
		sort.Strings(nac.Supplicants)
		sort.Strings(nac.Authenticators)
		r.NAC = &nac
	}
	// Only claim a tag source when the VLAN collector actually ran, so the
	// "read this as unknown" note cannot appear for a run that never looked.
	if opts.VLAN {
		r.VLANTagSource = a.vlanTagSource
	}
	sort.Slice(r.Neighbors, func(i, j int) bool { return r.Neighbors[i].SysName < r.Neighbors[j].SysName })
	sort.Slice(r.CDP, func(i, j int) bool { return r.CDP[i].DeviceID < r.CDP[j].DeviceID })
	sort.Slice(r.DTP, func(i, j int) bool { return r.DTP[i].SenderID < r.DTP[j].SenderID })
	sort.Slice(r.VLANs, func(i, j int) bool { return r.VLANs[i].ID < r.VLANs[j].ID })
	sort.Slice(r.Hosts, func(i, j int) bool {
		if r.Hosts[i].VLAN != r.Hosts[j].VLAN {
			return r.Hosts[i].VLAN < r.Hosts[j].VLAN
		}
		return r.Hosts[i].IP < r.Hosts[j].IP
	})
	sort.Slice(r.DNS, func(i, j int) bool { return r.DNS[i].Name < r.DNS[j].Name })
	return r
}
