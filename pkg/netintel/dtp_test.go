package netintel

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"
)

// buildDTP assembles a DTP message body the way a switch does: a version byte
// followed by TLVs whose length field COVERS its own 4-byte header. Having the
// fixture build real bytes (rather than hand-poking the struct) is the point —
// it is the length-includes-header convention that a parser gets wrong.
func buildDTP(version byte, tlvs ...[]byte) []byte {
	out := []byte{version}
	for _, t := range tlvs {
		out = append(out, t...)
	}
	return out
}

func dtpTLV(typ uint16, val []byte) []byte {
	b := make([]byte, 4+len(val))
	binary.BigEndian.PutUint16(b[0:2], typ)
	binary.BigEndian.PutUint16(b[2:4], uint16(len(val)+4)) // length includes the header
	copy(b[4:], val)
	return b
}

func TestParseDTP_DesirableIsNegotiable(t *testing.T) {
	// Trunk status 0x03: operating = Access (top bit clear), administrative =
	// Desirable (low three bits = 3). Trunk type 0xa5: operating = 802.1Q
	// (0xa5 & 0xE0 >> 5 = 5), administrative = 802.1Q (0xa5 & 0x07 = 5).
	body := buildDTP(1,
		dtpTLV(dtpTLVDomain, append([]byte("CORP"), 0x00)),
		dtpTLV(dtpTLVTrStatus, []byte{0x03}),
		dtpTLV(dtpTLVTrType, []byte{0xa5}),
		dtpTLV(dtpTLVSenderID, []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}),
	)

	n, ok := parseDTP(body)
	if !ok {
		t.Fatal("parseDTP refused a well-formed message")
	}
	if n.Version != 1 {
		t.Errorf("version = %d, want 1", n.Version)
	}
	if n.Domain != "CORP" {
		t.Errorf("domain = %q, want %q (NUL padding must be trimmed)", n.Domain, "CORP")
	}
	if n.SenderID != "00:11:22:33:44:55" {
		t.Errorf("sender id = %q", n.SenderID)
	}
	if got := n.OperStatus(); got != "Access" {
		t.Errorf("oper status = %q, want Access", got)
	}
	if got := n.AdminStatus(); got != "Desirable" {
		t.Errorf("admin status = %q, want Desirable", got)
	}
	if got := n.OperType(); got != "802.1Q" {
		t.Errorf("oper type = %q, want 802.1Q", got)
	}
	if got := n.AdminType(); got != "802.1Q" {
		t.Errorf("admin type = %q, want 802.1Q", got)
	}
	if !n.Negotiable() {
		t.Error("a Desirable port must read as negotiable — that is the whole point of the collector")
	}
}

func TestParseDTP_NonegotiateIsNotNegotiable(t *testing.T) {
	// Administrative status Off is what `switchport nonegotiate` advertises.
	body := buildDTP(1,
		dtpTLV(dtpTLVTrStatus, []byte{0x02}),
		dtpTLV(dtpTLVTrType, []byte{0x00}),
	)
	n, ok := parseDTP(body)
	if !ok {
		t.Fatal("parseDTP refused a well-formed message")
	}
	if got := n.AdminStatus(); got != "Off" {
		t.Fatalf("admin status = %q, want Off", got)
	}
	if n.Negotiable() {
		t.Error("an Off port must NOT read as negotiable")
	}
}

func TestParseDTP_TrunkOperatingStatus(t *testing.T) {
	// Top bit set = already trunking; low bits 1 = administratively On.
	n, ok := parseDTP(buildDTP(1, dtpTLV(dtpTLVTrStatus, []byte{0x81})))
	if !ok {
		t.Fatal("parseDTP refused a well-formed message")
	}
	if got := n.OperStatus(); got != "Trunk" {
		t.Errorf("oper status = %q, want Trunk", got)
	}
	if got := n.AdminStatus(); got != "On" {
		t.Errorf("admin status = %q, want On", got)
	}
	// Administratively "On" is not a negotiation state — the trunk is forced.
	if n.Negotiable() {
		t.Error("admin status On must not be reported as negotiable")
	}
}

// A malformed length must not hang or over-read. The length field covering its
// own header means a value of <= 4 is the dangerous case: naive arithmetic
// advances by zero and loops forever.
func TestParseDTP_RejectsMalformed(t *testing.T) {
	cases := map[string][]byte{
		"empty":               {},
		"version only":        {0x01},
		"truncated header":    {0x01, 0x00, 0x02},
		"zero length":         {0x01, 0x00, 0x02, 0x00, 0x00},
		"length 4 (no value)": {0x01, 0x00, 0x02, 0x00, 0x04},
		"length past end":     {0x01, 0x00, 0x02, 0x00, 0xff, 0x03},
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			done := make(chan struct{})
			go func() {
				defer close(done)
				if _, ok := parseDTP(body); ok {
					t.Errorf("parseDTP accepted malformed input %x", body)
				}
			}()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("parseDTP did not terminate — a malformed length must not loop")
			}
		})
	}
}

func TestParseDTP_UnknownValuesDoNotInventLabels(t *testing.T) {
	// Administrative status 7 and operating type 7 are not defined values. The
	// honest answer is "" — not a guess, and not the zero-value label.
	n, ok := parseDTP(buildDTP(1,
		dtpTLV(dtpTLVTrStatus, []byte{0x07}),
		dtpTLV(dtpTLVTrType, []byte{0xe7}),
	))
	if !ok {
		t.Fatal("parseDTP refused a well-formed message")
	}
	if got := n.AdminStatus(); got != "" {
		t.Errorf("admin status = %q, want \"\" for an undefined value", got)
	}
	if got := n.OperType(); got != "" {
		t.Errorf("oper type = %q, want \"\" for an undefined value", got)
	}
	// But the raw byte must survive, so the operator can see what we could not read.
	if n.StatusByte != 0x07 || n.TypeByte != 0xe7 {
		t.Errorf("raw bytes lost: status=0x%02x type=0x%02x", n.StatusByte, n.TypeByte)
	}
}

func TestParseDTP_NoStatusTLVIsNotNegotiable(t *testing.T) {
	// A domain-only advertisement tells us DTP is on, but says nothing about the
	// mode. Negotiable() must be false — "unknown" may never render as "yes".
	n, ok := parseDTP(buildDTP(1, dtpTLV(dtpTLVDomain, []byte("X\x00"))))
	if !ok {
		t.Fatal("parseDTP refused a domain-only message")
	}
	if n.HasStatus {
		t.Error("HasStatus set without a status TLV")
	}
	if n.Negotiable() {
		t.Error("a message with no status TLV must not read as negotiable")
	}
	if n.AdminStatus() != "" || n.OperStatus() != "" {
		t.Error("status labels invented from an absent TLV")
	}
}

func TestCleanASCII_StopsAtNULAndDropsControls(t *testing.T) {
	if got := cleanASCII([]byte("CORP\x00\x00garbage")); got != "CORP" {
		t.Errorf("cleanASCII = %q, want CORP (must stop at the first NUL)", got)
	}
	// A hostile TLV must not be able to push escape sequences at the terminal.
	if got := cleanASCII([]byte("sw1\x1b[31mred")); got != "sw1[31mred" {
		t.Errorf("cleanASCII = %q — control bytes must be dropped", got)
	}
}

func TestAggregator_CDPEnriches(t *testing.T) {
	a := newAggregator()
	// CDP TLV sets vary between advertisements: the second frame omits the native
	// VLAN and the VTP domain, and must not erase them.
	a.addCDPNeighbor(CDPNeighbor{DeviceID: "sw1", PortID: "Gi0/1", NativeVLAN: 10, VTPDomain: "CORP", IsSwitch: true})
	a.addCDPNeighbor(CDPNeighbor{DeviceID: "sw1", PortID: "Gi0/1", Platform: "cisco WS-C2960"})

	rep := a.report(Options{}, time.Second)
	if len(rep.CDP) != 1 {
		t.Fatalf("want 1 CDP neighbour after dedup, got %d", len(rep.CDP))
	}
	n := rep.CDP[0]
	if n.NativeVLAN != 10 || n.VTPDomain != "CORP" || n.Platform != "cisco WS-C2960" {
		t.Fatalf("CDP neighbour not enriched: %+v", n)
	}
	if !n.IsSwitch {
		t.Error("capability bits must be sticky across advertisements")
	}
}

func TestAggregator_DTPCountsFrames(t *testing.T) {
	a := newAggregator()
	// A port emitting DTP steadily is a stronger reading than one stray frame, so
	// repeat advertisements count rather than overwrite.
	for i := 0; i < 3; i++ {
		a.addDTPNeighbor(DTPNeighbor{SenderID: "00:11:22:33:44:55", Domain: "CORP", StatusByte: 0x03, HasStatus: true})
	}
	rep := a.report(Options{}, time.Second)
	if len(rep.DTP) != 1 {
		t.Fatalf("want 1 DTP neighbour, got %d", len(rep.DTP))
	}
	if rep.DTP[0].Frames != 3 {
		t.Errorf("frames = %d, want 3", rep.DTP[0].Frames)
	}
}

func TestAggregator_VLANFiltersReservedIDs(t *testing.T) {
	a := newAggregator()
	a.addVLAN(10, vlanSourceKernel)
	a.addVLAN(10, vlanSourceKernel) // same VLAN, second frame
	a.addVLAN(0, vlanSourceKernel)  // priority-tag only: no VLAN membership
	a.addVLAN(4095, vlanSourceKernel)
	a.addVLAN(20, vlanSourceInBand)

	rep := a.report(Options{VLAN: true}, time.Second)
	if len(rep.VLANs) != 2 {
		t.Fatalf("want 2 VLANs (0 and 4095 filtered), got %d (%+v)", len(rep.VLANs), rep.VLANs)
	}
	if rep.VLANs[0].ID != 10 || rep.VLANs[0].Frames != 2 {
		t.Errorf("vlan 10 sighting wrong: %+v", rep.VLANs[0])
	}
	if rep.VLANs[1].ID != 20 || rep.VLANs[1].Source != vlanSourceInBand {
		t.Errorf("vlan 20 sighting wrong: %+v", rep.VLANs[1])
	}
}

func TestAggregator_VLANRecordsBothTagSources(t *testing.T) {
	a := newAggregator()
	a.addVLAN(30, vlanSourceKernel)
	a.addVLAN(30, vlanSourceInBand)
	rep := a.report(Options{VLAN: true}, time.Second)
	if len(rep.VLANs) != 1 {
		t.Fatalf("one VLAN seen two ways is still one VLAN, got %d", len(rep.VLANs))
	}
	src := rep.VLANs[0].Source
	if !strings.Contains(src, vlanSourceKernel) || !strings.Contains(src, vlanSourceInBand) {
		t.Errorf("source = %q, want both paths named", src)
	}
}

func TestAggregator_NACDedupsAndSplitsDirection(t *testing.T) {
	a := newAggregator()
	// A full exchange: the switch requests, the supplicant answers with its
	// identity, the switch accepts. Repeat frames must not pile up.
	a.addNAC("EAP", "Request", "", "", "00:0c:aa:bb:cc:dd")
	a.addNAC("EAP", "Response", "host/pc1.corp.local", "aa:bb:cc:00:11:22", "")
	a.addNAC("EAP", "Response", "host/pc1.corp.local", "aa:bb:cc:00:11:22", "")
	a.addNAC("EAP", "Success", "", "", "00:0c:aa:bb:cc:dd")

	rep := a.report(Options{Dot1X: true}, time.Second)
	if rep.NAC == nil {
		t.Fatal("NAC observation missing")
	}
	if rep.NAC.Frames != 4 {
		t.Errorf("frames = %d, want 4 (the raw count is not de-duplicated)", rep.NAC.Frames)
	}
	if len(rep.NAC.EAPOLTypes) != 1 {
		t.Errorf("eapol types = %v, want one de-duplicated entry", rep.NAC.EAPOLTypes)
	}
	if len(rep.NAC.Identities) != 1 || rep.NAC.Identities[0] != "host/pc1.corp.local" {
		t.Errorf("identities = %v", rep.NAC.Identities)
	}
	if len(rep.NAC.Supplicants) != 1 || len(rep.NAC.Authenticators) != 1 {
		t.Errorf("direction not split: supplicants=%v authenticators=%v", rep.NAC.Supplicants, rep.NAC.Authenticators)
	}
}

func TestReport_L2SectionsRenderWithTheirLimits(t *testing.T) {
	a := newAggregator()
	a.frames = 99
	a.vlanTagSource = vlanSourceKernelAux
	a.addCDPNeighbor(CDPNeighbor{DeviceID: "core-sw", PortID: "Gi1/0/24", NativeVLAN: 10, VTPDomain: "CORP",
		Platform: "cisco WS-C3750", Version: "IOS 15.0(2)SE", MgmtIPs: []string{"10.1.1.1"}})
	a.addDTPNeighbor(DTPNeighbor{SenderID: "00:11:22:33:44:55", Domain: "CORP", StatusByte: 0x03, HasStatus: true,
		TypeByte: 0xa5, HasType: true})
	a.addVLAN(20, vlanSourceKernel)
	a.addNAC("Start", "", "", "aa:bb:cc:dd:ee:ff", "")

	out := a.report(Options{Interface: "eth0", VLAN: true, Dot1X: true}, 35*time.Second).String()
	t.Logf("rendered report:\n%s", out)

	for _, want := range []string{
		"core-sw", "native-vlan=10", "vtp=CORP", "cisco WS-C3750", // CDP facts
		"Desirable", "raw=0x03/0xa5", // DTP decode + the raw byte escape hatch
		"vlan 20",          // 802.1Q inventory
		"802.1X / NAC",     // NAC presence
		"ENFORCED",         //   ... stated plainly
		"Nothing was sent", // the DTP limit
		"not a result",     //   ... and that it is a reading
		"Nothing in this repo bypasses admission control", // the NAC limit
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report string missing %q\n---\n%s", want, out)
		}
	}
}

// A port that would negotiate must say so in words, because that is the single
// fact an operator reads this collector for.
func TestReport_NegotiableIsCalledOut(t *testing.T) {
	a := newAggregator()
	a.addDTPNeighbor(DTPNeighbor{SenderID: "00:11:22:33:44:55", StatusByte: 0x04, HasStatus: true}) // Auto
	out := a.report(Options{}, time.Second).String()
	if !strings.Contains(out, "WOULD negotiate") {
		t.Errorf("an Auto port does not get called out:\n%s", out)
	}
}

func TestReport_NonNegotiableIsNotCalledOut(t *testing.T) {
	a := newAggregator()
	a.addDTPNeighbor(DTPNeighbor{SenderID: "00:11:22:33:44:55", StatusByte: 0x02, HasStatus: true}) // Off
	out := a.report(Options{}, time.Second).String()
	if strings.Contains(out, "WOULD negotiate") {
		t.Errorf("an Off port must not be advertised as negotiable:\n%s", out)
	}
	// But it must still appear: "DTP is enabled here" is itself the finding.
	if !strings.Contains(out, "trunk negotiation is ENABLED") {
		t.Errorf("the DTP section vanished for a non-negotiable port:\n%s", out)
	}
}

// The load-bearing honesty case for the VLAN collector: when the kernel's
// out-of-band tag path was unavailable, an empty inventory means "unknown", and
// the report has to say that instead of implying the segment is untagged.
func TestReport_EmptyVLANInventoryIsHonestAboutWhy(t *testing.T) {
	a := newAggregator()
	a.vlanTagSource = vlanSourceInBandOnly
	a.addHost("10.0.0.1", "aa:bb:cc:dd:ee:ff", 0) // so the report is not "empty"
	out := a.report(Options{VLAN: true}, time.Second).String()
	if !strings.Contains(out, "Read this as \"unknown\", not as \"untagged\"") {
		t.Errorf("an unavailable tag path is not disclosed:\n%s", out)
	}

	// And when the path WAS available, the caveat must not appear — a warning
	// that is always printed is a warning nobody reads.
	b := newAggregator()
	b.vlanTagSource = vlanSourceKernelAux
	b.addHost("10.0.0.1", "aa:bb:cc:dd:ee:ff", 0)
	if out := b.report(Options{VLAN: true}, time.Second).String(); strings.Contains(out, "not as \"untagged\"") {
		t.Errorf("the caveat is printed even though auxdata worked:\n%s", out)
	}

	// Nor may it appear when the VLAN collector never ran at all.
	c := newAggregator()
	c.vlanTagSource = vlanSourceInBandOnly
	c.addHost("10.0.0.1", "aa:bb:cc:dd:ee:ff", 0)
	if out := c.report(Options{}, time.Second).String(); strings.Contains(out, "not as \"untagged\"") {
		t.Errorf("a VLAN caveat for a run with no VLAN collector:\n%s", out)
	}
}

func TestOptions_BareRunEnablesEveryCollector(t *testing.T) {
	var o Options
	if o.anyCollector() {
		t.Fatal("a zero Options must report no collector selected")
	}
	o.enableAllCollectors()
	// Reflection-free but exhaustive on purpose: a newly added collector that is
	// not wired into enableAllCollectors silently stops working on a bare run.
	for name, on := range map[string]bool{
		"LLDP": o.LLDP, "CDP": o.CDP, "DTP": o.DTP, "VLAN": o.VLAN,
		"Dot1X": o.Dot1X, "ARP": o.ARP, "DNS": o.DNS,
	} {
		if !on {
			t.Errorf("collector %s is not enabled by a bare invocation", name)
		}
	}
}

// The same IP in two VLANs is TWO hosts. A host map keyed on IP alone collapses
// them into one, which invents a host that does not exist and hides one that
// does — and overlapping per-segment address space is normal, not exotic.
func TestAggregator_SameIPInTwoVLANsIsTwoHosts(t *testing.T) {
	a := newAggregator()
	a.addHost("10.0.0.5", "aa:aa:aa:aa:aa:aa", 10)
	a.addHost("10.0.0.5", "bb:bb:bb:bb:bb:bb", 20)
	a.addHost("10.0.0.5", "aa:aa:aa:aa:aa:aa", 10) // dup within VLAN 10

	rep := a.report(Options{}, time.Second)
	if len(rep.Hosts) != 2 {
		t.Fatalf("want 2 hosts (one per VLAN), got %d: %+v", len(rep.Hosts), rep.Hosts)
	}
	if rep.Hosts[0].VLAN != 10 || rep.Hosts[1].VLAN != 20 {
		t.Fatalf("hosts not sorted by VLAN: %+v", rep.Hosts)
	}
	if rep.Hosts[0].MAC == rep.Hosts[1].MAC {
		t.Error("the two VLANs' hosts were merged — their MACs differ on the wire")
	}
}

// The grouping is the payoff of a trunk position, so it has to appear.
func TestReport_HostsAreGroupedByVLAN(t *testing.T) {
	a := newAggregator()
	a.addHost("10.10.10.5", "aa:aa:aa:aa:aa:aa", 10)
	a.addHost("10.10.10.7", "cc:cc:cc:cc:cc:cc", 10)
	a.addHost("10.10.20.5", "bb:bb:bb:bb:bb:bb", 20)

	out := a.report(Options{ARP: true}, time.Second).String()
	t.Logf("rendered:\n%s", out)
	for _, want := range []string{"grouped by the VLAN", "vlan 10:", "vlan 20:", "10.10.10.7", "without sending a packet"} {
		if !strings.Contains(out, want) {
			t.Errorf("grouped host render missing %q\n---\n%s", want, out)
		}
	}
}

// With no VLAN information the original flat rendering must survive, so a plain
// access-port run does not grow a grouping header for a grouping of one.
func TestReport_UntaggedHostsKeepTheFlatRender(t *testing.T) {
	a := newAggregator()
	a.addHost("10.0.0.5", "aa:aa:aa:aa:aa:aa", 0)

	out := a.report(Options{ARP: true}, time.Second).String()
	if strings.Contains(out, "grouped by the VLAN") {
		t.Errorf("an untagged-only run should not claim grouping:\n%s", out)
	}
	if !strings.Contains(out, "ARP hosts (1 live on segment)") {
		t.Errorf("the flat render is gone:\n%s", out)
	}
}

// Untagged frames on a trunk ARE the native VLAN, and CDP gives its ID away.
// Naming it is useful; naming it without saying it is an inference is not.
func TestReport_UntaggedIsLabelledWithTheCDPNativeVLAN(t *testing.T) {
	a := newAggregator()
	a.addCDPNeighbor(CDPNeighbor{DeviceID: "sw1", NativeVLAN: 99})
	a.addHost("10.0.0.5", "aa:aa:aa:aa:aa:aa", 0)
	a.addHost("10.10.20.5", "bb:bb:bb:bb:bb:bb", 20)

	out := a.report(Options{ARP: true, CDP: true}, time.Second).String()
	if !strings.Contains(out, "native VLAN 99, inferred from CDP") {
		t.Errorf("the native VLAN was not attributed to the untagged hosts:\n%s", out)
	}
}

// Two switches advertising DIFFERENT native VLANs is a disagreement, not a
// fact. Picking one would be a guess dressed as a measurement.
func TestReport_DisagreeingNativeVLANsAreNotResolved(t *testing.T) {
	a := newAggregator()
	a.addCDPNeighbor(CDPNeighbor{DeviceID: "sw1", NativeVLAN: 10})
	a.addCDPNeighbor(CDPNeighbor{DeviceID: "sw2", NativeVLAN: 20})
	a.addHost("10.0.0.5", "aa:aa:aa:aa:aa:aa", 0)
	a.addHost("10.10.30.5", "bb:bb:bb:bb:bb:bb", 30)

	out := a.report(Options{ARP: true, CDP: true}, time.Second).String()
	if strings.Contains(out, "inferred from CDP") {
		t.Errorf("a native VLAN was claimed despite neighbours disagreeing:\n%s", out)
	}
	if !strings.Contains(out, "its ID was not advertised") {
		t.Errorf("the untagged group does not say the ID is unknown:\n%s", out)
	}
}
