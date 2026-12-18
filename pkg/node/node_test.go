package node

import (
	"strings"
	"testing"
)

func TestTransportMode_Values(t *testing.T) {
	if TransportTCP != 0 {
		t.Errorf("TransportTCP = %d, want 0", TransportTCP)
	}
	if TransportWS != 1 {
		t.Errorf("TransportWS = %d, want 1", TransportWS)
	}
	if TransportBoth != 2 {
		t.Errorf("TransportBoth = %d, want 2", TransportBoth)
	}
	if TransportYgg != 3 {
		t.Errorf("TransportYgg = %d, want 3", TransportYgg)
	}
	if TransportYggTCP != 4 {
		t.Errorf("TransportYggTCP = %d, want 4", TransportYggTCP)
	}
	if TransportRly != 5 {
		t.Errorf("TransportRly = %d, want 5", TransportRly)
	}
	if TransportRlyTCP != 6 {
		t.Errorf("TransportRlyTCP = %d, want 6", TransportRlyTCP)
	}
}

// THE ENUM IS APPEND-ONLY, and this says so as a rule rather than as seven
// literals. The test above pins each value; this one pins the property those
// values exist to protect, so that the next mode added has to be added at the
// end too.
//
// Two things index on the mode and would be silently wrong if an insertion
// shifted it: transportNames (node.go, indexed directly — a panic at the
// startup log line, which is the loud failure) and the kitgen-stamped
// transport defaults and saved profiles, which carry the TOKEN rather than the
// number and so are safe, but only because rascal's one flag table maps them.
// The number itself crosses no wire today; it is pinned because the cost of
// discovering that it does is a fleet of kits that came up on the wrong
// transport.
//
// Falsified by inserting either relay mode before TransportYgg: both halves of
// this fail, because the two are no longer the last two and no longer in that
// order.
func TestTransportModeOrderIsAppendOnly(t *testing.T) {
	last := TransportMode(len(transportNames) - 1)
	if TransportRlyTCP != last {
		t.Errorf("TransportRlyTCP = %d, want %d — the newest mode must be the last one", TransportRlyTCP, last)
	}
	if TransportRly != last-1 {
		t.Errorf("TransportRly = %d, want %d — the two relay modes must be the last two, in that order", TransportRly, last-1)
	}
	// Every mode that existed before this plan keeps its value, which is the
	// whole of "append-only" stated once rather than per constant.
	for mode, want := range map[TransportMode]int{
		TransportTCP: 0, TransportWS: 1, TransportBoth: 2, TransportYgg: 3, TransportYggTCP: 4,
	} {
		if int(mode) != want {
			t.Errorf("a pre-existing mode moved: %d, want %d", mode, want)
		}
	}
}

// transportNames is indexed by the mode, so a mode without a name is a panic
// in NewNode's startup log line.
func TestTransportNames_CoversEveryMode(t *testing.T) {
	if want := int(TransportRlyTCP) + 1; len(transportNames) != want {
		t.Fatalf("len(transportNames) = %d, want %d", len(transportNames), want)
	}
	for mode, want := range map[TransportMode]string{
		TransportTCP:    "tcp",
		TransportWS:     "ws",
		TransportBoth:   "tcp+ws",
		TransportYgg:    "ovl",
		TransportYggTCP: "ovl+tcp",
		TransportRly:    "rly",
		TransportRlyTCP: "rly+tcp",
	} {
		if got := transportNames[mode]; got != want {
			t.Errorf("transportNames[%d] = %q, want %q", mode, got, want)
		}
	}
}

func TestDiscoveryMode_Values(t *testing.T) {
	if DiscoveryMDNS != 0 {
		t.Errorf("DiscoveryMDNS = %d, want 0", DiscoveryMDNS)
	}
	if DiscoveryDHT != 1 {
		t.Errorf("DiscoveryDHT = %d, want 1", DiscoveryDHT)
	}
	if DiscoveryBoth != 2 {
		t.Errorf("DiscoveryBoth = %d, want 2", DiscoveryBoth)
	}
}

func TestNodeConfig_Defaults(t *testing.T) {
	var cfg NodeConfig
	if cfg.ListenPort != 0 {
		t.Errorf("default ListenPort = %d, want 0", cfg.ListenPort)
	}
	if cfg.Transport != TransportTCP {
		t.Errorf("default Transport = %d, want TransportTCP", cfg.Transport)
	}
	if cfg.Discovery != DiscoveryMDNS {
		t.Errorf("default Discovery = %d, want DiscoveryMDNS", cfg.Discovery)
	}
	if cfg.WSPort != 0 {
		t.Errorf("default WSPort = %d, want 0", cfg.WSPort)
	}
	if cfg.EnableRelay {
		t.Error("default EnableRelay should be false")
	}
}

func TestConstants(t *testing.T) {
	if LowWater >= HighWater {
		t.Errorf("LowWater (%d) should be less than HighWater (%d)", LowWater, HighWater)
	}
	if LowWater < 1 {
		t.Errorf("LowWater (%d) should be >= 1", LowWater)
	}
}

func TestPeerManager_IsFull(t *testing.T) {
	pm := NewPeerManager(2)
	if pm.IsFull() {
		t.Error("new PeerManager should not be full")
	}
}

func TestPeerManager_ParsePeer_Invalid(t *testing.T) {
	pm := NewPeerManager(10)
	_, err := pm.ParsePeer("not-a-valid-peer-id")
	if err == nil {
		t.Error("ParsePeer should fail for invalid peer ID")
	}
}

func TestPeerManager_ParsePeer_Empty(t *testing.T) {
	pm := NewPeerManager(10)
	_, err := pm.ParsePeer("")
	if err == nil {
		t.Error("ParsePeer should fail for empty string")
	}
}

func TestDerivePSK_Deterministic(t *testing.T) {
	k1 := derivePSK("test-secret")
	k2 := derivePSK("test-secret")
	if string(k1) != string(k2) {
		t.Error("derivePSK should be deterministic")
	}
}

func TestDerivePSK_Length(t *testing.T) {
	k := derivePSK("any-secret")
	if len(k) != 32 {
		t.Errorf("derivePSK length = %d, want 32", len(k))
	}
}

func TestDerivePSK_DifferentInputs(t *testing.T) {
	k1 := derivePSK("secret-a")
	k2 := derivePSK("secret-b")
	if string(k1) == string(k2) {
		t.Error("different inputs should produce different PSKs")
	}
}

func TestNodeConfig_PSK_Default(t *testing.T) {
	var cfg NodeConfig
	if cfg.PSK != "" {
		t.Errorf("default PSK = %q, want empty", cfg.PSK)
	}
}

func TestDeriveProtocolID_DefaultWithoutPSK(t *testing.T) {
	if got := DeriveProtocolID("", "sync", "/app/sync/1.0.0"); got != "/app/sync/1.0.0" {
		t.Errorf("no-PSK fallback = %q, want default", got)
	}
	if got := DeriveTopic("", "update/feed/1.0.0"); got != "update/feed/1.0.0" {
		t.Errorf("no-PSK topic fallback = %q, want default", got)
	}
}

func TestDeriveProtocolID_DerivesAndHidesFramework(t *testing.T) {
	id := DeriveProtocolID("psk-123", "sync", "/app/sync/1.0.0")
	if id == "/app/sync/1.0.0" {
		t.Error("with PSK the ID should be derived, not the default")
	}
	if strings.Contains(id, "app") || strings.Contains(id, "sync") {
		t.Errorf("derived ID %q still leaks framework markers", id)
	}
	// Deterministic: both dial and listen sides must agree.
	if id != DeriveProtocolID("psk-123", "sync", "/app/sync/1.0.0") {
		t.Error("DeriveProtocolID should be deterministic for the same inputs")
	}
}

func TestDeriveProtocolID_DomainSeparation(t *testing.T) {
	psk := "shared-psk"
	sync := DeriveProtocolID(psk, "sync", "/app/sync/1.0.0")
	stream := DeriveProtocolID(psk, "stream", "/app/stream/1.0.0")
	file := DeriveProtocolID(psk, "file", "/app/file/1.0.0")
	topic := DeriveTopic(psk, "update/feed/1.0.0")
	if sync == stream || sync == file || stream == file {
		t.Error("labels must yield distinct protocol IDs (domain separation)")
	}
	if topic == sync || topic == stream || topic == file {
		t.Error("topic must not collide with any protocol ID")
	}
}

func TestDeriveProtocolID_DifferentPSKs(t *testing.T) {
	a := DeriveProtocolID("psk-a", "sync", "/app/sync/1.0.0")
	b := DeriveProtocolID("psk-b", "sync", "/app/sync/1.0.0")
	if a == b {
		t.Error("different PSKs must produce different protocol IDs (no cross-deployment correlation)")
	}
}
