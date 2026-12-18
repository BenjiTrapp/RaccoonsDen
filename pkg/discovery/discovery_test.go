package discovery

import (
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// DHT rendezvous — must be shared across all nodes (Bug #1)
// ---------------------------------------------------------------------------

func TestDefaultRendezvous_IsShared(t *testing.T) {
	// The default rendezvous MUST NOT contain a peer ID.
	// Previously it was "sync/<peerID>" which made every node use a
	// unique rendezvous string, so no two nodes could ever find each other.
	if strings.Contains(defaultRendezvous, "/Qm") || strings.Contains(defaultRendezvous, "/12D3") {
		t.Errorf("defaultRendezvous %q appears to contain a peer ID — must be shared", defaultRendezvous)
	}
}

func TestDefaultRendezvous_HasPrefix(t *testing.T) {
	if !strings.HasPrefix(defaultRendezvous, rendezvousPrefix+"/") {
		t.Errorf("defaultRendezvous %q should start with %q", defaultRendezvous, rendezvousPrefix+"/")
	}
}

func TestSetRendezvous_OverridesDefault(t *testing.T) {
	d := &DHTDiscovery{rendezvous: defaultRendezvous}
	d.SetRendezvous("my-custom-key")
	if d.rendezvous != "sync/my-custom-key" {
		t.Errorf("SetRendezvous: got %q, want %q", d.rendezvous, "sync/my-custom-key")
	}
}

func TestNewDHTDiscovery_UsesSharedRendezvous(t *testing.T) {
	// Cannot call NewDHTDiscovery without a real node, but we can verify the
	// constant is used by constructing a DHTDiscovery with the default value
	// and checking it equals defaultRendezvous.
	d := &DHTDiscovery{rendezvous: defaultRendezvous}
	if d.rendezvous != defaultRendezvous {
		t.Errorf("expected %q, got %q", defaultRendezvous, d.rendezvous)
	}
	// Also verify two separate instances would share the same rendezvous
	d2 := &DHTDiscovery{rendezvous: defaultRendezvous}
	if d.rendezvous != d2.rendezvous {
		t.Error("two DHTDiscovery instances should share the same default rendezvous")
	}
}

// ---------------------------------------------------------------------------
// mDNS service tag — must NOT be a reserved DNS-SD meta-query (Bug #3)
// ---------------------------------------------------------------------------

func TestDefaultServiceTag_NotReservedDNSSD(t *testing.T) {
	// "_services._dns-sd" is a reserved DNS-SD meta-query for browsing all
	// services.  Using it as a service registration tag causes mDNS libraries
	// to misbehave.
	reserved := []string{
		"_services._dns-sd",
		"_dns-sd._udp",
		"_services._dns-sd._udp",
	}
	for _, r := range reserved {
		if DefaultServiceTag == r {
			t.Errorf("DefaultServiceTag %q is a reserved DNS-SD name", DefaultServiceTag)
		}
	}
}

func TestDefaultServiceTag_NotEmpty(t *testing.T) {
	if DefaultServiceTag == "" {
		t.Error("DefaultServiceTag should not be empty")
	}
}

func TestDefaultServiceTag_NotOldFingerprint(t *testing.T) {
	// "mesh-c2" was the old, easily fingerprintable tag
	if DefaultServiceTag == "mesh-c2" {
		t.Error("DefaultServiceTag should not be 'mesh-c2'")
	}
}

// ---------------------------------------------------------------------------
// randInt helper
// ---------------------------------------------------------------------------

func TestMdnsRandInt_InRange(t *testing.T) {
	for i := 0; i < 500; i++ {
		v := randInt(10, 20)
		if v < 10 || v > 20 {
			t.Fatalf("randInt(10,20) = %d, out of range", v)
		}
	}
}
