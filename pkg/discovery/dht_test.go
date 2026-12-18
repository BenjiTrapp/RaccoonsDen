package discovery

import (
	"testing"
)

func TestDhtRandInt_InRange(t *testing.T) {
	for i := 0; i < 500; i++ {
		v := dhtRandInt(10, 20)
		if v < 10 || v > 20 {
			t.Fatalf("dhtRandInt(10,20) = %d, out of range", v)
		}
	}
}

func TestDhtRandInt_SingleValue(t *testing.T) {
	for i := 0; i < 50; i++ {
		v := dhtRandInt(42, 42)
		if v != 42 {
			t.Fatalf("dhtRandInt(42,42) = %d, want 42", v)
		}
	}
}

func TestDhtRandInt_Distribution(t *testing.T) {
	seen := make(map[int]bool)
	for i := 0; i < 500; i++ {
		seen[dhtRandInt(0, 9)] = true
	}
	if len(seen) < 5 {
		t.Fatalf("dhtRandInt(0,9) only produced %d distinct values in 500 calls", len(seen))
	}
}

func TestDhtRandInt_LargeRange(t *testing.T) {
	for i := 0; i < 100; i++ {
		v := dhtRandInt(300, 1500)
		if v < 300 || v > 1500 {
			t.Fatalf("dhtRandInt(300,1500) = %d, out of range", v)
		}
	}
}

func TestDefaultServiceTag_NotMeshC2(t *testing.T) {
	if DefaultServiceTag == "mesh-c2" {
		t.Error("DefaultServiceTag should not be the old fingerprint 'mesh-c2'")
	}
	if DefaultServiceTag == "" {
		t.Error("DefaultServiceTag should not be empty")
	}
}

func TestRendezvousPrefix(t *testing.T) {
	if rendezvousPrefix != "sync" {
		t.Errorf("rendezvousPrefix = %q, want %q", rendezvousPrefix, "sync")
	}
}

func TestDHTDiscovery_NoHardcodedBootstrap(t *testing.T) {
	d := &DHTDiscovery{}
	if len(d.bootstrapPeers) != 0 {
		t.Errorf("default DHTDiscovery should have no bootstrap peers, got %d", len(d.bootstrapPeers))
	}
}

func TestDHTDiscovery_CustomBootstrap(t *testing.T) {
	peers := []string{"/ip4/1.2.3.4/tcp/4001/p2p/12D3KooWTest"}
	d := &DHTDiscovery{bootstrapPeers: peers}
	if len(d.bootstrapPeers) != 1 {
		t.Fatalf("expected 1 bootstrap peer, got %d", len(d.bootstrapPeers))
	}
	if d.bootstrapPeers[0] != peers[0] {
		t.Errorf("bootstrap peer = %q, want %q", d.bootstrapPeers[0], peers[0])
	}
}

func TestRendezvousFromPSK_Deterministic(t *testing.T) {
	a := RendezvousFromPSK("hunter2")
	b := RendezvousFromPSK("hunter2")
	if a != b {
		t.Errorf("RendezvousFromPSK not deterministic: %q vs %q", a, b)
	}
	if RendezvousFromPSK("other") == a {
		t.Error("different PSKs should yield different rendezvous")
	}
}

func TestRendezvousFromPSK_NoFrameworkString(t *testing.T) {
	r := RendezvousFromPSK("hunter2")
	if r == defaultRendezvous {
		t.Error("PSK-derived rendezvous must differ from the static default")
	}
	if containsSubstring(r, "raccoons-den") {
		t.Errorf("PSK-derived rendezvous %q must not embed the framework name", r)
	}
	if !containsSubstring(r, rendezvousPrefix+"/") {
		t.Errorf("rendezvous %q should keep the %q prefix", r, rendezvousPrefix)
	}
}

func TestProtocolExtFromPSK_DomainSeparation(t *testing.T) {
	ext := protocolExtFromPSK("hunter2")
	if ext == defaultProtocolExt {
		t.Error("PSK-derived protocol extension must differ from static default")
	}
	if ext[0] != '/' {
		t.Errorf("protocol extension %q must start with '/'", ext)
	}
	// Rendezvous and extension must not be derived to the same value (domain sep).
	if protocolExtFromPSK("hunter2") == RendezvousFromPSK("hunter2") {
		t.Error("rendezvous and protocol extension must use separated domains")
	}
}

func TestSetPSK_DerivesBoth(t *testing.T) {
	d := &DHTDiscovery{rendezvous: defaultRendezvous, protocolExt: defaultProtocolExt}
	d.SetPSK("hunter2")
	if d.rendezvous != RendezvousFromPSK("hunter2") {
		t.Errorf("rendezvous = %q, want PSK-derived", d.rendezvous)
	}
	if d.protocolExt != protocolExtFromPSK("hunter2") {
		t.Errorf("protocolExt = %q, want PSK-derived", d.protocolExt)
	}
}

func TestSetPSK_PreservesExplicitRendezvous(t *testing.T) {
	d := &DHTDiscovery{rendezvous: defaultRendezvous, protocolExt: defaultProtocolExt}
	d.SetRendezvous("custom-key")
	before := d.rendezvous
	d.SetPSK("hunter2")
	if d.rendezvous != before {
		t.Errorf("explicit rendezvous overridden: got %q, want %q", d.rendezvous, before)
	}
	// Protocol extension is still PSK-derived even with explicit rendezvous.
	if d.protocolExt != protocolExtFromPSK("hunter2") {
		t.Errorf("protocolExt = %q, want PSK-derived", d.protocolExt)
	}
}

func TestSetPSK_EmptyNoop(t *testing.T) {
	d := &DHTDiscovery{rendezvous: defaultRendezvous, protocolExt: defaultProtocolExt}
	d.SetPSK("")
	if d.rendezvous != defaultRendezvous || d.protocolExt != defaultProtocolExt {
		t.Error("empty PSK should leave defaults unchanged")
	}
}
