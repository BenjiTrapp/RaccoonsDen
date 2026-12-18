package pubsub

import (
	"testing"
)

func TestDefaultTopic(t *testing.T) {
	if DefaultTopic == "" {
		t.Error("DefaultTopic should not be empty")
	}
	if DefaultTopic != "update/feed/1.0.0" {
		t.Errorf("DefaultTopic = %q, want %q", DefaultTopic, "update/feed/1.0.0")
	}
}

func TestGossipParams(t *testing.T) {
	params := gossipParams()
	if params.D != GossipSubD {
		t.Errorf("D = %d, want %d", params.D, GossipSubD)
	}
	if params.Dlo != GossipSubDlo {
		t.Errorf("Dlo = %d, want %d", params.Dlo, GossipSubDlo)
	}
	if params.Dhi != GossipSubDhi {
		t.Errorf("Dhi = %d, want %d", params.Dhi, GossipSubDhi)
	}
}

func TestGossipParams_Invariants(t *testing.T) {
	if GossipSubDlo > GossipSubD {
		t.Errorf("Dlo (%d) > D (%d), violates invariant", GossipSubDlo, GossipSubD)
	}
	if GossipSubD > GossipSubDhi {
		t.Errorf("D (%d) > Dhi (%d), violates invariant", GossipSubD, GossipSubDhi)
	}
}

func TestGossipConstants(t *testing.T) {
	if GossipSubD != 6 {
		t.Errorf("GossipSubD = %d, want 6", GossipSubD)
	}
	if GossipSubDlo != 4 {
		t.Errorf("GossipSubDlo = %d, want 4", GossipSubDlo)
	}
	if GossipSubDhi != 8 {
		t.Errorf("GossipSubDhi = %d, want 8", GossipSubDhi)
	}
}
