package transport

import (
	"testing"

	ma "github.com/multiformats/go-multiaddr"
)

func TestHasTCPComponent_WithTCP(t *testing.T) {
	addr, err := ma.NewMultiaddr("/ip4/127.0.0.1/tcp/4001")
	if err != nil {
		t.Fatal(err)
	}
	if !hasTCPComponent(addr) {
		t.Error("expected true for /ip4/.../tcp/...")
	}
}

func TestHasTCPComponent_WithoutTCP(t *testing.T) {
	addr, err := ma.NewMultiaddr("/ip4/127.0.0.1/udp/4001")
	if err != nil {
		t.Fatal(err)
	}
	if hasTCPComponent(addr) {
		t.Error("expected false for /ip4/.../udp/...")
	}
}

func TestHasTCPComponent_IP6TCP(t *testing.T) {
	addr, err := ma.NewMultiaddr("/ip6/::1/tcp/8080")
	if err != nil {
		t.Fatal(err)
	}
	if !hasTCPComponent(addr) {
		t.Error("expected true for /ip6/.../tcp/...")
	}
}

func TestHasTCPComponent_UDPQuic(t *testing.T) {
	addr, err := ma.NewMultiaddr("/ip4/127.0.0.1/udp/4001/quic-v1")
	if err != nil {
		t.Fatal(err)
	}
	if hasTCPComponent(addr) {
		t.Error("expected false for QUIC (no TCP)")
	}
}

func TestUTLSTransport_Protocols(t *testing.T) {
	tr := &UTLSTransport{}
	protos := tr.Protocols()
	if len(protos) != 1 || protos[0] != ma.P_TCP {
		t.Errorf("Protocols() = %v, want [%d]", protos, ma.P_TCP)
	}
}

func TestUTLSTransport_Proxy(t *testing.T) {
	tr := &UTLSTransport{}
	if tr.Proxy() {
		t.Error("Proxy() should return false")
	}
}

func TestUTLSTransport_CanDial_TCP(t *testing.T) {
	tr := &UTLSTransport{}
	addr, _ := ma.NewMultiaddr("/ip4/10.0.0.1/tcp/9000")
	if !tr.CanDial(addr) {
		t.Error("CanDial should return true for TCP address")
	}
}

func TestUTLSTransport_CanDial_UDP(t *testing.T) {
	tr := &UTLSTransport{}
	addr, _ := ma.NewMultiaddr("/ip4/10.0.0.1/udp/9000")
	if tr.CanDial(addr) {
		t.Error("CanDial should return false for UDP address")
	}
}
