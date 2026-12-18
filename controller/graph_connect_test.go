package main

// Tests for the transport-agnostic connect-by-index address selection in
// graph.go. The two cases named in the task-12 brief (Step 6) are:
//
//   TestConnectByIndex_PrefersADialableAddress
//   TestConnectByIndex_ReportsWhenNoAddressIsUsable
//
// A third test covers circuit relay addresses explicitly:
//
//   TestConnectByIndex_CircuitRelayFollowsRelayLeg
//
// pickDialableAddr is a pure function: it takes the peer's address list and
// the local node's own addresses and returns whichever peer address the local
// node can actually dial. No network activity and no IPC client required.

import "testing"

// TCP-capable local node: prefers the peer's TCP address over an overlay one.
func TestConnectByIndex_PrefersADialableAddress(t *testing.T) {
	tcpPeer := "/ip4/1.2.3.4/tcp/4001/p2p/12D3KooWAAAA"
	ovlPeer := "/ovl-ab12cd/aabbccdd1122334455667788990011223344556677889900aabbccddeeff1234/p2p/12D3KooWAAAA"

	// Local node with only TCP addresses.
	localTCP := []string{"/ip4/0.0.0.0/tcp/4001/p2p/12D3KooWLOCAL"}

	// TCP-only local node must prefer the TCP peer address.
	got, ok := pickDialableAddr([]string{tcpPeer, ovlPeer}, localTCP)
	if !ok {
		t.Fatal("pickDialableAddr returned false for a TCP-only local node with a TCP peer address")
	}
	if got != tcpPeer {
		t.Errorf("TCP local node: want TCP peer addr %q, got %q", tcpPeer, got)
	}

	// Local node with only overlay addresses.
	localOvl := []string{"/ovl-ab12cd/aabbccdd1122334455667788990011223344556677889900aabbccddeeff1234/p2p/12D3KooWLOCAL"}

	// Overlay-only local node must prefer the overlay peer address.
	got, ok = pickDialableAddr([]string{tcpPeer, ovlPeer}, localOvl)
	if !ok {
		t.Fatal("pickDialableAddr returned false for an ovl-only local node with an overlay peer address")
	}
	if got != ovlPeer {
		t.Errorf("ovl local node: want overlay peer addr %q, got %q", ovlPeer, got)
	}

	// Bridge local node (ovl+tcp): both address forms are dialable. The first
	// matching peer address in the list is returned; the function must not panic
	// or return false.
	localBridge := append(localTCP, localOvl...)
	_, ok = pickDialableAddr([]string{tcpPeer, ovlPeer}, localBridge)
	if !ok {
		t.Fatal("pickDialableAddr returned false for a bridge local node with a mixed peer address list")
	}
}

// When none of a peer's addresses shares a form with the local node's own
// addresses, pickDialableAddr must return false so the caller can report the
// situation plainly.
func TestConnectByIndex_ReportsWhenNoAddressIsUsable(t *testing.T) {
	ovlPeer := "/ovl-ab12cd/aabbccdd1122334455667788990011223344556677889900aabbccddeeff1234/p2p/12D3KooWAAAA"

	// TCP-only local node has no overlay transport: the overlay peer address is
	// not dialable.
	localTCP := []string{"/ip4/0.0.0.0/tcp/4001/p2p/12D3KooWLOCAL"}
	addr, ok := pickDialableAddr([]string{ovlPeer}, localTCP)
	if ok {
		t.Errorf("TCP local node should not find %q dialable, but got %q", ovlPeer, addr)
	}

	// Overlay-only local node cannot dial a TCP-only peer.
	tcpPeer := "/ip4/1.2.3.4/tcp/4001/p2p/12D3KooWAAAA"
	localOvl := []string{"/ovl-ab12cd/aabbccdd1122334455667788990011223344556677889900aabbccddeeff1234/p2p/12D3KooWLOCAL"}
	addr, ok = pickDialableAddr([]string{tcpPeer}, localOvl)
	if ok {
		t.Errorf("ovl local node should not find %q dialable, but got %q", tcpPeer, addr)
	}

	// Empty peer address list: nothing to pick.
	_, ok = pickDialableAddr(nil, localTCP)
	if ok {
		t.Error("pickDialableAddr should return false for an empty peer address list")
	}

	// Empty local address list: local node form is unknown; nothing can be
	// confirmed dialable.
	_, ok = pickDialableAddr([]string{tcpPeer}, nil)
	if ok {
		t.Error("pickDialableAddr should return false when local addresses are empty")
	}

	// Empty string in peer address list: must be skipped, not returned as a
	// match (it would reach client.Send("connect","") with no useful error).
	addr, ok = pickDialableAddr([]string{""}, localTCP)
	if ok {
		t.Errorf("pickDialableAddr should not return an empty address, got %q", addr)
	}
	// A list with a valid TCP addr after an empty entry must still find the valid one.
	got, ok := pickDialableAddr([]string{"", tcpPeer}, localTCP)
	if !ok || got != tcpPeer {
		t.Errorf("pickDialableAddr should skip empty entry and find %q; got ok=%v addr=%q", tcpPeer, ok, got)
	}
}

// Circuit relay addresses have the form <relay-addr>/p2p/<relay-id>/p2p-circuit.
// Their dialability is determined by the relay leg's transport (the leading
// component), not the /p2p-circuit suffix. A TCP-relay circuit is TCP-form; an
// overlay-relay circuit is overlay-form. The same prefix rule that classifies
// direct addresses therefore classifies circuit addresses correctly.
func TestConnectByIndex_CircuitRelayFollowsRelayLeg(t *testing.T) {
	// A circuit whose relay is reached over TCP.
	tcpCircuit := "/ip4/1.2.3.4/tcp/4001/p2p/12D3KooWRELAY/p2p-circuit"
	// A circuit whose relay is reached over the overlay.
	ovlCircuit := "/ovl-ab12cd/aabbccdd1122334455667788990011223344556677889900aabbccddeeff1234/p2p/12D3KooWRELAY/p2p-circuit"

	localTCP := []string{"/ip4/0.0.0.0/tcp/4001/p2p/12D3KooWLOCAL"}
	localOvl := []string{"/ovl-ab12cd/aabbccdd1122334455667788990011223344556677889900aabbccddeeff1234/p2p/12D3KooWLOCAL"}

	// TCP-only local node can reach a TCP-relay circuit.
	got, ok := pickDialableAddr([]string{tcpCircuit}, localTCP)
	if !ok {
		t.Fatal("TCP local node should accept a TCP-relay circuit address")
	}
	if got != tcpCircuit {
		t.Errorf("want TCP circuit %q, got %q", tcpCircuit, got)
	}

	// TCP-only local node cannot reach an overlay-relay circuit.
	addr, ok := pickDialableAddr([]string{ovlCircuit}, localTCP)
	if ok {
		t.Errorf("TCP local node should reject an overlay-relay circuit, but got %q", addr)
	}

	// Overlay-only local node can reach an overlay-relay circuit.
	got, ok = pickDialableAddr([]string{ovlCircuit}, localOvl)
	if !ok {
		t.Fatal("ovl local node should accept an overlay-relay circuit address")
	}
	if got != ovlCircuit {
		t.Errorf("want ovl circuit %q, got %q", ovlCircuit, got)
	}

	// Overlay-only local node cannot reach a TCP-relay circuit.
	addr, ok = pickDialableAddr([]string{tcpCircuit}, localOvl)
	if ok {
		t.Errorf("ovl local node should reject a TCP-relay circuit, but got %q", addr)
	}
}
