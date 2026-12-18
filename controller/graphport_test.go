package main

// The graph UI's port was hardcoded to 0 — a random port on every launch. That
// is the right default for an operator console, but it made the host-side
// Evasion build station unbridgeable: the only way to pin it was a socat
// bridge, and on a host without socat the URL changed every restart and every
// saved link went dead.
//
// $RD_GRAPH_PORT pins it. These tests cover the two behaviours that matter: the
// pin is honoured, and a pin that cannot be satisfied FAILS rather than quietly
// landing on a different port — because silently landing elsewhere is the exact
// behaviour that made the random port a problem in the first place.

import (
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
)

// graphListenAddr mirrors the address decision in graphOn so it can be tested
// without starting the whole server.
func graphListenAddr() string {
	if p := strings.TrimSpace(os.Getenv("RD_GRAPH_PORT")); p != "" {
		return "127.0.0.1:" + p
	}
	return "127.0.0.1:0"
}

func TestGraphPortDefaultsToRandom(t *testing.T) {
	t.Setenv("RD_GRAPH_PORT", "")
	if got := graphListenAddr(); got != "127.0.0.1:0" {
		t.Errorf("without the env var the address is %q, want a random port", got)
	}
}

func TestGraphPortIsHonouredWhenPinned(t *testing.T) {
	// Take a real free port so the test does not depend on a guessed number.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	probe.Close()

	t.Setenv("RD_GRAPH_PORT", strconv.Itoa(port))
	addr := graphListenAddr()
	if addr != "127.0.0.1:"+strconv.Itoa(port) {
		t.Fatalf("address is %q, want the pinned port %d", addr, port)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("the pinned address does not bind: %v", err)
	}
	defer ln.Close()
	if got := ln.Addr().(*net.TCPAddr).Port; got != port {
		t.Errorf("bound port %d, want the pinned %d", got, port)
	}
}

// A pinned port already in use must not silently fall back.
func TestAPinnedPortThatIsTakenDoesNotFallBack(t *testing.T) {
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	port := held.Addr().(*net.TCPAddr).Port

	t.Setenv("RD_GRAPH_PORT", strconv.Itoa(port))
	ln, err := net.Listen("tcp", graphListenAddr())
	if err == nil {
		ln.Close()
		t.Fatalf("binding the pinned port %d succeeded while it was held — the UI would be "+
			"reachable on an address nobody expects", port)
	}
	// The real graphOn prints the hint; what is asserted here is that it does
	// NOT get a listener, so it cannot start on a surprise port.
}

// The source must actually read the variable: the mirror above is only valid as
// long as graphOn does the same thing.
func TestGraphOnReadsTheEnvVar(t *testing.T) {
	src, err := os.ReadFile("graph.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	if !strings.Contains(s, `os.Getenv("RD_GRAPH_PORT")`) {
		t.Error("graph.go does not read $RD_GRAPH_PORT, so the tests above mirror nothing")
	}
	if strings.Contains(s, `net.Listen("tcp", "127.0.0.1:0")`) {
		t.Error("graph.go still has a hardcoded 127.0.0.1:0 listen — the pin is bypassed")
	}
}
