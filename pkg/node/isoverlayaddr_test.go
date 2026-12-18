//go:build meshalt

package node

// IsOverlayAddr IS MATCHED ON THE PROTOCOL CODE, NOT THE NAME.
//
// ProtocolName derives the overlay component's name from the PSK, so two
// deployments do not call it the same thing. A predicate that matched a
// hardcoded name would pass every test written against the default "ovl" and
// then recognise nothing on a real mesh, where the name is six hex characters
// nobody chose.
//
// Registration is process-wide and once-only by design (yggmesh.Register
// refuses a second PSK), so these tests register the one name this process has
// and work with it — that is also exactly a rascal's situation: one PSK, one
// name, for its whole life.

import (
	"encoding/hex"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/yggmesh"
)

// registerOverlay registers the protocol for psk and returns its name, skipping
// the test if the process already holds a different one.
func registerOverlay(t *testing.T, psk string) string {
	t.Helper()
	if err := yggmesh.Register(psk); err != nil {
		if strings.Contains(err.Error(), "already registered") {
			t.Skipf("this process already registered another PSK's name: %v", err)
		}
		t.Fatalf("Register(%q): %v", psk, err)
	}
	return yggmesh.ProtocolName(psk)
}

func overlayAddrString(name string) string {
	return "/" + name + "/" + hex.EncodeToString(make([]byte, 32))
}

func TestIsOverlayAddrRecognisesThePSKDerivedName(t *testing.T) {
	name := registerOverlay(t, yggTestPSK)

	// The name is not the literal "ovl" for a real PSK — if it were, a
	// hardcoded match would be indistinguishable from a correct one and this
	// test would prove nothing.
	if yggTestPSK != "" && name == "ovl" {
		t.Fatalf("PSK %q still produced the default name %q, so this test cannot "+
			"tell a code match from a name match", yggTestPSK, name)
	}

	addr := overlayAddrString(name)
	if !IsOverlayAddr(addr) {
		t.Errorf("%s was not recognised as an overlay address (protocol name %q)", addr, name)
	}
}

func TestIsOverlayAddrRejectsWhatIsNotOne(t *testing.T) {
	cases := map[string]string{
		"/ip4/127.0.0.1/tcp/4001":           "a plain TCP address",
		"/ip6/::1/tcp/4001":                 "a plain IPv6 address",
		"/ip4/10.0.0.1/udp/4001/quic-v1":    "QUIC",
		"/dns4/example.invalid/tcp/443/wss": "a websocket address",
		"":                                  "the empty string",
		"not-a-multiaddr":                   "something unparseable",
		// The default dev name, which a real deployment never registers. It
		// must not be a second, hidden way in.
		"/ovl/" + hex.EncodeToString(make([]byte, 32)): "the default name under a real PSK",
	}
	name := registerOverlay(t, yggTestPSK)
	if name == "ovl" {
		delete(cases, "/ovl/"+hex.EncodeToString(make([]byte, 32)))
	}
	for addr, what := range cases {
		if IsOverlayAddr(addr) {
			t.Errorf("%s (%q) was reported as an overlay address", what, addr)
		}
	}
}

// The overlay component has to come FIRST. One buried behind /ip4/…/tcp/… would
// still be a TCP dial, and drawing that node as "on the overlay" would be a lie
// about how it is reached.
func TestAnOverlayComponentBuriedBehindIPIsNotAnOverlayAddress(t *testing.T) {
	name := registerOverlay(t, yggTestPSK)
	key := hex.EncodeToString(make([]byte, 32))

	leads := "/" + name + "/" + key
	buried := "/ip4/127.0.0.1/tcp/4001/" + name + "/" + key

	if !IsOverlayAddr(leads) {
		t.Fatalf("%s should lead with the overlay", leads)
	}
	if IsOverlayAddr(buried) {
		t.Errorf("%s was reported as an overlay address, but it is dialled over TCP", buried)
	}
}
