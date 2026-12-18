//go:build !relayalt

package transport

// WHAT THE RELAY TRANSPORT DOES IN A BUILD WITHOUT THE TAG.
//
// This lives here, not in pkg/rlymesh: pkg/transport imports pkg/rlymesh, so a
// rlymesh test calling the transport constructor would be an import cycle. It
// is ygg_off_test.go's shape, for the sibling overlay transport, and the two
// are deliberately the same shape because the hazard is the same one — a stub
// that is not a transport.Transport fails inside libp2p.New with an fx type
// error, before the constructor it was meant to reach could answer.
//
// READ THE SECOND TEST'S NOTE BEFORE MOVING ANY REFUSAL HERE. errors.Is still
// matches through libp2p.New, which is what that test asserts, but the
// capability-unavailable PREFIX does not survive: fx puts its own text in front
// of the error a constructor returned. That is why the refusal an operator
// actually meets is on rlymesh.Register, which pkg/node calls before
// libp2p.New — see pkg/node/rly_off_test.go. This file says the transport is
// shut too; it does not say that this is where the operator is told.

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/libp2p/go-libp2p"
	ma "github.com/multiformats/go-multiaddr"

	"internal/sync-mesh/pkg/rlymesh"
)

func TestRlyStubsReturnErrNotCompiled(t *testing.T) {
	for name, m := range map[string]*rlymesh.Mesh{"nil mesh": nil, "zero mesh": {}} {
		ctor := NewRlyTransportConstructor(m, "a-psk")
		if ctor == nil {
			t.Fatalf("%s: constructor builder returned nil", name)
		}
		tr, err := ctor(nil, nil)
		if !errors.Is(err, rlymesh.ErrNotCompiled) {
			t.Errorf("%s: error = %v, want rlymesh.ErrNotCompiled", name, err)
		}
		if tr != nil {
			t.Errorf("%s: returned a transport alongside its error", name)
		}
	}

	var tr *RlyTransport
	addr, err := ma.NewMultiaddr("/ip4/203.0.113.7/udp/55105/quic-v1")
	if err != nil {
		t.Fatal(err)
	}
	if c, err := tr.Dial(context.Background(), addr, "12D3KooWAbc"); !errors.Is(err, rlymesh.ErrNotCompiled) || c != nil {
		t.Errorf("Dial = (%v, %v), want (nil, rlymesh.ErrNotCompiled)", c, err)
	}
	if l, err := tr.Listen(addr); !errors.Is(err, rlymesh.ErrNotCompiled) || l != nil {
		t.Errorf("Listen = (%v, %v), want (nil, rlymesh.ErrNotCompiled)", l, err)
	}
	if tr.CanDial(addr) {
		t.Error("CanDial is true in a build with no relay transport")
	}
	if p := tr.Protocols(); len(p) != 0 {
		t.Errorf("Protocols = %v, want none: libp2p would offer this transport for them", p)
	}
	if tr.Proxy() {
		t.Error("Proxy is true")
	}
	if IsRlyAddr(addr) {
		t.Error("IsRlyAddr is true; pkg/node's exclusivity logic would keep an address nothing here can dial")
	}
}

// What a caller actually sees: libp2p.New must fail with ErrNotCompiled, not
// with fx rejecting a stub that is not a transport.Transport.
//
// The prefix is asserted NOT to survive, which is the point of the assertion
// rather than a quirk of it. Task 9 measured the wrapping and moved the
// operator-facing refusal to rlymesh.Register because of it; this records the
// measurement next to the code it is about, so that a later reader does not
// "simplify" the Register refusal away on the assumption that this path would
// have carried the prefix anyway.
func TestRlyStubLibp2pNewFailsWithTheCanonicalError(t *testing.T) {
	h, err := libp2p.New(
		libp2p.NoTransports,
		libp2p.Transport(NewRlyTransportConstructor(nil, "a-psk")),
		libp2p.NoListenAddrs,
	)
	if h != nil {
		_ = h.Close()
	}
	if !errors.Is(err, rlymesh.ErrNotCompiled) {
		t.Fatalf("libp2p.New error = %v, want rlymesh.ErrNotCompiled", err)
	}
	if strings.HasPrefix(err.Error(), "capability-unavailable:") {
		t.Errorf("libp2p.New error now LEADS with the capability prefix: %v\n"+
			"That is better than it was, but pkg/node's refusal on rlymesh.Register is what the operator-facing prefix assertion rests on. "+
			"If fx stopped wrapping, revisit pkg/node/rly_off_test.go's header rather than deleting the Register refusal.", err)
	}
}
