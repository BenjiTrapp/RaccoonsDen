//go:build !meshalt

package transport

import (
	"errors"
	"testing"

	"github.com/libp2p/go-libp2p"

	"internal/sync-mesh/pkg/yggmesh"
)

// This lives here, not in pkg/yggmesh: pkg/transport imports pkg/yggmesh, so a
// yggmesh test calling the transport constructor would be an import cycle.
func TestYggStub_ReturnsTheCanonicalError(t *testing.T) {
	for name, m := range map[string]*yggmesh.Mesh{"nil mesh": nil, "zero mesh": {}} {
		ctor := NewYggTransportConstructor(m)
		if ctor == nil {
			t.Fatalf("%s: constructor builder returned nil", name)
		}
		tr, err := ctor(nil, nil)
		if !errors.Is(err, yggmesh.ErrNotCompiled) {
			t.Errorf("%s: error = %v, want yggmesh.ErrNotCompiled", name, err)
		}
		if tr != nil {
			t.Errorf("%s: returned a transport alongside its error", name)
		}
	}
}

// What a caller actually sees: libp2p.New must fail with ErrNotCompiled, not
// with fx rejecting a stub that is not a transport.Transport.
func TestYggStub_Libp2pNewFailsWithTheCanonicalError(t *testing.T) {
	h, err := libp2p.New(
		libp2p.NoTransports,
		libp2p.Transport(NewYggTransportConstructor(nil)),
		libp2p.NoListenAddrs,
	)
	if h != nil {
		_ = h.Close()
	}
	if !errors.Is(err, yggmesh.ErrNotCompiled) {
		t.Errorf("libp2p.New error = %v, want yggmesh.ErrNotCompiled", err)
	}
}
