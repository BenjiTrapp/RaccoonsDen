//go:build !meshalt

package yggmesh

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
)

// The overlay is NOT compiled into this build (no -tags meshalt). Every
// function here has the signature of its counterpart in mesh.go and answers
// ErrNotCompiled, so a node started with -transport ovl says so at startup
// instead of failing to compile or misbehaving. TestMeshHalvesArePaired keeps
// the two surfaces equal.
//
// ErrNotCompiled, which every stub returns, is declared in errors.go so that
// both builds have the symbol.

var (
	ErrNoPSK        = errors.New("ovl: a PSK is required")
	ErrUnpinnedPeer = errors.New("ovl: peering does not pin a key")
)

type Config struct {
	PrivKey     ed25519.PrivateKey
	PSK         string
	Peers       []string
	Listen      []string
	Allow       []string
	SessionIdle time.Duration
}

// Mesh must exist here: pkg/transport names *Mesh in its stub signature.
type Mesh struct{}

func New(context.Context, Config) (*Mesh, error) { return nil, ErrNotCompiled }

// Listener returns a listener rather than nil, so a caller that ignores the
// error from New meets ErrNotCompiled in Accept instead of a nil dereference.
func (*Mesh) Listener() net.Listener { return deadListener{} }

func (*Mesh) DialContext(context.Context, ed25519.PublicKey) (net.Conn, error) {
	return nil, ErrNotCompiled
}

func (*Mesh) PublicKey() ed25519.PublicKey { return nil }

func (*Mesh) PeeringPeerIDs() []peer.ID { return nil }

func (*Mesh) Close() error { return nil }

type deadListener struct{}

func (deadListener) Accept() (net.Conn, error) { return nil, ErrNotCompiled }
func (deadListener) Close() error              { return nil }
func (deadListener) Addr() net.Addr            { return &net.UnixAddr{Net: "unix"} }
