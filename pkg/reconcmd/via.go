package reconcmd

import (
	"context"
	"errors"
	"fmt"
	"net"

	"internal/sync-mesh/pkg/capmod"
	"internal/sync-mesh/pkg/lateral"
)

// Via is how a command reaches its target through an ordered chain of mesh
// peers (--via PEER[,PEER...]). The commands take it instead of a *node.Node
// because the thing that dials differs by where they run, and the commands must
// not know which:
//
//   - in the agent it is pkg/via over the node's libp2p host;
//   - in a delivered module it is the mesh.dial host service, which asks the
//     agent to do that same dial and relays the bytes.
//
// A nil *Via means there is no mesh to go through: --via is refused with the
// message the commands always gave.
type Via struct {
	// Dial opens a connection to addr through hops. hops[0] is the peer the
	// dial starts at, the last hop makes the real connection; the order is the
	// operator's and is never rearranged. hops is never empty.
	Dial func(ctx context.Context, hops []string, addr string) (net.Conn, error)

	// Validate, if set, rejects a chain before anything is dialled (the agent
	// uses it to decode the peer ids). A module cannot decode them without
	// libp2p, leaves it nil, and learns of a bad id from the host's answer to
	// the first dial, which happens before the target is contacted.
	Validate func(hops []string) error
}

// ErrNoMesh is what a --via gets when the command has no mesh to go through.
var ErrNoMesh = errors.New("--via requires a mesh node context (unavailable here)")

// SplitHops turns a comma-separated --via value into an ordered hop list.
// Spaces around a hop are trimmed and empty items are skipped, exactly as
// pkg/via.ParseHops does; an empty result is an error, as is a chain longer
// than the contract allows. It does not check that a hop is a peer id: only the
// host can.
func SplitHops(csv string) ([]string, error) {
	var out []string
	start := 0
	for i := 0; i <= len(csv); i++ {
		if i < len(csv) && csv[i] != ',' {
			continue
		}
		tok := csv[start:i]
		start = i + 1
		for len(tok) > 0 && tok[0] == ' ' {
			tok = tok[1:]
		}
		for len(tok) > 0 && tok[len(tok)-1] == ' ' {
			tok = tok[:len(tok)-1]
		}
		if tok != "" {
			out = append(out, tok)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("via: empty hop list")
	}
	if len(out) > capmod.MaxDialHops {
		return nil, fmt.Errorf("via: too many hops (%d > %d)", len(out), capmod.MaxDialHops)
	}
	return out, nil
}

// hops resolves a --via value. It returns (nil, nil) for no --via (a direct
// connection) and an error when a chain is asked for but there is no mesh or
// the chain is invalid.
func (v *Via) hops(csv string) ([]string, error) {
	if csv == "" {
		return nil, nil
	}
	if v == nil || v.Dial == nil {
		return nil, ErrNoMesh
	}
	hops, err := SplitHops(csv)
	if err != nil {
		return nil, err
	}
	if v.Validate != nil {
		if err := v.Validate(hops); err != nil {
			return nil, err
		}
	}
	return hops, nil
}

// smbDialer is lateral.SMBDialer for a chain, or nil for a direct dial. Each
// call opens its own connection.
func (v *Via) smbDialer(hops []string) lateral.SMBDialer {
	if len(hops) == 0 {
		return nil
	}
	return func(ctx context.Context, addr string) (net.Conn, error) {
		return v.Dial(ctx, hops, addr)
	}
}
