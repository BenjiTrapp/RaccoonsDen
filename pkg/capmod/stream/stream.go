// Package capmodstream is the CLIENT half of module delivery and nothing else.
// The serving half is capmodplan.NewServer in pkg/capmod/plan.
//
// Two boundaries decide where this code lives (R4, R22):
//
//   - Not in pkg/capmod/plan (R4 puts only the SERVER there): this is the agent's
//     side, so the agent links it. Delivery is operator-to-agent only. A peer
//     that could also SERVE modules would let one compromised agent push code at
//     its neighbours — a delivery channel that lingers becomes a second control
//     plane. So there is deliberately no stream handler registration in this
//     package or in pkg/capmod (a test parses the sources to pin that).
//   - Not in pkg/capmod (R22): this package needs libp2p and pkg/node, and
//     pkg/capmod is imported by every MODULE for Task, Result, the frame codec
//     and CallHost. Putting libp2p there made a trivial stand-in module go from
//     140 to 599 transitive packages: a plugin would carry the whole mesh stack
//     it was carved out of the agent to avoid. This is a leaf: the agent's
//     wiring imports it; pkg/capmod and modules never do, and a test asserts
//     pkg/capmod's graph has no libp2p and no pkg/node.
//
// Wire: the client opens a stream on ProtocolID(psk) and writes one JSON
// StreamRequest line, then closes its write side. The operator answers with
// exactly one frame (WriteFrame) holding the sealed blob, or with nothing at
// all — a plain close — if it will not serve that id.
package capmodstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"

	"internal/sync-mesh/pkg/capmod"
	"internal/sync-mesh/pkg/node"
)

// DefaultProtocolID is the no-PSK fallback. With a PSK set the real id is
// derived (see ProtocolID), so the literal is not a fixed string shared by every
// deployment.
const DefaultProtocolID = "/app/cm/1.0.0"

// ProtocolID returns the libp2p protocol id the delivery stream runs on, derived
// from the PSK as pkg/command does for its file-transfer protocol. A fixed id
// would let an observer attribute the framework and correlate separate
// deployments by the one string they all announce during protocol negotiation.
// The label keeps it distinct from the other channels derived from the same key.
//
// It calls node.DeriveProtocolID rather than re-deriving: a second copy of the
// derivation is the kind of thing that drifts, and a drifted id is a silent
// "operator not found". That links pkg/node, which is why this package is a
// leaf the agent imports and modules do not.
func ProtocolID(psk string) string {
	return node.DeriveProtocolID(psk, "capmod", DefaultProtocolID)
}

// StreamRequest is the header a client sends: one JSON object, newline
// terminated (json.Encoder), like pkg/command's FileHeader. It names a module
// and nothing else.
type StreamRequest struct {
	ID capmod.ModuleID `json:"id"`
}

// ErrNotDelivered is every way a fetch can fail once it is a well-formed
// request: a refusal, a cut-off stream, a missing handler (e.g. a different
// PSK), an unreachable operator, a stream that landed on the wrong peer, a
// context that ended. It is one error on purpose: the operator's reply to a
// request it will not serve is silence, and telling these apart would hand a
// peer an oracle about the deployment (R11). A caller that retries or falls
// back on "the operator did not deliver" matches this and nothing else.
//
// Two things may ride along: the caller's own context error (its timeout says
// nothing about the deployment), and the frame codec's verdict on the bytes
// (ErrFrameTooLarge, ErrShortFrame), which describes what the operator sent and
// nothing about keys. The envelope errors (ErrSealOpen, ErrBadSignature,
// ErrNotEnveloped, ErrWrongSigner, ErrEmptyModule) cannot occur here — this
// layer never opens a blob — and a test pins that none is matched.
//
// The one failure that is NOT this error is a request that was never valid
// (ErrNoModuleID). That is the caller's own bug, and retrying it against the
// operator would be wrong, so it is kept distinguishable on purpose. It reveals
// nothing to a peer: nothing was sent.
var ErrNotDelivered = errors.New("capmod: module not delivered")

// ErrNoModuleID: Fetch was called with an empty id. Nothing was sent.
var ErrNoModuleID = errors.New("capmod: no module id given")

// fetchTimeout bounds a fetch whose context has no deadline of its own, so a
// stalled operator cannot hold a goroutine and a stream open forever.
const fetchTimeout = 60 * time.Second

// StreamSource is the agent side of delivery: it pulls a sealed module from the
// one peer it was configured with. It implements Source.
//
// It returns the sealed blob untouched. It does not open, verify or inspect it;
// the Cache does that on every Get, and a Source is untrusted by design.
type StreamSource struct {
	h        host.Host
	pid      protocol.ID
	operator peer.ID
}

// NewStreamSource returns a Source that fetches over h from operator. It
// registers nothing on h: constructing one cannot make the host serve anything.
func NewStreamSource(h host.Host, psk string, operator peer.ID) *StreamSource {
	return &StreamSource{h: h, pid: protocol.ID(ProtocolID(psk)), operator: operator}
}

// Fetch asks the operator for module id.
//
// Only the configured operator may answer. The stream is opened to that peer ID
// and libp2p authenticates the remote, so a stream to someone else should not
// arise. The remote is checked anyway, BEFORE the request is written: this is
// the code that decides whose bytes may become an executable, and "the layer
// below is correct" is not a check. A request naming a module is not sent to a
// peer that is not the operator.
//
// A server with nothing to give for id closes without writing, which reads here
// as a refusal. An empty module is a valid frame and is not confused with it.
//
// Limitation: this authenticates the peer, not the bytes. Authenticity of the
// module is the Cache's job (signature, pinned signer), not this layer's.
func (s *StreamSource) Fetch(ctx context.Context, id capmod.ModuleID) ([]byte, error) {
	if id == "" {
		return nil, ErrNoModuleID
	}
	if ctx.Err() != nil {
		return nil, fail(ctx, nil)
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, fetchTimeout)
		defer cancel()
	}

	st, err := s.h.NewStream(ctx, s.operator, s.pid)
	if err != nil {
		return nil, fail(ctx, nil)
	}
	// ReadFrame has no context of its own, so the context resets the stream to
	// unblock it. Any exit before a whole frame was read also resets, rather than
	// leaving the operator holding a half-served stream.
	stop := context.AfterFunc(ctx, func() { _ = st.Reset() })
	defer stop()
	complete := false
	defer func() {
		if !complete {
			_ = st.Reset()
		}
	}()

	if st.Conn().RemotePeer() != s.operator {
		return nil, fail(ctx, nil)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = st.SetDeadline(dl)
	}
	if err := json.NewEncoder(st).Encode(StreamRequest{ID: id}); err != nil {
		return nil, fail(ctx, nil)
	}
	if err := st.CloseWrite(); err != nil {
		return nil, fail(ctx, nil)
	}

	blob, err := capmod.ReadFrame(st)
	if err != nil {
		return nil, fail(ctx, err)
	}
	complete = true
	_ = st.Close()
	return blob, nil
}

// fail collapses every failure to ErrNotDelivered, keeping a cause only if it is
// the caller's own context or the frame codec's verdict (see ErrNotDelivered).
// Anything else from the network layer, addresses and peer ids included, is
// dropped.
func fail(ctx context.Context, cause error) error {
	// The stream deadline is the context's deadline and can fire a moment before
	// the context itself reports Done, so a read that timed out may arrive here
	// with ctx.Err() still nil. Past the deadline is the context's timeout.
	if dl, ok := ctx.Deadline(); ok && ctx.Err() == nil && !time.Now().Before(dl) {
		return fmt.Errorf("%w: %w", ErrNotDelivered, context.DeadlineExceeded)
	}
	switch {
	case ctx.Err() != nil:
		return fmt.Errorf("%w: %w", ErrNotDelivered, ctx.Err())
	case errors.Is(cause, capmod.ErrFrameTooLarge):
		return fmt.Errorf("%w: %w", ErrNotDelivered, capmod.ErrFrameTooLarge)
	case errors.Is(cause, capmod.ErrShortFrame):
		return fmt.Errorf("%w: %w", ErrNotDelivered, capmod.ErrShortFrame)
	}
	return ErrNotDelivered
}

var _ capmod.Source = (*StreamSource)(nil)
