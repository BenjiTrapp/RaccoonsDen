//go:build relayalt

package rlyback

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"internal/sync-mesh/pkg/rlysig"
)

// Stream is one bidirectional byte channel to a peer: what Publish writes a
// record onto and what Handle reads one off. It is exactly the surface those
// two use — Handle calls Read, SetReadDeadline and Close, Publish calls Write,
// SetWriteDeadline and Close — and nothing wider.
//
// It is declared here instead of taking a net.Conn, which an earlier revision
// of this file called "the widest interface that does what this backend needs".
// That was wrong in the one direction that mattered. libp2p's network.Stream —
// the type these signatures exist to carry — embeds MuxedStream
// (go-libp2p/core/network/mux.go:58-110), which gives it Read, Write, Close and
// all three deadline setters but no LocalAddr and no RemoteAddr, so it does not
// satisfy net.Conn. A wiring that registered the handler the obvious way,
// host.SetStreamHandler(protocol.ID(protoID), func(s network.Stream) {
// sig.Handle(s) }), would not have compiled, and the mesh wiring would have had
// to write an adapter supplying two address methods this backend never calls.
//
// Both types satisfy this interface: network.Stream in a deployment, net.Conn
// in the tests, so net.Pipe still drives both halves. libp2p stays out of this
// package either way — the interface is structural, so nothing here imports it.
type Stream interface {
	io.ReadWriteCloser
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
}

// StreamOpener opens one stream to a peer on a protocol. It is injected, and
// the protocol identifier is passed in as a string, because this package cannot
// reach the mesh itself: pkg/node imports the transport that reaches this
// package, so an import of pkg/node from here would close a cycle. The wiring
// already imports both sides and supplies both — the derived protocol
// identifier (node.DeriveProtocolID(psk, "rly-sig", …)) and the opener that
// dials it.
type StreamOpener func(ctx context.Context, peerID, protoID string) (Stream, error)

// PeerForRendezvous resolves a partner's rendezvous label to the peer id whose
// id derives it, or says it cannot.
//
// It is injected for StreamOpener's reason and one more. The resolution can
// only run FORWARD — rlysig.Label is a one-way derivation, so the answer is
// found by deriving each peer this host knows and comparing — and the set of
// known peers is libp2p's peerstore, which this package may not import. So the
// mapping is the wiring's state and the search is the wiring's function; what
// this backend contributes is knowing WHICH label to ask about, which is the
// partner's rendezvous and arrives in Publish.
//
// The consequence is the channel's own limit rather than the resolution's and
// is stated at Publish: a partner this host has never heard of cannot be
// published to over a stream, because a peer we cannot name is one we have no
// stream to either.
type PeerForRendezvous func(rdv string) (string, error)

// MeshSignaler exchanges relayed addresses over the mesh the two peers are
// already on.
//
// That sounds circular — why signal over a working mesh connection at all? —
// and it is the most useful of the four. The relay transport is what a peer
// moves to when its direct paths are about to stop working: a network it is
// being carried into blocks everything but 443, an egress policy changes under
// it. Signaling over the connection that still works, while it still works, is
// how the move happens before the thing that forced it. A pairing that has no
// mesh connection left uses one of the other three.
//
// It is push in both directions, which is why it is the one backend with no
// cadence: Publish opens a stream and writes the record, and the partner's
// registered handler (Handle) receives it. There is nothing to poll and no
// timer anywhere in it.
//
// ONE OF THESE SERVES EVERY PAIRING. An earlier revision fixed the partner at
// construction, which made it per-partner where rlymesh.Config.Signaler is
// per-mesh, and the wiring in between had to recover the partner from the one
// label that never names one. The partner now arrives with each Publish, which
// is where it was all along.
type MeshSignaler struct {
	psk     string
	protoID string
	open    StreamOpener
	peerFor PeerForRendezvous
	box     *rlysig.Inbox
	last    rlysig.LastErr
}

// NewMeshSignaler builds the mesh backend.
//
// protoID is the PSK-derived protocol identifier the wiring derived and
// registered Handle on; this backend derives it and carries it through
// untouched. open dials one signaling stream and peerFor says which peer a
// partner's rendezvous belongs to — see PeerForRendezvous for why that search
// is the wiring's and not this package's. psk is used only to judge an inbound
// frame, never to derive anything and never written anywhere.
func NewMeshSignaler(psk, protoID string, open StreamOpener, peerFor PeerForRendezvous) *MeshSignaler {
	return &MeshSignaler{psk: psk, protoID: protoID, open: open, peerFor: peerFor, box: rlysig.NewInbox()}
}

// Name identifies the backend in operator-facing output.
func (m *MeshSignaler) Name() string { return "mesh" }

// streamTimeout bounds one record's write or read. It is a deadline on a
// connection, not a cadence: without it a partner that opens a stream and never
// writes holds a handler goroutine for as long as the process lives.
const streamTimeout = 15 * time.Second

// Publish opens one stream to the peer the rendezvous belongs to and writes
// the record on it.
//
// rdv — the partner's rendezvous, the one this publish is FOR — is what names
// the peer, and label is only what the record is written at. That is the whole
// of why Signaler.Publish carries both: on a dead drop the addressee does not
// exist, and here it is the only thing that matters.
//
// THIS CHANNEL CANNOT PUBLISH TO A PEER THIS HOST HAS NEVER HEARD OF, and the
// refusal says so. That is not a limitation of the resolution but of the
// channel: the record goes over a stream to the partner, so a partner we
// cannot name is one we have no stream to either. A pairing with a peer we
// only know from a dead drop uses one of the other three channels.
//
// The honest limit of a push channel is that this returns when the record is on
// the stream, not when the partner has read it. There is no acknowledgement
// byte: one would make Publish's promise exact, and it would also hang against
// a partner on a build that does not write it, which is the worse failure for
// something that runs during a transport migration.
func (m *MeshSignaler) Publish(ctx context.Context, label string, rdv string, addr string) error {
	if err := rlysig.CheckPSK(m.Name(), m.psk); err != nil {
		return err
	}
	if err := rlysig.CheckRecord(m.Name(), label, addr); err != nil {
		return err
	}
	if m.open == nil {
		return errors.New("rlyback: mesh: no stream opener was wired, so this backend cannot publish")
	}
	if m.peerFor == nil {
		return errors.New("rlyback: mesh: no rendezvous resolver was wired, so this backend cannot tell which peer a publish is for")
	}
	peerID, err := m.peerFor(rdv)
	if err != nil {
		return fmt.Errorf("rlyback: mesh: the peer this rendezvous belongs to: %w", err)
	}
	s, err := m.open(ctx, peerID, m.protoID)
	if err != nil {
		return fmt.Errorf("rlyback: mesh: open a signaling stream: %w", err)
	}
	defer s.Close()
	s.SetWriteDeadline(deadlineFrom(ctx))
	if _, err := io.WriteString(s, rlysig.EncodeRecord(label, addr)+"\n"); err != nil {
		return fmt.Errorf("rlyback: mesh: write the record: %w", err)
	}
	return nil
}

// Handle reads one record from an inbound signaling stream and closes it. The
// wiring registers it as the stream handler for the protocol identifier this
// backend was built with; it is the receiving half of another peer's Publish.
// It takes a Stream rather than a net.Conn so that
// host.SetStreamHandler(protocol.ID(protoID), func(s network.Stream) { sig.Handle(s) })
// compiles with no adapter — see Stream for why net.Conn could not do that.
//
// One record per stream, and then closed. The framing is a single line, so a
// stream that carries one record needs no length prefix and no reassembly, and
// a peer cannot hold a stream open between records.
//
// It reports nothing. A stream carrying something that is not a record is the
// ordinary case on any channel this design uses, and a handler that logged it
// would turn every stray stream into a log line on the agent.
func (m *MeshSignaler) Handle(s Stream) {
	defer s.Close()
	s.SetReadDeadline(time.Now().Add(streamTimeout))
	// MaxRecordLen + 2 leaves room for the newline and one byte beyond the
	// longest legal record, so an oversize record is read as oversize and
	// refused rather than cut down to something that parses.
	line, err := bufio.NewReader(io.LimitReader(s, int64(rlysig.MaxRecordLen)+2)).ReadString('\n')
	if err != nil && line == "" {
		return
	}
	rec, ok := rlysig.DecodeRecord(line)
	if !ok {
		return
	}
	m.box.Put(rec)
}

// Await returns the frame the partner pushed at this label, once one has been
// pushed that is ours, fresh and sealed for this very label.
func (m *MeshSignaler) Await(ctx context.Context, label string, timeout time.Duration) (string, error) {
	return rlysig.Await(ctx, m.Name(), label, m.psk, timeout, m.box, &m.last,
		func(ctx context.Context, arrived <-chan struct{}) error {
			// Nothing to poll: the handler puts what it receives, and this
			// waits for it to. The only cadence is the partner's.
			select {
			case <-arrived:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
}

// deadlineFrom honours the caller's deadline when it set one and otherwise
// bounds the write itself, so a stream write cannot block for longer than the
// caller was willing to wait or, failing that, than one record should take.
func deadlineFrom(ctx context.Context) time.Time {
	if dl, ok := ctx.Deadline(); ok {
		return dl
	}
	return time.Now().Add(streamTimeout)
}
