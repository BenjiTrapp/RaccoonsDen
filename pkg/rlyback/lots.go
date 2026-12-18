//go:build relayalt

package rlyback

import (
	"context"
	"fmt"
	"time"

	"internal/sync-mesh/pkg/keyderiv"
	"internal/sync-mesh/pkg/lots"
	"internal/sync-mesh/pkg/rlysig"
)

// LotsSignaler exchanges relayed addresses through a trusted site — the LoTS
// channel the deployment already beacons over (pkg/lots). Egress monitoring
// sees the same allow-listed SaaS API calls it already sees, and signaling adds
// no destination that was not already there.
//
// It rides the beacon's channel without sharing it, which is the whole shape of
// this backend. Channel.Recv returns every payload that decrypts under its key
// with no type discrimination, so a signaling frame posted on the beacon's
// channel would surface in the agent's and the operator's read loops as a
// message neither can parse. Giving signaling its own key and its own marker —
// by building a second Channel on the same backend with a derived PSK, see
// lotsSignalPSK — keeps the two apart with pkg/lots left exactly as it is.
type LotsSignaler struct {
	psk     string
	ch      *lots.Channel
	cadence <-chan time.Time
	box     *rlysig.Inbox
	last    rlysig.LastErr
}

// lotsSignalPSK derives the PSK the signaling channel is built with.
//
// It is a derived PSK rather than a derived key because pkg/lots derives both
// its envelope key and its marker from whatever PSK it is handed, and both have
// to differ from the beacon's: the key so neither channel's reader sees the
// other's payloads, the marker so a signaling post is not even extracted by the
// beacon's pattern. Handing pkg/lots a derived PSK gets both from one
// derivation and needs no change there.
func lotsSignalPSK(psk string) string {
	return keyderiv.IDHex(psk, "rly-signal-lots", 64)
}

// NewLotsSignaler builds the LoTS backend over a trusted-site backend — the
// same Slack, Sheets, Notion or Graph backend the beacon posts to, or a
// different one.
//
// cadence is the read cadence, and it is taken rather than made: the deployment
// already polls this SaaS on a jittered beacon interval, and a second,
// differently-timed series of reads against the same API is a second beacon
// signature for a defender to find. The caller passes the tick of the loop it
// already runs. A nil cadence means this backend never reads, which is what an
// operator who wired only the publishing half gets.
func NewLotsSignaler(psk string, backend lots.Backend, cadence <-chan time.Time) *LotsSignaler {
	return &LotsSignaler{
		psk:     psk,
		ch:      lots.NewChannel(backend, lotsSignalPSK(psk)),
		cadence: cadence,
		box:     rlysig.NewInbox(),
	}
}

// Name identifies the backend in operator-facing output. It is the channel
// family and not the backend's own Name(), which carries operator
// configuration — a workspace, a chat, a document id — that has no business in
// a status line.
func (l *LotsSignaler) Name() string { return "lots" }

// Publish posts the record as one sealed, marker-framed message. One message,
// not a thread: MaxSealedLen is what makes that possible, and a value over it
// is refused here rather than split.
//
// The partner's rendezvous is IGNORED, and that is this channel's shape rather
// than an omission. A trusted site is a dead drop: the record is left at our
// own label for whoever is awaiting there, and there is no addressee to put on
// it. Signaler.Publish says why the argument exists for the channel that does
// need one.
func (l *LotsSignaler) Publish(ctx context.Context, label string, _ string, addr string) error {
	if err := rlysig.CheckPSK(l.Name(), l.psk); err != nil {
		return err
	}
	if err := rlysig.CheckRecord(l.Name(), label, addr); err != nil {
		return err
	}
	if err := l.ch.Send(ctx, []byte(rlysig.EncodeRecord(label, addr))); err != nil {
		return fmt.Errorf("rlyback: lots: post the record: %w", err)
	}
	return nil
}

// Await reads the channel on each tick of the given cadence and returns the
// first frame at this label that is ours, fresh and sealed for this very label.
//
// A read returning nothing usable is the normal case, not an error: the
// partner may not have posted yet, and the channel also returns our own posted
// record and anything else that decrypts under this key. A read that fails
// outright is remembered rather than returned, so the wait continues to the
// next tick and a timeout can still say what went wrong.
func (l *LotsSignaler) Await(ctx context.Context, label string, timeout time.Duration) (string, error) {
	return rlysig.Await(ctx, l.Name(), label, l.psk, timeout, l.box, &l.last,
		func(ctx context.Context, arrived <-chan struct{}) error {
			select {
			case <-l.cadence:
				payloads, err := l.ch.Recv(ctx)
				if err != nil {
					l.last.Set(fmt.Errorf("rlyback: lots: read the channel: %w", err))
					return nil
				}
				var recs []rlysig.Record
				for _, p := range payloads {
					if rec, ok := rlysig.DecodeRecord(string(p)); ok {
						recs = append(recs, rec)
					}
				}
				l.box.Put(recs...)
				return nil
			case <-arrived:
				// Another Await on this backend read the channel. Its read
				// covers this one, since one read returns every payload at
				// every label, so there is no reason to wait for a tick of our
				// own to look at what it found.
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
}
