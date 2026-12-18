//go:build relayalt

package rlyback

import (
	"context"
	"errors"
	"fmt"
	"time"

	"internal/sync-mesh/pkg/rlysig"
)

// ResultSubmit hands one payload to the agent's existing result frame, to go up
// on its next poll. It is injected for the same reason the feed below is: the
// agent has exactly one polling client, with one jittered cadence and one
// queue, and a backend that built a second one would double the beacon rate of
// the channel it is riding.
//
// The wiring wraps the client's own result queue in this — a correlation id and
// (*polling.Client).SendResult — so nothing about the polling client's shape
// reaches this package.
type ResultSubmit func(ctx context.Context, payload string) error

// PollingSignaler exchanges relayed addresses on the HTTPS polling channel's
// existing task and result frames (pkg/polling).
//
// It carries no HTTP of its own. The agent already polls on a jittered,
// human-shaped cadence, and signaling rides what that loop already fetches and
// submits: an inbound record arrives as a task payload, an outbound one goes up
// as a result payload. So the channel's observable behaviour — request rate,
// endpoints, verb mix, TLS fingerprint — is unchanged by signaling, which is
// the reason to ride it rather than open anything.
//
// The two directions are not symmetric on this channel and that is the
// channel's own shape: a task comes down from the controller and a result goes
// up to it, so two agents signal through the controller rather than to each
// other.
type PollingSignaler struct {
	psk    string
	feed   <-chan string
	submit ResultSubmit
	box    *rlysig.Inbox
	last   rlysig.LastErr
}

// NewPollingSignaler builds the polling backend.
//
// feed carries the payloads the agent's poll loop has already received and
// recognised as signaling records (IsRecord), so this backend reads on the poll
// loop's cadence by construction: it has nothing to poll and no timer. A nil
// feed means this backend never receives, and a nil submit that it cannot
// publish; an operator who wired one half gets a clear error from the other and
// not a silence.
func NewPollingSignaler(psk string, feed <-chan string, submit ResultSubmit) *PollingSignaler {
	return &PollingSignaler{psk: psk, feed: feed, submit: submit, box: rlysig.NewInbox()}
}

// Name identifies the backend in operator-facing output.
func (p *PollingSignaler) Name() string { return "polling" }

// Publish queues the record as a result payload, to leave on the next poll.
//
// The partner's rendezvous is IGNORED: a result payload goes up to whatever is
// reading the polling endpoint, which is a dead drop with a queue in front of
// it and no addressee. Signaler.Publish says why the argument exists.
func (p *PollingSignaler) Publish(ctx context.Context, label string, _ string, addr string) error {
	if err := rlysig.CheckPSK(p.Name(), p.psk); err != nil {
		return err
	}
	if err := rlysig.CheckRecord(p.Name(), label, addr); err != nil {
		return err
	}
	if p.submit == nil {
		return errors.New("rlyback: polling: no result submitter was wired, so this backend cannot publish")
	}
	if err := p.submit(ctx, rlysig.EncodeRecord(label, addr)); err != nil {
		return fmt.Errorf("rlyback: polling: queue the record: %w", err)
	}
	return nil
}

// Await returns the first frame delivered at this label that is ours, fresh and
// sealed for this very label. It takes payloads from the feed as the poll loop
// delivers them; a payload that is not a record, or is a frame for another
// label, is kept or dropped without a log line.
func (p *PollingSignaler) Await(ctx context.Context, label string, timeout time.Duration) (string, error) {
	return rlysig.Await(ctx, p.Name(), label, p.psk, timeout, p.box, &p.last,
		func(ctx context.Context, arrived <-chan struct{}) error {
			select {
			case payload, ok := <-p.feed:
				if !ok {
					// A closed feed never delivers again. Without this the
					// receive would succeed instantly forever and the wait
					// would spin until the timeout instead of waiting out.
					p.last.Set(errors.New("rlyback: polling: the task feed is closed"))
					<-ctx.Done()
					return ctx.Err()
				}
				if rec, ok := rlysig.DecodeRecord(payload); ok {
					p.box.Put(rec)
				}
				return nil
			case <-arrived:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
}
