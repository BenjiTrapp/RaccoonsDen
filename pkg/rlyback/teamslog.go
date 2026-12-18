//go:build relayalt

package rlyback

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"internal/sync-mesh/pkg/rlysig"
	"internal/sync-mesh/pkg/teamsc2"
)

// CommandPoll hands this backend whatever has newly appeared in Teams' own
// local message log.
//
// THE REQUIRED WIRING IS A SHIM over the loop the rascal already runs
// (pkg/teamsc2's (*Reader).Run): that loop reads each message once and routes
// it by IsRecord — a signaling record to this backend, anything else onward on
// its existing path to the executor. Passing (*Reader).Poll as a method value
// instead is safe in exactly one case, and unsafe otherwise.
//
// The reason is that this backend consumes what it is given and has nowhere to
// put back what it cannot use. (*Reader).Poll de-duplicates on correlation id,
// so whichever consumer polls it first is the only one that ever sees a given
// message; and Await is the only thing here that polls, so passing Poll
// directly makes this backend eat every real operator command that lands inside
// an Await window — and read nothing at all outside one. That is command-channel
// data loss caused by the signaling layer, which is why it is not an option the
// wiring may pick freely.
//
// The one safe case is a log this backend is the sole consumer of: a deployment
// that carries signaling through Teams and runs its commands elsewhere, so
// there is no command to lose. A poll that returns payloads which are not
// records is evidence a deployment is not that case, and Await counts them and
// says so in its error rather than discarding them in silence.
type CommandPoll func(ctx context.Context) ([]teamsc2.Command, error)

// ErrInboundOnly is returned by the teamslog backend's Publish. It is a
// sentinel so a misconfiguration — an operator who selected this channel for a
// pairing that has to publish — fails loudly at the first attempt instead of
// looking like a partner that never answered.
var ErrInboundOnly = errors.New("rlyback: teamslog is inbound only")

// TeamsLogSignaler receives relayed addresses from Teams' own local message
// log, read off the disk of the host the agent runs on (pkg/teamsc2).
//
// It is the quietest of the four by a wide margin, and for a structural reason
// rather than a tuning one: the agent does not talk to Teams at all. Teams
// itself, a signed application the user is already running, fetches the message
// and writes it into its own cache; the agent reads that file. There is no
// request to shape, no interval to jitter and no destination to allow-list,
// because there is no network traffic — which is why its poll cadence can be
// seconds where every network channel's is tens of seconds.
//
// That same shape makes it one-way. The agent can read what Teams wrote; it
// cannot write a message back into Teams' cache and have it reach anyone, so
// Publish refuses rather than appearing to work. A pairing using this channel
// receives its partner's address here and publishes its own somewhere else.
type TeamsLogSignaler struct {
	psk     string
	poll    CommandPoll
	cadence <-chan time.Time
	box     *rlysig.Inbox
	last    rlysig.LastErr

	// eaten counts, for the life of this backend, the payloads a poll returned
	// that were not signaling records. Under the wiring CommandPoll requires it
	// stays at zero; above zero it is the count of operator commands this
	// backend has consumed and cannot hand back, and Await reports the rise
	// across its own wait. It is a running total rather than a per-wait counter
	// so two concurrent Awaits each read their own delta instead of clearing
	// each other's.
	eaten atomic.Uint64
}

// NewTeamsLogSignaler builds the teamslog backend.
//
// cadence is taken rather than made, like the LoTS backend's: pkg/teamsc2
// already runs a poll loop over these files and this reads on its tick. A nil
// cadence means this backend never reads.
func NewTeamsLogSignaler(psk string, poll CommandPoll, cadence <-chan time.Time) *TeamsLogSignaler {
	return &TeamsLogSignaler{psk: psk, poll: poll, cadence: cadence, box: rlysig.NewInbox()}
}

// Name identifies the backend in operator-facing output.
func (t *TeamsLogSignaler) Name() string { return "teamslog" }

// Publish always fails, with ErrInboundOnly.
//
// The alternative — accepting the call and doing nothing — would leave the
// partner waiting out its whole timeout on an address that was never going
// anywhere, and the operator reading that as an unreachable partner rather than
// as a channel chosen for a job it cannot do.
//
// Neither label is read, not even to validate: a channel that cannot write has
// nothing to validate for, and refusing on the rendezvous before refusing on
// the direction would report the smaller problem.
func (t *TeamsLogSignaler) Publish(_ context.Context, _ string, _ string, _ string) error {
	return fmt.Errorf("%w: the agent reads the local Teams message cache and cannot write into it, which is also why this channel sends nothing; publish on another backend", ErrInboundOnly)
}

// Await reads the log on each tick of the given cadence and returns the first
// frame at this label that is ours, fresh and sealed for this very label.
//
// Under the wiring CommandPoll requires, everything a poll returns is a
// signaling record, and the records for other labels or other deployments are
// skipped silently — ordinary, and not worth a word. A payload that is not a
// record at all is not ordinary here: it means this backend is reading a log
// shared with the command path, and it has just consumed an operator command
// that the Reader will not hand out again. That cannot be undone from inside
// this method, so it is counted and named in the error this wait fails with —
// the one channel this backend has for saying anything — rather than passing in
// silence. A wait that succeeds says nothing, which is the honest limit of
// reporting it this way: the fix is the wiring, not a louder error.
func (t *TeamsLogSignaler) Await(ctx context.Context, label string, timeout time.Duration) (string, error) {
	before := t.eaten.Load()
	v, err := rlysig.Await(ctx, t.Name(), label, t.psk, timeout, t.box, &t.last,
		func(ctx context.Context, arrived <-chan struct{}) error {
			select {
			case <-t.cadence:
				if t.poll == nil {
					t.last.Set(errors.New("rlyback: teamslog: no log poll was wired, so this backend cannot receive"))
					return nil
				}
				cmds, err := t.poll(ctx)
				if err != nil {
					t.last.Set(fmt.Errorf("rlyback: teamslog: read the message log: %w", err))
					// Not fatal, and deliberately not a reason to stop: a log
					// file that rotated or went unreadable mid-poll is ordinary,
					// and the commands this poll did return are still used.
				}
				var recs []rlysig.Record
				eaten := uint64(0)
				for _, c := range cmds {
					if rec, ok := rlysig.DecodeRecord(c.Cmd); ok {
						recs = append(recs, rec)
						continue
					}
					eaten++
				}
				if eaten > 0 {
					t.eaten.Add(eaten)
				}
				t.box.Put(recs...)
				return nil
			case <-arrived:
				// Another Await on this backend polled the log. Its poll
				// consumed those commands for good — the Reader returns each
				// message once — so what it found is all there is to look at.
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	if err != nil {
		if n := t.eaten.Load() - before; n > 0 {
			return "", fmt.Errorf("%w; this wait also consumed %d message(s) that are not signaling records and cannot be handed back, so this backend is polling a log shared with the command path — see CommandPoll for the wiring that avoids it", err, n)
		}
	}
	return v, err
}
