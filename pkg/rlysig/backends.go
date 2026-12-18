//go:build relayalt

package rlysig

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// This file holds what the four backends in pkg/rlyback share: the record a
// labelled value becomes on a channel, the mailbox a backend collects
// candidates in, and the Await loop that judges them.
//
// It stays HERE, on the leaf side, while the backends themselves live in
// pkg/rlyback with the channel packages they ride. The reason is the judging.
// OpenFrame documents an obligation it cannot discharge — "THE CALLER MUST
// COMPARE the returned Frame.Label against the label the value was read from" —
// and inbox.claim below is where that comparison is actually made. Keeping the
// two in one package means the obligation and its enforcement are read
// together, and a fifth backend written in some other package gets the
// enforcement rather than re-deriving it. What the backends needed from this
// file is exported for that reason and for no other; nothing but a Signaler
// implementation has any use for Inbox, LastErr, Pump or Await.
//
// The judging lives here rather than in the caller because of what a backend is
// the only place to know. Await is handed a label and reads values from the
// place that label names; OpenFrame is handed a value and no label at all, so
// the comparison between the rendezvous a frame was READ FROM and the one
// sealed inside it — the comparison OpenFrame's doc demands and cannot make —
// has exactly one place it can be made. The same goes for preferring a fresh
// frame over a stale one: a dead drop normally holds a previous pairing's
// address alongside the current one, and only something that can look at both
// can take the right one. A backend that returned the first candidate it saw
// and let the caller sort it out would hand back the stale address roughly as
// often as the usable one.
//
// So a backend does hold the PSK, and opens frames to judge them. It still
// returns the sealed string rather than a Frame: the caller opens it again for
// the address, and nothing in a backend ever touches, logs or stores an address.

// Record is one labelled value as it appears on a channel: the rendezvous label
// in the clear beside the sealed frame.
//
// Its fields stay unexported because the only thing anything outside this
// package does with one is carry it from DecodeRecord to (*Inbox).Put. Those
// two are the whole door; a backend never reads a label or a value off a
// Record, which is the same discipline as never touching an address.
//
// The label travels beside the value because three of these four channels have
// no addressable slots to carry it for them. A dead drop can keep a folder per
// label; LoTS returns every payload that decrypts under one key, and a polling
// task and a Teams command each arrive as a single opaque string. Without the
// label there, Await would have nothing to compare the sealed label against,
// and the replant a frame's own label exists to catch would be undetectable.
//
// In the clear costs nothing. A Label names nobody and cannot be walked back to
// a peer (see Label), and every one of these channels encrypts the record again
// underneath — LoTS secretbox, the polling envelope, Teams' AES-GCM, the mesh's
// own session layer — so the label is not observable where the value is not
// either.
type Record struct {
	label string
	value string
}

// recordTag marks a payload as signaling rather than as whatever the channel
// normally carries. Two of the four channels are shared with the command path:
// a polling task and a Teams command both reach the agent as one opaque string
// that the executor would otherwise try to run. A record has to be recognisable
// before it is parsed, by the signaler and by the wiring that routes payloads
// between the two — that is what IsRecord is for.
//
// A fixed literal is normally a static cross-deployment marker worth avoiding,
// and this one is not an exception so much as out of reach: it sits inside each
// channel's own encryption, so it is never visible to anyone who could grep for
// it. The "1" is the record version, so a later framing change is an unparsed
// record rather than a misparsed one.
const recordTag = "rsg1"

// MaxRecordLen is the longest record any channel has to carry in one piece: the
// tag, the label, the two separators and a frame at MaxSealedLen. 178
// characters is the figure every backend's capacity test is measured against.
const MaxRecordLen = len(recordTag) + 1 + LabelLen + 1 + MaxSealedLen

// EncodeRecord builds the on-channel form of a labelled value. Spaces separate
// the fields because neither field can contain one — a label is hex and a
// sealed frame is unpadded base64url — so the parse needs no escaping and no
// length prefix.
func EncodeRecord(label, value string) string {
	return recordTag + " " + label + " " + value
}

// DecodeRecord parses a record. It returns ok == false for everything a shared
// channel also carries: a real command, prose, a half-written value, a record
// from a newer build, a value too long to have been one of ours. There is no
// error and nothing is logged, because on these channels a payload that is not
// a record is the common case and not a fault.
func DecodeRecord(s string) (Record, bool) {
	s = strings.TrimSpace(s)
	if len(s) > MaxRecordLen {
		return Record{}, false
	}
	tag, rest, ok := strings.Cut(s, " ")
	if !ok || tag != recordTag {
		return Record{}, false
	}
	label, value, ok := strings.Cut(rest, " ")
	if !ok {
		return Record{}, false
	}
	if _, err := decodeLabel(label); err != nil {
		return Record{}, false
	}
	if value == "" || len(value) > MaxSealedLen || strings.ContainsAny(value, " \t") {
		return Record{}, false
	}
	return Record{label: label, value: value}, true
}

// IsRecord reports whether a payload from a channel shared with the command
// path is a signaling record rather than something for the executor. The
// wiring that reads such a channel calls it to decide where a payload goes: a
// record to the signaler, anything else on its existing path. It answers only
// about the framing — whether the frame inside is ours, fresh and for the right
// rendezvous is Await's business.
func IsRecord(s string) bool {
	_, ok := DecodeRecord(s)
	return ok
}

// CheckRecord is every backend's Publish-side guard. The length check is the
// one that matters: MaxSealedLen is what these channels were chosen for
// carrying whole, and the one failure a backend cannot recover from is a value
// it would have to cut. SealFrame already refuses to produce one, so reaching
// here means the caller built the value some other way.
func CheckRecord(name, label, value string) error {
	if _, err := decodeLabel(label); err != nil {
		return err
	}
	if value == "" {
		return fmt.Errorf("rlysig: %s: nothing to publish at this rendezvous", name)
	}
	if len(value) > MaxSealedLen {
		return fmt.Errorf("rlysig: %s: value is %d characters, over the %d this channel carries whole", name, len(value), MaxSealedLen)
	}
	if strings.ContainsAny(value, " \t\r\n") {
		return fmt.Errorf("rlysig: %s: value contains whitespace, which the record framing uses as its separator", name)
	}
	return nil
}

// CheckPSK refuses a backend built without a PSK.
//
// Every backend needs the PSK to judge a candidate, so without one Await could
// only return whatever it found. For the LoTS backend it is worse than that:
// its channel key and its marker are both derived from what it is given, and a
// marker derived from nothing would be the same string in every deployment —
// the static, greppable marker pkg/lots removed on purpose.
func CheckPSK(name, psk string) error {
	if psk == "" {
		return fmt.Errorf("rlysig: %s: disabled — a PSK is required to judge a frame, and a channel derived from none would carry the same marker in every deployment", name)
	}
	return nil
}

// inboxCap bounds the candidates one backend holds. A channel hands back more
// than the one value wanted — a partner's retry, our own published record read
// back off a SaaS channel, another pairing's rendezvous — and those accumulate
// for as long as the process runs. Sixty-four is far more than any pairing
// produces and small enough that scanning it per Await costs nothing.
const inboxCap = 64

// Inbox is where a backend collects candidates until an Await claims one. It
// exists because what arrives and what is wanted do not line up: a value for
// another label may arrive while this label is being awaited, and consuming it
// would lose a frame a second Await is entitled to.
type Inbox struct {
	mu   sync.Mutex
	recs []Record

	// arrived is closed on every put and replaced, which broadcasts: every
	// waiter wakes, not just one. A single-slot signal would let one waiter
	// take the wakeup and leave another asleep next to a value meant for it.
	arrived chan struct{}
}

// NewInbox returns an empty inbox. Every backend builds exactly one, in its
// constructor.
func NewInbox() *Inbox {
	return &Inbox{arrived: make(chan struct{})}
}

// waiting returns the channel that closes on the next put. A caller takes it
// BEFORE it looks at the contents, so a value put between the look and the wait
// still wakes it.
func (b *Inbox) waiting() <-chan struct{} {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.arrived
}

// Put adds records and wakes every waiter. Exact duplicates are dropped: a
// channel that returns recent content returns the same value on every read, and
// without this the inbox would fill with copies of one record and push out the
// candidates that matter.
func (b *Inbox) Put(recs ...Record) {
	b.mu.Lock()
	added := false
	for _, r := range recs {
		if r.value == "" {
			continue
		}
		dup := false
		for _, have := range b.recs {
			if have == r {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		b.recs = append(b.recs, r)
		added = true
	}
	if n := len(b.recs) - inboxCap; n > 0 {
		b.recs = b.recs[n:]
	}
	if added {
		close(b.arrived)
		b.arrived = make(chan struct{})
	}
	b.mu.Unlock()
}

// claim returns the first candidate at label that is ours, readable, fresh and
// sealed for this very label, removing it. Candidates at label that fail any of
// those are removed too — a frame does not become ours or fresh by being looked
// at again — and nothing is logged for any of them: a label shared with other
// content yields foreign values as a matter of course. Candidates at other
// labels are left where they are for whoever is awaiting those.
func (b *Inbox) claim(label, psk string) (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	kept := b.recs[:0]
	var claimed string
	ok := false
	for _, r := range b.recs {
		if ok || r.label != label {
			kept = append(kept, r)
			continue
		}
		f, err := OpenFrame(r.value, psk, DefaultMaxAge)
		if err != nil {
			continue // not ours, unreadable, or past the window
		}
		if f.Label != label {
			// Ours, readable and fresh — and sealed for a different
			// rendezvous. It is another peer's allocation wearing this label,
			// which is the one thing OpenFrame cannot tell anyone.
			continue
		}
		claimed, ok = r.value, true
	}
	b.recs = kept
	return claimed, ok
}

// LastErr remembers the most recent read failure so a timeout can say why. A
// backend that failed every read for two minutes and one whose partner simply
// never published are the same silence otherwise, and they are fixed by
// different things. The zero value is ready: a backend holds one as a field.
type LastErr struct {
	mu  sync.Mutex
	err error
}

// Set records the most recent read failure. A backend calls it instead of
// returning the error, so the wait continues to the next tick.
func (l *LastErr) Set(err error) {
	l.mu.Lock()
	l.err = err
	l.mu.Unlock()
}

func (l *LastErr) get() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err
}

// Pump waits for the next thing a channel gives — a tick of the cadence it was
// handed, a payload from its feed, an inbound stream — and puts whatever
// arrived into the inbox. It returns an error only when it can no longer wait,
// which is the context ending.
//
// No implementation of it starts a timer. The cadence belongs to the loop the
// channel already runs; a backend that invented one would add a beacon the
// deployment did not ask for, on a channel chosen for not adding any.
type Pump func(ctx context.Context, arrived <-chan struct{}) error

// defaultAwaitTimeout is the bound for a caller that passed a non-positive
// timeout, following OpenFrame's precedent that a forgotten window becomes a
// default rather than an unbounded wait.
//
// DefaultMaxAge is the natural length for it. A pairing in progress publishes,
// waits one allocation's lifetime and gives up; a caller that wants to sit on a
// rendezvous for longer than that — waiting for a partner that will republish
// with a newer issue time — is making a real choice and should have to say so.
const defaultAwaitTimeout = DefaultMaxAge

// Await is the Signaler.Await every backend runs, and the method on each of
// them is a call to this with its own Pump. It claims first and waits second,
// so a value already on the channel is returned without waiting for a cadence;
// and it takes the wakeup channel before it claims, so a value arriving in
// between is not slept through.
//
// It starts no goroutine, so there is none to leak, and every wait it does is a
// select that includes the context.
func Await(ctx context.Context, name, label, psk string, timeout time.Duration, box *Inbox, last *LastErr, next Pump) (string, error) {
	if err := CheckPSK(name, psk); err != nil {
		return "", err
	}
	if _, err := decodeLabel(label); err != nil {
		return "", err
	}
	if timeout <= 0 {
		timeout = defaultAwaitTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	for {
		arrived := box.waiting()
		if v, ok := box.claim(label, psk); ok {
			return v, nil
		}
		if err := next(ctx, arrived); err != nil {
			return "", waitFailed(name, timeout, err, last.get())
		}
	}
}

// waitFailed turns the end of a wait into the error a caller reads. It
// distinguishes a cancelled wait from an elapsed one because the two mean
// opposite things: one is this process shutting down, the other is a partner
// that never published.
func waitFailed(name string, timeout time.Duration, cause, lastRead error) error {
	because := ""
	if lastRead != nil {
		because = fmt.Sprintf("; last read failed: %v", lastRead)
	}
	if errors.Is(cause, context.Canceled) {
		return fmt.Errorf("rlysig: %s: wait cancelled%s: %w", name, because, cause)
	}
	return fmt.Errorf("rlysig: %s: no frame for this rendezvous within %v%s: %w", name, timeout, because, cause)
}
