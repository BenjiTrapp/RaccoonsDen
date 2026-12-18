//go:build !relayalt

package rlysig

// WHAT THE RELAY SIGNALING DOES IN A BUILD WITHOUT THE TAG.
//
// Nothing untagged signals: no backend exists to publish through, so there is
// no rendezvous to derive, no frame to seal, and no record to put on a channel.
// Every entry point here therefore refuses rather than returning something a
// caller could mistake for a working one — a sealed frame nobody can open, a
// claimed value that is the empty string, a label that names a rendezvous no
// partner is reading.
//
// The one exported name that is genuinely USED in this build is the Signaler
// interface, and it is used as a type and not as a thing to call:
// rlymesh.Config has a Signaler field, so the untagged half of pkg/rlymesh has
// to be able to name the interface for its own Config stub to compile. That
// single field is why this package has an untagged half at all — pkg/rlycreds
// and pkg/rlyback, behind the same tag, have none, because nothing
// untagged-reachable names a type of theirs. pair_test.go's header carries the
// rule in full.

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestStubsReturnErrNotCompiled(t *testing.T) {
	ctx := context.Background()

	if n, err := NewNonce(); !errors.Is(err, ErrNotCompiled) || n != 0 {
		t.Errorf("NewNonce = (%d, %v), want (0, ErrNotCompiled)", n, err)
	}

	f := Frame{Label: "0123456789ab", Addr: "203.0.113.7:55105", Issued: time.Now(), Nonce: 7}
	if s, err := SealFrame(f, "a-psk"); !errors.Is(err, ErrNotCompiled) || s != "" {
		t.Errorf("SealFrame = (%q, %v), want (\"\", ErrNotCompiled)", s, err)
	}
	if got, err := OpenFrame("anything", "a-psk", time.Minute); !errors.Is(err, ErrNotCompiled) || got != (Frame{}) {
		t.Errorf("OpenFrame = (%+v, %v), want (zero Frame, ErrNotCompiled)", got, err)
	}

	if err := CheckRecord("deaddrop", "0123456789ab", "a-value"); !errors.Is(err, ErrNotCompiled) {
		t.Errorf("CheckRecord error = %v, want ErrNotCompiled", err)
	}
	if err := CheckPSK("deaddrop", "a-psk"); !errors.Is(err, ErrNotCompiled) {
		t.Errorf("CheckPSK error = %v, want ErrNotCompiled", err)
	}

	// Await is where a backend would block. It must refuse immediately and
	// with the sentinel, not wait out its timeout: a caller that got the
	// timeout error instead would read "my partner never published" from a
	// build that never listened.
	if v, err := Await(ctx, "deaddrop", "0123456789ab", "a-psk", time.Hour, NewInbox(), &LastErr{}, nil); !errors.Is(err, ErrNotCompiled) || v != "" {
		t.Errorf("Await = (%q, %v), want (\"\", ErrNotCompiled)", v, err)
	}
}

// The pure functions, which have no error to refuse with. Each must answer in
// the way that cannot be mistaken for a working one: an empty record is not a
// record, an empty label is refused by everything that takes one, and nothing
// a shared channel carries is one of ours because this build publishes none.
func TestThePureFunctionsAnswerNothing(t *testing.T) {
	if got := Label("a-psk", "12D3KooWAbc"); got != "" {
		t.Errorf("Label = %q, want \"\": a rendezvous nothing publishes at is not a rendezvous", got)
	}
	if got := EncodeRecord("0123456789ab", "a-value"); got != "" {
		t.Errorf("EncodeRecord = %q, want \"\": an encoded record this build cannot seal a frame for would be an empty envelope on a shared channel", got)
	}
	for _, s := range []string{"", "rsg1 0123456789ab a-value", "an ordinary command"} {
		if r, ok := DecodeRecord(s); ok || r != (Record{}) {
			t.Errorf("DecodeRecord(%q) = (%+v, %v), want (zero Record, false)", s, r, ok)
		}
		if IsRecord(s) {
			t.Errorf("IsRecord(%q) is true; this build publishes no records, so nothing on a shared channel is one of ours and the executor must get it unchanged", s)
		}
	}
}

// The collectors a backend would hold as fields. Nothing constructs a backend
// here, but the zero value of each is reachable the moment a caller declares
// one, so neither may panic and neither may accumulate.
func TestTheCollectorsAreInertAndNeverPanic(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("panicked: %v", r)
		}
	}()

	if b := NewInbox(); b != nil {
		t.Errorf("NewInbox = %v, want nil: there is no channel to collect candidates from", b)
	}
	for _, b := range []*Inbox{nil, {}} {
		b.Put(Record{}, Record{})
	}
	for _, l := range []*LastErr{nil, {}} {
		l.Set(errors.New("a read that failed"))
	}
}

// Nothing this half produces may name the technique: in an untagged build
// these sentinels are the only strings from this package that reach an
// artefact at all.
func TestTheStubErrorNamesNoAPI(t *testing.T) {
	for _, e := range []error{ErrNotCompiled, ErrNotOurs, ErrMalformed, ErrStale} {
		for _, bad := range []string{"teams.microsoft.com", "/api/authsvc/v1.0/authz/visitor", "/trap-exp/tokens"} {
			if strings.Contains(e.Error(), bad) {
				t.Errorf("%q contains %q", e, bad)
			}
		}
	}
}
