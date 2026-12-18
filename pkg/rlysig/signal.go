//go:build relayalt

// Package rlysig is the signaling data model for the relay transport: the
// interface a signaling backend implements, the rendezvous label two peers meet
// on, the sealed frame by which each tells the other its relayed address, and
// the record, inbox and Await loop that every backend judges candidates with.
//
// THE FOUR BACKENDS THEMSELVES ARE IN pkg/rlyback, not here, and that is a
// layering rule rather than a filing decision. Each of them rides a channel the
// deployment already runs — pkg/lots, pkg/polling, pkg/teamsc2 — and the first
// two import pkg/transport for its uTLS round-tripper. pkg/transport is where
// the transport over this signaling has to live, beside the sibling overlay
// transport it mirrors, so a channel package in this package's cone closes
// transport → rlymesh → rlysig → lots → transport: an import cycle, measured,
// not a style objection. So this package imports pkg/keyderiv and nothing else
// of ours, pkg/rlyback imports this one, and the arrow never runs back.
// deps_test.go asserts that rather than leaving it in this comment.
//
// What stayed is the frame and the judging. OpenFrame documents an obligation
// it cannot discharge — the caller must compare the label a value was read from
// against the one sealed inside it — and backends.go's inbox is where that
// comparison is made, so the obligation and its enforcement are read together
// and a fifth backend in some other package gets the enforcement rather than
// re-deriving it. Inbox, LastErr, Pump and Await are exported for that and for
// nothing else; nothing but a Signaler implementation has any use for them.
//
// The transport itself needs exactly one thing from signaling: one relayed
// address — a TURN server's public address and the port it allocated, about
// twenty characters. Everything here is shaped by keeping it that small. A
// sealed frame fits MaxSealedLen characters, which every low-bandwidth channel
// this project already has carries in one piece: a dead-drop entry in a SaaS
// folder, a LoTS payload, an HTTPS polling response, a single chat-message
// attribute. No chunking, no reassembly, no new framing in any backend. A frame
// that outgrew that bound would force a fragmentation layer into all four of
// them and give up the main advantage of signaling this way, so SealFrame
// enforces the bound rather than trusting it.
//
// Nothing in the frame names the host running the agent. The address it carries
// belongs to the relay, not to the peer; the label is derived, not literal; and
// the body is sealed, so a third party holding the storage learns neither who
// the peers are nor where they are.
//
// The whole package is behind the relayalt build tag, with the rest of the relay
// transport.
package rlysig

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"golang.org/x/crypto/nacl/secretbox"

	"internal/sync-mesh/pkg/keyderiv"
)

// Signaler is one way for two peers to exchange relayed addresses. A backend
// moves opaque strings between two labels, and it also judges them: it holds
// the PSK, opens each value it finds with OpenFrame, and compares the frame's
// own Label against the label it read the value from. That judging cannot live
// anywhere else — OpenFrame is handed a value and no label, so it cannot make
// the comparison, and a caller is handed a value and cannot know which label a
// backend read it from. So the caller receives one frame the backend has
// already judged to be ours, readable, fresh and sealed for this very
// rendezvous, or an error; never a candidate to sort out.
//
// What a backend still never does is touch an address. Await returns the sealed
// string, which the caller opens again for the address inside, so nothing in a
// backend reads, logs or stores a relayed address — but a captured backend
// configuration (a stolen SaaS token, a seized polling URL) now yields the
// rendezvous traffic AND, if the PSK was captured with it, the plaintext. The
// PSK is the whole secret, and a backend needs it to do its job.
//
// Implementations must be safe for concurrent use: a peer publishes its own
// address and awaits its partner's at the same time.
type Signaler interface {
	// Name identifies the backend in operator-facing output. It is a fixed,
	// non-secret word ("deaddrop", "polling"), not a derived identifier.
	Name() string

	// Publish writes addr — a SealFrame output, despite the name, since that is
	// the only thing worth putting on the wire — at label, replacing or adding
	// to whatever is already there. It returns when the value is durably
	// readable by the partner, or an error if it is not.
	//
	// IT CARRIES BOTH HALVES OF THE PAIRING. label is OUR OWN rendezvous, the
	// slot the value is written at; rdv is the PARTNER'S, the rendezvous this
	// publish is for and the one the answer will be awaited at. Both are here
	// because the two kinds of channel need different halves and only the
	// caller has both.
	//
	// A DEAD DROP needs label alone: each peer writes at its own slot and
	// reads the other's, so the three storage-backed backends ignore rdv
	// entirely and are documented as doing so. A POINT-TO-POINT CHANNEL needs
	// rdv: it hands the record to one peer rather than leaving it anywhere, so
	// it has to know which peer, and rdv is the only thing in the call that
	// can say — Label is a one-way derivation, so a peer cannot be recovered
	// from a label, and label names US in any case. A contract with label
	// alone leaves such a backend guessing, and the only label it would ever
	// see is the publisher's own.
	//
	// Publishing at rdv and dropping label is the symmetry that does not work:
	// both peers would then write the same slot and collide in every dead
	// drop.
	Publish(ctx context.Context, label string, rdv string, addr string) error

	// Await blocks until a value is readable at label and returns it, or returns
	// an error once timeout elapses. It must return a non-nil error whenever it
	// returns an empty string: a caller distinguishes "nothing yet" from "an
	// address" by the error, never by the string.
	//
	// A backend normally sees several values at one label — a previous
	// pairing's leftover, a partner's retry, another engagement's content on a
	// shared channel — and it is the only place that can tell which one is
	// wanted, because it is the only place that knows both the value and the
	// label it came from. So it opens each candidate with OpenFrame, whose
	// stale and not-ours answers exist for exactly that, and it compares the
	// returned Frame.Label against the label it read from, since OpenFrame
	// cannot. Everything that fails either check is dropped silently. What this
	// returns is the one value that passed both.
	Await(ctx context.Context, label string, timeout time.Duration) (string, error)
}

// Label is the opaque rendezvous key written into a third party's storage — a
// folder name, a file name, a query parameter, an attribute value.
//
// It is derived rather than literal because of where it ends up. A raw peer
// identifier sitting in a SaaS folder would be a stable identifier for one
// particular host, legible to anyone with access to that folder and without the
// PSK: it survives the pairing, it is the same string every time that host
// signals, and it ties together every engagement that host appears in. Derived
// under the PSK it is twelve characters of hex that name nobody, cannot be
// walked back to the peer ID, and differ between two deployments that happen to
// share a drop.
//
// Both peers compute it from the same PSK and the same peer ID, so no handshake
// is needed to agree on it.
func Label(psk, peerID string) string {
	return keyderiv.IDHex(psk, "rly-rdv:"+peerID, LabelLen)
}

const (
	// LabelLen is the length of a Label in hex characters. Twelve is 48 bits:
	// far too much for two labels in one deployment to collide, and short enough
	// to pass for an ordinary identifier in a filename or a query string.
	LabelLen = 12

	// MaxAddrLen caps Frame.Addr, and 56 is not a round number: it is the exact
	// point at which the single-piece property still holds. The sealed form is
	// base64url of 24 (secretbox nonce) + 16 (overhead) + 24 (fixed body) +
	// addrLen bytes, and RawURLEncoding needs 120 bytes or fewer to stay inside
	// MaxSealedLen = 160. 64 + 56 = 120 → exactly 160 characters, with nothing
	// to spare: 57 would be 162 and no channel could carry it whole. Raising
	// this without redoing that arithmetic breaks the property the whole design
	// rests on.
	//
	// Both address families fit, which is why the cap is not the measured IPv4
	// figure. A relay allocates IPv4 "a.b.c.d:port" in at most 21 characters,
	// but an IPv6 relayed address is ordinary — RFC 8656's
	// REQUESTED-ADDRESS-FAMILY asks for one — and bracketed "[v6]:port" runs to
	// 47, or further with a scope zone. A cap that fit only IPv4 would turn
	// every IPv6 allocation into an error that reads like a bug instead of an
	// address this frame cannot carry.
	MaxAddrLen = 56

	// MaxSealedLen is the longest sealed frame a backend must be able to carry
	// in one piece. It is the figure the design was settled on as fitting a
	// Teams message attribute, a LoTS payload and a polling response whole —
	// not a measurement taken here, since none of those channels is in this
	// package. SealFrame refuses to produce anything longer, so no backend ever
	// receives a frame it would have to cut; a backend whose own channel turns
	// out to carry less than this is the one that has to say so.
	MaxSealedLen = 160
)

// DefaultMaxAge is the freshness window for a frame, and the fallback when a
// caller passes a non-positive maxAge to OpenFrame.
//
// Two minutes is a bound on the relay allocation, not on the storage. A relay
// allocation lives minutes; a dead drop keeps what was written into it until
// something deletes it. So a previous pairing's address is still sitting there
// when the next pairing reads, and dialing it reaches an allocation that no
// longer exists. That is the ordinary case rather than the rare one, which is
// why the window is part of the frame rather than something a backend might
// remember to apply.
const DefaultMaxAge = 2 * time.Minute

// Frame is what one peer tells the other: an address to send to, when it was
// true, and which pairing it belongs to.
type Frame struct {
	// Label is the rendezvous this frame was published at, carried inside the
	// sealed body so that a consumer can learn which rendezvous the publisher
	// meant — which is not the same as the one it was read from.
	//
	// Nothing in this package enforces that they match. OpenFrame takes no
	// label and so cannot compare, which means a frame sealed for one peer's
	// label and replanted at another's opens cleanly: same PSK, fresh, valid
	// address. Carrying the label here is what makes that detectable at all;
	// the detection itself belongs to the caller, and the obligation is stated
	// on OpenFrame, which is what a backend author reads.
	Label string

	// Addr is the relayed transport address — the relay's own public address and
	// the port it allocated. Either family: IPv4 "a.b.c.d:port" or bracketed
	// IPv6 "[v6]:port", the form net.SplitHostPort reads and net.Dial takes. At
	// most MaxAddrLen characters.
	Addr string

	// Issued is when the publisher opened the allocation this address belongs
	// to. Carried to the second, which is all a two-minute window needs.
	Issued time.Time

	// Nonce distinguishes two pairings on one label. A second pairing started
	// while the first is still live, or an operator retrying after a failure,
	// puts two frames on the same label; without something to tell them apart
	// the two sides can pick different ones and cross-wire two allocations into
	// one session. NewNonce draws one.
	Nonce uint64
}

// The three outcomes a consumer has to be able to tell apart without reading the
// message. A backend reads every value at a label, most of which are not frames
// at all, so skipping quietly is the common path and logging is the exception:
//
//   - ErrNotOurs: it did not authenticate under this PSK. Somebody else's
//     content, or a tampered frame — secretbox cannot distinguish those, and
//     neither answer is worth a log line.
//   - ErrMalformed: it authenticated but could not be read as a frame. A
//     half-written value, or a peer on a newer frame version.
//   - ErrStale: a readable frame whose address is too old to dial.
var (
	ErrNotOurs   = errors.New("rlysig: not ours")
	ErrMalformed = errors.New("rlysig: malformed frame")
	ErrStale     = errors.New("rlysig: stale frame")
)

const (
	// frameVersion prefixes the sealed body so a future layout change is an
	// ErrMalformed at the consumer rather than a misread frame.
	frameVersion = 1

	// The sealed body is fixed-width apart from the address, so the largest
	// frame that can exist is the one with a MaxAddrLen address: version(1) +
	// label(6) + issued(8) + nonce(8) + addr length(1).
	bodyFixedLen = 1 + LabelLen/2 + 8 + 8 + 1

	secretboxNonceLen = 24
)

// sealKey derives this package's key. "rly-signal" is a new label beside the
// existing "lots-marker" and the rest of the schedule, deliberately not a reuse
// of any of them: pkg/lots' Channel.Recv returns every payload that decrypts
// under the LoTS key, so a signaling frame sharing that key would surface in the
// agent beacon's and the operator's read loops as an undecodable message. Giving
// signaling its own domain is what lets pkg/lots stay unmodified.
func sealKey(psk string) [32]byte {
	return keyderiv.Key32(psk, "rly-signal")
}

// frameEncoding is unpadded base64url. Unpadded and URL-safe so the sealed frame
// needs no escaping anywhere it goes — an HTML attribute, a URL query, a
// line-oriented dead drop — which is the other half of carrying it in one piece.
var frameEncoding = base64.RawURLEncoding

// NewNonce draws a Frame.Nonce from the system CSPRNG. Hand-picked nonces are
// how two concurrent pairings end up sharing one, which is the failure the field
// exists to prevent.
func NewNonce() (uint64, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, fmt.Errorf("rlysig: draw nonce: %w", err)
	}
	return binary.BigEndian.Uint64(b[:]), nil
}

// SealFrame encodes and seals f under the PSK, returning a string safe to put
// into any text-carrying channel as-is.
//
// It validates before it seals. Everything it refuses would otherwise be written
// into a third party's storage and sit there for the whole freshness window, so
// the publisher is told, where the mistake is fixable, rather than the consumer,
// where it is only observable. The MaxSealedLen check is the last of those: the
// field caps already imply it, and it is still asserted, because the one thing a
// backend cannot recover from is a frame too big for its channel.
func SealFrame(f Frame, psk string) (string, error) {
	label, err := decodeLabel(f.Label)
	if err != nil {
		return "", err
	}
	if err := checkAddr(f.Addr); err != nil {
		return "", err
	}
	if f.Issued.IsZero() {
		return "", errors.New("rlysig: frame has no issue time, so its address could never be judged fresh")
	}

	body := make([]byte, bodyFixedLen+len(f.Addr))
	body[0] = frameVersion
	copy(body[1:], label)
	binary.BigEndian.PutUint64(body[1+len(label):], uint64(f.Issued.Unix()))
	binary.BigEndian.PutUint64(body[1+len(label)+8:], f.Nonce)
	body[bodyFixedLen-1] = byte(len(f.Addr))
	copy(body[bodyFixedLen:], f.Addr)

	var nonce [secretboxNonceLen]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", fmt.Errorf("rlysig: draw secretbox nonce: %w", err)
	}
	key := sealKey(psk)
	out := make([]byte, secretboxNonceLen, secretboxNonceLen+len(body)+secretbox.Overhead)
	copy(out, nonce[:])
	sealed := frameEncoding.EncodeToString(secretbox.Seal(out, body, &nonce, &key))

	if len(sealed) > MaxSealedLen {
		return "", fmt.Errorf("rlysig: sealed frame is %d characters, over the %d a single-piece channel carries", len(sealed), MaxSealedLen)
	}
	return sealed, nil
}

// OpenFrame reverses SealFrame and refuses a frame older than maxAge. A
// non-positive maxAge means DefaultMaxAge, not "no bound": a caller that left
// the argument at its zero value has forgotten the window, and the one outcome
// that must not follow from forgetting it is an unbounded one.
//
// The freshness window is symmetric. A frame issued further ahead than maxAge
// cannot be aged at all — the two clocks are too far apart for the bound to mean
// anything in either direction — so it is refused as stale rather than treated
// as very fresh.
//
// It returns ErrNotOurs, ErrMalformed or ErrStale, which a caller tells apart
// with errors.Is; see those for which is which. Nothing here panics on a
// truncated or hostile input, and nothing here logs.
//
// THE CALLER MUST COMPARE the returned Frame.Label against the label the value
// was read from, and reject the frame if they differ. OpenFrame cannot do it:
// it is given no label, so it has no idea where the string came from. Every
// check it does make — authentication, version, address, freshness — passes for
// a frame that was sealed for one peer's rendezvous and replanted at another's,
// because such a frame is genuinely ours and genuinely fresh. It is simply
// about a different peer's allocation. A caller that skips the comparison dials
// peer A's relay allocation believing it to be peer B's, which is the same
// cross-wire Nonce exists to prevent, reached by a different route.
func OpenFrame(s, psk string, maxAge time.Duration) (Frame, error) {
	if maxAge <= 0 {
		maxAge = DefaultMaxAge
	}

	raw, err := frameEncoding.DecodeString(s)
	if err != nil {
		// Not even base64: an empty cell, prose, a response body that is not a
		// frame. Malformed rather than not-ours, because "ours" is a statement
		// about a key and this never got as far as one.
		return Frame{}, fmt.Errorf("%w: %d characters are not base64url", ErrMalformed, len(s))
	}
	if len(raw) < secretboxNonceLen+secretbox.Overhead+bodyFixedLen+1 {
		return Frame{}, fmt.Errorf("%w: %d bytes is shorter than any frame", ErrMalformed, len(raw))
	}

	var nonce [secretboxNonceLen]byte
	copy(nonce[:], raw[:secretboxNonceLen])
	key := sealKey(psk)
	body, ok := secretbox.Open(nil, raw[secretboxNonceLen:], &nonce, &key)
	if !ok {
		// Somebody else's content at a label we happen to share, or a frame of
		// ours that was altered in transit. secretbox cannot tell those apart,
		// and the caller's response to both is the same: skip it, silently.
		return Frame{}, ErrNotOurs
	}

	// Past this point the body authenticated under our key, so anything wrong
	// with it is our own writer's or a newer version's doing, not a stranger's.
	// The length is checked before anything is indexed, so a body shorter than
	// the fixed part cannot reach a read past its end.
	if len(body) < bodyFixedLen+1 {
		return Frame{}, fmt.Errorf("%w: body of %d bytes carries no address", ErrMalformed, len(body))
	}
	if body[0] != frameVersion {
		return Frame{}, fmt.Errorf("%w: frame version %d, this build speaks %d", ErrMalformed, body[0], frameVersion)
	}
	addrLen := int(body[bodyFixedLen-1])
	if addrLen == 0 || bodyFixedLen+addrLen != len(body) {
		return Frame{}, fmt.Errorf("%w: body declares a %d-byte address in %d bytes", ErrMalformed, addrLen, len(body)-bodyFixedLen)
	}

	f := Frame{
		Label:  hex.EncodeToString(body[1 : 1+LabelLen/2]),
		Addr:   string(body[bodyFixedLen:]),
		Issued: time.Unix(int64(binary.BigEndian.Uint64(body[1+LabelLen/2:])), 0),
		Nonce:  binary.BigEndian.Uint64(body[1+LabelLen/2+8:]),
	}
	if err := checkAddr(f.Addr); err != nil {
		return Frame{}, fmt.Errorf("%w: %v", ErrMalformed, err)
	}

	age := time.Since(f.Issued)
	if age > maxAge {
		return Frame{}, fmt.Errorf("%w: issued %v ago, past the %v window", ErrStale, age.Round(time.Second), maxAge)
	}
	if -age > maxAge {
		return Frame{}, fmt.Errorf("%w: issued %v in the future, further than the %v window", ErrStale, (-age).Round(time.Second), maxAge)
	}
	return f, nil
}

// decodeLabel turns a Label into the six bytes the body carries. It insists on
// lowercase because the body re-encodes lowercase: accepting uppercase would
// hand the consumer a Label that differs from the one the publisher set, and
// comparing it against the label it read from is the consumer's whole check.
func decodeLabel(label string) ([]byte, error) {
	if len(label) != LabelLen {
		return nil, fmt.Errorf("rlysig: label %q is %d characters, want %d", label, len(label), LabelLen)
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return nil, fmt.Errorf("rlysig: label %q is not lowercase hex", label)
		}
	}
	b, err := hex.DecodeString(label)
	if err != nil {
		return nil, fmt.Errorf("rlysig: label %q is not hex", label)
	}
	return b, nil
}

// checkAddr validates Frame.Addr at both ends. At the publishing end it keeps an
// address that could never be dialed out of a third party's storage; at the
// consuming end it keeps one out of a dial, since an authenticated frame is
// still only as good as what our own writer put in it.
func checkAddr(addr string) error {
	if addr == "" {
		return errors.New("rlysig: frame carries no address")
	}
	if len(addr) > MaxAddrLen {
		return fmt.Errorf("rlysig: address %q is %d characters, over the %d a frame carries whole; see MaxAddrLen for the budget it comes from", addr, len(addr), MaxAddrLen)
	}
	for i := 0; i < len(addr); i++ {
		// Printable, no space. A control character here would be a line break
		// in a dead-drop entry or a terminator in a chat attribute, which is
		// the framing this design exists not to need.
		if addr[i] <= ' ' || addr[i] > '~' {
			return fmt.Errorf("rlysig: address %q contains a non-printable character", addr)
		}
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("rlysig: address %q is not host:port", addr)
	}
	if host == "" {
		return fmt.Errorf("rlysig: address %q names no host", addr)
	}
	p, err := strconv.Atoi(port)
	if err != nil || p <= 0 || p > 65535 {
		return fmt.Errorf("rlysig: address %q has no usable port", addr)
	}
	return nil
}
