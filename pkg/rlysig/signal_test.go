//go:build relayalt

package rlysig

import (
	"errors"
	"math"
	"net"
	"strings"
	"testing"
	"time"
)

const (
	testPSK  = "correct horse battery staple"
	otherPSK = "a different engagement's psk"

	// Two base58btc ed25519 peer IDs, the shape a libp2p identity actually has.
	// The label derived from either must echo neither.
	testPeerID  = "12D3KooWGRYbjhhAQw6rTmEcSrMbqHHDvrdCCDVdtmSLqNvDmNkW"
	otherPeerID = "12D3KooWLNYkBpkJLPaFcVtsaUjQp8vLtKcaRDgKgRJdsjcjVduT"

	// testAddr is the shape the relay actually allocates: the TURN server's own
	// public address and the port it allocated for this peer. It names
	// Microsoft's relay, never the host running the agent.
	testAddr = "52.114.237.110:53916"

	// longestAddr is MaxAddrLen characters — the cap, not an address anyone
	// dials. The size assertion has to be made at the cap, because the cap is
	// what bounds the sealed length; asserting at the longest realistic value
	// would leave the top of the budget untested. A bracketed IPv6 host:port
	// reaches 47, so the remaining nine characters are reached with a scope
	// zone, which net.SplitHostPort reads as part of the host.
	longestAddr = "[2001:0db8:85a3:0000:0000:8a2e:0370:7334%vlan1234]:65535"

	// The two realistic shapes a relay allocates. Both families are ordinary —
	// RFC 8656's REQUESTED-ADDRESS-FAMILY asks for one — and the IPv6 forms are
	// what MaxAddrLen = 22 used to reject outright.
	testAddr6     = "[2603:1030:9:5::1]:3478"
	testAddr6Full = "[2001:0db8:85a3:0000:0000:8a2e:0370:7334]:65535"

	// minEcho is the shortest run of the peer ID the opacity check treats as an
	// echo. Below four characters a hex label coincidentally contains short
	// runs of any string, so a shorter bound would assert noise.
	minEcho = 4
)

func freshFrame(t *testing.T) Frame {
	t.Helper()
	return Frame{
		Label:  Label(testPSK, testPeerID),
		Addr:   testAddr,
		Issued: time.Now(),
		Nonce:  7,
	}
}

// mustSeal fails the test rather than returning, so every assertion below is
// about OpenFrame's behaviour and not about a seal that silently did nothing.
func mustSeal(t *testing.T, f Frame, psk string) string {
	t.Helper()
	s, err := SealFrame(f, psk)
	if err != nil {
		t.Fatalf("SealFrame(%+v): %v", f, err)
	}
	return s
}

// checkErrorHygiene holds for every error this package returns: a backend may
// log it, so it must carry the package prefix (so the source is obvious in a
// mixed log), must not name the module path (which is build-identifying), and
// must never contain a PSK.
func checkErrorHygiene(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	msg := err.Error()
	if !strings.HasPrefix(msg, "rlysig: ") {
		t.Errorf("error lacks the package prefix: %q", msg)
	}
	if strings.Contains(msg, "internal/sync-mesh") {
		t.Errorf("error leaks the module path: %q", msg)
	}
	for _, psk := range []string{testPSK, otherPSK} {
		if strings.Contains(msg, psk) {
			t.Errorf("error contains a PSK: %q", msg)
		}
	}
}

// classified reports whether err is one of the three outcomes a backend has to
// be able to tell apart without reading the message.
func classified(err error) bool {
	return errors.Is(err, ErrNotOurs) || errors.Is(err, ErrMalformed) || errors.Is(err, ErrStale)
}

func TestLabelIsOpaqueAndDerived(t *testing.T) {
	label := Label(testPSK, testPeerID)

	if len(label) != LabelLen {
		t.Errorf("Label(...) = %q, %d characters, want %d", label, len(label), LabelLen)
	}
	for _, r := range label {
		if !strings.ContainsRune("0123456789abcdef", r) {
			t.Errorf("Label(...) = %q contains %q, which is not lowercase hex", label, r)
		}
	}
	if again := Label(testPSK, testPeerID); again != label {
		t.Errorf("Label is not deterministic: %q then %q", label, again)
	}

	// The whole point of deriving the label. It is written into storage owned by
	// a third party; if it echoed the peer ID, that storage would hold a stable
	// identifier for one particular host, readable by anyone with access to the
	// folder and without the PSK.
	for _, id := range []string{testPeerID, strings.ToLower(testPeerID), otherPeerID} {
		l := Label(testPSK, id)
		for i := 0; i+minEcho <= len(id); i++ {
			for j := i + minEcho; j <= len(id); j++ {
				if strings.Contains(l, id[i:j]) {
					t.Errorf("Label(psk, %q) = %q echoes the peer ID substring %q", id, l, id[i:j])
				}
			}
		}
		// Nor may it name the mechanism: a literal run like "rly" in a third
		// party's folder is a cross-deployment marker to grep for.
		for _, word := range []string{"rly", "rdv", "relay", "turn"} {
			if strings.Contains(l, word) {
				t.Errorf("Label(psk, %q) = %q names the mechanism (%q)", id, l, word)
			}
		}
	}

	// Two PSKs over one peer ID must not meet on one label: two engagements
	// sharing a dead drop must not read each other's rendezvous.
	if a, b := Label(testPSK, testPeerID), Label(otherPSK, testPeerID); a == b {
		t.Errorf("two PSKs over one peer ID gave the same label %q", a)
	}
	// And one PSK over two peer IDs must not collide, or the label would not be
	// a rendezvous for a particular peer at all.
	if a, b := Label(testPSK, testPeerID), Label(testPSK, otherPeerID); a == b {
		t.Errorf("two peer IDs under one PSK gave the same label %q", a)
	}
}

// The design rests on one sealed frame fitting every low-bandwidth channel this
// project already has — a dead-drop entry, a LoTS payload, a polling response,
// a single chat-message attribute — whole, with no chunking and no new framing.
// If it stops fitting, every backend needs a fragmentation layer.  [Goal 3]
func TestSealedFrameFitsUncut(t *testing.T) {
	if len(longestAddr) != MaxAddrLen {
		t.Fatalf("longestAddr is %d characters, want MaxAddrLen = %d", len(longestAddr), MaxAddrLen)
	}

	// Worst case in every field at once: the longest address the frame accepts
	// and the largest nonce a uint64 holds. Everything else is fixed width, so
	// this is the largest frame that can exist.
	worst := Frame{
		Label:  Label(testPSK, testPeerID),
		Addr:   longestAddr,
		Issued: time.Now(),
		Nonce:  math.MaxUint64,
	}
	sealed := mustSeal(t, worst, testPSK)
	t.Logf("largest possible sealed frame: %d characters (bound %d): %s", len(sealed), MaxSealedLen, sealed)
	if len(sealed) > MaxSealedLen {
		t.Errorf("the largest sealed frame is %d characters, over the %d a single-piece channel carries", len(sealed), MaxSealedLen)
	}
	// Exactly the bound, not merely under it. MaxAddrLen is derived to land on
	// MaxSealedLen with nothing to spare, and pinning that here is what stops
	// the margin being eaten silently: a format change that still fits would
	// otherwise pass unnoticed, and a cap raised without redoing the arithmetic
	// would break the single-piece property this whole design rests on.
	if len(sealed) != MaxSealedLen {
		t.Errorf("the largest sealed frame is %d characters, not the %d MaxAddrLen = %d is derived to reach exactly; the format or a cap changed, so redo the arithmetic on MaxAddrLen", len(sealed), MaxSealedLen, MaxAddrLen)
	}

	typical := mustSeal(t, freshFrame(t), testPSK)
	t.Logf("typical sealed frame: %d characters: %s", len(typical), typical)
	if len(typical) > MaxSealedLen {
		t.Errorf("a typical sealed frame is %d characters, over the %d bound", len(typical), MaxSealedLen)
	}

	// Nothing about the sealed form may need escaping on the way into an HTML
	// attribute, a URL query or a line-oriented dead drop, or a backend would
	// have to add the framing this bound exists to avoid.
	for _, s := range []string{sealed, typical} {
		for _, r := range s {
			if !strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", r) {
				t.Errorf("sealed frame %q contains %q, which is not URL- and attribute-safe", s, r)
			}
		}
	}

	// The cap is enforced, not merely assumed: an address past it is refused at
	// publish time, where the caller can see it, rather than producing a frame
	// a channel then has to cut in half.
	tooLong := Frame{Label: worst.Label, Addr: longestAddr + "0", Issued: time.Now(), Nonce: 1}
	if _, err := SealFrame(tooLong, testPSK); err == nil {
		t.Errorf("SealFrame accepted a %d-character address, over MaxAddrLen = %d", len(tooLong.Addr), MaxAddrLen)
	} else {
		checkErrorHygiene(t, err)
	}
}

// A relay allocates IPv6 relayed addresses as ordinarily as IPv4 ones — RFC
// 8656's REQUESTED-ADDRESS-FAMILY asks for one — so the natural Task 7 call
// SealFrame(Frame{Addr: alloc.Relayed().String(), ...}) must not hard-error for
// a whole address family. The earlier MaxAddrLen = 22 rejected even the
// shortest realistic bracketed form, at 23 characters.
func TestFrameCarriesEitherAddressFamily(t *testing.T) {
	for _, addr := range []string{
		testAddr,                // IPv4, 20
		"255.255.255.255:65535", // the longest IPv4 form, 21
		testAddr6,               // the shortest realistic bracketed IPv6, 23
		testAddr6Full,           // the longest bracketed IPv6 without a zone, 47
		longestAddr,             // the cap itself, 56
	} {
		want := Frame{Label: Label(testPSK, testPeerID), Addr: addr, Issued: time.Now(), Nonce: 3}
		s, err := SealFrame(want, testPSK)
		if err != nil {
			t.Errorf("SealFrame with a %d-character address %q: %v", len(addr), addr, err)
			continue
		}
		if len(s) > MaxSealedLen {
			t.Errorf("address %q (%d characters) sealed to %d characters, over the %d bound", addr, len(addr), len(s), MaxSealedLen)
		}
		got, err := OpenFrame(s, testPSK, DefaultMaxAge)
		if err != nil {
			t.Errorf("OpenFrame of %q: %v", addr, err)
			continue
		}
		if got.Addr != addr {
			t.Errorf("address round-tripped as %q, want %q", got.Addr, addr)
		}
		// It has to come back in the form net.Dial takes, brackets and all, or
		// the dialer would have to reassemble it.
		if _, _, err := net.SplitHostPort(got.Addr); err != nil {
			t.Errorf("round-tripped address %q is not host:port: %v", got.Addr, err)
		}
		t.Logf("%-56q %2d characters -> %3d sealed", addr, len(addr), len(s))
	}
}

// A CHARACTERISATION, not a passing vulnerability. A frame sealed for one
// peer's label and replanted at another's opens cleanly here: it is genuinely
// ours, genuinely fresh, and carries a valid address — just a different peer's.
// OpenFrame takes no label and so cannot catch it. This test pins down what
// OpenFrame does and does not promise, and that the returned Frame.Label is the
// one thing that makes the replant detectable, so the caller's comparison has
// something to compare. The enforcement lives in every Task 7 backend, each
// with its own replant test.
func TestReplantedFrameOpensSoTheCallerMustCheckTheLabel(t *testing.T) {
	mine := Label(testPSK, testPeerID)
	theirs := Label(testPSK, otherPeerID)
	if mine == theirs {
		t.Fatalf("both peers derived the label %q; this test is not testing two rendezvous", mine)
	}

	// Published by peer A at its own label, then lifted and dropped at peer B's
	// — a swapped filename in a shared folder, or a deliberate move by someone
	// who holds the drop and the PSK.
	sealed := mustSeal(t, Frame{Label: mine, Addr: testAddr, Issued: time.Now(), Nonce: 11}, testPSK)

	got, err := OpenFrame(sealed, testPSK, DefaultMaxAge)
	if err != nil {
		t.Fatalf("the replanted frame did not open, so this test no longer characterises OpenFrame: %v", err)
	}

	// The whole point: every check OpenFrame makes passes. If this ever starts
	// failing, OpenFrame has gained a label check and both doc comments and the
	// Task 7 enforcement need revisiting.
	if got.Addr != testAddr {
		t.Errorf("replanted frame opened with address %q, want %q", got.Addr, testAddr)
	}

	// And the one thing that makes it detectable. A caller that read this value
	// at `theirs` compares got.Label against `theirs`, sees `mine`, and refuses
	// — otherwise it dials peer A's allocation believing it to be peer B's.
	if got.Label != mine {
		t.Errorf("replanted frame opened with label %q, want the label it was sealed for, %q", got.Label, mine)
	}
	if got.Label == theirs {
		t.Errorf("replanted frame opened with the label it was read from, %q; a caller comparing against it could never detect the replant", theirs)
	}
}

// A previous pairing's address survives in a dead drop, and a relay allocation
// does not: without a freshness bound the next pairing reads the stale address
// and dials an allocation that no longer exists. That is the normal case, not
// the rare one, so OpenFrame fails closed.  [Review Focus 2]
func TestOpenFrameRejectsAStaleFrame(t *testing.T) {
	stale := freshFrame(t)
	stale.Issued = time.Now().Add(-DefaultMaxAge - time.Second)
	s := mustSeal(t, stale, testPSK)

	_, err := OpenFrame(s, testPSK, DefaultMaxAge)
	if !errors.Is(err, ErrStale) {
		t.Fatalf("OpenFrame on a frame older than DefaultMaxAge: err = %v, want ErrStale", err)
	}
	if errors.Is(err, ErrNotOurs) || errors.Is(err, ErrMalformed) {
		t.Errorf("a stale frame also classified as not-ours or malformed: %v", err)
	}
	checkErrorHygiene(t, err)

	// A caller that forgot the parameter must not get an unbounded window: the
	// zero value falls back to DefaultMaxAge rather than to "never stale".
	if _, err := OpenFrame(s, testPSK, 0); !errors.Is(err, ErrStale) {
		t.Errorf("OpenFrame with maxAge 0 accepted a stale frame: err = %v", err)
	}
	if _, err := OpenFrame(s, testPSK, -time.Hour); !errors.Is(err, ErrStale) {
		t.Errorf("OpenFrame with a negative maxAge accepted a stale frame: err = %v", err)
	}

	// A frame claiming to come from the future cannot be aged at all, so the
	// window is symmetric: beyond it the two clocks are too far apart for the
	// freshness bound to mean anything in either direction.
	future := freshFrame(t)
	future.Issued = time.Now().Add(DefaultMaxAge + time.Minute)
	if _, err := OpenFrame(mustSeal(t, future, testPSK), testPSK, DefaultMaxAge); !errors.Is(err, ErrStale) {
		t.Errorf("OpenFrame accepted a frame issued %v in the future: err = %v", DefaultMaxAge+time.Minute, err)
	}

	// The other direction, or the test above would pass on a function that
	// rejected everything. A fresh frame round-trips every field.
	want := freshFrame(t)
	got, err := OpenFrame(mustSeal(t, want, testPSK), testPSK, DefaultMaxAge)
	if err != nil {
		t.Fatalf("OpenFrame on a fresh frame: %v", err)
	}
	if got.Label != want.Label {
		t.Errorf("Label round-tripped as %q, want %q", got.Label, want.Label)
	}
	if got.Addr != want.Addr {
		t.Errorf("Addr round-tripped as %q, want %q", got.Addr, want.Addr)
	}
	if got.Nonce != want.Nonce {
		t.Errorf("Nonce round-tripped as %d, want %d", got.Nonce, want.Nonce)
	}
	// Issued is carried to the second, which is all a two-minute window needs.
	if got.Issued.Unix() != want.Issued.Unix() {
		t.Errorf("Issued round-tripped as %d, want %d (unix seconds)", got.Issued.Unix(), want.Issued.Unix())
	}
}

// A backend reads every entry in a shared folder, most of which belong to
// someone else. "Not ours" has to be its own answer so the backend skips
// quietly, instead of logging a parse failure for every foreign file.
func TestOpenFrameRejectsAWrongPSK(t *testing.T) {
	s := mustSeal(t, freshFrame(t), testPSK)

	_, err := OpenFrame(s, otherPSK, DefaultMaxAge)
	if !errors.Is(err, ErrNotOurs) {
		t.Fatalf("OpenFrame under the wrong PSK: err = %v, want ErrNotOurs", err)
	}
	if errors.Is(err, ErrMalformed) {
		t.Errorf("a foreign frame classified as malformed, which a backend would log: %v", err)
	}
	if errors.Is(err, ErrStale) {
		t.Errorf("a foreign frame classified as stale: %v", err)
	}
	checkErrorHygiene(t, err)

	// A frame of ours with one character of the ciphertext flipped is equally
	// not ours: secretbox authenticates, so tampering is indistinguishable from
	// a foreign payload and must not be read as a frame.
	flipped := []byte(s)
	if flipped[len(flipped)-1] == 'A' {
		flipped[len(flipped)-1] = 'B'
	} else {
		flipped[len(flipped)-1] = 'A'
	}
	if _, err := OpenFrame(string(flipped), testPSK, DefaultMaxAge); err == nil {
		t.Error("OpenFrame accepted a frame with a flipped ciphertext character")
	} else if !classified(err) {
		t.Errorf("a tampered frame is unclassifiable: %v", err)
	} else {
		checkErrorHygiene(t, err)
	}
}

// A second pairing while the first is still live, or an operator retrying, must
// not cross-wire two relay allocations into one session.  [Review Focus 3]
func TestNonceDistinguishesTwoPairings(t *testing.T) {
	label := Label(testPSK, testPeerID)
	first := Frame{Label: label, Addr: "52.114.237.110:53916", Issued: time.Now(), Nonce: 1}
	second := Frame{Label: label, Addr: "52.114.237.110:49001", Issued: time.Now(), Nonce: 2}

	a, b := mustSeal(t, first, testPSK), mustSeal(t, second, testPSK)

	// Comparing a against b would prove nothing: secretbox takes a fresh random
	// nonce per seal, so two seals of one identical frame also differ. What has
	// to hold is that the consumer recovers the nonce it was sent, still paired
	// with the right address.
	ga, err := OpenFrame(a, testPSK, DefaultMaxAge)
	if err != nil {
		t.Fatalf("OpenFrame on the first pairing: %v", err)
	}
	gb, err := OpenFrame(b, testPSK, DefaultMaxAge)
	if err != nil {
		t.Fatalf("OpenFrame on the second pairing: %v", err)
	}
	if ga.Nonce != first.Nonce || ga.Addr != first.Addr {
		t.Errorf("first pairing opened as nonce %d addr %q, want %d / %q", ga.Nonce, ga.Addr, first.Nonce, first.Addr)
	}
	if gb.Nonce != second.Nonce || gb.Addr != second.Addr {
		t.Errorf("second pairing opened as nonce %d addr %q, want %d / %q", gb.Nonce, gb.Addr, second.Nonce, second.Addr)
	}
	if ga.Nonce == gb.Nonce {
		t.Errorf("both pairings opened with nonce %d; the consumer cannot tell them apart", ga.Nonce)
	}
	// Both sit on one label, so the label alone cannot separate them. That is
	// exactly why the nonce is in the frame.
	if ga.Label != gb.Label {
		t.Errorf("the two pairings have different labels %q and %q; this test is not testing one label", ga.Label, gb.Label)
	}

	// Two seals of one frame must differ, because a reused secretbox nonce
	// would leak the XOR of two frames to anyone holding the folder.
	if x, y := mustSeal(t, first, testPSK), mustSeal(t, first, testPSK); x == y {
		t.Error("two seals of one frame are byte-identical; the secretbox nonce is not fresh per seal")
	}

	// NewNonce is what keeps an operator's retry from reusing a live pairing's
	// nonce by hand.
	seen := map[uint64]bool{}
	for i := 0; i < 64; i++ {
		n, err := NewNonce()
		if err != nil {
			t.Fatalf("NewNonce: %v", err)
		}
		if seen[n] {
			t.Errorf("NewNonce repeated %d within 64 draws", n)
		}
		seen[n] = true
	}
}

// A dead-drop entry can be read while it is being written, and a polling
// response can be cut off mid-body. Every prefix has to produce a classified
// error rather than a panic or a half-read frame.
func TestOpenFrameRejectsTruncatedInput(t *testing.T) {
	s := mustSeal(t, freshFrame(t), testPSK)

	for i := 0; i < len(s); i++ {
		got, err := OpenFrame(s[:i], testPSK, DefaultMaxAge)
		if err == nil {
			t.Errorf("OpenFrame accepted the %d-character prefix as %+v", i, got)
			continue
		}
		if !classified(err) {
			t.Errorf("the %d-character prefix gave an unclassifiable error: %v", i, err)
		}
		checkErrorHygiene(t, err)
	}

	// The other shapes a channel hands back when nothing or the wrong thing is
	// there: an empty cell, whitespace, prose, something short but well-formed,
	// and a frame with trailing junk appended by a sloppy writer.
	for _, bad := range []string{
		"",
		" ",
		"\n",
		"Sorry, this item no longer exists.",
		"AAAA",
		strings.Repeat("A", MaxSealedLen),
		s + "AAAA",
		"AAAA" + s,
		s[:len(s)/2] + s[:len(s)/2],
	} {
		got, err := OpenFrame(bad, testPSK, DefaultMaxAge)
		if err == nil {
			t.Errorf("OpenFrame(%q) returned no error, opened as %+v", bad, got)
			continue
		}
		if !classified(err) {
			t.Errorf("OpenFrame(%q) gave an unclassifiable error: %v", bad, err)
		}
		checkErrorHygiene(t, err)
	}
}
