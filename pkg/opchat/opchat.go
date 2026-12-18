// Package opchat is the multi-operator collaboration plane: operator-to-operator
// text chat plus a live presence roster, carried over the mesh.
//
// It rides the SAME libp2p GossipSub instance as everything else but on its own
// dedicated, PSK-derived topic — the generic raw-JSON publish path (like
// pkg/node.ResilienceGossip's mesh-control channel), NOT the pkg/protocol wire
// codec. That keeps operator chatter off the command feed and out of the wire
// MessageType table entirely.
//
// TRUST / CONFIDENTIALITY MODEL (honest):
//   - AUTHENTICITY: every message is Ed25519-signed with the operator's private
//     key and verified against the build's baked operator public key set
//     (pkg/signing, comma-separated for multi-operator). So ONLY an authenticated
//     operator can post or appear present; a rascal (which holds no operator
//     private key) can relay the topic but can neither forge nor author chat.
//   - CONFIDENTIALITY (two layers):
//     (a) OPERATOR-ONLY chat content (H2): a chat's body is group-sealed to the
//     operator set — a fresh content key seals the text (secretbox) and is
//     wrapped to EACH trusted operator's X25519 key (derived from the baked
//     Ed25519 pubkeys) with an anonymous sealed box (ephemeral sender ⇒
//     forward secrecy). Rascals hold no operator private key, so although they
//     relay the topic they CANNOT decrypt chat. See pkg/opchat/groupcrypto.go
//     and signing.GroupRecipients/OwnX25519. Presence (who is online) is NOT
//     group-sealed — it stays rascal-visible (low sensitivity, and it avoids a
//     key-distribution chicken-and-egg).
//     (b) OUTER PSK seal: the whole message is additionally sealed with NaCl
//     secretbox under a PSK-derived key (label "opchat"), hiding even presence
//     and message framing from an OFF-mesh observer and keeping the channel
//     indistinguishable from the rest of the PSK-private GossipSub traffic. This
//     outer key FOLLOWS live mesh PSK rotation (M2): the rascal wires
//     protocol.SetRotationCallback → RotateSeal, so on rotate-psk opchat
//     re-derives the seal key from the new PSK and keeps the outgoing key openable
//     through the same grace window. The topic itself is PSK-derived and is NOT
//     re-joined on rotation — the shared documented rest-gap with the wire
//     envelope (see pkg/protocol/rotation.go).
//   - RESIDUAL: presence metadata (operator handles/KIDs, who is online) is readable
//     by any PSK holder incl. rascals — only chat CONTENT is operator-only. Chat is
//     delivered to trusted operators regardless of liveness (recipients are the baked
//     key set), but a node that receives a chat while NOT signed in cannot read it
//     and does not backfill after sign-in.
//
// A keyless (fail-closed) build cannot sign in, so signing.Verify rejects
// everything and the chat is effectively disabled — consistent with the rest of
// the framework's fail-closed operator-trust posture.
package opchat

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	pubsublib "github.com/libp2p/go-libp2p-pubsub"
	"golang.org/x/crypto/nacl/secretbox"

	"internal/sync-mesh/pkg/keyderiv"
	"internal/sync-mesh/pkg/logger"
	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/safego"
	"internal/sync-mesh/pkg/signing"
)

const (
	kindChat     = "chat"
	kindPresence = "presence"

	presenceInterval = 15 * time.Second // how often a signed-in operator beacons presence
	presenceTTL      = 45 * time.Second // roster entry expires after this without a beacon
	logCap           = 200              // ring-buffer size of retained chat messages
	seenCap          = 1024             // dedup set upper bound
	seenLowWater     = seenCap * 3 / 4  // evict oldest ids down to this when over cap (L5)
	maxTextLen       = 4096             // per-message text cap
	maxNameLen       = 64               // display-handle cap (roster/UI bloat guard, L4)
	maxOpLen         = 128              // node-id cap (a libp2p peer id is ~52 chars)
	maxEncLen        = 262144           // group-sealed body cap: base64(payload + per-operator wraps) (H2)
	nonceSize        = 24
	// Per-origin flood guard (L6): a single origin peer may have at most rlPerWindow
	// messages fully processed (incl. the Ed25519 verify) per rlWindow; excess is
	// dropped before the crypto. Sized far above legitimate traffic.
	rlPerWindow = 40
	rlWindow    = 10 * time.Second
	// clock-skew tolerance for the freshness check (replay/stale guard). pastSkew is
	// the replay window: a message older than this is rejected, so it also bounds how
	// long a captured message could be replayed before ID-dedup even matters. Kept
	// generous enough for real inter-host clock skew but far tighter than the old 60m
	// (L5).
	futureSkew = 120 * time.Second
	pastSkew   = 15 * time.Minute
)

// Msg is one operator-chat or presence message, JSON-encoded on the opchat topic.
type Msg struct {
	Kind string `json:"k"`             // kindChat | kindPresence
	ID   string `json:"id"`            // random per-message id (dedup / self-echo)
	Op   string `json:"op"`            // author's mesh node id (informational/display)
	KID  string `json:"kid"`           // author's OPERATOR KEY identity (signing.OperatorID) — the authenticated identity
	Name string `json:"n"`             // operator display handle
	Text string `json:"t,omitempty"`   // chat body — PLAINTEXT (local only; empty on the wire, carried in Enc)
	Enc  string `json:"enc,omitempty"` // chat body group-sealed to the operator set (H2); the wire form of a chat
	TS   int64  `json:"ts"`            // unix seconds (freshness)
	Sig  string `json:"sig,omitempty"` // base64 Ed25519 over signable()

	// Verified is a DISPLAY-ONLY flag: true when Name was resolved from the signing
	// key's registered label (signing.OperatorLabel) rather than the self-reported
	// handle (M1). It is NOT part of signable(), is never set before publish, and is
	// always RECOMPUTED from the authenticated KID in Snapshot — so a value smuggled
	// on the wire is ignored, never trusted.
	Verified bool `json:"verified,omitempty"`
}

// signable is the deterministic content signed/verified. It binds every field that
// carries identity or meaning — including KID, the operator key id — so a message is
// tied to a SPECIFIC operator key: valid() verifies the signature against the trusted
// key whose OperatorID == KID, not merely "some trusted key". A holder of a different
// operator key therefore cannot author under someone else's KID, and the id +
// timestamp binding prevents replay under a new identity. Both Text and the encrypted
// body Enc are bound: on the wire a chat carries Enc (Text empty), so signing over
// Enc authenticates the ciphertext to its author.
func (m *Msg) signable() []byte {
	return []byte(strings.Join([]string{
		m.Kind, m.ID, m.Op, m.KID, m.Name, m.Text, m.Enc, strconv.FormatInt(m.TS, 10),
	}, "|"))
}

// Presence is a roster entry: an operator seen recently on the topic. The roster is
// keyed by KID (the authenticated operator key identity), so an operator cannot
// occupy or hijack another's slot; Op/Name are informational/display only.
type Presence struct {
	Op       string `json:"op"`
	KID      string `json:"kid,omitempty"`
	Name     string `json:"name"`
	Verified bool   `json:"verified,omitempty"` // Name resolved from the key's registered label (M1), not self-reported
	LastSeen int64  `json:"last_seen"`
	Self     bool   `json:"self,omitempty"`
}

// Snapshot is the poll payload the web UI / controller reads.
type Snapshot struct {
	Topic    string     `json:"topic"`
	Signed   bool       `json:"signed"` // is this node an authenticated operator (can post)?
	Me       Presence   `json:"me"`
	Messages []Msg      `json:"messages"`
	Roster   []Presence `json:"roster"`
}

// OpChat is the per-node operator-chat channel. Every node runs one (so rascals
// relay the topic and transitively-connected operators can reach each other), but
// only a signed-in operator publishes chat/presence.
type OpChat struct {
	node   *node.Node
	topic  string
	sealed bool          // seal payloads (true whenever a PSK is set)
	keyFn  func() string // returns the operator private key (b64), or "" if not signed in

	// nameMu guards name. It is set once in New but SetName mutates it at runtime
	// (the `operator name` command), so every read goes through getName() to stay
	// race-free with the presence-beacon and chat/snapshot goroutines.
	nameMu sync.RWMutex
	name   string

	// keyMu guards the outer-seal key material, which rotates to follow the mesh
	// PSK rotation (M2). RotateSeal writes it from the protocol rotation callback;
	// seal/open read it on every publish/consume.
	keyMu      sync.RWMutex
	sealKey    [32]byte  // current secretbox key derived from the live PSK (label "opchat")
	sealPrev   [32]byte  // outgoing key, still openable during the rotation grace window
	sealPrevOK bool      // is sealPrev populated (a rotation happened)?
	sealGrace  time.Time // sealPrev is accepted for opening until this instant

	mu     sync.Mutex
	log    []Msg               // retained chat ring buffer
	seen   map[string]int64    // msg id -> ts, for dedup
	roster map[string]Presence // op id -> last-seen presence

	verifyRL *rateLimiter // per-origin flood guard, checked before the Ed25519 verify (L6)
}

// New builds the opchat channel. psk derives both the topic and the sealing key
// (empty psk = plaintext on a fixed topic, dev only). name is the operator's
// display handle (falls back to a short node id). keyFn is consulted on every
// publish so sign-in/sign-out is reflected live.
func New(n *node.Node, psk, name string, keyFn func() string) *OpChat {
	oc := &OpChat{
		node:     n,
		name:     strings.TrimSpace(name),
		keyFn:    keyFn,
		seen:     make(map[string]int64),
		roster:   make(map[string]Presence),
		verifyRL: newRateLimiter(rlPerWindow, rlWindow),
	}
	if psk != "" {
		// Own derivation (not node.DeriveTopic, which ignores its label arg under a
		// PSK and would collide with the main feed topic). Distinct label => distinct
		// topic; a second label gives the sealing key its own domain.
		oc.topic = "opchat/" + keyderiv.IDHex(psk, "opchat-topic", 16)
		oc.sealKey = keyderiv.Key32(psk, "opchat")
		oc.sealed = true
	} else {
		oc.topic = "opchat/1.0.0"
		// L3: without a PSK the outer seal is OFF — presence metadata (who is online,
		// handles/KIDs) and message framing travel in the clear on a fixed, well-known
		// topic to any on-path observer. Chat CONTENT is still group-sealed to the
		// operator set (H2), but this posture is dev-only. Warn loudly rather than
		// refuse (framework posture: warnings, not refusals); a real deployment must
		// set --psk / $MESH_PSK.
		logger.Warn("opchat: no PSK — operator presence/framing is UNSEALED on a fixed topic (dev only). Set --psk / $MESH_PSK for a private mesh; chat content stays operator-sealed regardless.")
	}
	if oc.name == "" {
		oc.name = shortID(n.ID().String())
	}
	return oc
}

// Topic returns the GossipSub topic this channel rides (PSK-derived under a PSK).
func (oc *OpChat) Topic() string { return oc.topic }

// Name returns this operator's configured display handle — the --op-name flag, or
// a short node id when that was left blank; never a secret (see the package trust
// model). This is the SELF-REPORTED handle; for the key-verified handle used in
// attribution, see ResolvedName. Safe to read after New.
func (oc *OpChat) Name() string { return oc.getName() }

// getName reads the current display handle under nameMu (SetName may mutate it).
func (oc *OpChat) getName() string {
	oc.nameMu.RLock()
	defer oc.nameMu.RUnlock()
	return oc.name
}

// SetName changes this operator's SELF-REPORTED display handle at runtime and, if
// signed in, immediately re-announces presence so the roster other operators see
// updates without waiting for the next beacon. It returns the RESOLVED handle
// (see ResolvedName) after the change and whether it is verified: for an operator
// whose signing key carries a registered label (M1) the key-bound label always
// wins, so the self-reported handle is overridden and the returned name will
// differ from what was requested — the caller should surface that. Never a secret.
func (oc *OpChat) SetName(name string) (string, bool, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", false, errors.New("empty handle")
	}
	if len(name) > maxNameLen {
		return "", false, fmt.Errorf("handle too long (max %d chars)", maxNameLen)
	}
	oc.nameMu.Lock()
	oc.name = name
	oc.nameMu.Unlock()
	// Beacon the new handle right away (a no-op when not signed in).
	oc.announcePresence()
	resolved, verified := oc.ResolvedName()
	return resolved, verified, nil
}

// ResolvedName returns this operator's display handle and whether it is VERIFIED —
// i.e. bound to the signing key. When signed in and the key's KID has a registered
// label (signing.OperatorLabel), that canonical label is returned (verified=true);
// otherwise the configured free-form --op-name handle (verified=false). Used to
// attribute notes/audit entries to a key-bound handle instead of a self-report
// (M1). Falls back gracefully when no label registry is baked.
func (oc *OpChat) ResolvedName() (string, bool) {
	if key := oc.keyFn(); key != "" {
		if kid, err := signing.OperatorIDForPrivate(key); err == nil {
			if label, ok := signing.OperatorLabel(kid); ok {
				return label, true
			}
		}
	}
	return oc.getName(), false
}

// resolveHandle maps an authenticated operator KID to the handle to DISPLAY, plus
// whether it is verified. A KID with a registered label always resolves to that
// label (verified) — overriding whatever self-reported name rode the wire — so an
// operator cannot present under a colleague's handle (M1). Without a registered
// label it falls back to the self-reported name (unverified), preserving today's
// behaviour when no label registry is baked.
func resolveHandle(kid, selfReported string) (string, bool) {
	if label, ok := signing.OperatorLabel(kid); ok {
		return label, true
	}
	return selfReported, false
}

// Start joins the topic and runs the consume + presence-beacon loops until ctx is
// cancelled.
func (oc *OpChat) Start(ctx context.Context) error {
	sub, err := oc.node.PubSub().Join(oc.topic)
	if err != nil {
		return fmt.Errorf("opchat: join %s: %w", oc.topic, err)
	}
	safego.Go("opchat-consume", func() { oc.consume(ctx, sub) })
	safego.Go("opchat-presence", func() { oc.presenceLoop(ctx) })
	return nil
}

// SendChat signs, seals and publishes a chat message, and records it locally
// (GossipSub does not echo our own publishes back to us). Only a signed-in
// operator may post.
func (oc *OpChat) SendChat(text string) error {
	key := oc.keyFn()
	if key == "" {
		return errors.New("not signed in: only an authenticated operator can post to the operator chat")
	}
	text = strings.TrimSpace(text)
	if text == "" {
		return errors.New("empty message")
	}
	if len(text) > maxTextLen {
		text = text[:maxTextLen]
	}
	kid, err := signing.OperatorIDForPrivate(key)
	if err != nil {
		return fmt.Errorf("opchat: derive operator identity: %w", err)
	}
	// H2: the body travels group-sealed to the operator set (Enc), never as
	// plaintext on the wire — so relaying rascals cannot read it.
	enc, err := groupSeal([]byte(text))
	if err != nil {
		return fmt.Errorf("opchat: group-seal: %w", err)
	}
	m := &Msg{Kind: kindChat, ID: randID(), Op: oc.node.ID().String(), KID: kid, Name: oc.getName(), Enc: enc, TS: time.Now().Unix()}
	if err := oc.sign(m, key); err != nil {
		return err
	}
	if err := oc.publish(m); err != nil {
		return err
	}
	// Record locally in the clear (GossipSub does not echo our own publishes): the
	// stored copy carries the plaintext Text for our own UI; Enc is dropped from it.
	local := *m
	local.Text = text
	local.Enc = ""
	oc.integrate(local, true)
	return nil
}

// Snapshot returns the current chat log + live roster (expired entries pruned)
// and whether this node can post.
func (oc *OpChat) Snapshot() Snapshot {
	oc.mu.Lock()
	defer oc.mu.Unlock()
	now := time.Now().Unix()

	msgs := make([]Msg, len(oc.log))
	copy(msgs, oc.log)
	for i := range msgs {
		msgs[i].Sig = "" // signatures are noise to the UI; drop from the poll payload
		msgs[i].Enc = "" // bodies are decrypted into Text before storage; never leak ciphertext
		// M1: resolve the DISPLAY handle from the authenticated KID. A registered
		// label overrides the self-reported Name and is marked verified — recomputed
		// here so any Verified/Name smuggled on the wire is ignored.
		msgs[i].Name, msgs[i].Verified = resolveHandle(msgs[i].KID, msgs[i].Name)
	}

	roster := oc.rosterLocked(now)
	key := oc.keyFn()
	signed := key != ""
	me := Presence{Op: oc.node.ID().String(), Name: oc.getName(), LastSeen: now, Self: true}
	if signed {
		// Stamp our own authenticated operator identity so the UI can match "self"
		// by KID (the same key we publish under), not the mutable node id/handle.
		if kid, err := signing.OperatorIDForPrivate(key); err == nil {
			me.KID = kid
			me.Name, me.Verified = resolveHandle(kid, oc.getName())
		}
	}
	return Snapshot{Topic: oc.topic, Signed: signed, Me: me, Messages: msgs, Roster: roster}
}

// ---- internals ----

func (oc *OpChat) presenceLoop(ctx context.Context) {
	// A short initial delay lets the GossipSub mesh form before the first beacon.
	t := time.NewTimer(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			oc.expireSealGrace(time.Now()) // drop a retired grace key once its window closes
			oc.announcePresence()
			t.Reset(presenceInterval)
		}
	}
}

func (oc *OpChat) announcePresence() {
	key := oc.keyFn()
	if key == "" {
		return // not an operator (or not signed in yet) — nothing to announce
	}
	kid, err := signing.OperatorIDForPrivate(key)
	if err != nil {
		logger.Debug("opchat: presence identity: %v", err)
		return
	}
	m := &Msg{Kind: kindPresence, ID: randID(), Op: oc.node.ID().String(), KID: kid, Name: oc.getName(), TS: time.Now().Unix()}
	if err := oc.sign(m, key); err != nil {
		logger.Debug("opchat: presence sign: %v", err)
		return
	}
	if err := oc.publish(m); err != nil {
		logger.Debug("opchat: presence publish: %v", err)
		return
	}
	oc.integrate(*m, true)
}

func (oc *OpChat) consume(ctx context.Context, sub *pubsublib.Subscription) {
	self := oc.node.ID()
	for {
		msg, err := sub.Next(ctx)
		if err != nil {
			return // ctx cancelled or subscription closed
		}
		from := msg.GetFrom()
		if from == self {
			continue // our own publish, already recorded locally
		}
		// L6: throttle per origin BEFORE any crypto (secretbox open + Ed25519 verify),
		// so a flooding insider cannot force unbounded signature checks. Dropped
		// silently — logging per drop would only amplify a flood.
		if !oc.verifyRL.allow(from.String()) {
			continue
		}
		raw := msg.GetData()
		if oc.sealed {
			pt, ok := oc.open(raw)
			if !ok {
				continue // not sealed under our PSK-derived key
			}
			raw = pt
		}
		var m Msg
		if err := json.Unmarshal(raw, &m); err != nil {
			continue
		}
		if !oc.valid(&m) {
			continue
		}
		if m.Kind == kindChat {
			// H2: decrypt the group-sealed body. Only a signed-in operator that is a
			// recipient can; a rascal (no operator key) relays the message at the
			// GossipSub layer but cannot read it, so it is dropped here.
			pt, ok := oc.decryptBody(&m)
			if !ok {
				continue
			}
			m.Text = pt
			m.Enc = "" // stored/displayed in the clear locally; drop the ciphertext
		}
		oc.integrate(m, false)
	}
}

// decryptBody opens a chat's group-sealed body using this node's signed-in
// operator key. Returns ok=false when not signed in (rascal) or not a recipient.
func (oc *OpChat) decryptBody(m *Msg) (string, bool) {
	key := oc.keyFn()
	if key == "" {
		return "", false
	}
	kid, err := signing.OperatorIDForPrivate(key)
	if err != nil {
		return "", false
	}
	pub, priv, err := signing.OwnX25519(key)
	if err != nil {
		return "", false
	}
	pt, ok := groupOpen(m.Enc, kid, pub, priv)
	if !ok {
		return "", false
	}
	return string(pt), true
}

// valid enforces shape, size, freshness and operator-signature authenticity.
func (oc *OpChat) valid(m *Msg) bool {
	if m.Kind != kindChat && m.Kind != kindPresence {
		return false
	}
	if m.ID == "" || m.Op == "" || m.KID == "" {
		return false
	}
	if len(m.Text) > maxTextLen || len(m.Name) > maxNameLen || len(m.Op) > maxOpLen || len(m.Enc) > maxEncLen {
		return false
	}
	// A chat on the wire carries its body group-sealed in Enc, never as plaintext
	// Text (H2). Reject a chat that lacks Enc or smuggles a plaintext Text.
	if m.Kind == kindChat && (m.Enc == "" || m.Text != "") {
		return false
	}
	now := time.Now().Unix()
	if m.TS > now+int64(futureSkew/time.Second) || m.TS < now-int64(pastSkew/time.Second) {
		return false // stale or implausibly future (replay guard)
	}
	// Authenticity WITH identity binding: the signature must verify under the ONE
	// trusted operator key whose OperatorID == m.KID — not merely "some trusted key".
	// This stops a holder of one operator key from authoring under another operator's
	// identity (see docs/MULTI_OPERATOR.md §3a H1). In a keyless build no trusted key
	// matches, so this returns false and the channel is disabled (fail-closed).
	return m.Sig != "" && signing.VerifyBy(m.KID, m.signable(), m.Sig)
}

func (oc *OpChat) integrate(m Msg, self bool) {
	oc.mu.Lock()
	defer oc.mu.Unlock()
	if _, ok := oc.seen[m.ID]; ok {
		return // duplicate (GossipSub can deliver more than once across paths)
	}
	oc.seen[m.ID] = m.TS
	oc.pruneSeenLocked()

	// Any message (chat or presence) refreshes the author's roster entry. Keyed by
	// KID (authenticated operator identity), NOT the self-declared node id — so an
	// operator cannot hijack another's slot by claiming their Op.
	if p, ok := oc.roster[m.KID]; !ok || m.TS >= p.LastSeen {
		oc.roster[m.KID] = Presence{Op: m.Op, KID: m.KID, Name: m.Name, LastSeen: m.TS, Self: self}
	}

	if m.Kind == kindChat {
		oc.log = append(oc.log, m)
		if len(oc.log) > logCap {
			oc.log = oc.log[len(oc.log)-logCap:]
		}
	}
}

// rosterLocked returns the live roster, pruning entries past presenceTTL. Caller
// holds oc.mu.
func (oc *OpChat) rosterLocked(now int64) []Presence {
	ttl := int64(presenceTTL / time.Second)
	out := make([]Presence, 0, len(oc.roster))
	for kid, p := range oc.roster {
		if now-p.LastSeen > ttl {
			delete(oc.roster, kid)
			continue
		}
		// M1: resolve the display handle from the (authenticated) roster KID; a
		// registered label wins over the stored self-reported name.
		p.Name, p.Verified = resolveHandle(p.KID, p.Name)
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Op < out[j].Op
	})
	return out
}

// pruneSeenLocked bounds the dedup set. It first drops entries older than the
// freshness window (those can no longer replay — valid() rejects them on TS), then,
// if still over cap, evicts the OLDEST ids down to a low-water mark (L5). This is a
// proper LRU-by-age eviction rather than the previous full wipe: a full reset would
// briefly forget ALL recent ids, opening a window in which a just-seen message could
// be re-integrated as a duplicate. Keeping the newest ids preserves replay protection
// exactly where it matters. Caller holds oc.mu.
func (oc *OpChat) pruneSeenLocked() {
	if len(oc.seen) <= seenCap {
		return
	}
	cutoff := time.Now().Unix() - int64(pastSkew/time.Second)
	for id, ts := range oc.seen {
		if ts < cutoff {
			delete(oc.seen, id)
		}
	}
	if len(oc.seen) <= seenCap {
		return
	}
	// Still over cap (a burst of in-window ids): evict the oldest until we reach the
	// low-water mark, keeping the most recent ids.
	type idTS struct {
		id string
		ts int64
	}
	entries := make([]idTS, 0, len(oc.seen))
	for id, ts := range oc.seen {
		entries = append(entries, idTS{id, ts})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].ts < entries[j].ts })
	for i := 0; i < len(entries) && len(oc.seen) > seenLowWater; i++ {
		delete(oc.seen, entries[i].id)
	}
}

func (oc *OpChat) sign(m *Msg, key string) error {
	sig, err := signing.SignWithKey(m.signable(), key)
	if err != nil {
		return err
	}
	m.Sig = sig
	return nil
}

func (oc *OpChat) publish(m *Msg) error {
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if oc.sealed {
		raw, err = oc.seal(raw)
		if err != nil {
			return err
		}
	}
	return oc.node.PubSub().Publish(oc.topic, raw)
}

func (oc *OpChat) seal(pt []byte) ([]byte, error) {
	var nonce [nonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	out := make([]byte, nonceSize, nonceSize+len(pt)+secretbox.Overhead)
	copy(out, nonce[:])
	oc.keyMu.RLock()
	key := oc.sealKey // always seal under the CURRENT key
	oc.keyMu.RUnlock()
	return secretbox.Seal(out, pt, &nonce, &key), nil
}

// open tries the current outer-seal key first, then — during the rotation grace
// window — the outgoing key, so messages from peers that have not yet applied the
// rotation notice still decrypt. Mirrors pkg/protocol's RotatingEnvelope.Open.
func (oc *OpChat) open(data []byte) ([]byte, bool) {
	if len(data) < nonceSize+secretbox.Overhead {
		return nil, false
	}
	var nonce [nonceSize]byte
	copy(nonce[:], data[:nonceSize])
	ct := data[nonceSize:]

	oc.keyMu.RLock()
	cur := oc.sealKey
	prev := oc.sealPrev
	prevOK := oc.sealPrevOK && !time.Now().After(oc.sealGrace)
	oc.keyMu.RUnlock()

	if pt, ok := secretbox.Open(nil, ct, &nonce, &cur); ok {
		return pt, true
	}
	if prevOK {
		if pt, ok := secretbox.Open(nil, ct, &nonce, &prev); ok {
			return pt, true
		}
	}
	return nil, false
}

// RotateSeal advances the outer PSK-derived seal key to follow a live mesh PSK
// rotation (M2). It is wired to pkg/protocol's rotation notice (see the rascal
// wiring: proto.SetRotationCallback(opChat.RotateSeal)) so the operator-chat
// channel rotates on the SAME event and honours the SAME grace window as the wire
// envelope: the key derived from newPSK becomes current, and the outgoing key
// stays openable until issuedAt+grace (then expireSealGrace drops it). Sealing
// always uses the current key; opening accepts either during grace.
//
// REST-GAP (shared with the wire envelope, per rotation.go's honesty contract):
// only the SEAL KEY rotates. The opchat TOPIC is PSK-derived and is NOT re-joined
// — the mesh stays on its boot-derived topics. A true topic hot-swap needs a
// coordinated re-Join across every node and is deliberately left unbuilt, exactly
// as for the wire's PSK-derived topic/protocol IDs.
func (oc *OpChat) RotateSeal(newPSK string, issuedAt time.Time, grace time.Duration) {
	if !oc.sealed || newPSK == "" {
		return // no-PSK dev mode: nothing to rotate
	}
	newKey := keyderiv.Key32(newPSK, "opchat")
	oc.keyMu.Lock()
	oc.sealPrev = oc.sealKey
	oc.sealPrevOK = true
	oc.sealGrace = issuedAt.Add(grace)
	oc.sealKey = newKey
	oc.keyMu.Unlock()
	logger.Debug("opchat: rotated outer seal key (previous openable until %s)", issuedAt.Add(grace).Format(time.RFC3339))
}

// expireSealGrace drops the retired outgoing seal key once its grace window has
// closed (memory hygiene; open already refuses it past sealGrace regardless).
func (oc *OpChat) expireSealGrace(now time.Time) {
	oc.keyMu.Lock()
	if oc.sealPrevOK && now.After(oc.sealGrace) {
		oc.sealPrev = [32]byte{}
		oc.sealPrevOK = false
	}
	oc.keyMu.Unlock()
}

func randID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// rand failure is effectively impossible; a timestamp keeps ids non-empty.
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b[:])
}

func shortID(id string) string {
	if len(id) <= 8 {
		return id
	}
	return id[len(id)-8:]
}
