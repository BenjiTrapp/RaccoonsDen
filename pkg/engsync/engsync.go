// Package engsync keeps the active engagement's identity in sync between
// operators so two controllers don't run disjoint sessions. See
// docs/ENGAGEMENT_SYNC_BLUEPRINT.md for the full design; this file is Tier 1:
// the single-value "head" (Name/Scope/Status/Owner/Version) exchanged
// operator-to-operator over a dedicated, PSK-derived libp2p STREAM — NOT a
// GossipSub broadcast — so the sync never fans out across non-owned rascals and
// the network footprint stays minimal (OpSec leitplanke #1/#2).
//
// Every exchange is group-sealed to the operator key set (relays stay blind) and
// Ed25519-signed per KID (a compromised rascal cannot spoof a head). Consistency
// is eventual/convergent by design: two operators reconcile to the same head at
// rest, with no instant lock under a mesh partition (CAP — correct for C2).
//
// Tier 2 (CRDT merge-log for notes/journal/history + HELLO/WANT/HAVE backfill)
// and Tier 3 (direct-stream presence, relay policy, takeover) are separate.
package engsync

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"

	"internal/sync-mesh/pkg/logger"
	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/safego"
	"internal/sync-mesh/pkg/signing"
)

const (
	protoLabel   = "engagement-sync"   // domain-separation label for DeriveProtocolID
	defaultProto = "/rd-engsync/1.0.0" // only used when no PSK is set

	reconcileInterval = 30 * time.Second // periodic dial of known operators (event pushes are immediate on top)
	streamTimeout     = 10 * time.Second
	maxFrame          = 64 << 10 // heads are tiny; cap defends against a hostile peer
	remoteTTL         = 150 * time.Second

	futureSkew = 120 * time.Second // replay/skew guard, mirrors opchat
	pastSkew   = 15 * time.Minute
)

// Head is the single-value engagement identity that must not diverge. Append
// data (notes/journal/history) is Tier 2 and lives elsewhere.
type Head struct {
	Name      string   `json:"name"`
	OwnerKID  string   `json:"owner_kid"`
	Version   uint64   `json:"version"`
	Status    string   `json:"status"`
	Scope     []string `json:"scope,omitempty"`
	Operator  string   `json:"operator,omitempty"`
	UpdatedTS int64    `json:"updated_ts"`
}

// Peer classification against the local head.
const (
	ClassInSync        = "in-sync"              // same engagement name + owner
	ClassDifferentEng  = "different-engagement" // peer is on another engagement (sessions disjoint)
	ClassOwnerConflict = "owner-conflict"       // same name, different owner (two independent creations)
	ClassNoLocal       = "no-local-engagement"  // we have no active engagement to compare against
)

type envelope struct {
	Type string `json:"t"`   // "hello"
	KID  string `json:"kid"` // sender operator KID (signs the envelope)
	TS   int64  `json:"ts"`
	Enc  string `json:"enc"` // group-sealed Head JSON
	Sig  string `json:"sig"` // Ed25519 over signable()
}

func (e *envelope) signable() []byte {
	return []byte(e.Type + "|" + e.KID + "|" + fmt.Sprint(e.TS) + "|" + e.Enc)
}

type remoteEntry struct {
	SenderKID string
	Head      Head
	Peer      string
	LastSeen  int64
}

// Syncer runs in the rascal daemon (like opchat). The controller pushes the
// local head via IPC (SetLocal); the Syncer exchanges it with operator peers.
type Syncer struct {
	node    *node.Node
	keyFn   func() string    // live operator private key (b64), "" if not signed in
	peersFn func() []peer.ID // operator peers to sync with (wired to the opchat roster)

	mu       sync.Mutex
	local    Head
	hasLocal bool
	remote   map[string]remoteEntry // sender KID -> last head seen
}

// New builds a Syncer. keyFn/peersFn are consulted live (never cached).
func New(n *node.Node, keyFn func() string, peersFn func() []peer.ID) *Syncer {
	return &Syncer{
		node:    n,
		keyFn:   keyFn,
		peersFn: peersFn,
		remote:  make(map[string]remoteEntry),
	}
}

// ProtocolID is the PSK-derived, framework-neutral stream protocol. Identical on
// both ends (both share the PSK); a peer without the PSK derives a different id
// and cannot even open the stream — the id itself is the mesh-membership gate.
func (s *Syncer) ProtocolID() protocol.ID {
	psk := ""
	if s.node != nil {
		psk = s.node.Config().PSK
	}
	return protocol.ID(node.DeriveProtocolID(psk, protoLabel, defaultProto))
}

// Start registers the stream handler and launches the reconcile loop.
func (s *Syncer) Start(ctx context.Context) error {
	if s.node == nil {
		return fmt.Errorf("engsync: nil node")
	}
	s.node.Host().SetStreamHandler(s.ProtocolID(), s.handleStream)
	safego.Go("engsync-reconcile", func() { s.reconcileLoop(ctx) })
	return nil
}

// SetLocal is called by the controller (over IPC) when the active engagement or
// its scope/status changes. An empty name clears the local head. The Syncer owns
// Version/OwnerKID: a fresh engagement gets OwnerKID = this operator's KID at
// v1; an in-place change to the same-named engagement bumps the version.
func (s *Syncer) SetLocal(name, status, operator string, scope []string) {
	if name == "" {
		s.mu.Lock()
		s.hasLocal = false
		s.local = Head{}
		s.mu.Unlock()
		return
	}
	ownerKID := ""
	if key := s.keyFn(); key != "" {
		ownerKID, _ = signing.OperatorIDForPrivate(key)
	}

	s.mu.Lock()
	changed := !s.hasLocal || s.local.Name != name || s.local.Status != status ||
		s.local.Operator != operator || !equalStrings(s.local.Scope, scope)
	if changed {
		owner := ownerKID
		var version uint64 = 1
		if s.hasLocal && s.local.Name == name && s.local.OwnerKID != "" {
			owner = s.local.OwnerKID // preserve ownership across in-place edits
			version = s.local.Version + 1
		}
		s.local = Head{
			Name:      name,
			OwnerKID:  owner,
			Version:   version,
			Status:    status,
			Scope:     append([]string(nil), scope...),
			Operator:  operator,
			UpdatedTS: nowUnix(),
		}
		s.hasLocal = true
	}
	s.mu.Unlock()

	if changed && s.node != nil {
		// Event-driven push: propagate the change immediately, don't wait for the tick.
		safego.Go("engsync-push", func() { s.reconcile(s.node.Context()) })
	}
}

// Adopt makes a peer operator's engagement head the local one VERBATIM — same
// Name, OwnerKID, Version, Status and Scope — so this operator JOINS the peer's
// engagement instead of running a parallel one. This is how two operators reach
// the shared "fixed" state (in-sync): one creates the engagement, the other
// adopts it (inheriting the owner) rather than independently re-creating it.
// Returns the adopted head and true, or (zero, false) if no peer head with that
// name is currently known.
//
// Tier-1 limitation (honest): the adopted ownership lives in the sync plane and
// is re-asserted by exchange while both daemons stay up. A daemon restart
// re-seeds the local head from the controller's on-disk engagement, which
// carries no OwnerKID, so ownership must be re-adopted. Persisting the adopted
// owner (an OwnerKID field on the engagement config) is Tier 2.
func (s *Syncer) Adopt(name string) (Head, bool) {
	s.mu.Lock()
	var picked *Head
	for _, e := range s.remote {
		if e.Head.Name == name {
			h := e.Head
			picked = &h
			break
		}
	}
	if picked != nil {
		s.local = *picked
		s.hasLocal = true
	}
	s.mu.Unlock()
	if picked == nil {
		return Head{}, false
	}
	if s.node != nil {
		safego.Go("engsync-push", func() { s.reconcile(s.node.Context()) })
	}
	return *picked, true
}

// Local returns a copy of the current local head and whether one is set.
func (s *Syncer) Local() (Head, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.local, s.hasLocal
}

// ── Reconcile / dial ────────────────────────────────────────────────────────

func (s *Syncer) reconcileLoop(ctx context.Context) {
	t := time.NewTimer(3 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.reconcile(ctx)
			s.pruneRemote()
			t.Reset(reconcileInterval)
		}
	}
}

func (s *Syncer) reconcile(ctx context.Context) {
	if s.keyFn() == "" { // not signed in — nothing to sign/seal with
		return
	}
	if _, has := s.Local(); !has {
		return
	}
	if s.peersFn == nil {
		return
	}
	self := s.node.ID()
	for _, p := range s.peersFn() {
		if p == self {
			continue
		}
		s.dial(ctx, p)
	}
}

func (s *Syncer) dial(ctx context.Context, p peer.ID) {
	env, err := s.buildHello()
	if err != nil {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, streamTimeout)
	defer cancel()
	st, err := s.node.Host().NewStream(cctx, p, s.ProtocolID())
	if err != nil {
		logger.Debug("engsync: dial %s: %v", p, err)
		return
	}
	defer st.Close()
	_ = st.SetDeadline(nowTime().Add(streamTimeout))

	if err := writeFrame(st, mustJSON(env)); err != nil {
		_ = st.Reset()
		return
	}
	br := bufio.NewReader(st)
	respB, err := readFrame(br)
	if err != nil {
		_ = st.Reset()
		return
	}
	var peerEnv envelope
	if err := json.Unmarshal(respB, &peerEnv); err != nil {
		return
	}
	s.integrate(&peerEnv, p.String())
}

func (s *Syncer) handleStream(st network.Stream) {
	defer st.Close()
	_ = st.SetDeadline(nowTime().Add(streamTimeout))
	br := bufio.NewReader(st)

	reqB, err := readFrame(br)
	if err != nil {
		_ = st.Reset()
		return
	}
	var peerEnv envelope
	if err := json.Unmarshal(reqB, &peerEnv); err != nil {
		_ = st.Reset()
		return
	}
	s.integrate(&peerEnv, st.Conn().RemotePeer().String())

	// Reply with our own head so the dialer converges in one round trip.
	if env, err := s.buildHello(); err == nil {
		_ = writeFrame(st, mustJSON(env))
	}
}

// ── Envelope build / integrate ───────────────────────────────────────────────

func (s *Syncer) buildHello() (*envelope, error) {
	key := s.keyFn()
	if key == "" {
		return nil, fmt.Errorf("engsync: not signed in")
	}
	local, has := s.Local()
	if !has {
		return nil, fmt.Errorf("engsync: no local engagement")
	}
	kid, err := signing.OperatorIDForPrivate(key)
	if err != nil {
		return nil, err
	}
	enc, err := groupSeal(mustJSON(local))
	if err != nil {
		return nil, err
	}
	env := &envelope{Type: "hello", KID: kid, TS: nowUnix(), Enc: enc}
	sig, err := signing.SignWithKey(env.signable(), key)
	if err != nil {
		return nil, err
	}
	env.Sig = sig
	return env, nil
}

// integrate validates and records a peer's head. Fail-closed: an envelope that
// is stale, unsigned, from an untrusted key, or unsealable to us is dropped.
func (s *Syncer) integrate(env *envelope, peerID string) {
	if env.Type != "hello" || env.KID == "" || env.Enc == "" || env.Sig == "" {
		return
	}
	now := nowUnix()
	if env.TS > now+int64(futureSkew/time.Second) || env.TS < now-int64(pastSkew/time.Second) {
		return
	}
	// VerifyBy checks against the trusted operator key with this KID (fail-closed).
	if !signing.VerifyBy(env.KID, env.signable(), env.Sig) {
		return
	}
	key := s.keyFn()
	if key == "" {
		return
	}
	myKID, err := signing.OperatorIDForPrivate(key)
	if err != nil {
		return
	}
	pub, priv, err := signing.OwnX25519(key)
	if err != nil {
		return
	}
	pt, ok := groupOpen(env.Enc, myKID, pub, priv)
	if !ok {
		return
	}
	var h Head
	if err := json.Unmarshal(pt, &h); err != nil {
		return
	}
	s.mu.Lock()
	s.remote[env.KID] = remoteEntry{SenderKID: env.KID, Head: h, Peer: peerID, LastSeen: now}
	s.mu.Unlock()
}

func (s *Syncer) pruneRemote() {
	cutoff := nowUnix() - int64(remoteTTL/time.Second)
	s.mu.Lock()
	for kid, e := range s.remote {
		if e.LastSeen < cutoff {
			delete(s.remote, kid)
		}
	}
	s.mu.Unlock()
}

// ── Status snapshot (for the controller / UI) ────────────────────────────────

type PeerStatus struct {
	SenderKID  string `json:"sender_kid"`
	SenderName string `json:"sender_name"` // operator label if known
	Engagement string `json:"engagement"`
	OwnerKID   string `json:"owner_kid"`
	Version    uint64 `json:"version"`
	Status     string `json:"status"`
	Class      string `json:"class"`
	Peer       string `json:"peer"`
	LastSeen   int64  `json:"last_seen"`
}

type Status struct {
	SignedIn bool         `json:"signed_in"`
	HasLocal bool         `json:"has_local"`
	Local    Head         `json:"local"`
	Peers    []PeerStatus `json:"peers"`
	InSync   int          `json:"in_sync"`  // count of peers on the same engagement+owner
	Mismatch bool         `json:"mismatch"` // any peer not in-sync (disjoint or conflicting)
}

// SnapshotStatus builds the current view for display. Classification is against
// the local head at call time.
func (s *Syncer) SnapshotStatus() Status {
	signedIn := s.keyFn() != ""
	s.mu.Lock()
	local := s.local
	hasLocal := s.hasLocal
	entries := make([]remoteEntry, 0, len(s.remote))
	for _, e := range s.remote {
		entries = append(entries, e)
	}
	s.mu.Unlock()

	st := Status{SignedIn: signedIn, HasLocal: hasLocal, Local: local}
	for _, e := range entries {
		class := classify(e.Head, local, hasLocal)
		name, _ := signing.OperatorLabel(e.SenderKID)
		st.Peers = append(st.Peers, PeerStatus{
			SenderKID:  e.SenderKID,
			SenderName: name,
			Engagement: e.Head.Name,
			OwnerKID:   e.Head.OwnerKID,
			Version:    e.Head.Version,
			Status:     e.Head.Status,
			Class:      class,
			Peer:       e.Peer,
			LastSeen:   e.LastSeen,
		})
		if class == ClassInSync {
			st.InSync++
		} else if class != ClassNoLocal {
			st.Mismatch = true
		}
	}
	return st
}

func classify(remote, local Head, hasLocal bool) string {
	if !hasLocal {
		return ClassNoLocal
	}
	if remote.Name != local.Name {
		return ClassDifferentEng
	}
	if remote.OwnerKID != local.OwnerKID {
		return ClassOwnerConflict
	}
	return ClassInSync
}

// ── small helpers ────────────────────────────────────────────────────────────

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func mustJSON(v interface{}) []byte {
	b, _ := json.Marshal(v)
	return b
}

func nowTime() time.Time { return time.Now() }
func nowUnix() int64     { return time.Now().Unix() }

func writeFrame(w io.Writer, b []byte) error {
	var hdr [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(hdr[:], uint64(len(b)))
	if _, err := w.Write(hdr[:n]); err != nil {
		return err
	}
	_, err := w.Write(b)
	return err
}

func readFrame(r *bufio.Reader) ([]byte, error) {
	n, err := binary.ReadUvarint(r)
	if err != nil {
		return nil, err
	}
	if n > maxFrame {
		return nil, fmt.Errorf("engsync: frame too large: %d", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	return b, nil
}
