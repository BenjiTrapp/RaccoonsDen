package capmod

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// Source is where sealed module blobs come from: a server, a staging channel,
// a test double. It is deliberately untrusted. Whatever a Source returns is
// opened (unsealed AND signature-verified) by the Cache before anything is
// done with it, so a Source that lies, is compromised or is simply wrong can
// cost availability and nothing more.
type Source interface {
	Fetch(ctx context.Context, id ModuleID) (sealed []byte, err error)
}

var (
	// ErrEmptyModule: the blob opened and verified, and carries zero bytes of
	// module. OpenModule accepts that on purpose — an empty payload really is
	// validly signed, and the envelope layer's job is authenticity, not
	// usefulness. Handing it on would make the runner fail with an exec error
	// that says nothing about the cause, so the cache, which is the layer that
	// decides what is worth running, refuses it by name.
	ErrEmptyModule = errors.New("capmod: module is empty")

	// ErrNoSigner: GetSignedBy was called with no signer KID. It is an error,
	// never an unpinned fetch: a caller whose KID lookup came back empty must
	// find out, not be quietly downgraded to "any trusted key will do".
	ErrNoSigner = errors.New("capmod: no signer KID given to pin the module to")

	// ErrWrongSigner: GetSignedBy found a blob that is INTACT (it unseals and
	// verifies under some trusted key) but is not signed by the pinned
	// operator. It is reported alongside ErrBadSignature, so a caller testing
	// for that still matches, but it is a different diagnosis from corruption:
	// it means the pin is wrong, the Source served another operator's module,
	// or the KID names a key this build does not trust. Corruption wants the
	// cache slot dropped; this wants a human to look at the pin. It therefore
	// never evicts.
	ErrWrongSigner = errors.New("capmod: module is intact but not signed by the pinned operator")
)

// ErrNoSource: the cache was built without a Source, so there is nowhere to
// fetch from. It is a property of the build, not of any blob, which is why a
// caller may report it separately from the verification failures.
var ErrNoSource = errors.New("capmod: cache has no source")

// Cache fetches sealed modules from a Source and keeps them in memory.
//
// It holds SEALED blobs, not payloads, and opens the blob on EVERY Get. It
// never trusts a blob because it arrived once: the cache is ordinary process
// memory, so a blob that verified when it was stored says nothing about the
// bytes there now, and a cache that verifies on insert and trusts thereafter
// turns any write to that memory into code the runner will execute. Opening
// each time costs one AES-GCM and one Ed25519 verification per module launch,
// which is nothing next to starting a process.
//
// MEMORY ONLY (P4: the agent leaves no disk artefact). Nothing here reaches the
// filesystem; a test pins that, and source.go importing "os" is itself a test
// failure. The honest limit: the entries are still in the process heap, and
// the PSK seal protects them from a casual read of that memory, not from an
// attacker who can also read the PSK.
//
// Only a blob that has fully verified is stored. A failed fetch, a blob that
// does not verify and an empty module are all refused WITHOUT leaving an entry,
// so each is retried on the next Get rather than remembered: a transient
// network error must not disable a capability until the process restarts.
//
// Concurrent Gets of an uncached id may each fetch; the last verified blob
// wins. That wastes a fetch and is otherwise harmless, and it keeps a slow
// Source from blocking every other module behind one lock.
type Cache struct {
	src Source
	psk string

	mu    sync.Mutex
	blobs map[ModuleID][]byte
}

// NewCache returns an empty cache over src. psk is the seal key the blobs were
// sealed under ("" for the unsealed form, see SealModule).
func NewCache(src Source, psk string) *Cache {
	return &Cache{src: src, psk: psk, blobs: make(map[ModuleID][]byte)}
}

// Get returns the payload of module id, fetching it first if it is not cached.
// It succeeds only if the blob verifies under ANY trusted operator key. That
// includes a key that was never meant to sign this module; where the build
// names an expected signer use GetSignedBy instead.
//
// On error the payload is nil. The errors are OpenModule's and keep its
// taxonomy (ErrSealOpen, ErrBadSignature, ErrNotEnveloped), which is a
// PSK-correctness oracle: see ErrSealOpen. A caller must collapse them before
// sending one to a peer or anywhere a peer can read. A cached blob that fails
// is dropped, so the next Get fetches a fresh copy.
func (c *Cache) Get(ctx context.Context, id ModuleID) (payload []byte, err error) {
	return c.get(ctx, id, false, "")
}

// GetSignedBy is Get with the signature pinned to the operator whose
// signing.OperatorID is signerKID, normally GroupPlan.SignerKID. The pin is
// applied here, at the open step, so it is enforced on every Get like the rest
// of the verification: a blob cached by an earlier unpinned Get is not served
// to a pinned one unless it is signed by the right operator.
//
// A blob that is intact but signed by someone else fails with ErrWrongSigner
// (which also matches ErrBadSignature) and is NOT evicted: it is a pin or
// configuration problem, not a damaged slot, and dropping it would let one
// mis-pinned caller thrash the entry for every other caller.
//
// Choosing the KID is the caller's job. The cache is keyed by module id and
// knows nothing about groups or builds, so it cannot know which operator a
// given module should come from; whatever holds the build's table does.
func (c *Cache) GetSignedBy(ctx context.Context, id ModuleID, signerKID string) (payload []byte, err error) {
	if signerKID == "" {
		return nil, fmt.Errorf("capmod: module %q: %w", id, ErrNoSigner)
	}
	return c.get(ctx, id, true, signerKID)
}

func (c *Cache) get(ctx context.Context, id ModuleID, pinned bool, kid string) ([]byte, error) {
	if id == "" {
		return nil, errors.New("capmod: no module id given")
	}
	if c.src == nil {
		return nil, ErrNoSource
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	c.mu.Lock()
	blob, cached := c.blobs[id]
	c.mu.Unlock()

	if cached {
		payload, err := c.open(blob, pinned, kid)
		if err != nil {
			if errors.Is(err, ErrWrongSigner) {
				// The blob is fine; the caller's pin is not. Evicting would make
				// one mis-pinned caller thrash an entry every other caller is
				// using, and would report a configuration error as tampering.
				return nil, fmt.Errorf("capmod: cached module %q: %w", id, err)
			}
			// Drop it so the next Get refetches rather than failing forever on a
			// poisoned slot. This Get still fails: it must not quietly paper over
			// the corruption by fetching a replacement the caller never asked for.
			c.evictIfUnchanged(id, blob)
			return nil, fmt.Errorf("capmod: cached module %q failed re-verification (corrupt or tampered): %w", id, err)
		}
		return payload, nil
	}

	fetched, err := c.src.Fetch(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("capmod: fetching module %q: %w", id, err)
	}
	// Own the bytes. Keeping the Source's slice would leave whoever else holds
	// it able to change a blob this cache believes it controls.
	own := append([]byte(nil), fetched...)
	payload, err := c.open(own, pinned, kid)
	if err != nil {
		return nil, fmt.Errorf("capmod: fetched module %q: %w", id, err)
	}

	c.mu.Lock()
	c.blobs[id] = own
	c.mu.Unlock()
	return payload, nil
}

// evictIfUnchanged drops id's entry only if it is still the very slice the
// caller read and found bad. Between that read and this call (the lock is not
// held across the verify) a concurrent Get may have stored a fresh, valid blob
// under the same id, and an unconditional delete would throw it away. Identity
// is compared, not contents: corruption in place leaves the slice where it is,
// which is exactly the case this has to match. Stored blobs are never empty
// (they verified), so index 0 always exists.
func (c *Cache) evictIfUnchanged(id ModuleID, bad []byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	cur, ok := c.blobs[id]
	if !ok || len(cur) == 0 || len(bad) == 0 || len(cur) != len(bad) || &cur[0] != &bad[0] {
		return false
	}
	delete(c.blobs, id)
	return true
}

// open opens blob, applies the cache's own rule on top of the envelope's, and
// for a pinned open tells a wrong signer apart from a damaged blob. Both the
// cached and the freshly fetched paths come through here so they cannot
// disagree about what is acceptable.
func (c *Cache) open(blob []byte, pinned bool, kid string) ([]byte, error) {
	var payload []byte
	var err error
	if pinned {
		payload, err = OpenModuleBy(blob, c.psk, kid)
	} else {
		payload, err = OpenModule(blob, c.psk)
	}
	if err != nil {
		// A pinned refusal is ErrBadSignature whether the blob is damaged or just
		// someone else's. Opening it unpinned separates the two: if it still
		// verifies under SOME trusted key the bytes are intact and the pin is
		// what failed. This runs on the failure path only.
		if pinned && errors.Is(err, ErrBadSignature) {
			if _, uerr := OpenModule(blob, c.psk); uerr == nil {
				return nil, fmt.Errorf("%w (pinned signer %q; the KID may also be one this build does not trust): %w", ErrWrongSigner, kid, ErrBadSignature)
			}
		}
		return nil, err
	}
	if len(payload) == 0 {
		return nil, ErrEmptyModule
	}
	return payload, nil
}
