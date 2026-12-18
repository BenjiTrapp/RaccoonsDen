package bof

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"
)

// Cache holds BOFs encrypted in memory (Module S.1). BOFs are transferred over
// the mesh once, then executed repeatedly from the cache without re-transfer —
// eliminating the per-invocation traffic spike. Nothing is written to disk. The
// session key is generated fresh at each rascal start and never leaves memory.
type Cache struct {
	mu       sync.RWMutex
	entries  map[string][]byte // id (hex sha256 of plaintext) -> AES-GCM(bof)
	sizes    map[string]int    // id -> plaintext size (for listing)
	verified map[string]bool   // id -> was the source blob a valid signed envelope (Module S.6)
	key      [32]byte
}

// CacheEntry is a listing row returned by List.
type CacheEntry struct {
	ID       string
	Size     int
	Verified bool // cached from an operator-signed envelope
}

// NewCache creates an empty cache with a random session key.
func NewCache() *Cache {
	c := &Cache{
		entries:  make(map[string][]byte),
		sizes:    make(map[string]int),
		verified: make(map[string]bool),
	}
	if _, err := rand.Read(c.key[:]); err != nil {
		// crypto/rand failure is fatal for any secure operation; surface via
		// a zero key would be worse, so panic is acceptable at init time.
		panic("bof: cache key generation failed: " + err.Error())
	}
	return c
}

// id returns the content-addressed identifier of a plaintext BOF.
func cacheID(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (c *Cache) gcm() (cipher.AEAD, error) {
	block, err := aes.NewCipher(c.key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Store encrypts and caches a BOF, returning its content-addressed ID. Storing
// the same bytes twice is idempotent and returns the same ID. The entry is
// marked unverified; use StoreVerified to record that it came from a valid
// operator-signed envelope.
func (c *Cache) Store(data []byte) (string, error) {
	return c.StoreVerified(data, false)
}

// StoreVerified caches a BOF and records whether it originated from a verified
// signed envelope (Module S.6), so bof-run can refuse to execute unsigned
// entries under strict enforcement. Idempotent by content; if the same bytes
// are already cached, the verified flag is OR-ed in (a later signed store
// upgrades an earlier unsigned one, never downgrades).
func (c *Cache) StoreVerified(data []byte, verified bool) (string, error) {
	if len(data) == 0 {
		return "", fmt.Errorf("cannot cache empty BOF")
	}
	id := cacheID(data)

	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.entries[id]; ok {
		if verified {
			c.verified[id] = true
		}
		return id, nil
	}

	gcm, err := c.gcm()
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	c.entries[id] = gcm.Seal(nonce, nonce, data, nil)
	c.sizes[id] = len(data)
	c.verified[id] = verified
	return id, nil
}

// IsVerified reports whether a cached entry was stored from a verified signed
// envelope. Unknown IDs report false.
func (c *Cache) IsVerified(id string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.verified[id]
}

// Fetch decrypts and returns a cached BOF by ID.
func (c *Cache) Fetch(id string) ([]byte, bool) {
	c.mu.RLock()
	enc, ok := c.entries[id]
	c.mu.RUnlock()
	if !ok {
		return nil, false
	}

	gcm, err := c.gcm()
	if err != nil {
		return nil, false
	}
	ns := gcm.NonceSize()
	if len(enc) < ns {
		return nil, false
	}
	plain, err := gcm.Open(nil, enc[:ns], enc[ns:], nil)
	if err != nil {
		return nil, false
	}
	return plain, true
}

// Has reports whether an ID is present without decrypting it.
func (c *Cache) Has(id string) bool {
	c.mu.RLock()
	_, ok := c.entries[id]
	c.mu.RUnlock()
	return ok
}

// List returns the cached entries sorted by ID (stable output for operators).
func (c *Cache) List() []CacheEntry {
	c.mu.RLock()
	out := make([]CacheEntry, 0, len(c.entries))
	for id := range c.entries {
		out = append(out, CacheEntry{ID: id, Size: c.sizes[id], Verified: c.verified[id]})
	}
	c.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Scrub overwrites every cached entry and the session key with zeros, then
// empties the cache. Call from SelfDestruct or on manual flush so no BOF
// material survives in the process heap.
func (c *Cache) Scrub() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, data := range c.entries {
		for i := range data {
			data[i] = 0
		}
		delete(c.entries, id)
		delete(c.sizes, id)
		delete(c.verified, id)
	}
	for i := range c.key {
		c.key[i] = 0
	}
}
