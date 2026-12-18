package bof

import (
	"bytes"
	"testing"
)

func TestCache_StoreFetchRoundTrip(t *testing.T) {
	c := NewCache()
	data := []byte("\x7fELF fake bof object with entry go")

	id, err := c.Store(data)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Has(id) {
		t.Fatal("Has returned false for a just-stored id")
	}

	got, ok := c.Fetch(id)
	if !ok {
		t.Fatal("Fetch missed a stored id")
	}
	if !bytes.Equal(got, data) {
		t.Errorf("round-trip mismatch: got %q want %q", got, data)
	}
}

func TestCache_StoreIsIdempotent(t *testing.T) {
	c := NewCache()
	data := []byte("same bytes")
	id1, _ := c.Store(data)
	id2, _ := c.Store(data)
	if id1 != id2 {
		t.Errorf("content-addressed IDs differ: %s vs %s", id1, id2)
	}
	if n := len(c.List()); n != 1 {
		t.Errorf("expected 1 entry after duplicate store, got %d", n)
	}
}

func TestCache_EncryptedAtRest(t *testing.T) {
	c := NewCache()
	secret := []byte("SUPER-SECRET-BOF-CONTENT-0123456789")
	id, _ := c.Store(secret)

	// The stored ciphertext must not contain the plaintext.
	c.mu.RLock()
	enc := c.entries[id]
	c.mu.RUnlock()
	if bytes.Contains(enc, secret) {
		t.Error("cache stored plaintext, expected AES-GCM ciphertext")
	}
}

func TestCache_EmptyRejected(t *testing.T) {
	c := NewCache()
	if _, err := c.Store(nil); err == nil {
		t.Error("storing empty data should error")
	}
}

func TestCache_FetchMissing(t *testing.T) {
	c := NewCache()
	if _, ok := c.Fetch("deadbeef"); ok {
		t.Error("Fetch of unknown id should miss")
	}
}

func TestCache_Scrub(t *testing.T) {
	c := NewCache()
	id, _ := c.Store([]byte("to be scrubbed"))
	c.Scrub()
	if c.Has(id) {
		t.Error("Scrub left an entry behind")
	}
	if len(c.List()) != 0 {
		t.Error("Scrub did not empty the cache")
	}
	// Key is zeroed; a subsequent Fetch on a fresh store still works because
	// Store re-seals with the (now zero) key. Just assert no panic and miss.
	if _, ok := c.Fetch(id); ok {
		t.Error("Fetch after scrub should miss")
	}
}

func TestCache_List(t *testing.T) {
	c := NewCache()
	c.Store([]byte("aaaa"))
	c.Store([]byte("bbbbbb"))
	entries := c.List()
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}
	// Sorted by ID and sizes recorded.
	for _, e := range entries {
		if e.Size == 0 {
			t.Errorf("entry %s has zero size", e.ID)
		}
	}
	if entries[0].ID >= entries[1].ID {
		t.Error("List not sorted by ID")
	}
}
