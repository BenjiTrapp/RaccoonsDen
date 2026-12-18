package armory

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

type CacheEntry struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Source Source `json:"source"`
	Arch   Arch   `json:"arch"`
	OS     OS     `json:"os"`
	File   string `json:"file"`
}

type Cache struct {
	mu      sync.RWMutex
	dir     string
	entries map[string]CacheEntry
}

func NewCache(dir string) (*Cache, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create cache dir: %w", err)
	}
	c := &Cache{
		dir:     dir,
		entries: make(map[string]CacheEntry),
	}
	c.load()
	return c, nil
}

func (c *Cache) Store(name string, data []byte, entry Entry) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	hash := ComputeSHA256(data)
	filename := fmt.Sprintf("%s_%s_%s.bof", name, entry.OS, entry.Arch)
	path := filepath.Join(c.dir, filename)

	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write cache file: %w", err)
	}

	c.entries[cacheKey(name, entry.OS, entry.Arch)] = CacheEntry{
		Name:   name,
		SHA256: hash,
		Source: entry.Source,
		Arch:   entry.Arch,
		OS:     entry.OS,
		File:   filename,
	}
	return c.save()
}

func (c *Cache) Get(name string, targetOS OS, arch Arch) ([]byte, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	ce, ok := c.entries[cacheKey(name, targetOS, arch)]
	if !ok {
		return nil, false
	}

	path := filepath.Join(c.dir, ce.File)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}

	if ce.SHA256 != "" && !VerifySHA256(data, ce.SHA256) {
		return nil, false
	}

	return data, true
}

func (c *Cache) Has(name string, targetOS OS, arch Arch) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	_, ok := c.entries[cacheKey(name, targetOS, arch)]
	return ok
}

func (c *Cache) List() []CacheEntry {
	c.mu.RLock()
	defer c.mu.RUnlock()

	result := make([]CacheEntry, 0, len(c.entries))
	for _, ce := range c.entries {
		result = append(result, ce)
	}
	return result
}

func (c *Cache) Remove(name string, targetOS OS, arch Arch) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	key := cacheKey(name, targetOS, arch)
	ce, ok := c.entries[key]
	if !ok {
		return nil
	}

	os.Remove(filepath.Join(c.dir, ce.File))
	delete(c.entries, key)
	return c.save()
}

func (c *Cache) Dir() string {
	return c.dir
}

func (c *Cache) load() {
	data, err := os.ReadFile(filepath.Join(c.dir, "index.json"))
	if err != nil {
		return
	}
	var entries []CacheEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return
	}
	for _, ce := range entries {
		c.entries[cacheKey(ce.Name, ce.OS, ce.Arch)] = ce
	}
}

func (c *Cache) save() error {
	entries := make([]CacheEntry, 0, len(c.entries))
	for _, ce := range c.entries {
		entries = append(entries, ce)
	}
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(c.dir, "index.json"), data, 0o600)
}

func cacheKey(name string, targetOS OS, arch Arch) string {
	return fmt.Sprintf("%s:%s:%s", name, targetOS, arch)
}
