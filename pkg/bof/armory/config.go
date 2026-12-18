package armory

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

const (
	ConfigFileName = "armories.json"

	// Default Sliver armory — official BishopFox GitHub releases API.
	DefaultSliverArmoryName = "sliver"
	DefaultSliverArmoryURL  = "https://api.github.com/repos/sliverarmory/armory/releases"
)

// ArmorySourceConfig describes one remote armory endpoint.
// Compatible with Sliver's armories.json schema where applicable.
type ArmorySourceConfig struct {
	Name          string `json:"name"`
	RepoURL       string `json:"repo_url"`
	Authorization string `json:"authorization,omitempty"` // e.g. "token ghp_..."
	Enabled       bool   `json:"enabled"`

	// Format hint: "sliver" (GitHub releases with armory.json index),
	// "raccoons" (simple JSON array of Entry), or "" (auto-detect).
	Format string `json:"format,omitempty"`
}

// ArmoryConfigFile is the on-disk representation of ~/.raccoons/armories.json.
type ArmoryConfigFile struct {
	mu      sync.RWMutex
	path    string
	Sources []ArmorySourceConfig `json:"sources"`
}

// DefaultConfig returns a config with the official Sliver armory pre-configured.
func DefaultConfig(configDir string) *ArmoryConfigFile {
	return &ArmoryConfigFile{
		path: filepath.Join(configDir, ConfigFileName),
		Sources: []ArmorySourceConfig{
			{
				Name:    DefaultSliverArmoryName,
				RepoURL: DefaultSliverArmoryURL,
				Enabled: true,
				Format:  "sliver",
			},
		},
	}
}

// LoadConfig reads armories.json from configDir. If the file doesn't exist,
// returns a default config with the Sliver armory.
func LoadConfig(configDir string) *ArmoryConfigFile {
	cfg := DefaultConfig(configDir)
	data, err := os.ReadFile(cfg.path)
	if err != nil {
		return cfg
	}
	var loaded ArmoryConfigFile
	if err := json.Unmarshal(data, &loaded); err != nil {
		return cfg
	}
	loaded.path = cfg.path
	return &loaded
}

// Save writes the config to disk.
func (c *ArmoryConfigFile) Save() error {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if err := os.MkdirAll(filepath.Dir(c.path), 0o700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(c.path, data, 0o600)
}

// Add adds a new armory source (or updates an existing one by name).
func (c *ArmoryConfigFile) Add(src ArmorySourceConfig) {
	c.mu.Lock()
	defer c.mu.Unlock()

	for i, s := range c.Sources {
		if s.Name == src.Name {
			c.Sources[i] = src
			return
		}
	}
	c.Sources = append(c.Sources, src)
}

// Remove removes an armory source by name. Returns true if found.
func (c *ArmoryConfigFile) Remove(name string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	for i, s := range c.Sources {
		if s.Name == name {
			c.Sources = append(c.Sources[:i], c.Sources[i+1:]...)
			return true
		}
	}
	return false
}

// Get returns a source config by name.
func (c *ArmoryConfigFile) Get(name string) (ArmorySourceConfig, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	for _, s := range c.Sources {
		if s.Name == name {
			return s, true
		}
	}
	return ArmorySourceConfig{}, false
}

// EnabledSources returns all enabled armory sources.
func (c *ArmoryConfigFile) EnabledSources() []ArmorySourceConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()

	var result []ArmorySourceConfig
	for _, s := range c.Sources {
		if s.Enabled {
			result = append(result, s)
		}
	}
	return result
}
