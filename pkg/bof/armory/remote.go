package armory

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"internal/sync-mesh/pkg/transport"
)

// RemoteProvider fetches a BOF armory index over HTTP(S) and downloads
// individual BOFs on demand, caching them locally.
//
// Supported index formats:
//   - "sliver"   — GitHub API releases endpoint; expects the latest release
//     to contain armory.json with aliases/extensions arrays.
//   - "raccoons" — Simple JSON array of RemoteBOFEntry objects served at the URL.
//   - ""         — Auto-detect from response content.
type RemoteProvider struct {
	config   ArmorySourceConfig
	cacheDir string
	cache    *Cache
	source   Source // SourceRemote or SourceSliver depending on config name
}

// RemoteBOFEntry is the raccoons-native remote index format.
type RemoteBOFEntry struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Author      string   `json:"author"`
	Arch        string   `json:"arch"`
	OS          string   `json:"os"`
	Format      string   `json:"format"`
	EntryPoint  string   `json:"entry_point"`
	SHA256      string   `json:"sha256,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	DependsOn   []string `json:"depends_on,omitempty"`
	DownloadURL string   `json:"download_url"` // Direct URL to .o / .obj file
}

func NewRemoteProvider(config ArmorySourceConfig, cacheDir string) *RemoteProvider {
	src := SourceRemote
	if config.Name == DefaultSliverArmoryName || config.Format == "sliver" {
		src = SourceSliver
	}

	cache, _ := NewCache(filepath.Join(cacheDir, config.Name))

	return &RemoteProvider{
		config:   config,
		cacheDir: filepath.Join(cacheDir, config.Name),
		cache:    cache,
		source:   src,
	}
}

func (p *RemoteProvider) Name() Source {
	return p.source
}

func (p *RemoteProvider) List() ([]Entry, error) {
	switch p.config.Format {
	case "sliver":
		return p.listSliver()
	case "raccoons":
		return p.listRaccoons()
	default:
		// Auto-detect: try sliver first (GitHub API), fall back to raccoons
		entries, err := p.listSliver()
		if err == nil && len(entries) > 0 {
			return entries, nil
		}
		return p.listRaccoons()
	}
}

func (p *RemoteProvider) Fetch(name string) ([]byte, error) {
	// Check cache first
	if data, ok := p.cache.Get(name, RuntimeOS(), RuntimeArch()); ok {
		return data, nil
	}
	// Try any arch variant from cache
	for _, ce := range p.cache.List() {
		if ce.Name == name {
			if data, ok := p.cache.Get(name, ce.OS, ce.Arch); ok {
				return data, nil
			}
		}
	}
	return nil, fmt.Errorf("BOF %q not cached — run 'armory install %s' to download", name, name)
}

// Install downloads a BOF by name and caches it. Returns the entry and byte count.
func (p *RemoteProvider) Install(name string) (Entry, int, error) {
	entries, err := p.List()
	if err != nil {
		return Entry{}, 0, err
	}

	// Find runtime-matching entry first, then any
	var target *Entry
	for i := range entries {
		if entries[i].Name == name && entries[i].MatchesRuntime() {
			target = &entries[i]
			break
		}
	}
	if target == nil {
		for i := range entries {
			if entries[i].Name == name {
				target = &entries[i]
				break
			}
		}
	}
	if target == nil {
		return Entry{}, 0, fmt.Errorf("BOF %q not found in remote armory %s", name, p.config.Name)
	}

	if target.Path == "" {
		return Entry{}, 0, fmt.Errorf("BOF %q has no download URL", name)
	}

	data, err := p.httpGet(target.Path)
	if err != nil {
		return *target, 0, fmt.Errorf("download %q: %w", name, err)
	}

	// Verify SHA256 if provided
	if target.SHA256 != "" && !VerifySHA256(data, target.SHA256) {
		return *target, 0, fmt.Errorf("SHA256 mismatch for %q", name)
	}

	// Store in cache
	if err := p.cache.Store(name, data, *target); err != nil {
		return *target, len(data), fmt.Errorf("cache %q: %w", name, err)
	}

	return *target, len(data), nil
}

// ---------- Sliver GitHub API format ----------

type githubRelease struct {
	TagName string        `json:"tag_name"`
	Assets  []githubAsset `json:"assets"`
}

type githubAsset struct {
	Name               string `json:"name"`
	URL                string `json:"url"`                  // API URL (needs Accept: application/octet-stream)
	BrowserDownloadURL string `json:"browser_download_url"` // Direct download
	Size               int    `json:"size"`
}

func (p *RemoteProvider) listSliver() ([]Entry, error) {
	body, err := p.httpGet(p.config.RepoURL)
	if err != nil {
		return nil, fmt.Errorf("fetch sliver armory index: %w", err)
	}

	var releases []githubRelease
	if err := json.Unmarshal(body, &releases); err != nil {
		return nil, fmt.Errorf("parse releases: %w", err)
	}
	if len(releases) == 0 {
		return nil, fmt.Errorf("no releases found at %s", p.config.RepoURL)
	}

	// Find armory.json in latest release
	release := releases[0]
	var indexData []byte
	for _, asset := range release.Assets {
		if asset.Name == "armory.json" {
			indexData, err = p.httpGetAsset(asset.URL)
			if err != nil {
				return nil, fmt.Errorf("download armory.json: %w", err)
			}
			break
		}
	}
	if indexData == nil {
		return nil, fmt.Errorf("armory.json not found in release %s", release.TagName)
	}

	var idx sliverArmoryIndex
	if err := json.Unmarshal(indexData, &idx); err != nil {
		return nil, fmt.Errorf("parse armory.json: %w", err)
	}

	var entries []Entry

	// Extensions: have per-OS/arch files
	for _, ext := range idx.Extensions {
		for _, f := range ext.Files {
			entry := Entry{
				Name:        ext.CommandName,
				Description: ext.Help,
				Author:      "sliver-armory",
				Source:      p.source,
				Arch:        mapSliverArch(f.Arch),
				OS:          mapSliverOS(f.OS),
				Format:      inferFormat(f.OS),
				EntryPoint:  "go",
				Tags:        []string{"sliver", "extension", p.config.Name},
			}
			if ext.DependsOn != "" {
				entry.DependsOn = []string{ext.DependsOn}
			}

			// Check if cached
			if p.cache != nil && p.cache.Has(ext.CommandName, entry.OS, entry.Arch) {
				entry.Cached = true
			}

			// Build download URL from release assets
			// We'll match assets by command name pattern
			for _, asset := range release.Assets {
				if strings.HasPrefix(asset.Name, ext.CommandName+".") || strings.HasPrefix(asset.Name, ext.Name+".") {
					entry.Path = asset.BrowserDownloadURL
					break
				}
			}

			entries = append(entries, entry)
		}
	}

	// Aliases: single-arch COFF wrappers
	for _, alias := range idx.Aliases {
		entry := Entry{
			Name:        alias.CommandName,
			Description: alias.Help,
			Author:      "sliver-armory",
			Source:      p.source,
			Arch:        ArchAny,
			OS:          OSAny,
			Format:      FormatCOFF,
			EntryPoint:  "go",
			Tags:        []string{"sliver", "alias", p.config.Name},
		}
		if p.cache != nil && p.cache.Has(alias.CommandName, OSAny, ArchAny) {
			entry.Cached = true
		}
		if alias.URL != "" {
			entry.Path = alias.URL
		}
		entries = append(entries, entry)
	}

	return entries, nil
}

// ---------- Raccoons simple format ----------

func (p *RemoteProvider) listRaccoons() ([]Entry, error) {
	body, err := p.httpGet(p.config.RepoURL)
	if err != nil {
		return nil, fmt.Errorf("fetch raccoons armory index: %w", err)
	}

	var remote []RemoteBOFEntry
	if err := json.Unmarshal(body, &remote); err != nil {
		return nil, fmt.Errorf("parse raccoons index: %w", err)
	}

	entries := make([]Entry, 0, len(remote))
	for _, r := range remote {
		arch := mapSliverArch(r.Arch)
		osVal := mapSliverOS(r.OS)
		format := FormatELF
		if strings.EqualFold(r.Format, "coff") {
			format = FormatCOFF
		}
		ep := r.EntryPoint
		if ep == "" {
			ep = "go"
		}
		entry := Entry{
			Name:        r.Name,
			Description: r.Description,
			Author:      r.Author,
			Source:      p.source,
			Arch:        arch,
			OS:          osVal,
			Format:      format,
			EntryPoint:  ep,
			SHA256:      r.SHA256,
			Tags:        append(r.Tags, p.config.Name),
			DependsOn:   r.DependsOn,
			Path:        r.DownloadURL,
		}
		if p.cache != nil && p.cache.Has(r.Name, osVal, arch) {
			entry.Cached = true
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

// ---------- HTTP helpers ----------

func (p *RemoteProvider) httpClient() *http.Client {
	// Present the Chrome uTLS fingerprint for https armory fetches (GitHub,
	// download mirrors) instead of the Go-default TLS ClientHello (blueprint
	// IOC-R9); plaintext http index URLs fall back to a plain transport since
	// there is no TLS fingerprint to hide there.
	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: transport.NewHybridRoundTripper(""),
	}
}

func (p *RemoteProvider) httpGet(url string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if p.config.Authorization != "" {
		req.Header.Set("Authorization", p.config.Authorization)
	}
	req.Header.Set("User-Agent", transport.ChromeUserAgent)

	resp, err := p.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}
	return io.ReadAll(resp.Body)
}

// httpGetAsset downloads a GitHub release asset (needs Accept: application/octet-stream).
func (p *RemoteProvider) httpGetAsset(url string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/octet-stream")
	if p.config.Authorization != "" {
		req.Header.Set("Authorization", p.config.Authorization)
	}
	req.Header.Set("User-Agent", transport.ChromeUserAgent)

	resp, err := p.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusFound {
		return nil, fmt.Errorf("HTTP %d downloading asset", resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}
