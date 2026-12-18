package armory

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// TrustedSec BOF collection format — matches the layout used by
// TrustedSec's CS-Situational-Awareness-BOF and similar repos.

type trustedsecManifest struct {
	BOFs []trustedsecBOF `json:"bofs"`
}

type trustedsecBOF struct {
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Author      string            `json:"author"`
	Arch        []string          `json:"arch"`
	EntryPoint  string            `json:"entry_point"`
	Files       map[string]string `json:"files"` // arch → relative path
	Tags        []string          `json:"tags"`
}

type TrustedSecProvider struct {
	manifestPath string
	baseDir      string
}

func NewTrustedSecProvider(manifestPath string) *TrustedSecProvider {
	return &TrustedSecProvider{
		manifestPath: manifestPath,
		baseDir:      filepath.Dir(manifestPath),
	}
}

func (p *TrustedSecProvider) Name() Source {
	return SourceTrustedSec
}

func (p *TrustedSecProvider) List() ([]Entry, error) {
	data, err := os.ReadFile(p.manifestPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read trustedsec manifest: %w", err)
	}

	var manifest trustedsecManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, fmt.Errorf("parse trustedsec manifest: %w", err)
	}

	var entries []Entry
	for _, b := range manifest.BOFs {
		ep := b.EntryPoint
		if ep == "" {
			ep = "go"
		}
		for archStr, relPath := range b.Files {
			absPath := filepath.Join(p.baseDir, relPath)
			cached := false
			if _, err := os.Stat(absPath); err == nil {
				cached = true
			}

			author := b.Author
			if author == "" {
				author = "TrustedSec"
			}

			tags := append([]string{"trustedsec"}, b.Tags...)

			entries = append(entries, Entry{
				Name:        b.Name,
				Description: b.Description,
				Author:      author,
				Source:      SourceTrustedSec,
				Arch:        mapSliverArch(archStr),
				OS:          inferOSFromArch(archStr),
				Format:      inferFormatFromPath(relPath),
				EntryPoint:  ep,
				Tags:        tags,
				Cached:      cached,
				Path:        absPath,
			})
		}
	}
	return entries, nil
}

func (p *TrustedSecProvider) Fetch(name string) ([]byte, error) {
	entries, err := p.List()
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.Name == name && e.Cached && e.Path != "" && e.MatchesRuntime() {
			return os.ReadFile(e.Path)
		}
	}
	for _, e := range entries {
		if e.Name == name && e.Cached && e.Path != "" {
			return os.ReadFile(e.Path)
		}
	}
	return nil, fmt.Errorf("BOF %q not found in TrustedSec collection", name)
}

func inferOSFromArch(archStr string) OS {
	lower := strings.ToLower(archStr)
	if strings.Contains(lower, "win") {
		return OSWindows
	}
	if strings.Contains(lower, "linux") || strings.Contains(lower, "elf") {
		return OSLinux
	}
	return OSAny
}

func inferFormatFromPath(path string) EntryFormat {
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".obj" || ext == ".coff" {
		return FormatCOFF
	}
	return FormatELF
}
