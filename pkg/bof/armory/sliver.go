package armory

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Sliver armory index format — matches the JSON schema used by
// github.com/sliverarmory and community extensions.

type sliverArmoryIndex struct {
	Aliases    []sliverAlias     `json:"aliases"`
	Extensions []sliverExtension `json:"extensions"`
}

type sliverAlias struct {
	Name        string `json:"name"`
	CommandName string `json:"command_name"`
	Help        string `json:"help"`
	Version     string `json:"version"`
	URL         string `json:"url"`
}

type sliverExtension struct {
	Name        string          `json:"name"`
	CommandName string          `json:"command_name"`
	Help        string          `json:"help"`
	Version     string          `json:"version"`
	Files       []sliverExtFile `json:"files"`
	DependsOn   string          `json:"depends_on"`
}

type sliverExtFile struct {
	OS   string `json:"os"`
	Arch string `json:"arch"`
	Path string `json:"path"`
}

type SliverProvider struct {
	indexPath string
	cacheDir  string
}

func NewSliverProvider(indexPath, cacheDir string) *SliverProvider {
	return &SliverProvider{
		indexPath: indexPath,
		cacheDir:  cacheDir,
	}
}

func (p *SliverProvider) Name() Source {
	return SourceSliver
}

func (p *SliverProvider) List() ([]Entry, error) {
	data, err := os.ReadFile(p.indexPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read sliver index: %w", err)
	}

	var idx sliverArmoryIndex
	if err := json.Unmarshal(data, &idx); err != nil {
		return nil, fmt.Errorf("parse sliver index: %w", err)
	}

	var entries []Entry

	for _, ext := range idx.Extensions {
		for _, f := range ext.Files {
			entry := Entry{
				Name:        ext.CommandName,
				Description: ext.Help,
				Author:      "sliver-armory",
				Source:      SourceSliver,
				Arch:        mapSliverArch(f.Arch),
				OS:          mapSliverOS(f.OS),
				Format:      inferFormat(f.OS),
				EntryPoint:  "go",
				Tags:        []string{"sliver", "extension"},
				Path:        f.Path,
			}
			if ext.DependsOn != "" {
				entry.DependsOn = []string{ext.DependsOn}
			}
			cached := p.cachedPath(ext.CommandName, f.OS, f.Arch)
			if _, err := os.Stat(cached); err == nil {
				entry.Cached = true
				entry.Path = cached
			}
			entries = append(entries, entry)
		}
	}

	for _, alias := range idx.Aliases {
		entries = append(entries, Entry{
			Name:        alias.CommandName,
			Description: alias.Help,
			Author:      "sliver-armory",
			Source:      SourceSliver,
			Arch:        ArchAny,
			OS:          OSAny,
			Format:      FormatCOFF,
			EntryPoint:  "go",
			Tags:        []string{"sliver", "alias"},
		})
	}

	return entries, nil
}

func (p *SliverProvider) Fetch(name string) ([]byte, error) {
	entries, err := p.List()
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.Name == name && e.Cached && e.Path != "" {
			return os.ReadFile(e.Path)
		}
	}
	return nil, fmt.Errorf("BOF %q not cached — download the armory package first", name)
}

func (p *SliverProvider) cachedPath(name, osName, arch string) string {
	return filepath.Join(p.cacheDir, "sliver", fmt.Sprintf("%s_%s_%s.o", name, osName, arch))
}

func mapSliverArch(a string) Arch {
	switch strings.ToLower(a) {
	case "amd64", "x86_64", "x64":
		return ArchX64
	case "arm64", "aarch64":
		return ArchARM64
	case "386", "x86":
		return ArchI386
	default:
		return ArchAny
	}
}

func mapSliverOS(o string) OS {
	switch strings.ToLower(o) {
	case "windows":
		return OSWindows
	case "linux":
		return OSLinux
	default:
		return OSAny
	}
}

func inferFormat(osName string) EntryFormat {
	if strings.ToLower(osName) == "windows" {
		return FormatCOFF
	}
	return FormatELF
}
