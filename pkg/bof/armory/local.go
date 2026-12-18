package armory

import (
	"os"
	"path/filepath"
	"strings"
)

type LocalProvider struct {
	dir string
}

func NewLocalProvider(dir string) *LocalProvider {
	return &LocalProvider{dir: dir}
}

func (p *LocalProvider) Name() Source {
	return SourceLocal
}

func (p *LocalProvider) List() ([]Entry, error) {
	if _, err := os.Stat(p.dir); err != nil {
		return nil, nil
	}

	var entries []Entry
	err := filepath.Walk(p.dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".o" && ext != ".obj" && ext != ".coff" && ext != ".pe" && ext != ".exe" && ext != ".dll" {
			return nil
		}

		name := strings.TrimSuffix(info.Name(), ext)
		format := FormatELF
		targetOS := OSLinux
		switch ext {
		case ".obj", ".coff":
			format = FormatCOFF
			targetOS = OSWindows
		case ".pe", ".exe", ".dll":
			// Full native PE image ("BOF-PE"): run reflectively, not as a COFF object.
			format = FormatPE
			targetOS = OSWindows
		}

		rel, _ := filepath.Rel(p.dir, path)
		arch := inferArch(rel)

		desc := "local BOF: " + rel
		entryPoint := "go"
		tags := []string{"local"}
		if format == FormatPE {
			desc = "local BOF-PE (reflective): " + rel
			entryPoint = "" // a PE has its own image entry point
			tags = []string{"local", "bof-pe"}
		}

		entries = append(entries, Entry{
			Name:        name,
			Description: desc,
			Author:      "operator",
			Source:      SourceLocal,
			Arch:        arch,
			OS:          targetOS,
			Format:      format,
			EntryPoint:  entryPoint,
			Tags:        tags,
			Cached:      true,
			Path:        path,
		})
		return nil
	})
	return entries, err
}

func (p *LocalProvider) Fetch(name string) ([]byte, error) {
	entries, err := p.List()
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.Name == name && e.Path != "" {
			return os.ReadFile(e.Path)
		}
	}
	return nil, os.ErrNotExist
}

func inferArch(relPath string) Arch {
	lower := strings.ToLower(relPath)
	if strings.Contains(lower, "arm64") || strings.Contains(lower, "aarch64") {
		return ArchARM64
	}
	if strings.Contains(lower, "x86") || strings.Contains(lower, "i386") {
		return ArchI386
	}
	if strings.Contains(lower, "x64") || strings.Contains(lower, "amd64") {
		return ArchX64
	}
	return ArchAny
}
