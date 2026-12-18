package armory

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"runtime"
	"sort"
	"strings"
	"sync"
)

type Source string

const (
	SourceEmbedded   Source = "embedded"
	SourceSliver     Source = "sliver"
	SourceTrustedSec Source = "trustedsec"
	SourceLocal      Source = "local"
	SourcePrivate    Source = "private" // operator-managed Private Armory (Module P.9)
	SourceRemote     Source = "remote"
)

type Arch string

const (
	ArchX64   Arch = "x64"
	ArchARM64 Arch = "arm64"
	ArchI386  Arch = "x86"
	ArchAny   Arch = "any"
)

type OS string

const (
	OSWindows OS = "windows"
	OSLinux   OS = "linux"
	OSAny     OS = "any"
)

type EntryFormat string

const (
	FormatCOFF EntryFormat = "coff"
	FormatELF  EntryFormat = "elf"
	// FormatPE is a complete native PE image (EXE/DLL, "BOF-PE"): it is stored,
	// signed, cached and mesh-distributed through the armory exactly like a COFF
	// BOF, but the rascal executes it with the reflective PE loader (bof.RunPE,
	// in-process/fileless — MITRE T1620) rather than the COFF object loader. See
	// pkg/bof/peloader_windows.go and `run --reflect`.
	FormatPE EntryFormat = "pe"
	// FormatSharedLib is a native ELF shared object (.so) delivered on demand and
	// injected into a launched target via LD_PRELOAD (NOT loaded as a BOF object).
	// It rides the same signed envelope + transfer-once cache + armory verbs as a
	// COFF/ELF BOF, but the rascal stages it filelessly and sets it as the child's
	// preload rather than exec'ing or object-loading it (see the `intercept`
	// command). Because a .so is itself an ELF, DetectFormat cannot distinguish it
	// from an ELF executable — this kind MUST be set explicitly via `--format so`.
	FormatSharedLib EntryFormat = "so"
	// FormatDylib is the macOS Mach-O counterpart of FormatSharedLib, injected via
	// DYLD_INSERT_LIBRARIES. Also requires an explicit `--format dylib`.
	FormatDylib EntryFormat = "dylib"
)

// IsPreload reports whether a format is a preload/injection shared library
// (LD_PRELOAD/DYLD_INSERT_LIBRARIES) rather than a BOF object or PE image. Such
// artifacts have no BOF `go()` entry point and are never object-loaded.
func (f EntryFormat) IsPreload() bool {
	return f == FormatSharedLib || f == FormatDylib
}

// DetectFormat classifies an armory artifact from its leading bytes: a full PE
// image ("MZ", a BOF-PE), an ELF, or otherwise a relocatable COFF object (the
// machine word leads a COFF, so it is neither MZ nor ELF). Returns "" only for
// input too short to classify.
func DetectFormat(data []byte) EntryFormat {
	switch {
	case len(data) >= 2 && data[0] == 'M' && data[1] == 'Z':
		return FormatPE
	case len(data) >= 4 && data[0] == 0x7f && data[1] == 'E' && data[2] == 'L' && data[3] == 'F':
		return FormatELF
	case len(data) >= 2:
		return FormatCOFF
	default:
		return ""
	}
}

type Entry struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	Author      string      `json:"author"`
	Source      Source      `json:"source"`
	Arch        Arch        `json:"arch"`
	OS          OS          `json:"os"`
	Format      EntryFormat `json:"format"`
	EntryPoint  string      `json:"entry_point"`
	SHA256      string      `json:"sha256,omitempty"`
	Tags        []string    `json:"tags,omitempty"`
	DependsOn   []string    `json:"depends_on,omitempty"`
	Cached      bool        `json:"-"`
	Path        string      `json:"-"`
}

func (e *Entry) CommandName() string {
	return e.Name
}

func (e *Entry) MatchesRuntime() bool {
	if e.OS != OSAny {
		if (e.OS == OSWindows && runtime.GOOS != "windows") ||
			(e.OS == OSLinux && runtime.GOOS != "linux") {
			return false
		}
	}
	if e.Arch != ArchAny {
		hostArch := RuntimeArch()
		if e.Arch != hostArch {
			return false
		}
	}
	return true
}

func RuntimeArch() Arch {
	switch runtime.GOARCH {
	case "arm64":
		return ArchARM64
	case "386":
		return ArchI386
	default:
		return ArchX64
	}
}

func RuntimeOS() OS {
	switch runtime.GOOS {
	case "windows":
		return OSWindows
	case "linux":
		return OSLinux
	default:
		return OSAny
	}
}

type Provider interface {
	Name() Source
	List() ([]Entry, error)
	Fetch(name string) ([]byte, error)
}

type Index struct {
	mu        sync.RWMutex
	entries   map[string][]Entry // name → entries (may have multiple arch/OS variants)
	providers []Provider
}

func NewIndex() *Index {
	return &Index{
		entries: make(map[string][]Entry),
	}
}

func (idx *Index) AddProvider(p Provider) {
	idx.mu.Lock()
	defer idx.mu.Unlock()
	idx.providers = append(idx.providers, p)
}

func (idx *Index) Refresh() error {
	idx.mu.Lock()
	defer idx.mu.Unlock()

	idx.entries = make(map[string][]Entry)
	for _, p := range idx.providers {
		entries, err := p.List()
		if err != nil {
			return fmt.Errorf("provider %s: %w", p.Name(), err)
		}
		for _, e := range entries {
			idx.entries[e.Name] = append(idx.entries[e.Name], e)
		}
	}
	return nil
}

func (idx *Index) Search(query string) []Entry {
	idx.mu.RLock()
	defer idx.mu.RUnlock()

	query = strings.ToLower(query)
	var results []Entry

	for _, variants := range idx.entries {
		for _, e := range variants {
			if matchEntry(e, query) {
				results = append(results, e)
			}
		}
	}

	sort.Slice(results, func(i, j int) bool {
		if results[i].Source != results[j].Source {
			return sourceRank(results[i].Source) < sourceRank(results[j].Source)
		}
		return results[i].Name < results[j].Name
	})
	return results
}

func (idx *Index) List(filterOS OS, filterArch Arch) []Entry {
	idx.mu.RLock()
	defer idx.mu.RUnlock()

	var results []Entry
	for _, variants := range idx.entries {
		for _, e := range variants {
			if filterOS != "" && filterOS != OSAny && e.OS != OSAny && e.OS != filterOS {
				continue
			}
			if filterArch != "" && filterArch != ArchAny && e.Arch != ArchAny && e.Arch != filterArch {
				continue
			}
			results = append(results, e)
		}
	}

	sort.Slice(results, func(i, j int) bool {
		if results[i].Source != results[j].Source {
			return sourceRank(results[i].Source) < sourceRank(results[j].Source)
		}
		return results[i].Name < results[j].Name
	})
	return results
}

func (idx *Index) Get(name string) (Entry, bool) {
	idx.mu.RLock()
	defer idx.mu.RUnlock()

	variants, ok := idx.entries[name]
	if !ok {
		return Entry{}, false
	}
	for _, e := range variants {
		if e.MatchesRuntime() {
			return e, true
		}
	}
	if len(variants) > 0 {
		return variants[0], true
	}
	return Entry{}, false
}

func (idx *Index) Fetch(name string) ([]byte, Entry, error) {
	idx.mu.RLock()
	defer idx.mu.RUnlock()

	variants, ok := idx.entries[name]
	if !ok {
		return nil, Entry{}, fmt.Errorf("BOF %q not found in armory", name)
	}

	var entry Entry
	found := false
	for _, e := range variants {
		if e.MatchesRuntime() {
			entry = e
			found = true
			break
		}
	}
	if !found {
		return nil, Entry{}, fmt.Errorf("BOF %q has no variant for %s/%s", name, runtime.GOOS, runtime.GOARCH)
	}

	for _, p := range idx.providers {
		if p.Name() == entry.Source {
			data, err := p.Fetch(name)
			if err != nil {
				return nil, entry, err
			}
			if entry.SHA256 != "" {
				if !VerifySHA256(data, entry.SHA256) {
					return nil, entry, fmt.Errorf("SHA256 mismatch for %q", name)
				}
			}
			return data, entry, nil
		}
	}

	return nil, entry, fmt.Errorf("no provider for source %q", entry.Source)
}

func (idx *Index) Count() int {
	idx.mu.RLock()
	defer idx.mu.RUnlock()

	count := 0
	for _, variants := range idx.entries {
		count += len(variants)
	}
	return count
}

func (idx *Index) UniqueNames() int {
	idx.mu.RLock()
	defer idx.mu.RUnlock()
	return len(idx.entries)
}

// RemoteProviders returns all RemoteProvider instances registered with this index.
func (idx *Index) RemoteProviders() []*RemoteProvider {
	idx.mu.RLock()
	defer idx.mu.RUnlock()

	var result []*RemoteProvider
	for _, p := range idx.providers {
		if rp, ok := p.(*RemoteProvider); ok {
			result = append(result, rp)
		}
	}
	return result
}

// Install downloads a BOF from a remote armory and caches it locally.
func (idx *Index) Install(name string) (Entry, int, error) {
	for _, rp := range idx.RemoteProviders() {
		entries, err := rp.List()
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.Name == name {
				return rp.Install(name)
			}
		}
	}
	return Entry{}, 0, fmt.Errorf("BOF %q not found in any remote armory", name)
}

func VerifySHA256(data []byte, expected string) bool {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:]) == strings.ToLower(expected)
}

func ComputeSHA256(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func matchEntry(e Entry, query string) bool {
	if strings.Contains(strings.ToLower(e.Name), query) {
		return true
	}
	if strings.Contains(strings.ToLower(e.Description), query) {
		return true
	}
	for _, tag := range e.Tags {
		if strings.Contains(strings.ToLower(tag), query) {
			return true
		}
	}
	return false
}

func sourceRank(s Source) int {
	switch s {
	case SourceEmbedded:
		return 0
	case SourceLocal:
		return 1
	case SourcePrivate:
		return 1
	case SourceSliver:
		return 2
	case SourceTrustedSec:
		return 3
	case SourceRemote:
		return 4
	default:
		return 9
	}
}
