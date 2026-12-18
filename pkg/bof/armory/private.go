package armory

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

// PrivateRepo is the operator-controlled, self-hosted BOF repository that backs
// the Private Armory Server (blueprint Module P.9). It lives on the controller
// host and never touches the target network. On-disk layout:
//
//	<dir>/
//	├── index.json          — []privateRecord metadata
//	├── bofs/               — BOF artifacts (<name>_<os>_<arch>.<ext>)
//	├── signatures/         — detached Ed25519 signatures (<artifact>.sig)
//	└── sdk/                — beacon_compatibility.{h,c}, Makefile.bof, example/
//
// It also satisfies the Provider interface so the controller Index can serve
// privately-managed BOFs alongside embedded/remote sources.
type PrivateRepo struct {
	mu      sync.RWMutex
	dir     string
	records []privateRecord
}

// privateRecord is the on-disk form of a private-armory entry. It mirrors Entry
// but adds the artifact/signature filenames (Entry.Path/Cached are json:"-").
type privateRecord struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	Author      string      `json:"author"`
	Arch        Arch        `json:"arch"`
	OS          OS          `json:"os"`
	Format      EntryFormat `json:"format"`
	EntryPoint  string      `json:"entry_point"`
	SHA256      string      `json:"sha256"`
	Tags        []string    `json:"tags,omitempty"`
	DependsOn   []string    `json:"depends_on,omitempty"`
	File        string      `json:"file"`
	Signature   string      `json:"signature,omitempty"`
}

const (
	privateIndexFile = "index.json"
	bofsSubdir       = "bofs"
	sigsSubdir       = "signatures"
	sdkSubdir        = "sdk"
)

// DefaultPrivateDir returns ~/.raccoons/armory, matching the controller's
// existing armory layout. Empty string if the home dir can't be resolved.
func DefaultPrivateDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".raccoons", "armory")
}

// OpenPrivateRepo loads the index at dir. A missing index yields an empty repo
// (Init must be called to create the directory layout). It never creates files.
func OpenPrivateRepo(dir string) (*PrivateRepo, error) {
	if dir == "" {
		return nil, fmt.Errorf("private armory dir is empty")
	}
	r := &PrivateRepo{dir: dir}
	data, err := os.ReadFile(filepath.Join(dir, privateIndexFile))
	if err != nil {
		if os.IsNotExist(err) {
			return r, nil
		}
		return nil, fmt.Errorf("read private index: %w", err)
	}
	if err := json.Unmarshal(data, &r.records); err != nil {
		return nil, fmt.Errorf("parse private index: %w", err)
	}
	return r, nil
}

// Dir returns the repository root.
func (r *PrivateRepo) Dir() string { return r.dir }

// Init creates the directory layout, drops the beacon-compatibility SDK, and
// writes an empty index if none exists. Safe to call repeatedly.
func (r *PrivateRepo) Init() error {
	for _, sub := range []string{bofsSubdir, sigsSubdir, sdkSubdir, filepath.Join(sdkSubdir, "example")} {
		if err := os.MkdirAll(filepath.Join(r.dir, sub), 0o700); err != nil {
			return fmt.Errorf("mkdir %s: %w", sub, err)
		}
	}
	if err := writeSDK(filepath.Join(r.dir, sdkSubdir)); err != nil {
		return fmt.Errorf("write sdk: %w", err)
	}
	if _, err := os.Stat(filepath.Join(r.dir, privateIndexFile)); os.IsNotExist(err) {
		r.mu.Lock()
		err := r.saveLocked()
		r.mu.Unlock()
		if err != nil {
			return err
		}
	}
	return nil
}

// AddOptions describes a BOF being added to the private armory.
type AddOptions struct {
	Name        string
	Description string
	Author      string
	OS          OS
	Arch        Arch
	Format      EntryFormat // inferred from OS if empty
	EntryPoint  string      // defaults to "go"
	Tags        []string
	DependsOn   []string
	Data        []byte
	PrivKey     ed25519.PrivateKey // optional; signs the artifact when set
}

// Add stores a BOF artifact in the repo, records its metadata, optionally signs
// it, and persists the index. An existing entry with the same name/os/arch is
// replaced.
func (r *PrivateRepo) Add(opts AddOptions) (Entry, error) {
	if opts.Name == "" {
		return Entry{}, fmt.Errorf("BOF name is required")
	}
	if len(opts.Data) == 0 {
		return Entry{}, fmt.Errorf("BOF data is empty")
	}
	if opts.OS == "" {
		opts.OS = OSAny
	}
	if opts.Arch == "" {
		opts.Arch = ArchAny
	}
	if opts.Format == "" {
		// A full PE image ("MZ") is unambiguous — tag it as a BOF-PE instead of
		// assuming COFF from the Windows OS. Anything else keeps the historical
		// OS-based default (a real COFF object leads with its machine word, a real
		// Linux/ELF BOF leads with the ELF magic, so this only reclassifies PEs).
		switch {
		case DetectFormat(opts.Data) == FormatPE:
			opts.Format = FormatPE
		case opts.OS == OSWindows:
			opts.Format = FormatCOFF
		default:
			opts.Format = FormatELF
		}
	}
	if opts.EntryPoint == "" {
		// A BOF-PE has its own image entry point (run reflectively) and a preload
		// shared library has no BOF entry at all; "go" is the COFF/ELF BOF
		// convention only.
		if opts.Format != FormatPE && !opts.Format.IsPreload() {
			opts.EntryPoint = "go"
		}
	}

	ext := ".o"
	switch opts.Format {
	case FormatCOFF:
		ext = ".obj"
	case FormatPE:
		ext = ".pe"
	case FormatSharedLib:
		ext = ".so"
	case FormatDylib:
		ext = ".dylib"
	}
	file := fmt.Sprintf("%s_%s_%s%s", opts.Name, opts.OS, opts.Arch, ext)

	if err := os.MkdirAll(filepath.Join(r.dir, bofsSubdir), 0o700); err != nil {
		return Entry{}, fmt.Errorf("mkdir bofs: %w", err)
	}
	if err := os.WriteFile(filepath.Join(r.dir, bofsSubdir, file), opts.Data, 0o600); err != nil {
		return Entry{}, fmt.Errorf("write artifact: %w", err)
	}

	rec := privateRecord{
		Name:        opts.Name,
		Description: opts.Description,
		Author:      opts.Author,
		Arch:        opts.Arch,
		OS:          opts.OS,
		Format:      opts.Format,
		EntryPoint:  opts.EntryPoint,
		SHA256:      ComputeSHA256(opts.Data),
		Tags:        opts.Tags,
		DependsOn:   opts.DependsOn,
		File:        file,
	}

	if opts.PrivKey != nil {
		if len(opts.PrivKey) != ed25519.PrivateKeySize {
			return Entry{}, fmt.Errorf("signing key must be %d bytes", ed25519.PrivateKeySize)
		}
		sig := SignData(opts.PrivKey, opts.Data)
		sigFile := file + ".sig"
		if err := os.MkdirAll(filepath.Join(r.dir, sigsSubdir), 0o700); err != nil {
			return Entry{}, fmt.Errorf("mkdir signatures: %w", err)
		}
		if err := os.WriteFile(filepath.Join(r.dir, sigsSubdir, sigFile), sig, 0o600); err != nil {
			return Entry{}, fmt.Errorf("write signature: %w", err)
		}
		rec.Signature = sigFile
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	replaced := false
	for i := range r.records {
		if r.records[i].Name == rec.Name && r.records[i].OS == rec.OS && r.records[i].Arch == rec.Arch && r.records[i].Format == rec.Format {
			r.records[i] = rec
			replaced = true
			break
		}
	}
	if !replaced {
		r.records = append(r.records, rec)
	}
	if err := r.saveLocked(); err != nil {
		return Entry{}, err
	}
	return rec.toEntry(), nil
}

// Remove deletes a BOF variant (artifact + signature + index record). Missing
// entries are a no-op.
func (r *PrivateRepo) Remove(name string, targetOS OS, arch Arch) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.records {
		rec := r.records[i]
		if rec.Name == name && rec.OS == targetOS && rec.Arch == arch {
			os.Remove(filepath.Join(r.dir, bofsSubdir, rec.File))
			if rec.Signature != "" {
				os.Remove(filepath.Join(r.dir, sigsSubdir, rec.Signature))
			}
			r.records = append(r.records[:i], r.records[i+1:]...)
			return r.saveLocked()
		}
	}
	return nil
}

// Provider interface ------------------------------------------------------

func (r *PrivateRepo) Name() Source { return SourcePrivate }

// List returns all private entries as armory Entries (sorted by name/os/arch).
func (r *PrivateRepo) List() ([]Entry, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Entry, 0, len(r.records))
	for _, rec := range r.records {
		out = append(out, rec.toEntry())
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		if out[i].OS != out[j].OS {
			return out[i].OS < out[j].OS
		}
		return out[i].Arch < out[j].Arch
	})
	return out, nil
}

// Fetch returns the runtime-matching artifact bytes for name.
func (r *PrivateRepo) Fetch(name string) ([]byte, error) {
	e, ok := r.Get(name, RuntimeOS(), RuntimeArch())
	if !ok {
		return nil, fmt.Errorf("BOF %q not in private armory", name)
	}
	return r.ReadArtifact(e.Name, e.OS, e.Arch)
}

// Get returns the best-matching entry for name/os/arch. An exact match wins;
// otherwise an OSAny/ArchAny variant; otherwise the first entry for the name.
func (r *PrivateRepo) Get(name string, targetOS OS, arch Arch) (Entry, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var anyMatch *privateRecord
	var nameMatch *privateRecord
	for i := range r.records {
		rec := &r.records[i]
		if rec.Name != name {
			continue
		}
		if nameMatch == nil {
			nameMatch = rec
		}
		osOK := rec.OS == targetOS || rec.OS == OSAny || targetOS == ""
		archOK := rec.Arch == arch || rec.Arch == ArchAny || arch == ""
		if rec.OS == targetOS && rec.Arch == arch {
			return rec.toEntry(), true // exact
		}
		if osOK && archOK && anyMatch == nil {
			anyMatch = rec
		}
	}
	if anyMatch != nil {
		return anyMatch.toEntry(), true
	}
	if nameMatch != nil {
		return nameMatch.toEntry(), true
	}
	return Entry{}, false
}

// ReadArtifact reads the artifact bytes for a specific variant and verifies the
// recorded SHA256.
func (r *PrivateRepo) ReadArtifact(name string, targetOS OS, arch Arch) ([]byte, error) {
	r.mu.RLock()
	var rec *privateRecord
	for i := range r.records {
		if r.records[i].Name == name && r.records[i].OS == targetOS && r.records[i].Arch == arch {
			rec = &r.records[i]
			break
		}
	}
	dir := r.dir
	r.mu.RUnlock()
	if rec == nil {
		return nil, fmt.Errorf("no %s/%s variant of %q", targetOS, arch, name)
	}
	data, err := os.ReadFile(filepath.Join(dir, bofsSubdir, rec.File))
	if err != nil {
		return nil, fmt.Errorf("read artifact: %w", err)
	}
	if rec.SHA256 != "" && !VerifySHA256(data, rec.SHA256) {
		return nil, fmt.Errorf("SHA256 mismatch for %q (%s/%s) — repo may be corrupt", name, targetOS, arch)
	}
	return data, nil
}

// ReadSignature returns the detached Ed25519 signature for a variant, if signed.
func (r *PrivateRepo) ReadSignature(name string, targetOS OS, arch Arch) ([]byte, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for i := range r.records {
		rec := r.records[i]
		if rec.Name == name && rec.OS == targetOS && rec.Arch == arch && rec.Signature != "" {
			data, err := os.ReadFile(filepath.Join(r.dir, sigsSubdir, rec.Signature))
			if err != nil {
				return nil, false
			}
			return data, true
		}
	}
	return nil, false
}

// Count returns the number of records (variants).
func (r *PrivateRepo) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.records)
}

func (r *PrivateRepo) saveLocked() error {
	if err := os.MkdirAll(r.dir, 0o700); err != nil {
		return fmt.Errorf("mkdir repo: %w", err)
	}
	data, err := json.MarshalIndent(r.records, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(r.dir, privateIndexFile), data, 0o600)
}

func (rec privateRecord) toEntry() Entry {
	return Entry{
		Name:        rec.Name,
		Description: rec.Description,
		Author:      rec.Author,
		Source:      SourcePrivate,
		Arch:        rec.Arch,
		OS:          rec.OS,
		Format:      rec.Format,
		EntryPoint:  rec.EntryPoint,
		SHA256:      rec.SHA256,
		Tags:        rec.Tags,
		DependsOn:   rec.DependsOn,
		Cached:      true,
	}
}
