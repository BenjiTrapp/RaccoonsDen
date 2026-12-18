// Package engagement implements the operator-side engagement lifecycle
// (blueprint Sprint 4): isolated per-engagement state on disk, a redacted report
// generator, and post-engagement cleanup.
//
// An engagement is a named directory tree that isolates everything produced
// during one authorized operation:
//
//	<root>/<name>/
//	  config.json   engagement metadata + persistent scope allowlist (ROE)
//	  keys/         operator keypairs used for this engagement
//	  armory/       BOF armory / build cache scoped to this engagement
//	  audit/        the engagement's audit.jsonl (controller -engagement routes here)
//	  notes/        operator notes / findings
//
// Root location. The blueprint documents "~/.raccoons-den/engagements/"; in
// practice that root is realized under the same OBFUSCATED operator-state home
// the build toolchain uses (~/.cache/app-build), so operator artifacts do not sit
// at a self-identifying path. Override with $RD_ENGAGEMENTS_DIR (also used by
// tests for a hermetic root).
//
// AUTHORIZED USE ONLY. Secrets are never accepted on argv or written to the
// report; the scope allowlist is default-deny (empty scope authorizes nothing).
package engagement

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// obfuscatedHome mirrors kitgen's toolchain home so all operator state shares one
// non-identifying root. Kept in sync with kitgen/toolchain.go:raccoonsDenDirName.
const obfuscatedHome = ".cache/app-build"

// EnvRoot overrides the engagements root (absolute path). Primarily for operators
// who keep engagement state on removable/encrypted media, and for tests.
const EnvRoot = "RD_ENGAGEMENTS_DIR"

// activePointer is the file at the root recording the currently-selected engagement.
const activePointer = ".active"

// Status is an engagement's lifecycle state.
type Status string

const (
	StatusActive Status = "active"
	StatusClosed Status = "closed"
)

// subDirs are created for every new engagement.
var subDirs = []string{"keys", "armory", "audit", "notes"}

// Config is the persisted engagement metadata (config.json).
type Config struct {
	Name     string   `json:"name"`
	Created  string   `json:"created"`          // RFC3339 UTC
	Closed   string   `json:"closed,omitempty"` // RFC3339 UTC, set by Close
	Status   Status   `json:"status"`
	Operator string   `json:"operator,omitempty"` // free-form label, never a secret
	Scope    []string `json:"scope,omitempty"`    // default-deny allowlist (CIDRs/hosts)
}

// Root returns the engagements root directory, honoring $RD_ENGAGEMENTS_DIR.
func Root() (string, error) {
	if v := strings.TrimSpace(os.Getenv(EnvRoot)); v != "" {
		return v, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot determine home directory: %w", err)
	}
	return filepath.Join(home, obfuscatedHome, "engagements"), nil
}

// validName rejects names that could escape the root or produce surprising paths.
// Allowed: letters, digits, '-', '_', '.', '+'; must be non-empty and not "." / "..".
func validName(name string) error {
	if name == "" {
		return fmt.Errorf("engagement name is required")
	}
	if name == "." || name == ".." {
		return fmt.Errorf("invalid engagement name %q", name)
	}
	if strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return fmt.Errorf("engagement name %q must not contain path separators or ..", name)
	}
	for _, r := range name {
		ok := r == '-' || r == '_' || r == '.' || r == '+' ||
			(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !ok {
			return fmt.Errorf("engagement name %q contains an unsupported character %q", name, r)
		}
	}
	return nil
}

// Dir returns the absolute path of an engagement's directory (no existence check).
func Dir(name string) (string, error) {
	if err := validName(name); err != nil {
		return "", err
	}
	root, err := Root()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, name), nil
}

// Path returns <engagement>/<sub> (e.g. Path(name, "keys")).
func Path(name, sub string) (string, error) {
	d, err := Dir(name)
	if err != nil {
		return "", err
	}
	return filepath.Join(d, sub), nil
}

// AuditPath returns the engagement's audit-log path (audit/audit.jsonl). The
// controller's -engagement flag points its audit logger here for isolation.
func AuditPath(name string) (string, error) {
	return Path(name, filepath.Join("audit", "audit.jsonl"))
}

// configPath returns <engagement>/config.json.
func configPath(name string) (string, error) {
	return Path(name, "config.json")
}

// nowUTC is indirected so tests can pin time; defaults to real UTC now.
var nowUTC = func() time.Time { return time.Now().UTC() }

// New creates a fresh engagement directory tree and writes config.json. It
// refuses to overwrite an existing engagement. scope is the persistent
// default-deny allowlist (may be empty; deploy still requires an explicit scope).
func New(name string, scope []string) (*Config, error) {
	dir, err := Dir(name)
	if err != nil {
		return nil, err
	}
	if _, statErr := os.Stat(dir); statErr == nil {
		return nil, fmt.Errorf("engagement %q already exists at %s", name, dir)
	}
	for _, sub := range subDirs {
		// 0700: operator state (keys, audit) must not be world/group readable.
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			return nil, fmt.Errorf("create %s: %w", sub, err)
		}
	}
	cfg := &Config{
		Name:    name,
		Created: nowUTC().Format(time.RFC3339),
		Status:  StatusActive,
		Scope:   normScope(scope),
	}
	if err := Save(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// normScope trims, drops empties, and de-dups scope entries deterministically.
func normScope(scope []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range scope {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// Open loads an engagement's config.json.
func Open(name string) (*Config, error) {
	p, err := configPath(name)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("engagement %q does not exist", name)
		}
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("parse config for %q: %w", name, err)
	}
	return &cfg, nil
}

// Save writes config.json (0600) for cfg.
func Save(cfg *Config) error {
	p, err := configPath(cfg.Name)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, append(b, '\n'), 0o600)
}

// Use marks name as the active engagement (writes the root pointer file).
func Use(name string) error {
	if _, err := Open(name); err != nil {
		return err
	}
	root, err := Root()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(root, activePointer), []byte(name+"\n"), 0o600)
}

// Active returns the currently-selected engagement name, or "" if none set.
func Active() (string, error) {
	root, err := Root()
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(filepath.Join(root, activePointer))
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// List returns all engagements' configs, sorted by name. Directories without a
// readable config.json are skipped (not fatal).
func List() ([]*Config, error) {
	root, err := Root()
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []*Config
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		cfg, err := Open(e.Name())
		if err != nil {
			continue
		}
		out = append(out, cfg)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
