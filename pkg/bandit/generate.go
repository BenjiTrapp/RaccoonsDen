package bandit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Manifest is what bandit-src/build.sh emits next to each blob. The generator
// reads the config offset from here rather than scanning the blob for a magic
// value — that is the difference between an artifact a YARA rule can anchor on
// and one it cannot. detection/yara/mode3_pic_stub.yar exists precisely because
// the old Mode-3 stub chose the scan.
type Manifest struct {
	OS          string `json:"os"`
	Arch        string `json:"arch"`
	Blob        string `json:"blob"`
	Size        int    `json:"size"`
	EntryOffset int    `json:"entry_offset"`
	CfgOffset   int    `json:"cfg_offset"`
	CfgSize     int    `json:"cfg_size"`
	ABI         int    `json:"abi"`
}

// DefaultOutDir is where build.sh writes.
const DefaultOutDir = "bandit-src/out"

// LoadManifest reads the manifest and the blob for one target.
func LoadManifest(outDir string, t Target) (*Manifest, []byte, error) {
	dir := filepath.Join(outDir, t.Dir())
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, ErrNoBlob{Target: t}
		}
		return nil, nil, fmt.Errorf("bandit: manifest: %w", err)
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, nil, fmt.Errorf("bandit: manifest: %w", err)
	}
	blob, err := os.ReadFile(filepath.Join(dir, m.Blob))
	if err != nil {
		return nil, nil, fmt.Errorf("bandit: blob: %w", err)
	}
	if err := m.check(len(blob)); err != nil {
		return nil, nil, err
	}
	return &m, blob, nil
}

func (m *Manifest) check(blobLen int) error {
	if m.ABI != ABI {
		return fmt.Errorf("bandit: blob abi is %d, this generator speaks %d — rebuild bandit-src", m.ABI, ABI)
	}
	if m.EntryOffset != 0 {
		return fmt.Errorf("bandit: blob entry is at +%d, must be +0; the pic.ld ordering broke", m.EntryOffset)
	}
	if m.CfgSize != ConfigSize {
		return fmt.Errorf("bandit: blob config is %d bytes, generator encodes %d — "+
			"bandit_cfg_t and pkg/bandit have drifted apart", m.CfgSize, ConfigSize)
	}
	if m.Size != blobLen {
		return fmt.Errorf("bandit: manifest says %d bytes, blob is %d", m.Size, blobLen)
	}
	if m.CfgOffset < 0 || m.CfgOffset+m.CfgSize > blobLen {
		return fmt.Errorf("bandit: config at +%d (+%d) does not fit the %d-byte blob",
			m.CfgOffset, m.CfgSize, blobLen)
	}
	return nil
}

// Artifact is one generated implant.
type Artifact struct {
	Target   Target
	Blob     []byte
	SHA256   string
	CfgAt    int
	CodeSize int
	Config   *Config
}

// Patch writes the encoded config into a copy of the blob.
//
// It verifies that the slot it is about to overwrite is still UNPATCHED (abi
// byte 0xFF, the filler build.sh ships). Patching an already-patched blob would
// silently produce an implant with one operator's chain head and another's
// agent id, which is the kind of fault that shows up as "the implant beacons
// and nothing happens".
func Patch(m *Manifest, blob []byte, cfg *Config) (*Artifact, error) {
	enc, err := cfg.Encode()
	if err != nil {
		return nil, err
	}
	if err := m.check(len(blob)); err != nil {
		return nil, err
	}
	if blob[m.CfgOffset] != 0xFF {
		return nil, fmt.Errorf("bandit: the config slot at +%d is already patched "+
			"(abi byte is 0x%02x, want the 0xFF filler) — generate from a fresh build",
			m.CfgOffset, blob[m.CfgOffset])
	}

	out := make([]byte, len(blob))
	copy(out, blob)
	copy(out[m.CfgOffset:m.CfgOffset+len(enc)], enc)

	sum := sha256.Sum256(out)
	return &Artifact{
		Target:   Target{OS: m.OS, Arch: m.Arch},
		Blob:     out,
		SHA256:   hex.EncodeToString(sum[:]),
		CfgAt:    m.CfgOffset,
		CodeSize: m.CfgOffset,
		Config:   cfg,
	}, nil
}

// Generate is the one-call path: load the built blob for a target, validate the
// config against that target's constraints, and patch.
func Generate(outDir string, t Target, cfg *Config) (*Artifact, error) {
	if err := cfg.Validate(t.OS); err != nil {
		return nil, err
	}
	m, blob, err := LoadManifest(outDir, t)
	if err != nil {
		return nil, err
	}
	return Patch(m, blob, cfg)
}
