package vmloot

import (
	"fmt"
	"io"
	"strings"

	"internal/sync-mesh/pkg/vmloot/ntfs"
	"internal/sync-mesh/pkg/vmloot/vdisk"
)

// Standard guest paths for the credential artefacts.
const (
	pathSYSTEM   = `Windows\System32\config\SYSTEM`
	pathSAM      = `Windows\System32\config\SAM`
	pathSECURITY = `Windows\System32\config\SECURITY`
	// Machine DPAPI masterkeys live under two sibling directories.
	dirMachineMK1 = `Windows\System32\Microsoft\Protect\S-1-5-18`
	dirMachineMK2 = `Windows\System32\Microsoft\Protect\S-1-5-18\User`
)

// maxHiveBytes caps an in-memory hive read (hives are a few MB at most).
const maxHiveBytes = 128 << 20

// OpenVolume opens the virtual-disk container behind src, locates its NTFS
// volume, and returns a ready NTFS reader. The vdisk.Disk is returned too so the
// caller can surface container-level warnings (dirty log, delta chain).
func OpenVolume(src io.ReaderAt, size int64, nameHint string) (*ntfs.Volume, vdisk.Disk, error) {
	disk, err := vdisk.Open(src, size, nameHint)
	if err != nil {
		return nil, nil, err
	}
	vol, size2, err := FindNTFS(disk)
	if err != nil {
		return nil, disk, err
	}
	_ = size2
	v, err := ntfs.Open(vol)
	if err != nil {
		return nil, disk, fmt.Errorf("ntfs: %w", err)
	}
	return v, disk, nil
}

// LootResult is the full offline-looting output for one disk.
type LootResult struct {
	Format     string          `json:"format"`
	Secrets    *HiveSecrets    `json:"secrets"`
	MasterKeys []MasterKeyInfo `json:"masterkeys,omitempty"`
	Warnings   []string        `json:"warnings,omitempty"`
}

// Loot reads the three hives from the volume, extracts SAM/LSA/DCC2, then locates
// and unlocks machine DPAPI masterkeys with the recovered DPAPI_SYSTEM key.
func Loot(v *ntfs.Volume, disk vdisk.Disk, redact bool) (*LootResult, error) {
	res := &LootResult{}
	if disk != nil {
		res.Format = disk.Format()
		res.Warnings = append(res.Warnings, disk.Warnings()...)
	}

	system, err := v.ReadFile(pathSYSTEM, maxHiveBytes)
	if err != nil {
		return nil, fmt.Errorf("read SYSTEM hive: %w", err)
	}
	sam, err := v.ReadFile(pathSAM, maxHiveBytes)
	if err != nil {
		res.Warnings = append(res.Warnings, "SAM hive: "+err.Error())
	}
	security, err := v.ReadFile(pathSECURITY, maxHiveBytes)
	if err != nil {
		res.Warnings = append(res.Warnings, "SECURITY hive: "+err.Error())
	}

	sec, err := ExtractHiveSecrets(system, sam, security, redact)
	if err != nil {
		return nil, err
	}
	res.Secrets = sec
	res.Warnings = append(res.Warnings, sec.Warnings...)

	// Unlock machine DPAPI masterkeys with DPAPI_SYSTEM.
	if len(sec.MachineHalf) > 0 || len(sec.UserHalf) > 0 {
		files := collectMachineMasterKeys(v)
		if len(files) > 0 {
			res.MasterKeys = UnlockMasterKeyFiles(files, sec.MachineHalf, sec.UserHalf, redact)
		}
	}
	return res, nil
}

// collectMachineMasterKeys reads the GUID-named masterkey files from the two
// machine Protect directories.
func collectMachineMasterKeys(v *ntfs.Volume) map[string][]byte {
	files := make(map[string][]byte)
	for _, dir := range []string{dirMachineMK1, dirMachineMK2} {
		entries, err := v.ListDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir || !looksLikeGUID(e.Name) {
				continue
			}
			b, err := v.ReadFile(dir+`\`+e.Name, 1<<20)
			if err != nil {
				continue
			}
			files[dir+`\`+e.Name] = b
		}
	}
	return files
}

// looksLikeGUID reports whether a filename is a DPAPI masterkey GUID (and not a
// "Preferred"/"BK-*"/"CREDHIST" bookkeeping file).
func looksLikeGUID(name string) bool {
	if strings.HasPrefix(name, "BK-") || strings.EqualFold(name, "Preferred") || strings.EqualFold(name, "CREDHIST") {
		return false
	}
	// 8-4-4-4-12 hex with dashes (optionally brace-wrapped).
	s := strings.Trim(name, "{}")
	parts := strings.Split(s, "-")
	if len(parts) != 5 {
		return false
	}
	want := []int{8, 4, 4, 4, 12}
	for i, p := range parts {
		if len(p) != want[i] {
			return false
		}
		for _, c := range p {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
	}
	return true
}
