package scanengine

import (
	"debug/pe"
	"encoding/binary"
	"fmt"
	"sort"
)

// Exports lists a PE's export table without loading it. It exists so the engine
// can be inspected on a host that cannot run it — the whole reason the ABI in
// engine_windows.go could be established without a Windows box in reach — and so
// `scanengine -list-exports` can show the surface this package drives next to
// the surface it does not (yet) know about.
//
// It uses only the Go standard library's debug/pe, so it works on every host.
type Export struct {
	Name string
	RVA  uint32
	// Bound is true when this package calls the export. It can be false for an
	// engine version that carries exports this binding has never seen, which is
	// exactly the case worth surfacing.
	Bound bool
}

// boundExports are the dfi_* exports this package drives. Keep it in step with
// loadAPI's FindProc calls.
var boundExports = map[string]bool{
	"dfi_init": true, "dfi_cleanup": true,
	"dfi_init_scan_arguments": true, "dfi_delete_scan_arguments": true,
	"dfi_scan":      true,
	"dfi_get_score": true, "dfi_get_verdict": true,
	"dfi_get_depth": true, "dfi_get_file_type": true, "dfi_get_final_file_type": true,
	"dfi_is_archive": true, "dfi_get_features": true, "dfi_get_file_data": true,
	"dfi_get_indicators": true, "dfi_get_macro_content": true, "dfi_get_path_in_archive": true,
	"dfi_get_sha1": true, "dfi_get_sha256": true,
	"dfi_get_api_version": true, "dfi_get_version": true,
	"dfi_get_max_features_count": true, "dfi_get_telemetry": true,
	"dfi_validate_config":   true,
	"dfi_set_scan_archives": true, "dfi_set_scan_everything": true,
	"dfi_set_max_scan_depth": true, "dfi_set_stop_scan_threshold": true,
	"dfi_set_max_archive_entry_size": true,
	"dfi_set_features":               true, "dfi_set_indicators": true, "dfi_set_macro_content": true,
	"dfi_set_custom_yara_rules": true, "dfi_reset_custom_yara_rules": true,
}

func Exports(path string) ([]Export, error) {
	f, err := pe.Open(path)
	if err != nil {
		return nil, fmt.Errorf("scanengine: open %s: %w", path, err)
	}
	defer f.Close()

	var dir pe.DataDirectory
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		dir = oh.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_EXPORT]
	case *pe.OptionalHeader32:
		dir = oh.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_EXPORT]
	default:
		return nil, fmt.Errorf("scanengine: %s has no optional header", path)
	}
	if dir.VirtualAddress == 0 || dir.Size == 0 {
		return nil, fmt.Errorf("scanengine: %s has no export directory", path)
	}

	hdr, err := rvaData(f, dir.VirtualAddress, 40)
	if err != nil {
		return nil, fmt.Errorf("scanengine: export directory: %w", err)
	}
	nFuncs := binary.LittleEndian.Uint32(hdr[20:])
	nNames := binary.LittleEndian.Uint32(hdr[24:])
	addrFuncs := binary.LittleEndian.Uint32(hdr[28:])
	addrNames := binary.LittleEndian.Uint32(hdr[32:])
	addrOrds := binary.LittleEndian.Uint32(hdr[36:])

	names, err := rvaData(f, addrNames, nNames*4)
	if err != nil {
		return nil, fmt.Errorf("scanengine: export names: %w", err)
	}
	ords, err := rvaData(f, addrOrds, nNames*2)
	if err != nil {
		return nil, fmt.Errorf("scanengine: export ordinals: %w", err)
	}
	funcs, err := rvaData(f, addrFuncs, nFuncs*4)
	if err != nil {
		return nil, fmt.Errorf("scanengine: export functions: %w", err)
	}

	out := make([]Export, 0, nNames)
	for i := uint32(0); i < nNames; i++ {
		nameRVA := binary.LittleEndian.Uint32(names[i*4:])
		ord := binary.LittleEndian.Uint16(ords[i*2:])
		if uint32(ord) >= nFuncs {
			continue // a name pointing past the function table: skip rather than index out
		}
		fnRVA := binary.LittleEndian.Uint32(funcs[uint32(ord)*4:])
		name, err := rvaCString(f, nameRVA)
		if err != nil {
			return nil, fmt.Errorf("scanengine: export name %d: %w", i, err)
		}
		out = append(out, Export{Name: name, RVA: fnRVA, Bound: boundExports[name]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RVA < out[j].RVA })
	return out, nil
}

// rvaData returns size bytes at a virtual address, by locating the section that
// contains it. debug/pe hands back section contents by file offset; the export
// tables are reached by RVA, so this is the join between the two.
func rvaData(f *pe.File, rva, size uint32) ([]byte, error) {
	for _, s := range f.Sections {
		end := s.VirtualAddress + s.VirtualSize
		if rva < s.VirtualAddress || rva >= end {
			continue
		}
		d, err := s.Data()
		if err != nil {
			return nil, err
		}
		off := rva - s.VirtualAddress
		if off >= uint32(len(d)) {
			break // the section is virtual-only past its raw data
		}
		hi := off + size
		if hi < off || hi > uint32(len(d)) {
			hi = uint32(len(d))
		}
		return d[off:hi], nil
	}
	return nil, fmt.Errorf("RVA 0x%x is not in any section's raw data", rva)
}

func rvaCString(f *pe.File, rva uint32) (string, error) {
	b, err := rvaData(f, rva, 256)
	if err != nil {
		return "", err
	}
	for i, c := range b {
		if c == 0 {
			return string(b[:i]), nil
		}
	}
	return "", fmt.Errorf("unterminated string at RVA 0x%x", rva)
}
