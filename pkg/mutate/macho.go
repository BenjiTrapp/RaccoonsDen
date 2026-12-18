package mutate

// MACH-O: the only container here where the metadata pass cannot be a pure byte
// edit, and the measurement that settles it.
//
// Go ad-hoc signs its own darwin binaries (`flags=0x20002(adhoc,linker-signed)`),
// and on Apple Silicon the kernel enforces that signature. The code directory
// hashes the whole image, so there is no cosmetic field to change: flipping ONE
// BIT of LC_UUID — a pure provenance field the loader needs for nothing —
// produced exit 137, SIGKILL, on the first run. Measured, not reasoned.
//
// That rules out the PE approach of "edit in place and leave everything else".
// What works is edit-then-RE-SIGN, which was measured too: `codesign -s -
// --force` makes the edited image run again and the edit survives.
//
// THE CURE LEAVES ITS OWN TRACE, and this is the part not to oversell. The
// signature flags change:
//
//	before: flags=0x20002 (adhoc, linker-signed)
//	after:  flags=0x2     (adhoc)
//
// So re-signing trades one toolchain fingerprint for another: "ad-hoc without
// linker-signed" is itself a thing a defender can key on, and whether that is a
// net gain cannot be measured here because there is no classifier in this tree.
// The operator chose it with that stated; the report says what happened.
//
// TWO HARD CONSTRAINTS, both reported rather than worked around:
//
//	– It needs `codesign`, so the BUILD HOST must be a Mac. On any other host
//	  the pass refuses instead of writing an image that cannot start.
//	– Re-signing changes the file SIZE (the signature blob is rewritten), so
//	  unlike the PE and ELF passes this one does not preserve length.
//
// Universal (fat) binaries are refused: each slice carries its own signature,
// and editing one while leaving the others is a half-done job that would be
// discovered at runtime on the other architecture.

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"os/exec"
	"runtime"
)

// Mach-O magics. Only 64-bit little-endian images are handled; the rest are
// reported as unsupported rather than guessed at.
const (
	machoMagic64 = 0xfeedfacf // MH_MAGIC_64
	machoCigam64 = 0xcffaedfe // byte-swapped
	machoFat     = 0xcafebabe // FAT_MAGIC
	machoFatCig  = 0xbebafeca

	lcUUID          = 0x1b
	lcBuildVersion  = 0x32
	lcCodeSignature = 0x1d
	machoHeaderSize = 32
)

// mutateMachO edits provenance fields in a Mach-O image. It ALWAYS invalidates
// the code signature — the caller must re-sign, which FileWith does when
// AdHocResign is set. BytesWith on its own therefore returns an image that will
// not start, and says so in the report rather than leaving it to be discovered.
func mutateMachO(raw []byte, o Options, r *Report) error {
	if len(raw) < machoHeaderSize {
		return fmt.Errorf("truncated: %d bytes", len(raw))
	}
	switch binary.BigEndian.Uint32(raw) {
	case machoFat, machoFatCig:
		return fmt.Errorf("universal (fat) binary: each slice carries its own signature, " +
			"and editing one slice while leaving the others is a failure discovered at " +
			"runtime on the other architecture. Thin it with lipo first")
	}
	magic := binary.LittleEndian.Uint32(raw)
	if magic != machoMagic64 {
		if magic == machoCigam64 {
			return fmt.Errorf("big-endian Mach-O is not handled")
		}
		return fmt.Errorf("not a 64-bit Mach-O (magic 0x%x)", magic)
	}
	if !o.AdHocResign {
		// Refusing is the honest default: every edit below breaks the signature,
		// and an image that cannot start is worse than an unmutated one.
		return fmt.Errorf("editing a Mach-O invalidates its code signature, which this " +
			"platform enforces (measured: one flipped UUID bit gives SIGKILL). Set " +
			"AdHocResign (binmutate -conform) to re-sign with `codesign -s -` afterwards")
	}

	ncmds := int(binary.LittleEndian.Uint32(raw[16:]))
	off := machoHeaderSize
	var sawSig bool
	for i := 0; i < ncmds; i++ {
		if off+8 > len(raw) {
			return fmt.Errorf("load command %d runs past the file", i)
		}
		cmd := binary.LittleEndian.Uint32(raw[off:])
		size := int(binary.LittleEndian.Uint32(raw[off+4:]))
		if size < 8 || off+size > len(raw) {
			return fmt.Errorf("load command %d has an impossible size %d", i, size)
		}
		switch cmd {
		case lcUUID:
			// Random, not zero: the UUID is a build correlator, and an all-zero
			// one is a tool's signature of its own. Same reasoning as the ELF
			// build-id note.
			if size >= 24 && randomize(raw, off+8, 16) {
				r.apply("uuid-randomised")
			}
		case lcBuildVersion:
			// LC_BUILD_VERSION: platform, minos, sdk, ntools, then ntools
			// build_tool_version{tool,version} pairs. The TOOL VERSIONS are the
			// linker-version analogue; platform/minos/sdk are consulted by the
			// loader and by compatibility checks, so they are left alone.
			if size >= 24 {
				ntools := int(binary.LittleEndian.Uint32(raw[off+20:]))
				wiped := 0
				for t := 0; t < ntools; t++ {
					vOff := off + 24 + t*8 + 4 // skip the tool id, zero its version
					if vOff+4 <= off+size && zero(raw, vOff, 4) {
						wiped++
					}
				}
				if wiped > 0 {
					r.apply(fmt.Sprintf("build-tool-versions(%d)", wiped))
				} else {
					r.skip("build-tool-versions", "none recorded")
				}
			}
		case lcCodeSignature:
			sawSig = true
		}
		off += size
	}

	wipeGoBuildIDString(raw, r)

	if sawSig {
		r.skip("code-signature", "invalidated by these edits; re-signed ad-hoc on write")
	} else {
		r.skip("code-signature", "image carried none")
	}
	return nil
}

// resignAdHoc re-signs path in place with an ad-hoc signature, then verifies it.
// Separate from the byte pass because codesign works on files, and because this
// is the one step that needs a tool outside this process — so its absence has to
// be an error with a reason, not a silent skip that ships a dead binary.
func resignAdHoc(path string, r *Report) error {
	if runtime.GOOS != "darwin" {
		return fmt.Errorf("re-signing needs `codesign`, which exists on macOS only; this " +
			"host is " + runtime.GOOS + ", and writing an edited Mach-O without re-signing " +
			"would produce an image that cannot start")
	}
	if _, err := exec.LookPath("codesign"); err != nil {
		return fmt.Errorf("codesign not found on PATH: %w", err)
	}
	if out, err := exec.Command("codesign", "-s", "-", "--force", path).CombinedOutput(); err != nil {
		return fmt.Errorf("codesign: %v: %s", err, bytes.TrimSpace(out))
	}
	if out, err := exec.Command("codesign", "-v", path).CombinedOutput(); err != nil {
		return fmt.Errorf("re-signed image does not verify: %v: %s", err, bytes.TrimSpace(out))
	}
	// Named for what it costs, not just for what it did: the linker-signed flag
	// the Go toolchain set is gone, and that is observable.
	r.apply("ad-hoc-resigned(linker-signed flag lost)")
	return nil
}

// randomMachOUUID is used by the tests to assert the UUID really moved.
func machoUUID(raw []byte) ([]byte, bool) {
	if len(raw) < machoHeaderSize || binary.LittleEndian.Uint32(raw) != machoMagic64 {
		return nil, false
	}
	ncmds := int(binary.LittleEndian.Uint32(raw[16:]))
	off := machoHeaderSize
	for i := 0; i < ncmds; i++ {
		if off+8 > len(raw) {
			return nil, false
		}
		cmd := binary.LittleEndian.Uint32(raw[off:])
		size := int(binary.LittleEndian.Uint32(raw[off+4:]))
		if size < 8 || off+size > len(raw) {
			return nil, false
		}
		if cmd == lcUUID && size >= 24 {
			return append([]byte(nil), raw[off+8:off+24]...), true
		}
		off += size
	}
	return nil, false
}

var _ = rand.Read

// isMachOMagic reports whether raw starts with a Mach-O magic this package
// recognises, including the ones it then refuses — so a fat binary is reported
// as a Mach-O that cannot be handled rather than as an unknown file.
func isMachOMagic(raw []byte) bool {
	if len(raw) < 4 {
		return false
	}
	switch binary.LittleEndian.Uint32(raw) {
	case machoMagic64, machoCigam64:
		return true
	}
	switch binary.BigEndian.Uint32(raw) {
	case machoFat, machoFatCig:
		return true
	}
	return false
}
