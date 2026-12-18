//go:build linux && cgo

package bof

/*
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <dlfcn.h>
#cgo LDFLAGS: -ldl

// Beacon API callback signatures — called by the BOF via resolved function pointers.
// These are implemented as C trampolines that call back into Go.

extern void go_apiPrintf(int typ, char *cfmt);
extern void go_apiOutput(int typ, char *data, int dlen);
extern void go_apiDataParse(void *parser, char *buffer, int size);
extern int  go_apiDataInt(void *parser);
extern short go_apiDataShort(void *parser);
extern int  go_apiDataLength(void *parser);
extern char* go_apiDataExtract(void *parser, int *size);
extern void go_apiFormatAlloc(void *format, int maxsz);
extern void go_apiFormatReset(void *format);
extern void go_apiFormatFree(void *format);
extern void go_apiFormatAppend(void *format, char *text, int tlen);
extern void go_apiFormatPrintf(void *format, char *cfmt);
extern char* go_apiFormatToString(void *format, int *size);
extern void go_apiFormatInt(void *format, int value);
extern int  go_apiIsAdmin(void);
extern int  go_apiWiden(char *src, void *dst, int max);

// Entry point caller: calls the BOF's go() function with packed args.
typedef void (*bof_entry)(char *args, int alen);

static inline void call_bof_entry(void *fn, char *args, int alen) {
	((bof_entry)fn)(args, alen);
}

// Variadic trampolines. A real BOF calls BeaconPrintf(type, "fmt %d %s", ...)
// with the varargs in registers/stack per the C ABI. A fixed-arity Go export
// (go_apiPrintf(int,char*)) can't see those args, so the format specifiers
// would print literally. These C wrappers keep the variadic contract: they
// vsnprintf the args into a bounded buffer (the C compiler lowers va_list
// correctly for both aarch64 and amd64) and hand the *finished* string to the
// existing Go export, which just appends it. This closes the Linux BeaconPrintf
// formatting gap without any Go-side varargs plumbing.
static void c_apiPrintf(int typ, char *fmt, ...) {
	char buf[8192];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	buf[sizeof(buf) - 1] = 0;
	go_apiPrintf(typ, buf);
}
static void c_apiFormatPrintf(void *format, char *fmt, ...) {
	char buf[8192];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	buf[sizeof(buf) - 1] = 0;
	go_apiFormatPrintf(format, buf);
}

// Address getters for populating the beacon callback table from Go.
static void* addr_apiPrintf(void)        { return (void*)c_apiPrintf; }
static void* addr_apiOutput(void)        { return (void*)go_apiOutput; }
static void* addr_apiDataParse(void)     { return (void*)go_apiDataParse; }
static void* addr_apiDataInt(void)       { return (void*)go_apiDataInt; }
static void* addr_apiDataShort(void)     { return (void*)go_apiDataShort; }
static void* addr_apiDataLength(void)    { return (void*)go_apiDataLength; }
static void* addr_apiDataExtract(void)   { return (void*)go_apiDataExtract; }
static void* addr_apiFormatAlloc(void)   { return (void*)go_apiFormatAlloc; }
static void* addr_apiFormatReset(void)   { return (void*)go_apiFormatReset; }
static void* addr_apiFormatFree(void)    { return (void*)go_apiFormatFree; }
static void* addr_apiFormatAppend(void)  { return (void*)go_apiFormatAppend; }
static void* addr_apiFormatPrintf(void)  { return (void*)c_apiFormatPrintf; }
static void* addr_apiFormatToString(void){ return (void*)go_apiFormatToString; }
static void* addr_apiFormatInt(void)     { return (void*)go_apiFormatInt; }
static void* addr_apiIsAdmin(void)       { return (void*)go_apiIsAdmin; }
static void* addr_apiWiden(void)          { return (void*)go_apiWiden; }
*/
import "C"

import (
	"encoding/binary"
	"fmt"
	"os/user"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// LoaderActive reports that the in-memory ELF BOF object loader is compiled in
// (this file builds only under `linux && cgo`). See loader_other.go for the
// false case and how callers use it to degrade gracefully.
const LoaderActive = true

// ── Beacon API state for the currently executing BOF ──

// These are process-global on purpose: the Beacon API has one of each.
// That is also why only one BOF may run at a time — see inflight.go, which
// owns the serialization that used to live in a plain mutex here.
var (
	bofParser *DataParser
	bofFmtBuf *FormatBuffer
)

//export go_apiPrintf
func go_apiPrintf(typ C.int, cfmt *C.char) {
	s := C.GoString(cfmt)
	appendOutputString(s)
}

//export go_apiOutput
func go_apiOutput(typ C.int, data *C.char, length C.int) {
	if length > 0 && data != nil {
		appendOutput(C.GoBytes(unsafe.Pointer(data), length))
	}
}

//export go_apiDataParse
func go_apiDataParse(_ unsafe.Pointer, buffer *C.char, size C.int) {
	if size > 0 && buffer != nil {
		raw := C.GoBytes(unsafe.Pointer(buffer), size)
		bofParser = NewDataParser(raw)
	}
}

//export go_apiDataInt
func go_apiDataInt(_ unsafe.Pointer) C.int {
	if bofParser == nil {
		return 0
	}
	return C.int(bofParser.Int())
}

//export go_apiDataShort
func go_apiDataShort(_ unsafe.Pointer) C.short {
	if bofParser == nil {
		return 0
	}
	return C.short(bofParser.Short())
}

//export go_apiDataLength
func go_apiDataLength(_ unsafe.Pointer) C.int {
	if bofParser == nil {
		return 0
	}
	return C.int(bofParser.Length())
}

//export go_apiDataExtract
func go_apiDataExtract(_ unsafe.Pointer, size *C.int) *C.char {
	if bofParser == nil {
		if size != nil {
			*size = 0
		}
		return nil
	}
	data, n := bofParser.Extract()
	if size != nil {
		*size = C.int(n)
	}
	if n == 0 || data == nil {
		return nil
	}
	// Allocate C memory — BOF is responsible for using it within its lifetime.
	// We don't free it; it lives in the mmap'd region that gets munmap'd.
	cmem := C.malloc(C.size_t(n))
	C.memcpy(cmem, unsafe.Pointer(&data[0]), C.size_t(n))
	return (*C.char)(cmem)
}

//export go_apiFormatAlloc
func go_apiFormatAlloc(_ unsafe.Pointer, maxsz C.int) {
	bofFmtBuf = NewFormatBuffer(int(maxsz))
}

//export go_apiFormatReset
func go_apiFormatReset(_ unsafe.Pointer) {
	if bofFmtBuf != nil {
		bofFmtBuf.Reset()
	}
}

//export go_apiFormatFree
func go_apiFormatFree(_ unsafe.Pointer) {
	bofFmtBuf = nil
}

//export go_apiFormatAppend
func go_apiFormatAppend(_ unsafe.Pointer, text *C.char, length C.int) {
	if bofFmtBuf != nil && text != nil && length > 0 {
		bofFmtBuf.Append(C.GoBytes(unsafe.Pointer(text), length))
	}
}

//export go_apiFormatPrintf
func go_apiFormatPrintf(_ unsafe.Pointer, cfmt *C.char) {
	if bofFmtBuf != nil {
		bofFmtBuf.Printf("%s", C.GoString(cfmt))
	}
}

//export go_apiFormatToString
func go_apiFormatToString(_ unsafe.Pointer, size *C.int) *C.char {
	if bofFmtBuf == nil {
		if size != nil {
			*size = 0
		}
		return nil
	}
	s, n := bofFmtBuf.String()
	if size != nil {
		*size = C.int(n)
	}
	return C.CString(s)
}

//export go_apiFormatInt
func go_apiFormatInt(_ unsafe.Pointer, value C.int) {
	if bofFmtBuf != nil {
		bofFmtBuf.Int(int32(value))
	}
}

//export go_apiIsAdmin
func go_apiIsAdmin() C.int {
	u, err := user.Current()
	if err != nil {
		return 0
	}
	if u.Uid == "0" {
		return 1
	}
	return 0
}

//export go_apiWiden
func go_apiWiden(src *C.char, dst unsafe.Pointer, max C.int) C.int {
	// Not relevant on Linux, but provide a stub
	return 0
}

// beaconCallbacks maps the FNV-1a/32 hash of each Beacon API symbol name to its
// Go-implemented C function pointer. It is keyed by hash and not by name so the
// names do not ship in .rodata; each entry names itself in a comment.
var beaconCallbacks map[uint32]uintptr

func init() {
	beaconCallbacks = map[uint32]uintptr{
		0x0b760976: uintptr(C.addr_apiPrintf()),         // BeaconPrintf
		0xa5575830: uintptr(C.addr_apiOutput()),         // BeaconOutput
		0xf399e2a0: uintptr(C.addr_apiDataParse()),      // BeaconDataParse
		0x3b3b237a: uintptr(C.addr_apiDataInt()),        // BeaconDataInt
		0x1c1a2ee1: uintptr(C.addr_apiDataShort()),      // BeaconDataShort
		0x9d43f5d1: uintptr(C.addr_apiDataLength()),     // BeaconDataLength
		0xbbf350c2: uintptr(C.addr_apiDataExtract()),    // BeaconDataExtract
		0x9a7eb077: uintptr(C.addr_apiFormatAlloc()),    // BeaconFormatAlloc
		0x7bfda659: uintptr(C.addr_apiFormatReset()),    // BeaconFormatReset
		0xa44b95f4: uintptr(C.addr_apiFormatFree()),     // BeaconFormatFree
		0xa92fffe2: uintptr(C.addr_apiFormatAppend()),   // BeaconFormatAppend
		0x5ec34a75: uintptr(C.addr_apiFormatPrintf()),   // BeaconFormatPrintf
		0xcd760eee: uintptr(C.addr_apiFormatToString()), // BeaconFormatToString
		0xf037f8b7: uintptr(C.addr_apiFormatInt()),      // BeaconFormatInt
		0xd0c500b8: uintptr(C.addr_apiIsAdmin()),        // BeaconIsAdmin
		0xa2af2403: uintptr(C.addr_apiWiden()),          // toWideChar
	}
}

// beaconCallbackByHash is the one accessor the resolver and the tests share, so
// the three platform tables (a plain map here, a once-guarded struct on
// Windows) stay behind a single shape.
func beaconCallbackByHash(h uint32) (uintptr, bool) {
	ptr, ok := beaconCallbacks[h]
	return ptr, ok
}

// beaconCallbackHashes lets a test walk the table without being able to read a
// name out of it, which is what bounds the staleness of keeping the names in a
// test-only copy.
func beaconCallbackHashes() []uint32 {
	out := make([]uint32, 0, len(beaconCallbacks))
	for h := range beaconCallbacks {
		out = append(out, h)
	}
	return out
}

// ── ELF BOF Loader ──

// Run parses an ELF relocatable object (.o), maps sections into executable
// memory, resolves relocations (including Beacon API symbols), and calls
// the entry point function.
func Run(elfData []byte, entryPoint string, args []byte) Result {
	return RunNamed("bof", elfData, entryPoint, args)
}

// RunNamed is Run with a label for the execution slot, so a BOF that blocks
// another one can be NAMED in the error the second one gets. See inflight.go.
func RunNamed(name string, elfData []byte, entryPoint string, args []byte) Result {
	release, slotErr := acquireSlot(name, SlotWait)
	if slotErr != nil {
		return Result{Err: slotErr}
	}
	defer release()

	ResetOutput()
	bofParser = nil
	bofFmtBuf = nil

	if entryPoint == "" {
		entryPoint = defaultEntryPoint
	}

	elf, err := ParseELF(elfData)
	if err != nil {
		return Result{Err: fmt.Errorf("parse ELF: %w", err)}
	}

	// Verify architecture matches runtime
	switch runtime.GOARCH {
	case "amd64":
		if elf.Header.Machine != elfMachX86_64 {
			return Result{Err: fmt.Errorf("BOF is not x86_64 (machine=%d), but host is amd64", elf.Header.Machine)}
		}
	case "arm64":
		if elf.Header.Machine != elfMachAArch64 {
			return Result{Err: fmt.Errorf("BOF is not aarch64 (machine=%d), but host is arm64", elf.Header.Machine)}
		}
	default:
		return Result{Err: fmt.Errorf("unsupported host architecture: %s", runtime.GOARCH)}
	}

	// Allocate memory for each section that has SHF_ALLOC
	sectionBases := make([]uintptr, len(elf.Sections))
	var mappings []mapping

	for i := range elf.Sections {
		s := &elf.Sections[i]
		if s.Flags&shfAlloc == 0 || s.Size == 0 {
			continue
		}

		size := alignUp(int(s.Size), 4096)
		// Map as RW initially; we'll mprotect to RX for code sections after
		// relocations. Prefer a memfd-backed mapping (Sprint 2.3) so the region
		// appears file-backed to EDR rather than as an anonymous code mapping.
		mem, fd, err := mapExecRegion(size)
		if err != nil {
			cleanupMappings(mappings)
			return Result{Err: fmt.Errorf("map section %d (%s): %w", i, elf.ELFSectionName(s), err)}
		}

		// Copy section data
		data := elf.ELFSectionData(s)
		if data != nil && len(data) > 0 {
			copy(mem, data)
		}

		sectionBases[i] = uintptr(unsafe.Pointer(&mem[0]))
		mappings = append(mappings, mapping{mem: mem, size: size, fd: fd, exec: s.Flags&shfExecInstr != 0})
	}

	// A CLOSURE, not `defer cleanupMappings(mappings)`: defer evaluates its
	// arguments immediately, so the direct form froze the slice header here — and
	// the veneer mapping appended further down (AArch64 far-branch thunks) was
	// never unmapped or scrubbed. The closure sees the slice as it finally is.
	defer func() { cleanupMappings(mappings) }()

	// Build symbol address table
	symAddrs := make([]uintptr, len(elf.Symbols))
	var entryAddr uintptr

	for i := range elf.Symbols {
		sym := &elf.Symbols[i]
		name := elf.ELFSymbolName(sym)

		if sym.Shndx > 0 && int(sym.Shndx) < len(elf.Sections) {
			// Defined symbol: base of its section + value (offset within section)
			symAddrs[i] = sectionBases[sym.Shndx] + uintptr(sym.Value)

			if name == entryPoint && ElfSymBinding(sym.Info) == stbGlobal {
				entryAddr = symAddrs[i]
			}
		} else if ElfSymBinding(sym.Info) == stbGlobal && sym.Shndx == 0 {
			// Undefined external symbol — resolve from Beacon API
			resolved := resolveBeaconSymbol(name)
			if resolved == 0 {
				// NO explicit cleanup here: `defer cleanupMappings(mappings)` is
				// already registered above, and calling it twice unmapped the
				// regions and then wrote zeroes into the freed pages —
				// SIGSEGV, which is fatal in Go. The effect was that a BOF with
				// one unresolvable symbol took the whole implant down and the
				// operator never saw the error that caused it.
				return Result{Err: fmt.Errorf("unresolved symbol: %s", name)}
			}
			symAddrs[i] = resolved
		}
	}

	if entryAddr == 0 {
		return Result{Err: fmt.Errorf("entry point '%s' not found in BOF", entryPoint)}
	}

	// Build absolute-jump veneers for external (Beacon/libc) symbols. A normally
	// compiled BOF calls Beacon APIs with a direct branch (CALL26 on arm64, a
	// PLT32-relocated call on amd64), which only reaches +/-128MB / +/-2GB. The
	// resolved trampolines live in the Go binary, well outside that window, so the
	// raw branch overflows. Each veneer is a short in-range branch target that
	// performs a register-absolute (unlimited-range) jump to the real address; the
	// branch relocation is retargeted to the veneer below.
	veneerAddr := make([]uintptr, len(elf.Symbols))
	var extIdx []int
	for i := range elf.Symbols {
		sym := &elf.Symbols[i]
		if ElfSymBinding(sym.Info) == stbGlobal && sym.Shndx == 0 && symAddrs[i] != 0 {
			extIdx = append(extIdx, i)
		}
	}
	if len(extIdx) > 0 {
		vsize := len(extIdx) * veneerSlot
		vmem, vfd, err := mapExecRegion(vsize)
		if err != nil {
			return Result{Err: fmt.Errorf("veneer alloc: %w", err)}
		}
		mappings = append(mappings, mapping{mem: vmem, size: vsize, fd: vfd, exec: true})
		for slot, si := range extIdx {
			off := slot * veneerSlot
			if elf.Header.Machine == elfMachX86_64 {
				writeVeneerX86_64(vmem[off:], symAddrs[si])
			} else {
				writeVeneerAArch64(vmem[off:], symAddrs[si])
			}
			veneerAddr[si] = uintptr(unsafe.Pointer(&vmem[off]))
		}
	}

	// Apply relocations
	for i := range elf.Sections {
		s := &elf.Sections[i]
		if s.Type != shtRela {
			continue
		}

		// s.Info points to the section being relocated
		targetIdx := int(s.Info)
		if targetIdx >= len(elf.Sections) || sectionBases[targetIdx] == 0 {
			continue
		}

		relas := elf.ELFSectionRelocations(s)
		for _, r := range relas {
			symIdx := ElfRelaSymIdx(r.Info)
			relType := ElfRelaType(r.Info)

			if int(symIdx) >= len(symAddrs) {
				return Result{Err: fmt.Errorf("relocation references invalid symbol %d", symIdx)}
			}

			S := symAddrs[symIdx] // symbol address
			// Route out-of-reach external calls through their absolute-jump veneer.
			if veneerAddr[symIdx] != 0 && machineIsBranchReloc(elf.Header.Machine, relType) {
				S = veneerAddr[symIdx]
			}
			P := sectionBases[targetIdx] + uintptr(r.Offset) // patch location
			A := r.Addend

			var err error
			if elf.Header.Machine == elfMachX86_64 {
				err = applyRelocX86_64(relType, P, S, A)
			} else {
				err = applyRelocAArch64(relType, P, S, A)
			}
			if err != nil {
				return Result{Err: fmt.Errorf("relocation error (type=%d, sym=%s): %w",
					relType, elf.ELFSymbolName(&elf.Symbols[symIdx]), err)}
			}
		}
	}

	// Set code sections to RX (after all relocations are applied)
	for _, m := range mappings {
		if m.exec {
			if err := unix.Mprotect(m.mem, unix.PROT_READ|unix.PROT_EXEC); err != nil {
				return Result{Err: fmt.Errorf("mprotect RX: %w", err)}
			}
		}
	}

	// Call the entry point
	var cArgs *C.char
	var cLen C.int
	if len(args) > 0 {
		cArgs = (*C.char)(C.CBytes(args))
		cLen = C.int(len(args))
		defer C.free(unsafe.Pointer(cArgs))
	}

	C.call_bof_entry(unsafe.Pointer(entryAddr), cArgs, cLen)

	return Result{Output: GetOutput()}
}

// PackBeaconArgs wraps raw args with a 4-byte length prefix for the Beacon data parser.
func PackBeaconArgs(rawArgs []byte) []byte {
	if len(rawArgs) == 0 {
		return nil
	}
	buf := make([]byte, 4+len(rawArgs))
	binary.LittleEndian.PutUint32(buf, uint32(len(rawArgs)))
	copy(buf[4:], rawArgs)
	return buf
}

// ── Relocation helpers ──

// machineIsBranchReloc reports whether relType is a PC-relative *branch* (a call
// or jump) — the relocations whose limited reach (+/-128MB on arm64, +/-2GB on
// amd64) can't span from the mmap'd BOF to a Beacon/libc symbol in the Go binary.
// Those are the ones we retarget through an absolute-jump veneer. Data-carrying
// PC-relative relocs (e.g. R_X86_64_PC32 for RIP-relative loads) are excluded —
// routing them through a code veneer would corrupt the reference.
func machineIsBranchReloc(machine uint16, relType uint32) bool {
	if machine == elfMachX86_64 {
		return relType == R_X86_64_PLT32
	}
	return relType == R_AARCH64_CALL26 || relType == R_AARCH64_JUMP26
}

// veneerSlot is the per-symbol veneer stride: enough for the largest thunk
// (arm64 = 4x MOVZ/MOVK + BR = 20 bytes; amd64 = movabs r11 + jmp r11 = 13),
// rounded up for alignment.
const veneerSlot = 32

// writeVeneerAArch64 emits `MOVZ/MOVK x16, <target>; BR x16` — a range-unlimited
// absolute jump via the IP0 scratch register (same register PLT veneers use).
func writeVeneerAArch64(buf []byte, target uintptr) {
	t := uint64(target)
	ins := []uint32{
		0xD2800010 | uint32(t&0xffff)<<5,       // movz x16, #t[15:0]
		0xF2A00010 | uint32((t>>16)&0xffff)<<5, // movk x16, #t[31:16], lsl 16
		0xF2C00010 | uint32((t>>32)&0xffff)<<5, // movk x16, #t[47:32], lsl 32
		0xF2E00010 | uint32((t>>48)&0xffff)<<5, // movk x16, #t[63:48], lsl 48
		0xD61F0200,                             // br x16
	}
	for i, w := range ins {
		binary.LittleEndian.PutUint32(buf[i*4:], w)
	}
}

// writeVeneerX86_64 emits `movabs r11, <target>; jmp r11` — r11 is caller-saved
// scratch in the SysV ABI, so clobbering it in a call thunk is safe.
func writeVeneerX86_64(buf []byte, target uintptr) {
	buf[0] = 0x49 // REX.WB
	buf[1] = 0xBB // movabs r11, imm64
	binary.LittleEndian.PutUint64(buf[2:], uint64(target))
	buf[10] = 0x41 // REX.B
	buf[11] = 0xFF // jmp
	buf[12] = 0xE3 // r11
}

func applyRelocX86_64(relType uint32, P uintptr, S uintptr, A int64) error {
	switch relType {
	case R_X86_64_NONE:
		// nop
	case R_X86_64_64:
		val := uint64(int64(S) + A)
		*(*uint64)(unsafe.Pointer(P)) = val
	case R_X86_64_PC32, R_X86_64_PLT32:
		val := int64(S) + A - int64(P)
		if val > 0x7fffffff || val < -0x80000000 {
			return fmt.Errorf("PC32 overflow: %d", val)
		}
		*(*int32)(unsafe.Pointer(P)) = int32(val)
	case R_X86_64_32:
		val := uint64(int64(S) + A)
		if val > 0xffffffff {
			return absAddrError("R_X86_64_32", uint64(val))
		}
		*(*uint32)(unsafe.Pointer(P)) = uint32(val)
	case R_X86_64_32S:
		val := int64(S) + A
		if val > 0x7fffffff || val < -0x80000000 {
			return absAddrError("R_X86_64_32S", uint64(val))
		}
		*(*int32)(unsafe.Pointer(P)) = int32(val)
	default:
		return fmt.Errorf("unsupported x86_64 relocation type: %d", relType)
	}
	return nil
}

// absAddrError explains an absolute-32-bit relocation that could not be
// encoded, instead of printing a bare number.
//
// THE NUMBER ALONE COST HOURS. "R_X86_64_32 overflow: 276791148544" says
// nothing about the cause: the object is fine, the PLACEMENT was wrong. An
// object compiled for the small or medium code model refers to its own data
// with an absolute 32-bit address, so it can only run from the low 4 GiB — and
// Linux puts an unconstrained mapping high. mapExecRegion therefore asks for
// MAP_32BIT first; when that is unavailable the object cannot load, and this is
// the message that should say so.
//
// MEASURED: under qemu-user emulation MAP_32BIT is silently IGNORED — an
// anonymous mapping, an anonymous mapping with MAP_32BIT and a memfd mapping
// with MAP_32BIT all landed at 0x40_4747_5000. So on an emulated host this
// message is the outcome, and it has to be actionable rather than cryptic.
func absAddrError(kind string, val uint64) error {
	return fmt.Errorf("%s cannot be encoded: the target resolves to 0x%x, which does not fit in "+
		"an absolute 32-bit address. This object was compiled for the small/medium code model and "+
		"can only run from the low 4 GiB; the loader asked the kernel for MAP_32BIT and did not get "+
		"it (the 2 GiB window may be exhausted, or the host may ignore the flag — qemu-user does). "+
		"Rebuild the object with -mcmodel=large, or run on a host that honours MAP_32BIT", kind, val)
}

func applyRelocAArch64(relType uint32, P uintptr, S uintptr, A int64) error {
	switch relType {
	case R_AARCH64_NONE:
		// nop
	case R_AARCH64_ABS64:
		*(*uint64)(unsafe.Pointer(P)) = uint64(int64(S) + A)
	case R_AARCH64_ABS32:
		val := int64(S) + A
		if val > 0x7fffffff || val < -0x80000000 {
			return fmt.Errorf("ABS32 overflow: %d", val)
		}
		*(*uint32)(unsafe.Pointer(P)) = uint32(val)
	case R_AARCH64_PREL32:
		val := int64(S) + A - int64(P)
		if val > 0x7fffffff || val < -0x80000000 {
			return fmt.Errorf("PREL32 overflow: %d", val)
		}
		*(*int32)(unsafe.Pointer(P)) = int32(val)
	case R_AARCH64_CALL26, R_AARCH64_JUMP26:
		val := int64(S) + A - int64(P)
		if val > 0x7ffffff || val < -0x8000000 {
			return fmt.Errorf("CALL26/JUMP26 overflow: %d (range +/-128MB)", val)
		}
		imm26 := uint32((val >> 2) & 0x3ffffff)
		insn := *(*uint32)(unsafe.Pointer(P))
		insn = (insn & 0xfc000000) | imm26
		*(*uint32)(unsafe.Pointer(P)) = insn
	case R_AARCH64_ADR_PREL_PG_HI21:
		val := (int64(S)+A)&^0xfff - int64(P)&^0xfff
		if val > 0xfffff000 || val < -0x100000000 {
			return fmt.Errorf("ADR_PREL_PG_HI21 overflow: %d", val)
		}
		immlo := uint32((val >> 12) & 0x3)
		immhi := uint32((val >> 14) & 0x7ffff)
		insn := *(*uint32)(unsafe.Pointer(P))
		insn = (insn & 0x9f00001f) | (immlo << 29) | (immhi << 5)
		*(*uint32)(unsafe.Pointer(P)) = insn
	case R_AARCH64_ADD_ABS_LO12_NC:
		val := uint64(int64(S) + A)
		imm12 := uint32(val&0xfff) << 10
		insn := *(*uint32)(unsafe.Pointer(P))
		insn = (insn & 0xffc003ff) | imm12
		*(*uint32)(unsafe.Pointer(P)) = insn
	case R_AARCH64_LDST8_ABS_LO12_NC:
		val := uint64(int64(S) + A)
		imm12 := uint32(val&0xfff) << 10
		insn := *(*uint32)(unsafe.Pointer(P))
		insn = (insn & 0xffc003ff) | imm12
		*(*uint32)(unsafe.Pointer(P)) = insn
	case R_AARCH64_LDST16_ABS_LO12_NC:
		val := uint64(int64(S) + A)
		imm12 := uint32((val&0xfff)>>1) << 10
		insn := *(*uint32)(unsafe.Pointer(P))
		insn = (insn & 0xffc003ff) | imm12
		*(*uint32)(unsafe.Pointer(P)) = insn
	case R_AARCH64_LDST32_ABS_LO12_NC:
		val := uint64(int64(S) + A)
		imm12 := uint32((val&0xfff)>>2) << 10
		insn := *(*uint32)(unsafe.Pointer(P))
		insn = (insn & 0xffc003ff) | imm12
		*(*uint32)(unsafe.Pointer(P)) = insn
	case R_AARCH64_LDST64_ABS_LO12_NC:
		val := uint64(int64(S) + A)
		imm12 := uint32((val&0xfff)>>3) << 10
		insn := *(*uint32)(unsafe.Pointer(P))
		insn = (insn & 0xffc003ff) | imm12
		*(*uint32)(unsafe.Pointer(P)) = insn
	case R_AARCH64_LDST128_ABS_LO12_NC:
		val := uint64(int64(S) + A)
		imm12 := uint32((val&0xfff)>>4) << 10
		insn := *(*uint32)(unsafe.Pointer(P))
		insn = (insn & 0xffc003ff) | imm12
		*(*uint32)(unsafe.Pointer(P)) = insn
	case R_AARCH64_ADR_PREL_LO21:
		val := int64(S) + A - int64(P)
		if val > 0xfffff || val < -0x100000 {
			return fmt.Errorf("ADR_PREL_LO21 overflow: %d", val)
		}
		immlo := uint32(val & 0x3)
		immhi := uint32((val >> 2) & 0x7ffff)
		insn := *(*uint32)(unsafe.Pointer(P))
		insn = (insn & 0x9f00001f) | (immlo << 29) | (immhi << 5)
		*(*uint32)(unsafe.Pointer(P)) = insn
	case R_AARCH64_MOVW_UABS_G0_NC:
		val := uint64(int64(S) + A)
		imm16 := uint32(val&0xffff) << 5
		insn := *(*uint32)(unsafe.Pointer(P))
		insn = (insn & 0xffe0001f) | imm16
		*(*uint32)(unsafe.Pointer(P)) = insn
	case R_AARCH64_MOVW_UABS_G1_NC:
		val := uint64(int64(S) + A)
		imm16 := uint32((val>>16)&0xffff) << 5
		insn := *(*uint32)(unsafe.Pointer(P))
		insn = (insn & 0xffe0001f) | imm16
		*(*uint32)(unsafe.Pointer(P)) = insn
	case R_AARCH64_MOVW_UABS_G2_NC:
		val := uint64(int64(S) + A)
		imm16 := uint32((val>>32)&0xffff) << 5
		insn := *(*uint32)(unsafe.Pointer(P))
		insn = (insn & 0xffe0001f) | imm16
		*(*uint32)(unsafe.Pointer(P)) = insn
	case R_AARCH64_MOVW_UABS_G3:
		val := uint64(int64(S) + A)
		imm16 := uint32((val>>48)&0xffff) << 5
		insn := *(*uint32)(unsafe.Pointer(P))
		insn = (insn & 0xffe0001f) | imm16
		*(*uint32)(unsafe.Pointer(P)) = insn
	default:
		return fmt.Errorf("unsupported aarch64 relocation type: %d", relType)
	}
	return nil
}

// ── Symbol resolution ──

func resolveBeaconSymbol(name string) uintptr {
	// The candidate order (exact name first, underscore-stripped only as a
	// fallback) and the reason for it now live in beaconSymCandidates, so the
	// ELF and Mach-O resolvers cannot drift apart on it. See pitfall 15.
	if ptr, ok := resolveBeaconCallback(name); ok {
		return ptr
	}

	candidates := beaconSymCandidates(name)

	// libc functions that BOFs commonly use — resolve via dlsym-style lookup.
	// Since we're CGO-enabled, these are already linked. We use their Go/C addresses.
	// For BusyBOF, the BOFs use standard POSIX headers and the compiler resolves
	// them against libc. Since we compile with -c -fPIC, they become undefined
	// externals that we need to provide.
	//
	// We use C.dlsym to resolve libc symbols at runtime.
	for _, cand := range candidates {
		cName := C.CString(cand)
		// RTLD_DEFAULT = find the symbol in already-loaded objects (libc, …).
		addr := C.dlsym(nil, cName)
		C.free(unsafe.Pointer(cName))
		if addr != nil {
			return uintptr(addr)
		}
	}

	return 0
}

// ── Memory management helpers ──

type mapping struct {
	mem  []byte
	size int
	fd   int // memfd backing the mapping, or -1 for an anonymous mapping
	exec bool
}

// mapExecRegion allocates size bytes of RW memory for a BOF section. It prefers
// a memfd-backed mapping (memfd_create + ftruncate + MAP_SHARED) so the region
// shows up as file-backed rather than as an anonymous executable mapping —
// anonymous RX/RWX code is a strong injection IOC for EDR (blueprint Sprint 2.3).
// On kernels without memfd_create (<3.17), or if any step fails, it falls back
// to an anonymous MAP_PRIVATE mapping. Returns fd=-1 for the anonymous path.
// LOW-ADDRESS FIRST, THEN ANYWHERE. Both paths below ask for mapLowFlag
// (MAP_32BIT on x86-64, 0 elsewhere) before falling back to an unconstrained
// mapping. The reason is a relocation, not a preference: an object compiled for
// the small/medium code model carries R_X86_64_32 — an absolute 32-bit address —
// and a mapping above 4 GiB makes every one of those unencodable. Measured: the
// loader was landing at 0x40_6000_0000 and refusing real BOFs with
// "R_X86_64_32 overflow: 276791148544". Asking for a low address fixes the
// PLACEMENT rather than patching the relocation, which is the correct layer.
//
// The 2 GiB window can be exhausted or fragmented, so every attempt falls back
// to an unconstrained mapping — and then an R_X86_64_32 object fails with the
// same honest overflow message it always had, rather than the loader silently
// doing something else.
func mapExecRegion(size int) (mem []byte, fd int, err error) {
	// memfd name is only cosmetic (appears in /proc/self/maps); a neutral one
	// blends with ordinary JIT/font caches better than an empty or telltale name.
	if mfd, mErr := unix.MemfdCreate("jit-cache", unix.MFD_CLOEXEC); mErr == nil {
		if tErr := unix.Ftruncate(mfd, int64(size)); tErr == nil {
			if mapLowFlag != 0 {
				if m, mmErr := unix.Mmap(mfd, 0, size,
					unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|mapLowFlag); mmErr == nil {
					return m, mfd, nil
				}
			}
			m, mmErr := unix.Mmap(mfd, 0, size,
				unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
			if mmErr == nil {
				return m, mfd, nil
			}
		}
		unix.Close(mfd)
	}
	// Fallback: anonymous private mapping (older kernels / memfd unavailable).
	if mapLowFlag != 0 {
		if m, mmErr := unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE,
			unix.MAP_PRIVATE|unix.MAP_ANONYMOUS|mapLowFlag); mmErr == nil {
			return m, -1, nil
		}
	}
	m, mmErr := unix.Mmap(-1, 0, size,
		unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if mmErr != nil {
		return nil, -1, mmErr
	}
	return m, -1, nil
}

// cleanupMappings unmaps and scrubs every region. It is IDEMPOTENT: the entry is
// cleared as it is freed, so a second call is a no-op rather than a write into
// freed pages.
//
// The `len(m.mem) == 0` guard below was always here — but the loop ranged over
// VALUES, so nothing ever set a length to zero and the guard could not fire. One
// double call (an explicit cleanup plus the deferred one) was therefore a fatal
// SIGSEGV. Ranging by index is the whole fix.
func cleanupMappings(mappings []mapping) {
	for i := range mappings {
		m := mappings[i]
		if len(m.mem) == 0 {
			continue
		}
		// Claim it before freeing, so a concurrent or repeated call cannot touch
		// the same region twice.
		mappings[i].mem = nil
		mappings[i].fd = -1
		// Exec sections were flipped to RX after relocation; restore write access
		// before scrubbing or the zeroing store faults on the read-only pages.
		if m.exec {
			_ = unix.Mprotect(m.mem, unix.PROT_READ|unix.PROT_WRITE)
		}
		// Zero the region before unmapping so BOF code/data (keys, decoded
		// payloads, argv) does not linger in freed pages for a memory-forensics
		// pass (blueprint Sprint 2.2).
		for i := range m.mem {
			m.mem[i] = 0
		}
		unix.Munmap(m.mem)
		if m.fd >= 0 {
			unix.Close(m.fd)
		}
	}
}

func alignUp(n, align int) int {
	return (n + align - 1) &^ (align - 1)
}
