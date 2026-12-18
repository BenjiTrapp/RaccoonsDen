//go:build darwin && cgo

package bof

/*
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <dlfcn.h>

// Beacon API callback signatures — implemented as Go exports below and handed to
// the BOF as function pointers. Identical contract to the Linux loader; the C
// here is plain POSIX and builds unchanged on macOS.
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

typedef void (*bof_entry)(char *args, int alen);
static inline void call_bof_entry(void *fn, char *args, int alen) {
	((bof_entry)fn)(args, alen);
}

// Variadic trampolines: keep the C variadic contract for BeaconPrintf/
// BeaconFormatPrintf (vsnprintf the args into a bounded buffer, hand the
// finished string to the fixed-arity Go export). Same rationale as Linux.
static void c_apiPrintf(int typ, char *fmt, ...) {
	char buf[8192];
	va_list ap; va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	buf[sizeof(buf)-1] = 0;
	go_apiPrintf(typ, buf);
}
static void c_apiFormatPrintf(void *format, char *fmt, ...) {
	char buf[8192];
	va_list ap; va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	buf[sizeof(buf)-1] = 0;
	go_apiFormatPrintf(format, buf);
}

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

// macOS RTLD_DEFAULT is ((void*)-2), NOT NULL as on Linux — resolve libc symbols
// through a helper so the correct handle constant is used.
static void* dlsym_default(const char* name) { return dlsym(RTLD_DEFAULT, name); }
*/
import "C"

import (
	"debug/macho"
	"encoding/binary"
	"fmt"
	"os/user"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// LoaderActive reports that the in-memory Mach-O BOF object loader is COMPILED
// INTO this build (darwin && cgo). Note the distinction the callers rely on:
// this is a build-time fact, not a runtime guarantee. Whether an object can
// actually be executed additionally requires the com.apple.security.cs.allow-jit
// entitlement at runtime (see jitAvailable); when that is absent, Run returns a
// clean load-phase error and callers degrade gracefully (runbof → DirectExec).
const LoaderActive = true

// ── Beacon API state (mirrors the Linux loader; darwin-tagged twin) ──

// These are process-global on purpose: the Beacon API has one of each.
// That is also why only one BOF may run at a time — see inflight.go, which
// owns the serialization that used to live in a plain mutex here.
var (
	bofParser *DataParser
	bofFmtBuf *FormatBuffer
)

//export go_apiPrintf
func go_apiPrintf(typ C.int, cfmt *C.char) { appendOutputString(C.GoString(cfmt)) }

//export go_apiOutput
func go_apiOutput(typ C.int, data *C.char, length C.int) {
	if length > 0 && data != nil {
		appendOutput(C.GoBytes(unsafe.Pointer(data), length))
	}
}

//export go_apiDataParse
func go_apiDataParse(parser unsafe.Pointer, buffer *C.char, size C.int) {
	if size > 0 && buffer != nil {
		bofParser = NewDataParser(C.GoBytes(unsafe.Pointer(buffer), size))
	}
}

//export go_apiDataInt
func go_apiDataInt(parser unsafe.Pointer) C.int {
	if bofParser == nil {
		return 0
	}
	return C.int(bofParser.Int())
}

//export go_apiDataShort
func go_apiDataShort(parser unsafe.Pointer) C.short {
	if bofParser == nil {
		return 0
	}
	return C.short(bofParser.Short())
}

//export go_apiDataLength
func go_apiDataLength(parser unsafe.Pointer) C.int {
	if bofParser == nil {
		return 0
	}
	return C.int(bofParser.Length())
}

//export go_apiDataExtract
func go_apiDataExtract(parser unsafe.Pointer, size *C.int) *C.char {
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
	cmem := C.malloc(C.size_t(n))
	C.memcpy(cmem, unsafe.Pointer(&data[0]), C.size_t(n))
	return (*C.char)(cmem)
}

//export go_apiFormatAlloc
func go_apiFormatAlloc(format unsafe.Pointer, maxsz C.int) {
	bofFmtBuf = NewFormatBuffer(int(maxsz))
}

//export go_apiFormatReset
func go_apiFormatReset(format unsafe.Pointer) {
	if bofFmtBuf != nil {
		bofFmtBuf.Reset()
	}
}

//export go_apiFormatFree
func go_apiFormatFree(format unsafe.Pointer) { bofFmtBuf = nil }

//export go_apiFormatAppend
func go_apiFormatAppend(format unsafe.Pointer, text *C.char, length C.int) {
	if bofFmtBuf != nil && text != nil && length > 0 {
		bofFmtBuf.Append(C.GoBytes(unsafe.Pointer(text), length))
	}
}

//export go_apiFormatPrintf
func go_apiFormatPrintf(format unsafe.Pointer, cfmt *C.char) {
	if bofFmtBuf != nil {
		bofFmtBuf.Printf("%s", C.GoString(cfmt))
	}
}

//export go_apiFormatToString
func go_apiFormatToString(format unsafe.Pointer, size *C.int) *C.char {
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
func go_apiFormatInt(format unsafe.Pointer, value C.int) {
	if bofFmtBuf != nil {
		bofFmtBuf.Int(int32(value))
	}
}

//export go_apiIsAdmin
func go_apiIsAdmin() C.int {
	if u, err := user.Current(); err == nil && u.Uid == "0" {
		return 1
	}
	return 0
}

//export go_apiWiden
func go_apiWiden(src *C.char, dst unsafe.Pointer, max C.int) C.int { return 0 }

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

// ── Mach-O BOF loader ──
//
// HONEST VERIFICATION STATUS (mac-9): the parse (ParseMachOObj) and the
// relocation math kernels (patch* in macho_obj.go) are unit-verified on any
// host. The full mapping + relocation-orchestration + call path below is
// EXECUTE-VERIFIED end-to-end on darwin/arm64 by TestRun_EndToEnd_Darwin: a
// clang-built tiny BOF is mapped, relocated and called, and its BeaconPrintf
// output is asserted. That test runs under a plain `go test` binary, which works
// because the MAP_JIT restriction only applies under HARDENED RUNTIME — an
// unsigned / ad-hoc-signed build (the dev + typical rascal case) may create and
// execute MAP_JIT pages freely.
//
// The documented rest-gap is therefore narrower than "unsigned can't run": a
// build shipped WITH hardened runtime but WITHOUT the
// com.apple.security.cs.allow-jit entitlement (or one subject to Library
// Validation) cannot MAP_JIT-execute. jitAvailable() detects exactly that case
// via a non-executing mmap probe; when it reports unavailable, Run returns a
// clean load-phase error and the operator paths degrade gracefully (runbof →
// DirectExec, busybof surfaces the honest reason). Also still open: x86_64
// Mach-O relocation/GOT handling (explicit rest-gap below) and SUBTRACTOR/
// scattered relocations.

func Run(objData []byte, entryPoint string, args []byte) Result {
	return RunNamed("bof", objData, entryPoint, args)
}

// RunNamed is Run with a label for the execution slot, so a BOF that blocks
// another one can be NAMED in the error the second one gets. See inflight.go.
func RunNamed(name string, objData []byte, entryPoint string, args []byte) Result {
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

	// Runtime capability gate FIRST — cheap, and its failure is the common case
	// on macOS. Returning here (rather than faulting mid-load) is what lets
	// runbof fall back to DirectExec and busybof print an honest reason.
	if ok, reason := jitAvailable(); !ok {
		return Result{Err: fmt.Errorf("macOS in-memory BOF loader: %s", reason)}
	}

	obj, err := ParseMachOObj(objData)
	if err != nil {
		return Result{Err: fmt.Errorf("parse Mach-O object: %w", err)}
	}

	switch runtime.GOARCH {
	case "arm64":
		if obj.Cpu != macho.CpuArm64 {
			return Result{Err: fmt.Errorf("BOF is not arm64 (cpu=%v), host is arm64", obj.Cpu)}
		}
	case "amd64":
		// The relocation orchestration below implements the arm64 flavour; the
		// x86_64 Mach-O GOT/relaxation handling is an explicit rest-gap. Report
		// honestly so runbof degrades rather than mis-relocating.
		return Result{Err: fmt.Errorf("x86_64 Mach-O in-memory execution not implemented (rest-gap); host amd64")}
	default:
		return Result{Err: fmt.Errorf("unsupported host architecture: %s", runtime.GOARCH)}
	}

	loaded, cleanup, entry, err := loadMachOARM64(obj, entryPoint)
	defer cleanup()
	if err != nil {
		return Result{Err: err}
	}
	_ = loaded

	// Flip MAP_JIT code pages from writable to executable for THIS thread, then
	// pin the goroutine so the executable-mode window isn't lost to a thread
	// migration before the call.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	jitWriteProtect()

	var cArgs *C.char
	var cLen C.int
	if len(args) > 0 {
		cArgs = (*C.char)(C.CBytes(args))
		cLen = C.int(len(args))
		defer C.free(unsafe.Pointer(cArgs))
	}
	// `go vet` flags this uintptr→unsafe.Pointer conversion ("possible misuse").
	// It is safe: `entry` addresses MAP_JIT memory that the GC does not manage
	// (so it never moves) and that stays mapped — the `loaded`/`mappings` slice
	// pins it and cleanup only runs after this call returns. The shipped Linux
	// loader carries the identical accepted pattern (loader_linux.go).
	C.call_bof_entry(unsafe.Pointer(entry), cArgs, cLen)

	return Result{Output: GetOutput()}
}

// PackBeaconArgs wraps raw args with a 4-byte length prefix for the parser.
func PackBeaconArgs(rawArgs []byte) []byte {
	if len(rawArgs) == 0 {
		return nil
	}
	buf := make([]byte, 4+len(rawArgs))
	binary.LittleEndian.PutUint32(buf, uint32(len(rawArgs)))
	copy(buf[4:], rawArgs)
	return buf
}

// ── loader internals ──

type machoMapping struct {
	mem  []byte
	exec bool
}

func alignUp(n, align int) int { return (n + align - 1) &^ (align - 1) }

// loadMachOARM64 maps sections, resolves symbols, builds a GOT + branch veneers
// for externals, applies relocations, and returns the entry address. Exec
// sections use MAP_JIT (write while jit-write-enabled); data/bss use ordinary
// anonymous RW (they must stay writable while code executes, so they cannot
// share the JIT write-protect regime).
func loadMachOARM64(obj *MachOObj, entryPoint string) (mappings []machoMapping, cleanup func(), entry uintptr, err error) {
	cleanup = func() {
		for _, m := range mappings {
			if len(m.mem) == 0 {
				continue
			}
			if m.exec {
				jitWriteEnable() // make writable again before scrubbing
			}
			for i := range m.mem {
				m.mem[i] = 0
			}
			_ = unix.Munmap(m.mem)
		}
		jitWriteProtect()
	}

	sectionBase := make([]uintptr, len(obj.Sections))
	jitWriteEnable() // MAP_JIT pages are writable in this window
	for i := range obj.Sections {
		s := &obj.Sections[i]
		if s.Size == 0 {
			continue
		}
		size := alignUp(int(s.Size), 16384) // macOS arm64 page size is 16K
		mem, mErr := mapRegion(size, s.Exec())
		if mErr != nil {
			return mappings, cleanup, 0, fmt.Errorf("map section %s: %w", s.Name, mErr)
		}
		if len(s.Data) > 0 {
			copy(mem, s.Data)
		}
		sectionBase[i] = uintptr(unsafe.Pointer(&mem[0]))
		mappings = append(mappings, machoMapping{mem: mem, exec: s.Exec()})
	}

	// Resolve symbol addresses. Defined → section base + (Value - section.Addr).
	// Undefined external → Beacon/libc address.
	symAddr := make([]uintptr, len(obj.Symbols))
	extResolved := make([]uintptr, len(obj.Symbols)) // real target for externals
	for i := range obj.Symbols {
		sym := &obj.Symbols[i]
		switch {
		case SymIsDefined(sym):
			si := int(sym.Sect) - 1
			if si < 0 || si >= len(obj.Sections) || sectionBase[si] == 0 {
				continue
			}
			symAddr[i] = sectionBase[si] + uintptr(sym.Value-obj.Sections[si].Addr)
			if strings.TrimPrefix(sym.Name, "_") == entryPoint {
				entry = symAddr[i]
			}
		case SymIsUndefinedExternal(sym):
			r := resolveBeaconSymbol(sym.Name)
			if r == 0 {
				return mappings, cleanup, 0, fmt.Errorf("unresolved symbol: %s", sym.Name)
			}
			extResolved[i] = r
		}
	}
	if entry == 0 {
		return mappings, cleanup, 0, fmt.Errorf("entry point %q not found in BOF", entryPoint)
	}

	// Build a GOT (one 8-byte slot per external target) and BRANCH26 veneers
	// (absolute-jump thunks) so out-of-range calls to Beacon/libc reach.
	got, gotBase, gotClean, gErr := buildExternGOT(extResolved)
	if gErr != nil {
		return mappings, cleanup, 0, gErr
	}
	mappings = append(mappings, machoMapping{mem: got}) // data, scrubbed on cleanup
	_ = gotClean
	veneer, veneerBase, vErr := buildBranchVeneers(extResolved)
	if vErr != nil {
		return mappings, cleanup, 0, vErr
	}
	if len(veneer) > 0 {
		mappings = append(mappings, machoMapping{mem: veneer, exec: true})
	}

	// Apply relocations, section by section, tracking the arm64 ADDEND/SUBTRACTOR
	// pairing state (ADDEND/SUBTRACTOR precede the reloc they modify).
	for i := range obj.Sections {
		s := &obj.Sections[i]
		if sectionBase[i] == 0 || len(s.Relocs) == 0 {
			continue
		}
		if rErr := applyMachORelocsARM64(s, sectionBase, symAddr, extResolved, gotBase, veneerBase); rErr != nil {
			return mappings, cleanup, 0, fmt.Errorf("relocate %s: %w", s.Name, rErr)
		}
	}

	return mappings, cleanup, entry, nil
}

// mapRegion allocates page-aligned memory. Exec sections request MAP_JIT so the
// pages can later be flipped executable via pthread_jit_write_protect_np; data
// sections are plain RW.
func mapRegion(size int, exec bool) ([]byte, error) {
	prot := unix.PROT_READ | unix.PROT_WRITE
	flags := unix.MAP_PRIVATE | unix.MAP_ANON
	if exec {
		prot |= unix.PROT_EXEC
		flags |= unix.MAP_JIT
	}
	return unix.Mmap(-1, 0, size, prot, flags)
}

// buildExternGOT lays one 8-byte pointer slot per resolved external symbol.
func buildExternGOT(ext []uintptr) (mem []byte, base uintptr, cleanup func(), err error) {
	var idx []int
	for i, a := range ext {
		if a != 0 {
			idx = append(idx, i)
		}
	}
	if len(idx) == 0 {
		return nil, 0, func() {}, nil
	}
	mem, err = mapRegion(alignUp(len(ext)*8, 16384), false)
	if err != nil {
		return nil, 0, func() {}, fmt.Errorf("GOT alloc: %w", err)
	}
	base = uintptr(unsafe.Pointer(&mem[0]))
	for _, i := range idx {
		binary.LittleEndian.PutUint64(mem[i*8:], uint64(ext[i]))
	}
	return mem, base, func() {}, nil
}

// buildBranchVeneers emits an absolute-jump thunk (MOVZ/MOVK x16 + BR x16) per
// external symbol so a BRANCH26 that would overflow ±128MB is retargeted here.
func buildBranchVeneers(ext []uintptr) (mem []byte, base uintptr, err error) {
	var idx []int
	for i, a := range ext {
		if a != 0 {
			idx = append(idx, i)
		}
	}
	if len(idx) == 0 {
		return nil, 0, nil
	}
	const slot = 20 // 4x MOVZ/MOVK + BR
	mem, err = mapRegion(alignUp(len(ext)*slot, 16384), true)
	if err != nil {
		return nil, 0, fmt.Errorf("veneer alloc: %w", err)
	}
	base = uintptr(unsafe.Pointer(&mem[0]))
	for _, i := range idx {
		writeAbsJumpAArch64(mem[i*slot:], ext[i])
	}
	return mem, base, nil
}

func writeAbsJumpAArch64(buf []byte, target uintptr) {
	t := uint64(target)
	ins := []uint32{
		0xD2800010 | uint32(t&0xffff)<<5,
		0xF2A00010 | uint32((t>>16)&0xffff)<<5,
		0xF2C00010 | uint32((t>>32)&0xffff)<<5,
		0xF2E00010 | uint32((t>>48)&0xffff)<<5,
		0xD61F0200, // br x16
	}
	for i, w := range ins {
		binary.LittleEndian.PutUint32(buf[i*4:], w)
	}
}

// applyMachORelocsARM64 walks a section's relocations, resolving each target and
// invoking the pure patch kernels. It tracks the ADDEND pairing (ARM64_RELOC_ADDEND
// sets the addend for the immediately following PAGE21/PAGEOFF12).
func applyMachORelocsARM64(s *MachOSection, sectionBase, symAddr, ext []uintptr, gotBase, veneerBase uintptr) error {
	base := sectionBase[s.Idx-1]
	var pendingAddend int64
	for _, r := range s.Relocs {
		if r.Scattered {
			return fmt.Errorf("scattered relocation unsupported (reloc at %#x)", r.Addr)
		}
		P := base + uintptr(r.Addr)
		// uintptr→Pointer: `go vet` flags this; safe for the same reason as the
		// entry call (P addresses pinned, GC-invisible MAP_JIT/anon memory). The
		// 8-byte window is the max any patch kernel touches (UNSIGNED length 3).
		mem := unsafe.Slice((*byte)(unsafe.Pointer(P)), 8)

		switch r.Type {
		case arm64RelocAddend:
			pendingAddend = int64(r.Value) // Value carries the addend for ADDEND
			continue
		case arm64RelocSubtractor:
			return fmt.Errorf("SUBTRACTOR relocation unsupported (reloc at %#x)", r.Addr)
		}

		S, sErr := relocTarget(r, symAddr, ext, sectionBase)
		if sErr != nil {
			return sErr
		}

		switch r.Type {
		case arm64RelocUnsigned:
			if err := patchUnsigned(mem, uint64(int64(S)+pendingAddend), r.Len); err != nil {
				return err
			}
		case arm64RelocBranch26:
			target := int64(S) + pendingAddend
			delta := target - int64(P)
			if delta > 0x7ffffff || delta < -0x8000000 {
				// out of range → route through the veneer for this external
				if r.Extern && veneerBase != 0 {
					target = int64(veneerBase) + int64(r.Value)*20
					delta = target - int64(P)
				}
			}
			if err := patchBranch26(mem, delta); err != nil {
				return err
			}
		case arm64RelocPage21:
			if err := patchPage21(mem, uint64(int64(S)+pendingAddend), uint64(P)); err != nil {
				return err
			}
		case arm64RelocPageOff12:
			if err := patchPageOff12(mem, uint64(int64(S)+pendingAddend)); err != nil {
				return err
			}
		case arm64RelocGOTLoadPage21:
			slot := gotBase + uintptr(r.Value)*8
			if err := patchPage21(mem, uint64(slot), uint64(P)); err != nil {
				return err
			}
		case arm64RelocGOTLoadPageOff12:
			slot := gotBase + uintptr(r.Value)*8
			if err := patchPageOff12(mem, uint64(slot)); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported arm64 Mach-O relocation type %d at %#x", r.Type, r.Addr)
		}
		pendingAddend = 0
	}
	return nil
}

// relocTarget resolves the base address a reloc refers to (before addend).
func relocTarget(r macho.Reloc, symAddr, ext, sectionBase []uintptr) (uintptr, error) {
	if r.Extern {
		if int(r.Value) >= len(symAddr) {
			return 0, fmt.Errorf("reloc symbol index %d out of range", r.Value)
		}
		if a := symAddr[r.Value]; a != 0 {
			return a, nil // defined-in-object symbol
		}
		if a := ext[r.Value]; a != 0 {
			return a, nil // resolved external (Beacon/libc)
		}
		return 0, fmt.Errorf("reloc references unresolved symbol index %d", r.Value)
	}
	// Section-based (non-extern): Value is the 1-based section number.
	si := int(r.Value) - 1
	if si < 0 || si >= len(sectionBase) || sectionBase[si] == 0 {
		return 0, fmt.Errorf("reloc references invalid section %d", r.Value)
	}
	return sectionBase[si], nil
}

func resolveBeaconSymbol(name string) uintptr {
	// The candidate order (exact name first, underscore-stripped only as a
	// fallback) lives in beaconSymCandidates, so the ELF and Mach-O resolvers
	// cannot drift apart on it. See pitfall 15, which this project paid for on
	// the ELF side: an unconditional strip is wrong there, and sharing one
	// ordered candidate list is what keeps it from being reintroduced here.
	//
	// For the Beacon table the two orders give the same answer, because the
	// table holds unprefixed names only: a Mach-O "_BeaconPrintf" misses on the
	// exact try and hits on the stripped one.
	if ptr, ok := resolveBeaconCallback(name); ok {
		return ptr
	}

	// dlsym keeps the stripped form unchanged: on Mach-O the C symbol really is
	// prefixed, and dlsym wants the name without it.
	clean := strings.TrimPrefix(name, "_")
	cName := C.CString(clean)
	defer C.free(unsafe.Pointer(cName))
	if addr := C.dlsym_default(cName); addr != nil {
		return uintptr(addr)
	}
	return 0
}
