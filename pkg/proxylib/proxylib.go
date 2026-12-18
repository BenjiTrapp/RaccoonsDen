// Package proxylib builds proxy libraries: a Windows DLL or macOS dylib that
// runs operator code on load and forwards every export a host program
// expects through to the genuine library, so the host program keeps
// working.
//
// Console-side only, and never imported by pkg/command — see
// TestProxylibIsNotImportedFromPkgCommand. It shells out to a C compiler
// (zig cc for PE, clang for Mach-O), which has no business inside an
// implant, for the same reason pkg/persist stays console-side, and one
// degree stronger.
package proxylib

import "errors"

// Platform is the object format of the library being built.
type Platform string

const (
	PlatformWindows Platform = "windows"
	PlatformDarwin  Platform = "darwin"
)

// ErrDarwinConsoleRequired is BuildDarwin's refusal on any console that is
// not macOS itself (darwin_other.go). clang -dynamiclib
// -Wl,-reexport_library and codesign exist only on macOS (design §8.1);
// there is deliberately no cross-build path here — design §8.1 names the
// reason directly: "taking it on speculation would put two unverifiable
// toolchain paths in the one component whose whole point is that it
// verifies itself." The user-visible consequence is named rather than
// left for the caller to infer: dylib-proxy-weak and dylib-proxy-replace
// are simply unavailable from a non-macOS console.
//
// Declared here, platform-neutrally, rather than in darwin_other.go
// itself: darwin_refusal_test.go carries no build tag on purpose — it
// must run on every platform, darwin included — and darwin_other.go is
// "//go:build !darwin", so a symbol declared only there would not exist
// for that test to reference on a darwin build, where the test still
// needs to compile even though it skips before ever reaching this error.
var ErrDarwinConsoleRequired = errors.New("proxylib: BuildDarwin needs a macOS console — clang " +
	"-dynamiclib -Wl,-reexport_library and codesign exist only on macOS, so dylib-proxy-weak and " +
	"dylib-proxy-replace are unavailable from this console")

// Mode is which of the two generator pipelines builds this library. It is a
// field on Request rather than derived from Genuine == "" — a derived mode
// would make an empty Genuine mean two different things (a true phantom, or
// a caller that simply forgot to set it) and the generator would have no
// way to tell which one it was asked for.
type Mode string

const (
	// ModeForward: a genuine library exists. Every requested export becomes
	// a forwarder to the renamed original, and forwarded == 0 is a named
	// failure — the one the rejected #pragma-comment route produces
	// silently.
	ModeForward Mode = "forward"
	// ModeStub: there is no genuine library anywhere — dllhunt's own
	// definition of a phantom. The export list comes from the host
	// binary's own import table instead, and forwarded == 0 is what a
	// correct build looks like, not a failure.
	ModeStub Mode = "stub"
)

// Request is one proxy library to build.
type Request struct {
	Platform Platform
	Mode     Mode

	// Genuine is the path to the real library, read to derive the export
	// list in ModeForward. Empty in ModeStub: there is no genuine file to
	// read.
	Genuine string
	// HostBinary is the binary that loads the proxy. It is the source of
	// the target architecture — a DLL loaded by a 64-bit process must be
	// 64-bit, and there is no host-wide answer on a machine running both —
	// so Request carries no separate Arch field. Both generators derive it
	// from this file's own header instead of trusting a flag, each with its
	// platform's reader: BuildWindows reads pegraph.Parse(HostBinary).Machine
	// (windows.go, feeding zigTripleForMachine), and BuildDarwin calls
	// machoMachine(HostBinary) (darwin.go, feeding clangArchFlag), which is
	// fat-aware and reports a universal binary whose slices disagree as a
	// named ambiguity rather than picking one. In ModeStub HostBinary is
	// also where the export list comes from — a separate read, of the
	// import table rather than the header: exports.go's
	// exportsFromHostImports.
	HostBinary string
	// ProxyName is the bare file name this library is written as. It is
	// the one identity Genuine, HostBinary and ForwardTo cannot supply: in
	// ModeStub, ExportsToSatisfy matches it case-insensitively against the
	// host binary's own import table to find what must be exported. In
	// ModeForward the export list comes from Genuine instead, but
	// ProxyName is still what the emitted file is written as — and on
	// Mach-O it is the -install_name @rpath/<ProxyName> value this
	// package's own compile step sets (darwin.go's clang invocation,
	// "-install_name", "@rpath/"+req.ProxyName), because dyld resolves
	// the host program's dependency by that exact string, in both modes.
	ProxyName string
	// ForwardTo is the bare MODULE or FILE name the forwarders name — the
	// renamed backup's own name, e.g. "real" in "Foo = real.Foo" on PE,
	// or the whole file name on Mach-O. Empty in ModeStub: there is no
	// renamed backup to forward to.
	//
	// IT MUST EQUAL THE NAME THE INSTALL WILL ACTUALLY CREATE, and that
	// name is not this package's to choose: the dylib-proxy/dll-proxy
	// slot families rename the genuine library to
	// basename(genuine) + backup-suffix, so ForwardTo must be exactly
	// that string — the genuine library's own file name with the
	// backup-suffix the install uses appended. A ForwardTo that disagrees
	// builds a proxy that forwards to a file nothing will ever create,
	// and the host program the operator chose to hijack stops starting
	// the next time anything loads it. This package cannot check that
	// agreement (it never sees the install's params), so the install side
	// does, before it moves anything aside: see
	// requireDylibProxyLibraryMatchesInstall / requireDllProxyLibraryMatchesInstall
	// in pkg/command, which read this value back out of the emitted
	// library's own load commands / export directory and refuse a
	// mismatch. (Those functions carry a backlink comment naming this
	// field; if you rename one side, the other is where to look.)
	ForwardTo string
	// Exports, if set, overrides derivation entirely. Empty means
	// "derive": from Genuine in ModeForward, from HostBinary's import
	// table in ModeStub. ExportsToSatisfy never looks at this field — it
	// is the "derive" half only; honouring a non-empty override is the
	// calling pipeline's job, before it ever reaches ExportsToSatisfy.
	Exports []string
	// Payload is what the constructor/DllMain launches, on the target.
	Payload string
	// Marker is the engagement marker this package stamps into the
	// emitted library (persistwire.ProxyMarkerSection; read back out by
	// windows_test.go's readPESection and darwin_test.go's Mach-O
	// section lookup). It lives here
	// because the implant only ever copies the finished library into
	// place — it cannot stamp a file it did not build.
	Marker string
}

// Built is the emitted library plus the proof that it is what was asked
// for. Nothing in it is copied from the Request: every field is read back
// out of the file the compiler produced, which is what makes
// self-verification possible at all.
type Built struct {
	Path      string
	Forwarded []Forward
	Exported  []string
	Machine   string
	SHA256    string
}

// Forward is one export that resolves to another module. It mirrors
// pegraph.Forward rather than aliasing it, so this package's own result
// type does not drag a PE parser into a Mach-O caller's view.
type Forward struct {
	Name   string
	Target string
}
