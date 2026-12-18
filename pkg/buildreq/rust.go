package buildreq

import (
	"fmt"
	"strings"
)

// The Rust core's preflight.
//
// WHY THIS IS A SEPARATE FILE AND NOT MORE BRANCHES IN needs(). The Rust path's
// requirements are per-TARGET, which nothing else in this package is: the Go
// path needs the same `go` for every GOOS, while a Rust core needs a different
// cross compiler and a different bindgen incantation for each of six targets.
// Keeping that table here, beside the targets it describes, is what stops it
// drifting from docs/RUST_BUILD_TARGETS.md.
//
// MEASURED, and the measurements moved this table twice.
//
// 2026-11-13, the first pass, against a core that was expected to link
// BoringSSL for `--tls-mimic`:
//
//	aarch64-apple-darwin          native                          proven (spike)
//	x86_64-apple-darwin           native + Apple SDK              expected
//	x86_64-pc-windows-gnu         mingw-w64, nasm, cmake          proven (spike)
//	x86_64-unknown-linux-musl     musl-cross                      proven (one
//	    BINDGEN_EXTRA_CLANG_ARGS_<target> fixed bindgen's missing stddef.h)
//	aarch64-unknown-linux-musl    musl-cross (aarch64)            expected
//	aarch64-pc-windows-*          NOTHING on any host so far      UNPROVEN
//
// 2026-11-19, on darwin/arm64, against the core that actually exists: EVERY ONE
// OF THOSE C TOOLS IS UNNECESSARY, because `boring2` is not a dependency.
// `--tls-mimic` is deferred (see rustWireGap), so the crate is pure Rust plus
// `ring`, and it cross-builds with no C toolchain at all:
//
//	cd core-rs && cargo build --release --target aarch64-unknown-linux-musl
//	    16.3 s warm -> 5.38 MiB static ELF, stripped. It runs on linux/arm64
//	    under docker and joins a mesh a Go rascal is on.
//	x86_64-unknown-linux-musl   6.25 MiB, same conditions.
//
// The only host requirement beyond cargo is the toolchain's own `rust-lld`,
// named in core-rs/.cargo/config.toml because Apple's `ld` rejects the GNU
// options rustc passes. No nasm, no CMake, no musl-cross, no bindgen variable.
//
// SO THE PER-TARGET COST IS `rustup target add <triple>` AND NOTHING ELSE. That
// matters beyond tidiness: an operator reads a preflight as the cost of a path,
// and five phantom tools send them to Docker to avoid a cost that does not
// exist. The 2026-11-13 rows are kept above rather than deleted, because they
// come back the day `--tls-mimic` lands.
//
// THE TOOLCHAIN-EMBED GATE FAILED, verbatim from its ledger entry: "kitgen =
// 590 MiB vs the 250 MB budget; criteria 1-4 pass". So kitgen does NOT carry a
// Rust toolchain, toolCargo()'s sentence stands, and the fallback -- the host's
// toolchain, or a prebuilt batch -- is the path. Size is the criterion that
// failed; the other four passed.
//
// windows/arm64 is still the exception and is handled as Unchecked rather than
// as a missing install: see rustNeeds.

const (
	KeyCargo     = "cargo"
	KeyNasm      = "nasm"
	KeyCMake     = "cmake"
	KeyMuslX64   = "musl-x64"
	KeyMuslArm64 = "musl-arm64"
)

// The six targets, as rustup triples.
const (
	TargetDarwinArm64  = "aarch64-apple-darwin"
	TargetDarwinAmd64  = "x86_64-apple-darwin"
	TargetWindowsAmd64 = "x86_64-pc-windows-gnu"
	TargetWindowsArm64 = "aarch64-pc-windows-gnullvm"
	TargetLinuxAmd64   = "x86_64-unknown-linux-musl"
	TargetLinuxArm64   = "aarch64-unknown-linux-musl"
)

// RustTarget describes one target and what building for it costs.
type RustTarget struct {
	Triple string `json:"triple"`
	// Why is the human name and the reason this triple rather than a sibling.
	Why string `json:"why"`
	// Tools are the host requirements beyond cargo itself.
	Tools []Tool `json:"tools,omitempty"`
	// Bindgen is the environment variable BoringSSL's bindings need for this
	// target, empty when the target is native.
	Bindgen string `json:"bindgen,omitempty"`
	// NeedsHostOS, when set, is the runtime.GOOS a build host must have. Only
	// the Apple targets have one, because the SDK is not redistributable and no
	// amount of installing fixes a Linux host.
	NeedsHostOS string `json:"needs_host_os,omitempty"`

	// Unproven is set when no core has ever been built for this target. It
	// becomes Verdict.Unchecked rather than Verdict.Missing, because naming
	// tools to install would imply installing them is known to be enough.
	Unproven string `json:"unproven,omitempty"`
}

func toolCargo() Tool {
	return Tool{Key: KeyCargo, Binary: "cargo",
		Why:     "a Rust core is built with cargo; there is no embedded Rust toolchain the way kitgen carries a Go one",
		Install: "install rustup (https://rustup.rs) and `rustup target add <triple>`"}
}

func toolNasm() Tool {
	return Tool{Key: KeyNasm, Binary: "nasm",
		Why:     "BoringSSL's assembly needs nasm; without it CMake fails with \"No CMAKE_ASM_NASM_COMPILER could be found\"",
		Install: "brew install nasm"}
}

func toolCMake() Tool {
	return Tool{Key: KeyCMake, Binary: "cmake",
		Why:     "boring-sys builds BoringSSL through CMake",
		Install: "brew install cmake"}
}

func toolMusl(key, binary, arch string) Tool {
	return Tool{Key: key, Binary: binary,
		Why: "cross-compiling BoringSSL for linux/" + arch + " musl needs this compiler; musl rather " +
			"than gnu because a core may be memfd-exec'd and must not depend on the host's libc",
		Install: "brew install musl-cross  (provides " + binary + ")"}
}

// RustTargets is the operator's matrix: {darwin, windows, linux} x {amd64, arm64}.
//
// NO `Tools` AND NO `Bindgen` ON ANY ROW, as of the 2026-11-19 measurement at
// the top of this file: those fields carried BoringSSL's requirements, and
// `boring2` is not a dependency while --tls-mimic is deferred. The fields stay
// on the struct, because they are what the rows need again the day it lands.
var RustTargets = []RustTarget{
	{
		Triple:      TargetDarwinArm64,
		Why:         "macOS on Apple silicon; native on the usual build host, so no cross toolchain",
		NeedsHostOS: "darwin",
	},
	{
		Triple:      TargetDarwinAmd64,
		Why:         "macOS on Intel; cross-built from an Apple-silicon host with the same Apple SDK",
		NeedsHostOS: "darwin",
	},
	{
		Triple: TargetWindowsAmd64,
		Why:    "Windows x64, the target the spike proved; -gnu rather than -msvc so it cross-builds from a Mac",
	},
	{
		Triple: TargetWindowsArm64,
		Why:    "Windows on ARM; in the matrix because the operator asked for all six",
		Unproven: "no core has ever been built for this target and no toolchain for it exists on any " +
			"host used so far: -msvc wants a Windows host and -gnullvm wants llvm-mingw, neither of " +
			"which has been tried. Build one through docker or take it from a published batch first; " +
			"this preflight will not claim a host can do it until one has.",
	},
	{
		Triple: TargetLinuxAmd64,
		Why:    "Linux x64, static against musl so the core needs no loader or libc on the target",
	},
	{
		Triple: TargetLinuxArm64,
		Why:    "Linux on ARM, static against musl for the same reason",
	},
}

// RustTargetTriples is every target this tree has a requirements row for, in
// table order.
//
// IT FILLS THE CONSOLE'S TARGET PICKER, and that is all it does. It was called
// `PreflightColumnsFor(language)` and its doc opened "is the axis the preflight
// grid draws across, per language", closing "a Rust grid drawn on the Go axis
// would be three columns of 'no' and one real one". NEITHER was true: the grid
// derives its own axis from the verdicts it is handed and is unchanged for
// Rust — it IS drawn on the Go axis, with three blocked columns and one real
// one, which is the behaviour the commit describing this function approvingly
// described. And the non-rust branch had no production caller at all.
//
// Renamed and narrowed after a review on 2026-11-27 named it as this branch's
// own defect class: a comment and a test asserting a property the code lacks,
// where the stated reason ("ONE FUNCTION, BOTH TABLES, so the console cannot
// hold a stale copy of either") was more protective than silence.
//
// THE ONE CLAIM THAT WAS TRUE AND IS KEPT: the picker is filled from this
// table, so it cannot offer a triple the requirements have no row for — a
// buildable-looking option with no verdict behind it.
func RustTargetTriples() []string {
	out := make([]string, 0, len(RustTargets))
	for _, t := range RustTargets {
		out = append(out, t.Triple)
	}
	return out
}

// KnownRustTarget reports whether this tree has a requirements row for triple.
//
// EXPORTED BECAUSE THE ENGINE NEEDS IT. `runRustCore` handed any non-empty
// string to `cargo --target`, so a typo failed inside cargo rather than at the
// door, and the two `*-apple-darwin` triples reported workable on a Linux
// controller. A target with no row has no verdict behind it, which is this
// screen's own failure mode one field along.
func KnownRustTarget(triple string) bool {
	_, ok := rustTarget(triple)
	return ok
}

func rustTarget(triple string) (RustTarget, bool) {
	for _, t := range RustTargets {
		if t.Triple == triple {
			return t, true
		}
	}
	return RustTarget{}, false
}

// rustNeeds answers one strategy/mode pair for a Rust core.
//
// The three build paths differ in WHERE the toolchain has to be, and that is
// the whole reason all three exist:
//
//   - raw-host / host-kitgen: on this host, which is five prerequisites per
//     target against Go's zero;
//   - docker: in the image, so a host with nothing can still build;
//   - release-download: nowhere, because the core is drawn pre-built from a
//     published batch — and that path reaches out to a release host, which
//     this package already records as an unverifiable requirement.
func rustNeeds(strategy, mode, triple, hostOS string) (req []Tool, blocked string, notes []string, unchecked string) {
	if mode != "stageless" {
		// A Rust core is a core. The staged stub, the nim loader and the
		// shellcode wrap are all Go-path shapes, and offering them for Rust
		// would be offering a build that does not exist.
		return nil, fmt.Sprintf("the Rust path builds a core only; %q is a Go-path mode "+
			"(the staged stub, the nim loader and the shellcode wrap are all Go). "+
			"Installing anything will not change it.", mode), nil, ""
	}

	tgt, ok := rustTarget(triple)
	if !ok {
		return nil, "not a Rust target this framework supports. The six are " +
			TargetDarwinArm64 + ", " + TargetDarwinAmd64 + ", " + TargetWindowsAmd64 + ", " +
			TargetWindowsArm64 + ", " + TargetLinuxAmd64 + " and " + TargetLinuxArm64 +
			". Installing a toolchain will not add one.", nil, ""
	}

	// An Apple target needs an Apple host and no install changes that, so it is
	// Blocked rather than Missing. Only checked when the caller told us the
	// host, so existing callers are unaffected.
	if tgt.NeedsHostOS != "" && hostOS != "" && hostOS != tgt.NeedsHostOS &&
		strategy != "release-download" {
		return nil, "this target needs a " + tgt.NeedsHostOS + " build host: the Apple SDK is " +
			"not redistributable, so no toolchain installed on a " + hostOS + " host will build " +
			"it. Take it from a published batch instead.", nil, ""
	}

	if tgt.Unproven != "" && strategy != "release-download" {
		// Unchecked, not Missing: naming tools would imply that installing them
		// is known to be enough, and nobody knows that. Workable stays false.
		return nil, "", []string{"target: " + tgt.Why}, tgt.Unproven
	}

	switch strategy {
	case "docker":
		// BLOCKED, BECAUSE THE ENGINE HAS NO DOCKER PATH FOR RUST.
		//
		// This arm returned `[]Tool{toolDocker()}` with no Blocked and no
		// Unchecked, so `Evaluate` set Workable = true on any host with docker
		// — and the note SOLD it as the escape hatch for "an operator who will
		// not install a Rust toolchain at all". But `controller/buildengine.go`
		// never reads `Strategy` again once `buildPathFor` has answered "rust":
		// `runRustCore` always runs the HOST's cargo and the HOST's kitgen. So
		// the grid showed a green, clickable cell, and a host with docker and no
		// cargo got `cargo was not found on $PATH`.
		//
		// That is the exact failure this package's own doc says it exists to
		// prevent, inside this package. Found by review 2026-11-30.
		//
		// A BLOCK RATHER THAN A SILENT DROP: a strategy the engine ignores is
		// worse than one it refuses, because the operator cannot tell the
		// difference until the build fails. The day a containerised Rust build
		// exists, this arm is where it is announced.
		notes = append(notes, "the builder image would carry the toolchain, which is why this "+
			"strategy exists for the Go core")
		return nil, "the engine's Rust branch ignores the strategy and always builds with the " +
			"host's cargo and the host's kitgen: a containerised Rust build is not implemented. " +
			"Pick raw-host or host-kitgen, or build the Go core here instead.", notes, ""

	case "release-download":
		// BLOCKED FOR THE SAME REASON, and it was saved only by an unrelated
		// Unchecked: the note said "the core is drawn from the published batch
		// rather than built, so no toolchain is needed at all", and that code
		// does not exist either. `Workable` happened to be false because the
		// preflight cannot reach the release host — a true statement that was
		// doing the wrong job, so the gap would have opened the moment anybody
		// made the reachability check pass.
		notes = append(notes, "the Go core can be drawn from the published batch rather than "+
			"built; a published Rust batch is not part of this pipeline")
		return nil, "the engine's Rust branch has no release-download path: there is no " +
			"published Rust batch to draw from, and the Rust branch always builds locally. " +
			"Pick raw-host or host-kitgen.", notes, ""

	case "raw-host", "host-kitgen":
		req = append(req, toolCargo())
		// KITGEN IS NEEDED FOR EVERY STRATEGY, not only `host-kitgen`, and this
		// table said only cargo.
		//
		// THE STAMP STEP IS NOT OPTIONAL: `runRustCore` runs cargo and then
		// `kitgen corecfg append`, because an unstamped core carries no operator
		// key and refuses to start. `resolveOrBuildKitgen` falls back to
		// `go build ./kitgen/`, which fails on a tree that has never run
		// `make kitgen`. So an operator on such a host was told the strategy was
		// WORKABLE, waited out a full cargo release build, and then got
		// `build kitgen: …`. Review 2026-11-30, and the same failure shape as
		// the Critical this branch already paid for — a refusal that arrives
		// after twenty minutes instead of before them. `runRustCore` now
		// resolves both tools before either runs; this is the half that tells
		// the operator in advance.
		req = append(req, toolKitgenOrGo())
		req = append(req, tgt.Tools...)
		notes = append(notes, "target: "+tgt.Why)
		// Said because preflight CANNOT see it: `cargo` on PATH does not mean
		// this target's std is installed, and the failure arrives at link time.
		notes = append(notes, "unverifiable here: `rustup target add "+tgt.Triple+"` must have "+
			"been run — a present cargo says nothing about which targets it can build")
		// Said because its ABSENCE is the surprise: this table asked for nasm,
		// CMake and a musl cross compiler until 2026-11-19, and an operator who
		// saw that list once will wonder where it went.
		notes = append(notes, "no C toolchain is needed: nasm, CMake and the musl cross compilers "+
			"were BoringSSL's requirements, and `boring2` is not a dependency while --tls-mimic "+
			"is deferred. Measured on darwin/arm64: both musl targets build with cargo and the "+
			"toolchain's own rust-lld alone. They come back the day --tls-mimic lands")
		if tgt.Bindgen != "" {
			notes = append(notes, "BoringSSL's bindings need one environment variable for this "+
				"target, which preflight cannot check: "+tgt.Bindgen)
		}
		if strategy == "host-kitgen" {
			notes = append(notes, "kitgen drives the Rust build the same way it drives the Go one; "+
				"the toolchain requirement is the host's either way")
			// The verdict where the operator meets the requirement, rather than
			// only in a plan nobody reads at build time.
			notes = append(notes, "kitgen does not carry a Rust toolchain: the embed gate measured "+
				"590 MiB against a 250 MB budget (criteria 1-4 pass, size failed), so the host's "+
				"cargo is the path")
		}
		return req, "", notes, ""
	}

	return nil, "unknown strategy", nil, ""
}

// rustCoreWire is what the Rust core can do on the wire, beyond carrying a
// message: the two layers a network profile can demand of a peer.
//
// It is a claim about code in another language and so is backed twice: by
// TestTheShippedRustCoreOnlyClaimsWhatItsSourceDeclares, which refuses a "true"
// over an absent implementation, and by core-rs/testdata/knock-vectors.json,
// which Go emits and the Rust side is checked against.
//
// Both fields are unexported and there is no zero-value reading: a core is
// never assumed to have a feature, so a new field defaults to "refuse".
type rustCoreWire struct {
	// knock: builds the 56-byte gate frame AND checks one (core_rs::stealth).
	knock bool
	// obfs: wraps a stream in the AES-CTR layer with one IV per direction.
	obfs bool
	// tlsMimic: presents a borrowed ClientHello, so the core's JA4 is a named
	// browser's rather than its TLS library's.
	//
	// FALSE, and the backing for this one is a DEPENDENCY rather than our own
	// source: the ClientHello comes from BoringSSL, so the claim cannot be true
	// until `boring2` is in core-rs/Cargo.toml and the JA4 has been measured
	// against the committed table in docs/RUST_CORE_SPIKE.md. The task that
	// would do it is deferred, and
	// TestTheShippedRustWireDoesNotClaimTlsMimicWithoutBoring2 refuses a true
	// over an absent dependency.
	tlsMimic bool
}

// shippedRustWire is a variable only so a test can describe a core that lacks a
// feature; nothing outside tests assigns it.
var shippedRustWire = rustCoreWire{knock: true, obfs: true, tlsMimic: false}

// rustWireGap says why the Rust core cannot serve a profile that asks for the
// gatekeeper or obfuscation, or "" when it can.
//
// This is a Blocked reason and not a Missing tool: no install gives a core a
// knock frame. And it exists at all because the alternative is silent. A
// gatekeeper listener answers a dialer that sends no knock with the cover
// website, so the failure an operator sees is a dial that times out, with nothing
// on either side naming the cause.
func rustWireGap(opt Options, w rustCoreWire) string {
	var gaps []string
	if opt.Gatekeeper && !w.knock {
		gaps = append(gaps, "--gatekeeper needs the 56-byte knock frame, which the Rust core does not "+
			"implement: a gatekeeper listener hands a dialer that sends no knock to its cover "+
			"website, so the connection would end as a dial timeout with nothing naming why")
	}
	if opt.TLSMimic && !w.tlsMimic {
		gaps = append(gaps, "--tls-mimic needs a borrowed TLS ClientHello, which the Rust core does "+
			"not produce: its JA4 would be its own TLS library's, so a profile promising a named "+
			"browser's fingerprint would be answered by a peer wearing a different one — and "+
			"against a listener that demands the promised one the connection ends as a handshake "+
			"that does not complete, with nothing naming the cause")
	}
	if opt.Obfs && !w.obfs {
		gaps = append(gaps, "--obfs needs the AES-CTR obfs stream, which the Rust core does not "+
			"implement: the peer would read this core's first bytes as an IV and the connection "+
			"would fail as a handshake timeout")
	}
	if len(gaps) == 0 {
		return ""
	}
	return strings.Join(gaps, "; ") + ". Installing anything will not change it; use the Go core " +
		"for a profile that turns these on."
}

// rustWireNotes are true and not blocking.
func rustWireNotes(opt Options, w rustCoreWire) []string {
	if opt.Gatekeeper && w.knock {
		return []string{"the Rust core builds and checks the knock frame, but it does not hand a " +
			"connection that fails the check to a cover site (the Go gatekeeper does, with the " +
			"bytes already read put back in front): a Rust listener on a gatekeeper profile " +
			"answers a prober differently from a web server"}
	}
	return nil
}
