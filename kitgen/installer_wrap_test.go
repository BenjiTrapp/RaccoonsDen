package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/loaderpack"
)

// TestInstallerWrapWireContract locks the cross-language contract that the
// installer wrapper mode (blueprint C1) relies on: buildNimLoader RC4-masks the
// operator's real installer with loaderpack.Encode(..., DisguiseRaw) and the
// default loader key, and rd_loader.nim recovers it with recoverPayload(...,
// dRaw). If the key or the raw framing drifts on either side, the loader would
// drop a corrupt "installer" — caught here without the (heavy, toolchain-gated)
// full Nim cross-compile. Decode is the Go mirror of the Nim recover path.
func TestInstallerWrapWireContract(t *testing.T) {
	// A stand-in for the operator-supplied installer bytes (never a real one).
	installer := []byte("MZ\x90\x00 pretend this is a signed TeamsSetup.exe \x00\x01\x02\xff")

	artifact, err := loaderpack.Encode(installer, []byte(defaultLoaderRC4Key), loaderpack.DisguiseRaw)
	if err != nil {
		t.Fatalf("Encode installer: %v", err)
	}
	if bytes.Equal(artifact, installer) {
		t.Fatal("artifact must be masked, not the plaintext installer")
	}

	got, err := loaderpack.Decode(artifact, []byte(defaultLoaderRC4Key), loaderpack.DisguiseRaw)
	if err != nil {
		t.Fatalf("Decode installer: %v", err)
	}
	if !bytes.Equal(got, installer) {
		t.Fatalf("installer round-trip mismatch:\n got  %x\n want %x", got, installer)
	}
}

// TestInstallerWrapKeyMustMatchNimDefault guards the one value that MUST stay in
// lockstep with rd_loader.nim's `rc4key {.strdefine.}` default: kitgen bakes the
// same key into -d:rc4key and masks both blobs with it, so a drift here silently
// breaks recovery on-target.
func TestInstallerWrapKeyMustMatchNimDefault(t *testing.T) {
	const nimDefault = "sync-mesh/loader/rc4/v1" // rd_loader.nim rc4key default
	if defaultLoaderRC4Key != nimDefault {
		t.Fatalf("defaultLoaderRC4Key %q must equal the Nim loader default %q", defaultLoaderRC4Key, nimDefault)
	}
}

// TestWrapperKnobDefinesDeclaredInNim is a tripwire on the builder↔loader define
// contract: builder.go passes each wrapper knob to Nim as `-d:<name>`, and the
// name MUST match a compile-time define declared in the loader sources (a
// strdefine/booldefine/intdefine const, or a `defined(<name>)` gate). If either
// side is renamed, the define silently does nothing (Nim ignores unknown -d:
// names) and the knob quietly stops working — something the toolchain-gated
// cross-compile would not flag either. Verified here without invoking nim/mingw.
//
// The corpus is every loader/nim/*.nim file: the installer/disguise knobs live
// in rd_loader.nim, but the ML-evasion knobs (strobf/camouflage/indirectSyscalls)
// are declared in their own modules (strobf.nim, camouflage.nim, syscalls.nim).
func TestWrapperKnobDefinesDeclaredInNim(t *testing.T) {
	entries, err := os.ReadDir("../loader/nim")
	if err != nil {
		t.Fatalf("read loader/nim dir: %v", err)
	}
	var nim strings.Builder
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".nim") {
			continue
		}
		b, err := os.ReadFile("../loader/nim/" + e.Name())
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		nim.Write(b)
		nim.WriteByte('\n')
	}
	src := nim.String()
	for _, name := range []string{
		"installerArgs", "installerDropDir", "installerHidden", "installerWait",
		"rascalFirst", "rascalDelayMs", "rascalGate",
		// Loader-disguise override knobs (builder -d:procName/disguiseHint/rascalDropDir).
		"procName", "disguiseHint", "rascalDropDir",
		// ML-evasion knobs (builder -d:strobf/camouflage/camouflageMask/indirectSyscalls).
		"strobf", "camouflage", "camouflageMask", "indirectSyscalls",
	} {
		// A define decl reads `foo {.booldefine.}`; a gate reads `defined(foo)`.
		if !strings.Contains(src, name+" ") && !strings.Contains(src, name+"{") &&
			!strings.Contains(src, "defined("+name+")") {
			t.Errorf("loader knob %q has no matching define in loader/nim/*.nim — builder -d:%s would be a silent no-op", name, name)
		}
	}
}

// TestRascalDelayParsesToMs mirrors the --rascal-delay parse in cmdGenerate:
// a Go duration string is baked as whole milliseconds into -d:rascalDelayMs.
// Guards the units so "3s" never bakes as 3 (ms) or 3_000_000_000 (ns).
func TestRascalDelayParsesToMs(t *testing.T) {
	cases := map[string]int{"3s": 3000, "500ms": 500, "1m": 60000, "0s": 0}
	for in, want := range cases {
		d, err := time.ParseDuration(in)
		if err != nil {
			t.Fatalf("ParseDuration(%q): %v", in, err)
		}
		if got := int(d.Milliseconds()); got != want {
			t.Errorf("--rascal-delay %q → %d ms, want %d", in, got, want)
		}
	}
}
