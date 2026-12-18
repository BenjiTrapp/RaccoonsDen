package bof

import "strings"

// beaconSymHash is FNV-1a/32 over the symbol name exactly as the object spells
// it. It replaces a map keyed by the names themselves, which put all twenty of
// them in the .rodata of every binary that linked this package — the string
// table a third-party scanner matches on.
//
// FNV-1a was chosen over a cryptographic digest for three reasons: it is a
// handful of instructions with no imports, so it adds no API surface of its own
// to replace the one being removed; it is trivially reimplementable in another
// language, which matters because a second implementation of this loader is
// planned; and collision resistance against an adversary is not the property
// needed here — the inputs are a fixed list of twenty names, and
// TestHashCollisionsAcrossTheWholeAPI proves they are distinct.
//
// IMPORTANT for the platform tables: a call like beaconSymHash("BeaconPrintf")
// in source would defeat the whole exercise, because Go does not constant-fold
// a function call and the literal would ship. The tables therefore carry
// precomputed constants, with the name in a COMMENT — comments do not reach the
// binary.
func beaconSymHash(name string) uint32 {
	const (
		offset32 = 2166136261
		prime32  = 16777619
	)
	h := uint32(offset32)
	for i := 0; i < len(name); i++ {
		h ^= uint32(name[i])
		h *= prime32
	}
	return h
}

// beaconSymCandidates returns the names to try for a symbol, in order.
//
// THE ORDER IS THE POINT, and it is a scar. An earlier resolver stripped one
// leading underscore UNCONDITIONALLY — a Mach-O convention, where C symbols
// really are prefixed. ELF does not do that, so the strip turned
// "__errno_location" into "_errno_location", which does not exist: dlsym
// failed, the loader reported an unresolved symbol, and 60 of 64 tools in one
// bundle silently did nothing while the test that listed them stayed green.
// errno is referenced by anything that checks a failed syscall, which is why it
// hit almost everything.
//
// So: the name exactly as the object spells it comes FIRST, and the stripped
// form is only a fallback, for objects from a toolchain that does prefix.
//
// It is a function rather than three lines inside each resolver so the order is
// assertable (TestResolveStillHandlesTheUnderscoreFallback) and so the two
// cgo resolvers cannot drift apart.
func beaconSymCandidates(name string) []string {
	if stripped := strings.TrimPrefix(name, "_"); stripped != name {
		return []string{name, stripped}
	}
	return []string{name}
}

// resolveBeaconCallback walks the candidates in order and returns the first
// slot that exists. The platform tables provide beaconCallbackByHash.
func resolveBeaconCallback(name string) (uintptr, bool) {
	for _, cand := range beaconSymCandidates(name) {
		if ptr, ok := beaconCallbackByHash(beaconSymHash(cand)); ok {
			return ptr, true
		}
	}
	return 0, false
}
