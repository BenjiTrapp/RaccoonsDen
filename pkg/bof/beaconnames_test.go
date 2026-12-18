package bof

import "runtime"

// The canonical Beacon API name list. It lived in the loader until the symbol
// table was re-keyed by hash, and it lives here now so the names exist only in
// TEST binaries — they were the string table a third-party scanner matched on.
//
// THE GUARD THIS REPLACES WAS STRONGER, AND THE DIFFERENCE MATTERS. The old
// `beaconAPINames()` read the loader's own live map, so a sweep could ask the
// loader rather than carry a copy, and the loader quietly losing a function
// made the sweep go red. A hash-keyed map cannot be asked for names, so the
// list is a copy again — and a copy can go stale while the sweep stays green.
// What is left is the weaker half: the test asserts every name it knows has a
// slot in the loader, which still catches a REMOVED function. It cannot catch
// an ADDED one that nobody listed here.
//
// Two things keep that weakness bounded:
//   - TestEveryLoaderSlotIsANameWeKnow walks the other direction, so a function
//     added to the loader without being listed here fails;
//   - the list is in one file, next to the tests that use it.
var beaconNames = []struct {
	name        string
	windowsOnly bool
}{
	{name: "BeaconDataParse"},
	{name: "BeaconDataInt"},
	{name: "BeaconDataShort"},
	{name: "BeaconDataLength"},
	{name: "BeaconDataExtract"},
	{name: "BeaconPrintf"},
	{name: "BeaconOutput"},
	{name: "BeaconFormatAlloc"},
	{name: "BeaconFormatReset"},
	{name: "BeaconFormatFree"},
	{name: "BeaconFormatAppend"},
	{name: "BeaconFormatPrintf"},
	{name: "BeaconFormatToString"},
	{name: "BeaconFormatInt"},
	{name: "BeaconIsAdmin"},

	// Not a Beacon API name, but it shares the same resolution table: objects
	// compiled for Windows call it to widen a string, and all three loaders
	// provide it. It is listed here so the two directional guards below cover
	// the whole table rather than only the Beacon* part of it.
	{name: "toWideChar"},

	// Windows-only: the COFF loader provides a token and process-control
	// surface the ELF and Mach-O loaders do not.
	{name: "BeaconCleanupProcess", windowsOnly: true},
	{name: "BeaconGetSpawnTo", windowsOnly: true},
	{name: "BeaconInjectProcess", windowsOnly: true},
	{name: "BeaconRevertToken", windowsOnly: true},
	{name: "BeaconUseToken", windowsOnly: true},
}

// beaconNamesForTest is every name on any platform, for tests that scan a
// cross-compiled binary and so cannot use the running platform's set.
var beaconNamesForTest = func() []string {
	out := make([]string, 0, len(beaconNames))
	for _, n := range beaconNames {
		out = append(out, n.name)
	}
	return out
}()

// beaconAPINames returns the names THIS build's loader can resolve.
//
// It returns nothing when no loader is compiled in, rather than a plausible
// list. A build without a loader cannot run an object at all, and handing the
// sweep an API list here would make it report every object as loadable on a
// platform that cannot load one. The sweep says so out loud when the list is
// empty — that property came from the file this replaces and is kept.
func beaconAPINames() []string {
	if !LoaderActive {
		return nil
	}
	out := make([]string, 0, len(beaconNames))
	for _, n := range beaconNames {
		if n.windowsOnly && runtime.GOOS != "windows" {
			continue
		}
		out = append(out, n.name)
	}
	return out
}
