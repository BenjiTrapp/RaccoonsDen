package command

// Conformance vectors for the dll-proxy family's decisions and its PE reading.
//
// WHY THIS FILE CARRIES MORE WEIGHT THAN THE OTHERS. There is NO WINDOWS HOST
// for this work. A declaration behind `//go:build windows` can be compiled from
// a Mac — `GOOS=windows go vet` does it — but it cannot be RUN, so nothing about
// its behaviour can be established. Everything recorded here is string, byte and
// decision work that needs no Windows API, so both implementations are held to
// it on the hosts that do exist.
//
// WHAT IS AND IS NOT ESTABLISHED BY THIS FILE, measured against the family's
// 1,440 lines: 363 lines are these decisions and 918 are file I/O that runs
// against a scratch directory on any host. 109 lines are genuinely Windows-only
// — the directory-writability probe and the scan's trigger enumeration — and
// those are the only part whose behaviour this work cannot establish.
//
// THE THREE WAYS WINDOWS DIFFERS FROM DARWIN:
//
//  1. PATHS COMPARE CASE-INSENSITIVELY. A port that compared exactly would call
//     C:\Windows\x.dll and C:\WINDOWS\X.DLL different places and refuse an
//     install that is in fact a replacement.
//  2. THERE IS NO `@loader_path` PREFIX. A PE forwarder is `MODULE.Function`,
//     and the module is compared against the backup's BASE NAME directly — so
//     the darwin family's prefix rule applied here would reject every real
//     proxy.
//  3. AN UNREADABLE EXPORT TABLE IS ITS OWN ANSWER, not "forwards nothing".
//     The two look alike to anything that only counts forwarders and mean
//     opposite things.
//
// Regenerate with: go test ./pkg/command/ -run TestDllVectorsFileIsCurrent -update-dll

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/pegraph"
	"internal/sync-mesh/pkg/vectorcount"
)

var updateDllVectors = flag.Bool("update-dll", false,
	"rewrite pkg/command/testdata/persist-dll-vectors.json from this implementation")

const dllVectorsPath = "testdata/persist-dll-vectors.json"
const dllVectorsRustCopy = "../../core-rs/testdata/persist-dll-vectors.json"

type dllVectorFile struct {
	Note      string                 `json:"note"`
	Constants map[string]any         `json:"constants"`
	Rules     []winRuleVec           `json:"path_rules"`
	Paths     []winPathVec           `json:"path_comparisons"`
	Forwards  []forwardModuleVec     `json:"forward_modules"`
	Libraries []dllLibraryProblemVec `json:"library_problems"`
	Fixtures  []peFixtureVec         `json:"pe_fixtures"`
}

// winRuleVec is one path put through all three rules, so both implementations
// are held to the SAME table rather than to two tables written separately.
//
// IT EXISTS BECAUSE A MUTATION SURVIVED WITHOUT IT. `dir` splits before it
// cleans, and flipping the split by one character changed no answer in the rows
// that were there — because `clean` collapses a trailing separator anyway. The
// case that distinguishes them is a path whose PARENT IS THE VOLUME ROOT, where
// including the separator gives `C:\` and dropping it gives `C:.`.
type winRuleVec struct {
	In    string `json:"in"`
	Clean string `json:"clean"`
	Dir   string `json:"dir"`
	Base  string `json:"base"`
	Vol   string `json:"volume"`
	Why   string `json:"why"`
}

type winPathVec struct {
	A        string `json:"a"`
	B        string `json:"b"`
	SamePath bool   `json:"same_path"`
	SameDir  bool   `json:"same_dir"`
	Why      string `json:"why"`
}

type forwardModuleVec struct {
	Name   string `json:"export_name"`
	Target string `json:"target"`
	Module string `json:"module"`
	OK     bool   `json:"decomposed"`
	Why    string `json:"why"`
}

type dllLibraryProblemVec struct {
	Name            string   `json:"name"`
	Library         string   `json:"library"`
	HostBinary      string   `json:"host_binary"`
	ExportTableNote string   `json:"export_table_note"`
	LibMachine      string   `json:"lib_machine"`
	HostMachine     string   `json:"host_machine"`
	ForwardNames    []string `json:"forward_names"`
	ForwardTargets  []string `json:"forward_targets"`
	Payload         string   `json:"payload"`
	PayloadInBytes  bool     `json:"payload_in_bytes"`
	Backup          string   `json:"backup"`
	Problem         string   `json:"problem"`
	Readable        bool     `json:"readable"`
	Why             string   `json:"why"`
}

type peFixtureVec struct {
	Name           string   `json:"name"`
	Hex            string   `json:"hex"`
	Machine        string   `json:"machine"`
	ForwardNames   []string `json:"forward_names"`
	ForwardTargets []string `json:"forward_targets"`
	Marker         string   `json:"marker"`
	ParseErr       string   `json:"parse_error"`
	Why            string   `json:"why"`
}

func buildDllVectors(t *testing.T) dllVectorFile {
	t.Helper()

	rules := []winRuleVec{
		{In: `C:\App\x.dll`, Why: "the ordinary shape"},
		{In: `C:\App\.\x.dll`, Why: "a `.` component drops"},
		{In: `C:\App\sub\..\x.dll`, Why: "and a `..` resolves against the previous component"},
		{In: `C:\App\\x.dll`, Why: "a doubled separator collapses"},
		{In: `C:/App/x.dll`,
			Why: "A FORWARD SLASH IS A SEPARATOR TOO, and the output is the Windows one"},
		{In: `C:\App\`,
			Why: "DIR SPLITS BEFORE IT CLEANS: the directory of a path with a trailing separator " +
				"is the path itself, not its parent"},
		{In: `C:\x`,
			Why: "THE ROW A MUTATION NEEDED. Here the PARENT IS THE VOLUME ROOT, so including " +
				"the separator in the split gives `C:\\` and dropping it gives `C:.` — every " +
				"other row answers the same either way, because clean collapses a trailing " +
				"separator"},
		{In: `C:\`, Why: "the root of a drive is its own directory"},
		{In: `C:`,
			Why: "A BARE VOLUME IS `the current directory on C`, not the root: Windows keeps a " +
				"per-drive working directory. BASE GIVES `\\`, because the volume is thrown " +
				"away BEFORE the last element is sought"},
		{In: `C:\..\x`, Why: "a leading `..` in a ROOTED path drops, because `C:\\..` is `C:\\`"},
		{In: `..\x`, Why: "and in a RELATIVE path it survives, which is the asymmetry"},
		{In: `\\server\share\App\x.dll`,
			Why: "A UNC PATH'S VOLUME IS `\\\\server\\share`, so the share is not a component " +
				"the cleaning can walk above"},
		{In: `\\server\share\..\..\x`, Why: "and `..` cannot escape it"},
		{In: `\\server\share`,
			Why: "THE ROW THE DEFECT HID BEHIND. A UNC volume with NOTHING after the share is " +
				"already a root, so clean hands it back unchanged and dir calls it its own " +
				"parent — unlike `C:`, which becomes `C:.`. Until a Windows host finally ran " +
				"the filepath comparison, the reference answered `\\\\server\\share.` here " +
				"and `\\\\server\\share..` for dir, and no row in this table disagreed"},
		{In: `//server/share`,
			Why: "THE SAME PATH IN FORWARD SLASHES, and it answers identically: VolumeName is " +
				"`FromSlash(path[:volumeNameLen(path)])`, so a volume's separators are " +
				"ALWAYS normalised and the input's spelling never survives into any of the " +
				"four answers"},
		{In: `//server/share/App/x.dll`,
			Why: "and the same with a component after the share. THESE TWO ROWS EXIST BECAUSE " +
				"A GUESS GOT IT BACKWARDS: read from memory instead of measured, filepath " +
				"appeared to copy a volume through verbatim except in one special case, and " +
				"a Windows host refuted every answer that guess produced"},
		{In: `\\?\C:\App\x.dll`,
			Why: "AN EXTENDED-LENGTH PATH IS A VOLUME, and this row used to say the opposite. " +
				"Its `why` read \"NOT RECOGNISED AS A VOLUME here … Go's own VolumeName treats " +
				"`\\\\?\\C:` as a UNC-style volume and this does not\" while the `volume` field " +
				"beside it already said `\\\\?\\C:` — the row contradicted itself, and the " +
				"Windows-only test that existed to catch that compared a path to itself and " +
				"could not fail. The rules are now a verbatim port of filepath's own, so the " +
				"device-prefix branch is handled rather than recorded as a difference"},
		{In: `\\?\UNC\server\share\x`,
			Why: "and the device prefix's own UNC sub-case, where the host and share count as " +
				"part of the volume for historical reasons filepath itself calls unprincipled"},
		{In: `\??\C:\x`,
			Why: "the other Root Local Device spelling"},
		{In: `\\.\PIPE\x`,
			Why: "and a Local Device path, whose first component after the prefix is the volume"},
		{In: `\\server`,
			Why: "AN INCOMPLETE UNC IS A VOLUME IN ITS ENTIRETY — fewer than two separators " +
				"after the prefix and uncLen returns the whole string. The approximation this " +
				"replaces answered `` here, which let a malformed UNC collapse into a path on " +
				"the CURRENT DRIVE and pass the same-directory guard against a local binary"},
		{In: `\\server\`,
			Why: "the same with a trailing separator"},
		{In: `\\server\..\x`,
			Why: "A VOLUME CONTAINING `..` IS NO VOLUME: validVolumeNameLen rejects it, so " +
				"filepath cleans this as an ordinary rooted path. This is the shape behind " +
				"eleven of the 282 divergences the 2026-11-24 measurement found, and the only " +
				"class of them that a WELL-FORMED UNC path can reach"},
		{In: `1:\App\x`,
			Why: "ANY BYTE BEFORE THE COLON is a drive letter — not all Windows functions " +
				"enforce A-Z and filepath does not try to either, which it says in a comment"},
		{In: `sub\..\C:\App\x.dll`,
			Why: "postClean's reason for existing: without it, cleaning turns a RELATIVE path " +
				"into one on the system drive, and the same-directory guard then agrees it sits " +
				"beside a host binary there"},
		{In: ``, Why: "the empty path cleans to `.`"},
	}
	for i := range rules {
		rules[i].Clean = cleanWindowsPath(rules[i].In)
		rules[i].Dir = dirWindowsPath(rules[i].In)
		rules[i].Base = baseWindowsPath(rules[i].In)
		rules[i].Vol = windowsVolume(rules[i].In)
	}

	paths := []winPathVec{
		{A: `C:\Windows\System32\x.dll`, B: `C:\Windows\System32\x.dll`,
			Why: "identical"},
		{A: `C:\Windows\System32\x.dll`, B: `c:\windows\system32\X.DLL`,
			Why: "THE CASE RULE. A port that compared exactly would call these different " +
				"places and refuse an install that is in fact a replacement"},
		{A: `C:\App\x.dll`, B: `C:\App\.\x.dll`,
			Why: "a `.` component drops, because the comparison is on the CLEANED path"},
		{A: `C:\App\sub\..\x.dll`, B: `C:\App\x.dll`,
			Why: "and a `..` resolves"},
		{A: `C:\App\x.dll`, B: `C:\App\y.dll`,
			Why: "same directory, different file — which is why there are two answers and not one"},
		{A: `C:\App\x.dll`, B: `C:\Other\x.dll`,
			Why: "same name, different directory"},
		{A: `C:\App\x.dll`, B: `C:\App\sub\x.dll`,
			Why: "a subdirectory is NOT the same directory"},
		{A: `C:/App/x.dll`, B: `C:\App\x.dll`,
			Why: "A FORWARD SLASH IS A SEPARATOR TOO, because Windows accepts either and an " +
				"operator pasting from a browser or a config file produces them as often as not"},
		{A: `C:\App\\x.dll`, B: `C:\App\x.dll`,
			Why: "a doubled separator collapses"},
		{A: `\\server\share\App\x.dll`, B: `\\SERVER\SHARE\app\X.DLL`,
			Why: "A UNC PATH'S VOLUME IS `\\\\server\\share`, and the case rule covers it too"},
		{A: `\\server\share\App\x.dll`, B: `\\server\other\App\x.dll`,
			Why: "and two different shares are two different places, which is only true if the " +
				"volume is part of the comparison"},
		{A: `C:\App\x.dll`, B: `D:\App\x.dll`,
			Why: "two drives are two places — the row a port that stripped the volume would fail"},
	}
	for i := range paths {
		paths[i].SamePath = sameWindowsPathPure(paths[i].A, paths[i].B)
		paths[i].SameDir = sameWindowsDirPure(paths[i].A, paths[i].B)
	}

	forwards := []forwardModuleVec{
		{Name: "Fn0", Target: "genuine.dll.Fn0",
			Why: "A NAMED EXPORT: the module is what precedes `.` + the export's own name"},
		{Name: "", Target: "genuine.dll.#42",
			Why: "AN ORDINAL EXPORT: the module is what precedes the LAST `.#`"},
		{Name: "CreateFileW", Target: "api-ms-win-core-file-l1-2-0.CreateFileW",
			Why: "THE REASON THE SUFFIX IS REMOVED RATHER THAN THE STRING SPLIT ON ITS FIRST " +
				"DOT: an API-set module name is full of dots, and splitting would truncate it " +
				"to `api-ms-win-core-file-l1-2-0`'s first component"},
		{Name: "Fn0", Target: "genuine.dll.Fn1",
			Why: "NOT DECOMPOSED: the target does not end with this export's own name, so what " +
				"it forwards to cannot be determined — which is a different fact from naming " +
				"the wrong module, and is reported as one"},
		{Name: "Fn0", Target: "Fn0",
			Why: "nor can a target that is ONLY the name: the module would be empty"},
		{Name: "", Target: "genuine.dll",
			Why: "an ordinal target with no `.#` at all is not decomposed"},
		{Name: "", Target: ".#42",
			Why: "and neither is one whose module would be empty"},
		{Name: "", Target: "a.dll.#1.#2",
			Why: "the LAST `.#` wins, so a module that somehow contained one is still read " +
				"whole — stated because `strings.Index` and `strings.LastIndex` differ here"},
	}
	for i := range forwards {
		module, ok := dllProxyForwardModulePure(pegraph.Forward{
			Name: forwards[i].Name, Target: forwards[i].Target,
		})
		forwards[i].Module = module
		forwards[i].OK = ok
	}

	const lib = `C:\stage\proxy.dll`
	const host = `C:\Program Files\App\App.exe`
	const genuine = `C:\Program Files\App\version.dll`
	const backup = genuine + `.rd-0123456789abcdef`
	// THE WINDOWS BASE NAME, not filepath.Base. The emitter used the latter and
	// produced the FULL PATH on a Mac, which made `slot-clean` byte-identical to
	// `slot-forwards-to-the-full-path` — one row labelling the other's defect as
	// correct. The emitter is part of the contract and has to use the same rule
	// the decision does.
	wantModule := baseWindowsPath(backup)

	libs := []dllLibraryProblemVec{
		{Name: "discrete-clean", Library: lib, HostBinary: host,
			LibMachine: "amd64", HostMachine: "amd64",
			Why: "the discrete case with NO forwarder, which is what --mode stub produces"},
		{Name: "slot-clean", Library: lib, HostBinary: host,
			LibMachine: "amd64", HostMachine: "amd64",
			ForwardNames:   []string{"Fn0"},
			ForwardTargets: []string{wantModule + ".Fn0"},
			Backup:         backup,
			Why: "the slot case forwarding to the backup's BASE NAME — note there is no " +
				"@loader_path prefix, unlike darwin, so the darwin rule applied here would " +
				"reject every real proxy"},
		{Name: "slot-clean-case-differs", Library: lib, HostBinary: host,
			LibMachine: "amd64", HostMachine: "amd64",
			ForwardNames:   []string{"Fn0"},
			ForwardTargets: []string{strings.ToUpper(wantModule) + ".Fn0"},
			Backup:         backup,
			Why: "AND THE MODULE COMPARISON IS CASE-INSENSITIVE TOO, because the loader " +
				"resolves module names that way and so does the filesystem"},
		{Name: "export-table-unreadable", Library: lib, HostBinary: host,
			ExportTableNote: "export table: directory at 0x1000 extends past the file",
			LibMachine:      "amd64", HostMachine: "amd64", Backup: backup,
			Why: "NOT THE SAME FACT AS FORWARDING NOTHING, and the reference refuses to report " +
				"it as one. readable=false, so `locate` does not call the position infeasible " +
				"on the strength of a library it could not understand"},
		{Name: "machine-unknown-for-the-library", Library: lib, HostBinary: host,
			LibMachine: "", HostMachine: "amd64",
			Why: "an unknown machine is `could not be determined`, not a mismatch"},
		{Name: "machine-unknown-for-the-host", Library: lib, HostBinary: host,
			LibMachine: "amd64", HostMachine: "",
			Why: "and either side being unknown has the same answer"},
		{Name: "wrong-architecture", Library: lib, HostBinary: host,
			LibMachine: "i386", HostMachine: "amd64",
			Why: "A WRONG-ARCHITECTURE PROXY IS A SILENT LOAD FAILURE. readable=true, because " +
				"the library WAS read and found wrong. Note the comparison is EXACT equality, " +
				"unlike darwin's `any slice matches` — a PE carries ONE machine type"},
		{Name: "discrete-but-the-proxy-forwards", Library: lib, HostBinary: host,
			LibMachine: "amd64", HostMachine: "amd64",
			ForwardNames:   []string{"Fn0", "Fn1"},
			ForwardTargets: []string{"other.dll.Fn0", "other.dll.Fn1"},
			Why: "THE FIRST HALF OF THE ASYMMETRY. Nothing exists at the position, so there is " +
				"no renamed-aside original to forward to and the loader would fail every one. " +
				"The refusal names the COUNT and the FIRST target, so an operator can see what " +
				"they built"},
		{Name: "slot-but-the-proxy-forwards-nothing", Library: lib, HostBinary: host,
			LibMachine: "amd64", HostMachine: "amd64", Backup: backup,
			Why: "THE SECOND HALF, and the reference calls it the measured zero-forwarder shape: " +
				"every symbol the host resolves through the genuine library would be gone the " +
				"moment it is renamed aside"},
		{Name: "slot-forwards-to-the-wrong-module", Library: lib, HostBinary: host,
			LibMachine: "amd64", HostMachine: "amd64",
			ForwardNames:   []string{"Fn0"},
			ForwardTargets: []string{"version.dll.Fn0"},
			Backup:         backup,
			Why: "FORWARDING TO THE ORIGINAL NAME IS WRONG, which is the mistake most likely to " +
				"look right: the genuine library is being RENAMED, so a proxy forwarding to its " +
				"old name names a module nothing will ever create"},
		{Name: "slot-forwards-to-the-full-path", Library: lib, HostBinary: host,
			LibMachine: "amd64", HostMachine: "amd64",
			ForwardNames:   []string{"Fn0"},
			ForwardTargets: []string{backup + ".Fn0"},
			Backup:         backup,
			Why: "and the FULL PATH is wrong too: a PE forwarder names a MODULE, which the " +
				"loader resolves by its own search order, not a path"},
		{Name: "slot-second-forward-is-wrong", Library: lib, HostBinary: host,
			LibMachine: "amd64", HostMachine: "amd64",
			ForwardNames:   []string{"Fn0", "Fn1"},
			ForwardTargets: []string{wantModule + ".Fn0", "other.dll.Fn1"},
			Backup:         backup,
			Why:            "EVERY forwarder must name the backup, not just one of them"},
		{Name: "slot-forward-cannot-be-decomposed", Library: lib, HostBinary: host,
			LibMachine: "amd64", HostMachine: "amd64",
			ForwardNames:   []string{"Fn0"},
			ForwardTargets: []string{"nonsense"},
			Backup:         backup,
			Why: "A SHAPE THIS FAMILY COULD NOT DECOMPOSE is readable=FALSE: whether it names " +
				"the backup could not be DETERMINED, which is not the same as it naming " +
				"something else"},
		{Name: "payload-not-in-the-library", Library: lib, HostBinary: host,
			LibMachine: "amd64", HostMachine: "amd64",
			ForwardNames:   []string{"Fn0"},
			ForwardTargets: []string{wantModule + ".Fn0"},
			Backup:         backup,
			Payload:        `C:\ProgramData\helper.exe`, PayloadInBytes: false,
			Why: "THE PAYLOAD IS COMPILED INTO THE LIBRARY ON THE CONSOLE, so the param cannot " +
				"change what a staged library launches"},
		{Name: "no-payload-claimed", Library: lib, HostBinary: host,
			LibMachine: "amd64", HostMachine: "amd64",
			ForwardNames:   []string{"Fn0"},
			ForwardTargets: []string{wantModule + ".Fn0"},
			Backup:         backup,
			Payload:        "", PayloadInBytes: true,
			Why: "AN EMPTY PAYLOAD CLAIMS NOTHING, so `payload_in_bytes` beside it must not " +
				"be read as an answer either way. THIS ROW USED TO CARRY " +
				"`payload_in_bytes: false`, which made it the `slot-clean` row again under a " +
				"second name: identical in every field but this one, so it tested nothing " +
				"that row did not. The pair (\"\", true) is the combination that actually " +
				"distinguishes implementations — a port checking " +
				"`payload == \"\" != payload_in_bytes` passes slot-clean and fails HERE, " +
				"where the reference's `payload != \"\" && !payload_in_bytes` answers no " +
				"problem. The production path cannot produce this pair (the flag is computed " +
				"as `payload != \"\" && contains(...)`), which is exactly why a vector has " +
				"to: this table is a decision over FACTS, and a facts struct arrives over " +
				"the wire from something this core did not write"},
	}
	for i := range libs {
		fwds := make([]pegraph.Forward, len(libs[i].ForwardTargets))
		for j := range fwds {
			name := ""
			if j < len(libs[i].ForwardNames) {
				name = libs[i].ForwardNames[j]
			}
			fwds[j] = pegraph.Forward{Name: name, Target: libs[i].ForwardTargets[j]}
		}
		problem, readable := dllProxyLibraryProblemFrom(dllLibraryFacts{
			Library:         libs[i].Library,
			HostBinary:      libs[i].HostBinary,
			ExportTableNote: libs[i].ExportTableNote,
			LibMachine:      libs[i].LibMachine,
			HostMachine:     libs[i].HostMachine,
			Forwards:        fwds,
			Payload:         libs[i].Payload,
			PayloadInBytes:  libs[i].PayloadInBytes,
			Backup:          libs[i].Backup,
		})
		libs[i].Problem = problem
		libs[i].Readable = readable
	}

	marker := []byte("0123456789abcdef")
	fixtures := []peFixtureVec{
		{Name: "amd64-named-and-ordinal-forwards",
			Hex: hex.EncodeToString(minimalPE(peMachineAMD64, "", nil, "proxy.dll",
				[]string{"genuine.dll.Fn0", "genuine.dll.#42"}, []string{"Fn0"})),
			Why: "ONE PE, BUILT BYTE BY BYTE HERE. Two forwarders, one NAMED and one " +
				"ORDINAL-ONLY, because those are the two shapes the module decomposition has " +
				"branches for — and an export can be ordinal-only, which is why the name and " +
				"ordinal tables are sized by NumberOfNames and not NumberOfFunctions"},
		{Name: "arm64-one-forward",
			Hex: hex.EncodeToString(minimalPE(peMachineARM64, "", nil, "proxy.dll",
				[]string{"genuine.dll.Fn0"}, []string{"Fn0"})),
			Why: "the other architecture this family recognises"},
		{Name: "i386-one-forward",
			Hex: hex.EncodeToString(minimalPE(peMachineI386, "", nil, "proxy.dll",
				[]string{"genuine.dll.Fn0"}, []string{"Fn0"})),
			Why: "A THIRD MACHINE TYPE, recorded so the architecture comparison has something " +
				"to disagree with — the reference names it rather than refusing it, and the " +
				"MISMATCH is what refuses the install"},
		{Name: "no-forwarders",
			Hex: hex.EncodeToString(peWithNoExports(peMachineAMD64, "", nil)),
			Why: "FORWARDS NOTHING, which is a DIFFERENT fact from an export table that could " +
				"not be read — and the one the discrete key requires"},
		{Name: "marked",
			Hex: hex.EncodeToString(minimalPE(peMachineAMD64, ".rdmark", marker, "proxy.dll",
				[]string{"genuine.dll.Fn0"}, []string{"Fn0"})),
			Why: "the marker the GENERATOR wrote, in its own section. This core never writes " +
				"one: the console builds the library and the implant only copies a file it was " +
				"handed"},
		{Name: "marked-and-padded",
			Hex: hex.EncodeToString(minimalPE(peMachineAMD64, ".rdmark",
				append(append([]byte{}, marker...), 0, 0, 0, 0, 0, 0, 0, 0), "proxy.dll",
				[]string{"genuine.dll.Fn0"}, []string{"Fn0"})),
			Why: "TRAILING NULs ARE TRIMMED, because a PE section's raw size is rounded to the " +
				"file alignment and the marker is a fixed-length token inside it"},
		{Name: "not-a-pe-at-all", Hex: hex.EncodeToString([]byte("#!/bin/sh\necho hi\n")),
			ParseErr: "refused",
			Why:      "a shell script where a library was expected"},
	}
	for i := range fixtures {
		raw, derr := hex.DecodeString(fixtures[i].Hex)
		if derr != nil {
			t.Fatalf("pe_fixtures/%s: bad hex: %v", fixtures[i].Name, derr)
		}
		facts, perr := peParseBytesForVectors(raw)
		if perr != nil {
			if fixtures[i].ParseErr == "" {
				t.Fatalf("pe_fixtures/%s: the reference refused it: %v", fixtures[i].Name, perr)
			}
			continue
		}
		if fixtures[i].ParseErr != "" {
			t.Fatalf("pe_fixtures/%s: accepted, the vector says it is refused", fixtures[i].Name)
		}
		fixtures[i].Machine = facts.machine
		// SORTED BY TARGET, because the ORDER A READER RETURNS FORWARDERS IN IS
		// NOT PART OF THE CONTRACT — measured: the reference's `pegraph` lists
		// this fixture's ordinal-only forwarder first and the Rust port's
		// `object` lists the named one first, because one walks the name table
		// and the other the address table.
		//
		// THE ONE PLACE THAT ORDER LEAKS, named rather than hidden: the discrete
		// key's refusal says "(first: %s)". For a library with more than one
		// forwarder, two implementations can therefore print a DIFFERENT sample
		// in that sentence. That is accepted — the sample exists to show an
		// operator what they built, not to be compared — and every row in
		// `library_problems` fixes the order itself, so the refusal STRINGS are
		// still pinned exactly.
		sorted := append([]pegraph.Forward(nil), facts.forwards...)
		sort.Slice(sorted, func(a, b int) bool { return sorted[a].Target < sorted[b].Target })
		for _, f := range sorted {
			fixtures[i].ForwardNames = append(fixtures[i].ForwardNames, f.Name)
			fixtures[i].ForwardTargets = append(fixtures[i].ForwardTargets, f.Target)
		}
		marker, merr := peMarkerForVectors(raw)
		if merr != nil {
			t.Fatalf("pe_fixtures/%s: the marker could not be read: %v", fixtures[i].Name, merr)
		}
		fixtures[i].Marker = marker
		if note := dllProxyExportTableNote(facts.notes); note != "" {
			t.Fatalf("pe_fixtures/%s: the reference reported an export-table note on a fixture "+
				"that should read cleanly: %q", fixtures[i].Name, note)
		}
	}

	return dllVectorFile{
		Note: "Conformance vectors for the dll-proxy family's decisions and its PE reading " +
			"(pkg/command/persist_dll_pure.go). " +
			"NORMATIVE: an implementation is correct when it puts every `path_rules` row through " +
			"clean, dir, base and volume to the same four answers, answers every " +
			"`path_comparisons` row the same two ways, decomposes every `forward_modules` row the same, produces " +
			"every `library_problems` problem string and its `readable` flag, and reads every " +
			"`pe_fixtures` file to the same machine, forwarders and marker — or refuses it. " +
			"WHY THIS FILE CARRIES MORE WEIGHT THAN THE OTHERS: there is NO WINDOWS HOST for " +
			"this work. A declaration behind //go:build windows can be COMPILED from a Mac but " +
			"not RUN, so nothing about its behaviour can be established. Everything here needs " +
			"no Windows API, so both implementations are held to it on the hosts that exist. " +
			"MEASURED SCOPE: of the family's 1,440 lines, 363 are these decisions and 918 are " +
			"file I/O that runs against a scratch directory on any host. 109 lines are " +
			"genuinely Windows-only — the directory-writability probe and the scan's trigger " +
			"enumeration — and those are the only part whose behaviour this work cannot " +
			"establish. " +
			"THE PATH RULES ARE SPELLED OUT RATHER THAN TAKEN FROM path/filepath, and that is " +
			"the sharpest finding of this port. `filepath` IS GOOS-DEPENDENT: on Windows `\\` " +
			"is a separator and everywhere else it is an ordinary character. This file's FIRST " +
			"generation, on a Mac, therefore recorded the NON-WINDOWS answers while its own " +
			"`why` fields described the Windows ones — three rows contradicted themselves " +
			"outright (`a . component drops` beside same_path=false; `same name, different " +
			"directory` beside same_dir=true; `a subdirectory is NOT the same directory` beside " +
			"same_dir=true), and the `slot-clean` row's forward target became the FULL PATH, " +
			"which a second row calls WRONG. On a Mac those two rows were the same string, so " +
			"one labelled the other's defect as correct. The rules are now hand-rolled from the " +
			"documented Windows behaviour, so every host gives the answer Windows gives; " +
			"pkg/command/persist_dll_paths_windows_test.go compares them to `filepath` directly " +
			"and is COMPILED here and RUN nowhere, because there is no Windows machine. " +
			"THE THREE WAYS WINDOWS DIFFERS FROM DARWIN: (1) PATHS AND MODULE NAMES COMPARE " +
			"CASE-INSENSITIVELY, so a port comparing exactly would call C:\\Windows\\x.dll and " +
			"C:\\WINDOWS\\X.DLL different places; (2) THERE IS NO @loader_path PREFIX — a PE " +
			"forwarder is MODULE.Function and the module is compared against the backup's BASE " +
			"NAME directly, so the darwin rule applied here would reject every real proxy; " +
			"(3) AN UNREADABLE EXPORT TABLE IS ITS OWN ANSWER, not `forwards nothing` — the two " +
			"look alike to anything that only counts forwarders and mean opposite things. " +
			"THE MODULE IS TAKEN BY REMOVING THE KNOWN SUFFIX, never by splitting on the first " +
			"dot: an API-set name like api-ms-win-core-file-l1-2-0.CreateFileW is full of dots " +
			"and splitting would truncate it. For an ordinal forwarder the LAST `.#` is the " +
			"separator. " +
			"A FORWARDER THIS FAMILY COULD NOT DECOMPOSE IS readable=FALSE: whether it names " +
			"the backup could not be DETERMINED, which is not the same as it naming something " +
			"else. " +
			"THE MACHINE COMPARISON IS EXACT EQUALITY, unlike darwin's `any slice matches` — a " +
			"PE carries ONE machine type, so there is no universal binary to accommodate. " +
			"THE ORDER A READER RETURNS FORWARDERS IN IS NOT PART OF THE CONTRACT, measured: the " +
			"reference's `pegraph` lists the two-forwarder fixture's ordinal-only entry first " +
			"and the Rust port's `object` lists the named one first, because one walks the name " +
			"table and the other the address table. The `pe_fixtures` arrays are therefore " +
			"SORTED BY TARGET and must be compared sorted. THE ONE PLACE THAT ORDER LEAKS, " +
			"named rather than hidden: the discrete key's refusal says `(first: ...)`, so for a " +
			"library with more than one forwarder two implementations can print a different " +
			"sample there. That is accepted — the sample shows an operator what they built " +
			"rather than being compared — and every `library_problems` row fixes its own order, " +
			"so the refusal STRINGS are pinned exactly. " +
			"THE FIXTURES ARE BUILT BYTE BY BYTE AND COMMITTED AS HEX, and the reference's own " +
			"`pegraph` is run over them before any recorded fact is trusted. THE TRAP THE FIRST " +
			"BUILDER FELL INTO: the name and ordinal tables are sized by NumberOfNames, NOT " +
			"NumberOfFunctions — an export can be ordinal-only, so the counts differ, and " +
			"sizing by the wrong one shifts every string RVA. The symptom was targets truncated " +
			"by exactly the difference, which a reader reports without complaint because the " +
			"bytes it finds are a valid NUL-terminated string. " +
			"WHAT THIS FILE DOES NOT DEFINE: the install and revert themselves, the " +
			"directory-writability probe, and the scan's trigger enumeration — which reads " +
			"services and scheduled tasks through Windows APIs and is 1,666 lines in another " +
			"package. " +
			"Regenerate with: go test ./pkg/command/ -run TestDllVectorsFileIsCurrent -update-dll",
		Constants: map[string]any{
			"paths_case_insensitive":               true,
			"modules_case_insensitive":             true,
			"forward_has_no_path_prefix":           true,
			"forward_target_is_base_name":          true,
			"module_by_suffix_removal":             true,
			"ordinal_separator":                    ".#",
			"ordinal_uses_last_separator":          true,
			"machine_comparison":                   "exact equality",
			"unreadable_exports_is_its_own_answer": true,
			"undecomposable_forward_is_unreadable": true,
			"empty_payload_checks_nothing":         true,
			"marker_section":                       persistwireProxyMarkerSectionName,
			"library_extension":                    ".dll",
			"path_rules_are_windows_on_every_host": true,
			"both_separators_accepted":             true,
			"volume_is_part_of_the_comparison":     true,
			"fixture_forwards_sorted_by_target":    true,
			"reader_forward_order_is_contractual":  false,
		},
		Rules:     rules,
		Paths:     paths,
		Forwards:  forwards,
		Libraries: libs,
		Fixtures:  fixtures,
	}
}

func TestDllVectorsFileIsCurrent(t *testing.T) {
	enc, err := json.MarshalIndent(buildDllVectors(t), "", "  ")
	if err != nil {
		t.Fatalf("encoding the dll vectors: %v", err)
	}
	enc = append(enc, '\n')

	if *updateDllVectors {
		if err := os.MkdirAll(filepath.Dir(dllVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(dllVectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the dll vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes); now: cp %s %s",
			dllVectorsPath, len(enc), dllVectorsPath, dllVectorsRustCopy)
		return
	}

	have, err := os.ReadFile(dllVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with -update-dll", dllVectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale. Regenerate with: go test ./pkg/command/ -run TestDllVectorsFileIsCurrent -update-dll",
			dllVectorsPath)
	}
}

// TestDllVectorsAreSatisfiedByThisImplementation replays the file.
func TestDllVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	raw, err := os.ReadFile(dllVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", dllVectorsPath, err)
	}
	var vf dllVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", dllVectorsPath, err)
	}
	// THE EXPECTATION EXISTS ONCE PER ROW, and the message is generated from
	// the rows that drifted (review A-M7): this guard used to write every
	// count twice, in the condition and in the prose, so the two could
	// disagree -- and in six of twenty-three sites they did.
	if msg := vectorcount.Mismatch(dllVectorsPath, []vectorcount.Row{
		{What: "path_rules", Got: len(vf.Rules), Want: 26},
		{What: "path_comparisons", Got: len(vf.Paths), Want: 12},
		{What: "forward_modules", Got: len(vf.Forwards), Want: 8},
		{What: "library_problems", Got: len(vf.Libraries), Want: 15},
		{What: "pe_fixtures", Got: len(vf.Fixtures), Want: 7},
	}); msg != "" {
		t.Fatal(msg)
	}

	for _, r := range vf.Rules {
		if got := cleanWindowsPath(r.In); got != r.Clean {
			t.Errorf("path_rules/%q clean: %q, the file says %q. %s", r.In, got, r.Clean, r.Why)
		}
		if got := dirWindowsPath(r.In); got != r.Dir {
			t.Errorf("path_rules/%q dir: %q, the file says %q. %s", r.In, got, r.Dir, r.Why)
		}
		if got := baseWindowsPath(r.In); got != r.Base {
			t.Errorf("path_rules/%q base: %q, the file says %q. %s", r.In, got, r.Base, r.Why)
		}
		if got := windowsVolume(r.In); got != r.Vol {
			t.Errorf("path_rules/%q volume: %q, the file says %q. %s", r.In, got, r.Vol, r.Why)
		}
	}
	for _, p := range vf.Paths {
		if got := sameWindowsPathPure(p.A, p.B); got != p.SamePath {
			t.Errorf("path_comparisons/%q vs %q same_path: %v, the file says %v. %s",
				p.A, p.B, got, p.SamePath, p.Why)
		}
		if got := sameWindowsDirPure(p.A, p.B); got != p.SameDir {
			t.Errorf("path_comparisons/%q vs %q same_dir: %v, the file says %v. %s",
				p.A, p.B, got, p.SameDir, p.Why)
		}
	}
	for _, f := range vf.Forwards {
		module, ok := dllProxyForwardModulePure(pegraph.Forward{Name: f.Name, Target: f.Target})
		if module != f.Module || ok != f.OK {
			t.Errorf("forward_modules/%q -> %q: (%q,%v), the file says (%q,%v). %s",
				f.Name, f.Target, module, ok, f.Module, f.OK, f.Why)
		}
	}
	for _, l := range vf.Libraries {
		fwds := make([]pegraph.Forward, len(l.ForwardTargets))
		for j := range fwds {
			name := ""
			if j < len(l.ForwardNames) {
				name = l.ForwardNames[j]
			}
			fwds[j] = pegraph.Forward{Name: name, Target: l.ForwardTargets[j]}
		}
		problem, readable := dllProxyLibraryProblemFrom(dllLibraryFacts{
			Library:         l.Library,
			HostBinary:      l.HostBinary,
			ExportTableNote: l.ExportTableNote,
			LibMachine:      l.LibMachine,
			HostMachine:     l.HostMachine,
			Forwards:        fwds,
			Payload:         l.Payload,
			PayloadInBytes:  l.PayloadInBytes,
			Backup:          l.Backup,
		})
		if problem != l.Problem {
			t.Errorf("library_problems/%s:\n  got  %q\n  file %q\n  %s",
				l.Name, problem, l.Problem, l.Why)
		}
		if readable != l.Readable {
			t.Errorf("library_problems/%s readable: %v, the file says %v. %s",
				l.Name, readable, l.Readable, l.Why)
		}
	}
	for _, f := range vf.Fixtures {
		data, derr := hex.DecodeString(f.Hex)
		if derr != nil {
			t.Fatalf("pe_fixtures/%s: bad hex: %v", f.Name, derr)
		}
		facts, perr := peParseBytesForVectors(data)
		if f.ParseErr != "" {
			if perr == nil {
				t.Errorf("pe_fixtures/%s was read without error; the file says it is refused. %s",
					f.Name, f.Why)
			}
			continue
		}
		if perr != nil {
			t.Errorf("pe_fixtures/%s: %v. %s", f.Name, perr, f.Why)
			continue
		}
		if facts.machine != f.Machine {
			t.Errorf("pe_fixtures/%s machine: %q, the file says %q", f.Name, facts.machine, f.Machine)
		}
		if len(facts.forwards) != len(f.ForwardTargets) {
			t.Errorf("pe_fixtures/%s forwards: %d, the file says %d",
				f.Name, len(facts.forwards), len(f.ForwardTargets))
			continue
		}
		// COMPARED SORTED, because the order is not part of the contract; see
		// the emitter above for why and for the one place that leaks.
		sorted := append([]pegraph.Forward(nil), facts.forwards...)
		sort.Slice(sorted, func(a, b int) bool { return sorted[a].Target < sorted[b].Target })
		for i, fwd := range sorted {
			if fwd.Target != f.ForwardTargets[i] || fwd.Name != f.ForwardNames[i] {
				t.Errorf("pe_fixtures/%s forward[%d]: (%q,%q), the file says (%q,%q)",
					f.Name, i, fwd.Name, fwd.Target, f.ForwardNames[i], f.ForwardTargets[i])
			}
		}
		got, merr := peMarkerForVectors(data)
		if merr != nil {
			t.Errorf("pe_fixtures/%s: the marker could not be read: %v", f.Name, merr)
		} else if got != f.Marker {
			t.Errorf("pe_fixtures/%s marker: %q, the file says %q", f.Name, got, f.Marker)
		}
	}
}

// TestTheMarkedFixturesActuallyCarryAMarker IS A GUARD, and it exists because
// the first version of the PE builder produced fixtures with NO marker section
// at all — it wrote the second section header through a slice view that the
// first append had already invalidated, so the write landed in a stale backing
// array. `debug/pe` reports such a header without complaint as a section with
// an empty name and no data, so the marker read as ABSENT and the vectors
// recorded the empty string as the correct answer.
//
// AN EMPTY ANSWER THAT LOOKS LIKE A VALID ONE NEEDS A TEST THAT SAYS WHAT IT
// EXPECTED, which is the lesson this file keeps: a fixture named `marked` must
// carry a marker, or it is testing nothing.
func TestTheMarkedFixturesActuallyCarryAMarker(t *testing.T) {
	raw, err := os.ReadFile(dllVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", dllVectorsPath, err)
	}
	var vf dllVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", dllVectorsPath, err)
	}
	checked := 0
	for _, f := range vf.Fixtures {
		switch f.Name {
		case "marked", "marked-and-padded":
			if f.Marker == "" {
				t.Errorf("pe_fixtures/%s records an EMPTY marker; a fixture named for its "+
					"marker that carries none is testing nothing", f.Name)
			}
			if len(f.Marker) != 16 {
				t.Errorf("pe_fixtures/%s marker is %d characters (%q); the generator writes a "+
					"16-character token", f.Name, len(f.Marker), f.Marker)
			}
			checked++
		case "no-forwarders", "amd64-named-and-ordinal-forwards":
			if f.Marker != "" {
				t.Errorf("pe_fixtures/%s has no marker section, so its marker must be empty, "+
					"not %q", f.Name, f.Marker)
			}
			checked++
		}
	}
	if checked < 4 {
		t.Fatalf("only %d fixtures were checked; this guard compared almost nothing", checked)
	}
	// AND THE TWO MARKED FIXTURES DIFFER IN BYTES, so the padding trim is
	// really exercised rather than passing because they are the same file.
	var plain, padded string
	for _, f := range vf.Fixtures {
		if f.Name == "marked" {
			plain = f.Hex
		}
		if f.Name == "marked-and-padded" {
			padded = f.Hex
		}
	}
	if plain == "" || padded == "" {
		t.Fatal("one of the two marked fixtures is missing")
	}
	if plain == padded {
		t.Error("the two marked fixtures are the same bytes, so the NUL trimming was never " +
			"exercised")
	}
}

// TestTheWindowsCaseRuleIsNotCosmetic states the first difference on its own: a
// port that compared paths exactly would refuse an install that is in fact a
// replacement, because the console and the host spell the same path
// differently.
func TestTheWindowsCaseRuleIsNotCosmetic(t *testing.T) {
	a := `C:\Program Files\App\version.dll`
	b := `c:\program files\app\VERSION.DLL`
	if !sameWindowsPathPure(a, b) {
		t.Error("the two spellings must name the same file: an operator types one and the " +
			"registry holds the other, and refusing would block an install that IS a " +
			"replacement")
	}
	if !sameWindowsDirPure(a, b) {
		t.Error("and the same directory")
	}
	// And a genuinely different file is still different.
	if sameWindowsPathPure(a, `C:\Program Files\App\other.dll`) {
		t.Error("case-insensitive must not mean name-insensitive")
	}
}

// TestAnUndecomposableForwarderIsUnreadableRatherThanWrong pins the distinction
// the `readable` flag exists for.
func TestAnUndecomposableForwarderIsUnreadableRatherThanWrong(t *testing.T) {
	base := dllLibraryFacts{
		Library: `C:\stage\proxy.dll`, HostBinary: `C:\App\App.exe`,
		LibMachine: "amd64", HostMachine: "amd64",
		Backup: `C:\App\version.dll.rd-00`,
	}
	undecomposable := base
	undecomposable.Forwards = []pegraph.Forward{{Name: "Fn0", Target: "nonsense"}}
	problem, readable := dllProxyLibraryProblemFrom(undecomposable)
	if problem == "" {
		t.Fatal("a forwarder that could not be decomposed was accepted")
	}
	if readable {
		t.Error("it must be readable=FALSE: whether it names the backup could not be " +
			"DETERMINED, which is not the same as it naming something else — and `locate` " +
			"must not call a position infeasible on the strength of it")
	}

	wrong := base
	wrong.Forwards = []pegraph.Forward{{Name: "Fn0", Target: "other.dll.Fn0"}}
	problem, readable = dllProxyLibraryProblemFrom(wrong)
	if problem == "" {
		t.Fatal("a forwarder naming the wrong module was accepted")
	}
	if !readable {
		t.Error("a forwarder that WAS decomposed and names the wrong module must be " +
			"readable=TRUE: the library was read and found wrong")
	}
}

// TestAnUnreadableExportTableIsNotForwardingNothing is the third difference, and
// the two shapes look identical to anything that only counts forwarders.
func TestAnUnreadableExportTableIsNotForwardingNothing(t *testing.T) {
	base := dllLibraryFacts{
		Library: `C:\stage\proxy.dll`, HostBinary: `C:\App\App.exe`,
		LibMachine: "amd64", HostMachine: "amd64",
		Backup: `C:\App\version.dll.rd-00`,
	}
	unreadable := base
	unreadable.ExportTableNote = "export table: directory extends past the file"
	p1, r1 := dllProxyLibraryProblemFrom(unreadable)

	nothing := base // no note, no forwards
	p2, r2 := dllProxyLibraryProblemFrom(nothing)

	if p1 == p2 {
		t.Error("an unreadable export table and a library that forwards nothing produced the " +
			"SAME refusal; they mean opposite things")
	}
	if r1 {
		t.Error("an unreadable export table must be readable=false")
	}
	if !r2 {
		t.Error("a library that genuinely forwards nothing WAS read, so readable=true")
	}
	if !bytes.Contains([]byte(p1), []byte("not the same fact as forwarding nothing")) {
		t.Errorf("the refusal does not say what it is NOT: %q", p1)
	}
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.
