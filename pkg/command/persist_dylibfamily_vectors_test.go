package command

// Conformance vectors for the dylib-proxy family's two judgements: whether a
// staged library may be installed, and what an installed slot verifies as.
//
// WHY A PROXY GETS SEVEN DISTINCT REFUSALS. A proxy is a library the host
// program loads INSTEAD of one it expected. Get it wrong and the host CRASHES —
// on a machine the operator is trying not to disturb, with an artefact already
// on disk. So the install refuses on seven grounds rather than finding out at
// load time, and each refusal names what would break and how to rebuild.
//
// WHY THE VERIFY TABLE IS EXHAUSTIVE HERE. Its four inputs are all filesystem
// state, so a branch no arrangement of files on the testing host happens to
// produce is unreachable by any test that goes through the filesystem — and a
// mutation on it survives. All SIXTEEN combinations are therefore listed, which
// leaves nothing to an argument about which ones can occur.
//
// THE ASYMMETRY BETWEEN THE TWO KEYS IS THE THING TO GET RIGHT:
//
//   - THE DISCRETE KEY installs where nothing exists, so the proxy must NOT
//     forward: a missing LC_LOAD_WEAK_DYLIB is skipped silently by dyld, so
//     nothing at the position was ever required. A proxy that re-exports would
//     make dyld fail the load of a library the host was previously tolerating
//     as ABSENT — turning a tolerated gap into a crash.
//   - THE SLOT KEY renames a genuine library aside, so the proxy MUST forward
//     to its new name, or every symbol the host resolves through it disappears.
//
// A port that applied either rule to the other key would break a host in one of
// two opposite ways.
//
// Regenerate with: go test ./pkg/command/ -run TestDylibFamilyVectorsFileIsCurrent -update-dylibfamily

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"testing"

	"internal/sync-mesh/pkg/persistwire"
	"internal/sync-mesh/pkg/vectorcount"
)

var updateDylibFamilyVectors = flag.Bool("update-dylibfamily", false,
	"rewrite pkg/command/testdata/persist-dylibfamily-vectors.json from this implementation")

const dylibFamilyVectorsPath = "testdata/persist-dylibfamily-vectors.json"
const dylibFamilyVectorsRustCopy = "../../core-rs/testdata/persist-dylibfamily-vectors.json"

type dylibFamilyVectorFile struct {
	Note      string              `json:"note"`
	Constants map[string]any      `json:"constants"`
	Libraries []libraryProblemVec `json:"library_problems"`
	Verifies  []slotVerifyVec     `json:"slot_verify_table"`
	Verdicts  []verdictFoldVec    `json:"verdict_folds"`
}

type libraryProblemVec struct {
	Name           string   `json:"name"`
	Library        string   `json:"library"`
	HostBinary     string   `json:"host_binary"`
	LibMachine     string   `json:"lib_machine"`
	LibCPUType     uint32   `json:"lib_cputype"`
	HostMachines   []string `json:"host_machines"`
	Reexports      []string `json:"reexports"`
	Payload        string   `json:"payload"`
	PayloadInBytes bool     `json:"payload_in_bytes"`
	Backup         string   `json:"backup"`
	Problem        string   `json:"problem"`
	Readable       bool     `json:"readable"`
	Why            string   `json:"why"`
}

type slotVerifyVec struct {
	ProxyPresent     bool   `json:"proxy_present"`
	BackupPresent    bool   `json:"backup_present"`
	MatchesGenuine   bool   `json:"matches_genuine"`
	ForwardsToBackup bool   `json:"forwards_to_backup"`
	SawPresent       bool   `json:"saw_present"`
	SawAbsent        bool   `json:"saw_absent"`
	Verdict          string `json:"verdict_if_alone"`
	Why              string `json:"why"`
}

type verdictFoldVec struct {
	SawPresent bool   `json:"saw_present"`
	SawAbsent  bool   `json:"saw_absent"`
	Verdict    string `json:"verdict"`
	Why        string `json:"why"`
}

func buildDylibFamilyVectors(t *testing.T) dylibFamilyVectorFile {
	t.Helper()

	const lib = "/tmp/stage/libFoo.dylib"
	const host = "/Applications/App.app/Contents/MacOS/App"
	const genuine = "/Applications/App.app/Contents/Frameworks/libFoo.dylib"
	const backup = genuine + ".rd-0123456789abcdef"
	wantFwd := persistwire.DarwinForwardPrefix + path.Base(backup)

	libs := []libraryProblemVec{
		{Name: "discrete-clean", Library: lib, HostBinary: host,
			LibMachine: "arm64", LibCPUType: 0x0100000c, HostMachines: []string{"arm64"},
			Why: "the discrete case with NO re-export, which is what --mode stub produces: " +
				"nothing exists at the position, so there is nothing to forward to"},
		{Name: "slot-clean", Library: lib, HostBinary: host,
			LibMachine: "arm64", LibCPUType: 0x0100000c, HostMachines: []string{"arm64"},
			Reexports: []string{wantFwd}, Backup: backup,
			Why: "the slot case forwarding to EXACTLY the name the install will create — note " +
				"the @loader_path/ prefix and the BASE name, not the full path"},
		{Name: "slot-clean-with-payload", Library: lib, HostBinary: host,
			LibMachine: "arm64", LibCPUType: 0x0100000c, HostMachines: []string{"arm64"},
			Reexports: []string{wantFwd}, Backup: backup,
			Payload: "/var/lib/.helper", PayloadInBytes: true,
			Why: "and with a payload that is really in the library's bytes"},
		{Name: "unrecognised-cpu", Library: lib, HostBinary: host,
			LibMachine: "", LibCPUType: 12, HostMachines: []string{"arm64"},
			Why: "AN UNREADABLE ANSWER, not a wrong one: readable=false, so `locate` does not " +
				"call the position infeasible on the strength of a library it could not " +
				"understand"},
		{Name: "wrong-architecture", Library: lib, HostBinary: host,
			LibMachine: "amd64", LibCPUType: 0x01000007, HostMachines: []string{"arm64"},
			Why: "A WRONG-ARCHITECTURE PROXY IS A SILENT LOAD FAILURE that breaks the host " +
				"program. readable=true, because the library WAS read and found wrong"},
		{Name: "wrong-architecture-universal-host", Library: lib, HostBinary: host,
			LibMachine: "arm64", LibCPUType: 0x0100000c, HostMachines: []string{"amd64", "arm64"},
			Reexports: []string{wantFwd}, Backup: backup,
			Why: "A UNIVERSAL HOST MATCHES IF *ANY* SLICE DOES, which is the right rule: dyld " +
				"loads the slice the process is running, so a proxy matching one of them is " +
				"loadable"},
		{Name: "host-has-only-the-other-arch", Library: lib, HostBinary: host,
			LibMachine: "arm64", LibCPUType: 0x0100000c, HostMachines: []string{"amd64"},
			Why: "and the refusal names every architecture the host DOES carry, joined with a " +
				"slash, so the operator knows what to rebuild against"},
		{Name: "discrete-but-the-proxy-forwards", Library: lib, HostBinary: host,
			LibMachine: "arm64", LibCPUType: 0x0100000c, HostMachines: []string{"arm64"},
			Reexports: []string{"@loader_path/libSomething.dylib"},
			Why: "THE FIRST HALF OF THE ASYMMETRY. Nothing exists at the position, so there is " +
				"no renamed-aside original for a re-export to resolve to — dyld would fail the " +
				"load of a library the host was previously tolerating as ABSENT, turning a " +
				"tolerated gap into a crash"},
		{Name: "slot-but-the-proxy-forwards-nothing", Library: lib, HostBinary: host,
			LibMachine: "arm64", LibCPUType: 0x0100000c, HostMachines: []string{"arm64"},
			Backup: backup,
			Why: "THE SECOND HALF. The genuine library is about to be renamed aside, so every " +
				"symbol the host resolves through it would be gone the moment it moves"},
		{Name: "slot-forwards-to-the-wrong-name", Library: lib, HostBinary: host,
			LibMachine: "arm64", LibCPUType: 0x0100000c, HostMachines: []string{"arm64"},
			Reexports: []string{"@loader_path/libFoo.dylib.orig"}, Backup: backup,
			Why: "A PROXY FORWARDING TO A NAME NOTHING WILL EVER CREATE breaks the host on its " +
				"next load. This is the case a vector can carry and a real file on a test host " +
				"cannot be made to have without building one"},
		{Name: "slot-forwards-to-the-full-path", Library: lib, HostBinary: host,
			LibMachine: "arm64", LibCPUType: 0x0100000c, HostMachines: []string{"arm64"},
			Reexports: []string{persistwire.DarwinForwardPrefix + backup}, Backup: backup,
			Why: "THE FULL PATH IS WRONG TOO, and this row is the one a port most easily gets " +
				"wrong: the re-export must carry the BASE name after the prefix, because " +
				"@loader_path already resolves to the directory"},
		{Name: "slot-forwards-to-two-names-one-wrong", Library: lib, HostBinary: host,
			LibMachine: "arm64", LibCPUType: 0x0100000c, HostMachines: []string{"arm64"},
			Reexports: []string{wantFwd, "@loader_path/libOther.dylib"}, Backup: backup,
			Why: "EVERY re-export must be the wanted one, not just one of them: a second " +
				"forward to a name nothing creates fails the load just as surely as a first"},
		{Name: "payload-not-in-the-library", Library: lib, HostBinary: host,
			LibMachine: "arm64", LibCPUType: 0x0100000c, HostMachines: []string{"arm64"},
			Reexports: []string{wantFwd}, Backup: backup,
			Payload: "/var/lib/.helper", PayloadInBytes: false,
			Why: "THE PAYLOAD IS COMPILED INTO THE LIBRARY ON THE CONSOLE, so the param cannot " +
				"change what a staged library launches. A mismatch means the operator is about " +
				"to install something other than what they think"},
		{Name: "no-payload-claimed", Library: lib, HostBinary: host,
			LibMachine: "arm64", LibCPUType: 0x0100000c, HostMachines: []string{"arm64"},
			Reexports: []string{wantFwd}, Backup: backup,
			Payload: "", PayloadInBytes: true,
			Why: "AN EMPTY PAYLOAD CLAIMS NOTHING, so there is nothing to check — and the " +
				"`payload_in_bytes` beside it must not be read as an answer either way. " +
				"THIS ROW USED TO CARRY `payload_in_bytes: false`, which made it the " +
				"`slot-clean` row again under a second name: identical in every field but " +
				"this one, so it tested nothing that row did not. The pair (\"\", true) is " +
				"the combination that actually distinguishes implementations — a port " +
				"checking `payload == \"\" != payload_in_bytes` passes slot-clean and fails " +
				"HERE, where the reference's `payload != \"\" && !payload_in_bytes` answers " +
				"no problem. The production path cannot produce this pair (the flag is " +
				"computed as `payload != \"\" && contains(...)`), which is exactly why a " +
				"vector has to: this table is a decision over FACTS, and a facts struct " +
				"arrives over the wire from something this core did not write"},
	}
	for i := range libs {
		problem, readable := dylibProxyLibraryProblemFrom(dylibLibraryFacts{
			Library:        libs[i].Library,
			HostBinary:     libs[i].HostBinary,
			LibMachine:     libs[i].LibMachine,
			LibCPUType:     libs[i].LibCPUType,
			HostMachines:   libs[i].HostMachines,
			Reexports:      libs[i].Reexports,
			Payload:        libs[i].Payload,
			PayloadInBytes: libs[i].PayloadInBytes,
			Backup:         libs[i].Backup,
		})
		libs[i].Problem = problem
		libs[i].Readable = readable
	}

	// ALL SIXTEEN COMBINATIONS, so no branch depends on an arrangement of files
	// somebody has to be able to produce.
	why := map[string]string{
		"0000": "nothing at the position and no backup: no trace of this install remains",
		"1010": "THE CLEAN REVERT — the genuine library back at the position and the backup " +
			"gone. Two blind stats misread this as `locator occupied, backup absent` and fall " +
			"into the catch-all, so a ledger row already correctly closed could never close",
		"1110": "the genuine is back AND our own backup is still there: a HALF-reverted install. " +
			"Absent would be a lie, because a file our install created is still on the host",
		"1101": "THE ORDINARY INSTALLED SHAPE: a proxy that re-exports through the forward " +
			"prefix plus the backup's base name, and the backup it forwards to is still there",
		"0100": "nothing at the position but the backup survives: the genuine library is " +
			"stranded aside, which is a state the host is still modified by",
	}
	var verifies []slotVerifyVec
	for mask := 0; mask < 16; mask++ {
		f := proxySlotVerifyFacts{
			ProxyPresent:     mask&8 != 0,
			BackupPresent:    mask&4 != 0,
			MatchesGenuine:   mask&2 != 0,
			ForwardsToBackup: mask&1 != 0,
		}
		p, a := proxySlotVerifyOutcome(f)
		key := fmt.Sprintf("%d%d%d%d", b2i(f.ProxyPresent), b2i(f.BackupPresent),
			b2i(f.MatchesGenuine), b2i(f.ForwardsToBackup))
		reason := why[key]
		if reason == "" {
			reason = "the catch-all: a state the host is still modified by, but neither a clean " +
				"Present nor an honest Absent — Absent would let the ledger drop a row that " +
				"still needs a revert, and Present would tell an operator a third party's own " +
				"file is this install's proxy"
		}
		verifies = append(verifies, slotVerifyVec{
			ProxyPresent:     f.ProxyPresent,
			BackupPresent:    f.BackupPresent,
			MatchesGenuine:   f.MatchesGenuine,
			ForwardsToBackup: f.ForwardsToBackup,
			SawPresent:       p,
			SawAbsent:        a,
			Verdict:          string(combineVerdicts(p, a)),
			Why:              reason,
		})
	}

	verdicts := []verdictFoldVec{
		{SawPresent: false, SawAbsent: true,
			Why: "nothing of ours on the host"},
		{SawPresent: true, SawAbsent: false,
			Why: "the install is live"},
		{SawPresent: true, SawAbsent: true,
			Why: "PARTIALLY THERE IS UNKNOWN, as in every family: one install can leave several " +
				"artefacts, and `one present and one absent` has no honest single verdict"},
		{SawPresent: false, SawAbsent: false,
			Why: "UNREACHABLE FROM THE TABLE ABOVE — every row sets at least one flag — but " +
				"recorded because the fold is a total function and a port must agree about what " +
				"it answers rather than panicking. Absent is the conservative reading: an empty " +
				"descriptor is refused before it reaches here"},
	}
	for i := range verdicts {
		verdicts[i].Verdict = string(combineVerdicts(verdicts[i].SawPresent, verdicts[i].SawAbsent))
	}

	return dylibFamilyVectorFile{
		Note: "Conformance vectors for the dylib-proxy family's two judgements " +
			"(pkg/command/persist_dylib_pure.go). " +
			"NORMATIVE: an implementation is correct when it produces every `library_problems` " +
			"problem string and its `readable` flag, folds every `slot_verify_table` row to the " +
			"same two flags, and folds every `verdict_folds` row to the same verdict. " +
			"WHY A PROXY GETS SEVEN DISTINCT REFUSALS: a proxy is a library the host program " +
			"loads INSTEAD of one it expected, so getting it wrong CRASHES the host — on a " +
			"machine the operator is trying not to disturb, with an artefact already on disk. " +
			"Each refusal names what would break and how to rebuild. " +
			"THE ASYMMETRY BETWEEN THE TWO KEYS IS THE THING TO GET RIGHT. The DISCRETE key " +
			"installs where nothing exists, so the proxy must NOT forward: a missing " +
			"LC_LOAD_WEAK_DYLIB is skipped silently by dyld, so nothing at the position was ever " +
			"required, and a proxy that re-exports would make dyld fail the load of a library " +
			"the host was previously tolerating as ABSENT — turning a tolerated gap into a " +
			"crash. The SLOT key renames a genuine library aside, so the proxy MUST forward to " +
			"its new name or every symbol the host resolves through it disappears. A port that " +
			"applied either rule to the other key would break a host in one of two opposite " +
			"ways. " +
			"THE FORWARD TARGET IS THE PREFIX PLUS THE BASE NAME, never the full path, because " +
			"@loader_path already resolves to the directory — `slot-forwards-to-the-full-path` " +
			"is the row a port most easily gets wrong. EVERY re-export must be the wanted one, " +
			"not just one of them. " +
			"`readable` SAYS WHETHER THE ANSWER IS ABOUT THE LIBRARY OR ABOUT OUR ABILITY TO " +
			"READ IT, which `locate` needs: a library it could not read is not a reason to call " +
			"a position infeasible, while a library it read and found wrong is. " +
			"A UNIVERSAL HOST MATCHES IF ANY SLICE DOES, because dyld loads the slice the " +
			"process is running. " +
			"AN EMPTY PAYLOAD CLAIMS NOTHING, so `payload_in_bytes: false` beside an empty " +
			"payload must not be read as a mismatch. " +
			"ALL SIXTEEN VERIFY COMBINATIONS ARE LISTED, deliberately. The four inputs are all " +
			"filesystem state, so a branch no arrangement of files on a testing host happens to " +
			"produce is unreachable by any test that goes through the filesystem — and a " +
			"mutation on it survives. Exhaustiveness leaves nothing to an argument about which " +
			"combinations can occur. " +
			"THE ROW THAT MATTERS MOST is proxy present + matches genuine + no backup: a CLEAN " +
			"REVERT. Two blind stats misread it as `locator occupied, backup absent` and fall " +
			"into the catch-all, so a ledger row already correctly closed by a revert could " +
			"never close. " +
			"WHAT THIS FILE DOES NOT DEFINE: the file reading and the Mach-O parsing (see " +
			"persist-dylib-vectors.json), the entitlement read (persist-entitlement-vectors.json), " +
			"the launchd scan (persist-launchd-vectors.json), and the install and revert " +
			"themselves, which need a macOS host. " +
			"Regenerate with: go test ./pkg/command/ -run TestDylibFamilyVectorsFileIsCurrent -update-dylibfamily",
		Constants: map[string]any{
			"forward_prefix":               persistwire.DarwinForwardPrefix,
			"forward_target_is_base_name":  true,
			"discrete_must_not_forward":    true,
			"slot_must_forward":            true,
			"every_reexport_must_match":    true,
			"universal_host_matches_any":   true,
			"empty_payload_checks_nothing": true,
			"verify_combinations":          16,
			"host_machines_joined_with":    "/",
		},
		Libraries: libs,
		Verifies:  verifies,
		Verdicts:  verdicts,
	}
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func TestDylibFamilyVectorsFileIsCurrent(t *testing.T) {
	enc, err := json.MarshalIndent(buildDylibFamilyVectors(t), "", "  ")
	if err != nil {
		t.Fatalf("encoding the dylib-family vectors: %v", err)
	}
	enc = append(enc, '\n')

	if *updateDylibFamilyVectors {
		if err := os.MkdirAll(filepath.Dir(dylibFamilyVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(dylibFamilyVectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the dylib-family vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes); now: cp %s %s",
			dylibFamilyVectorsPath, len(enc), dylibFamilyVectorsPath, dylibFamilyVectorsRustCopy)
		return
	}

	have, err := os.ReadFile(dylibFamilyVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with -update-dylibfamily", dylibFamilyVectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale. Regenerate with: go test ./pkg/command/ -run TestDylibFamilyVectorsFileIsCurrent -update-dylibfamily",
			dylibFamilyVectorsPath)
	}
}

// TestDylibFamilyVectorsAreSatisfiedByThisImplementation replays the file.
func TestDylibFamilyVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	raw, err := os.ReadFile(dylibFamilyVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", dylibFamilyVectorsPath, err)
	}
	var vf dylibFamilyVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", dylibFamilyVectorsPath, err)
	}
	// THE EXPECTATION EXISTS ONCE PER ROW, and the message is generated from
	// the rows that drifted (review A-M7): this guard used to write every
	// count twice, in the condition and in the prose, so the two could
	// disagree -- and in six of twenty-three sites they did.
	if msg := vectorcount.Mismatch(dylibFamilyVectorsPath, []vectorcount.Row{
		{What: "library_problems", Got: len(vf.Libraries), Want: 14},
		{What: "slot_verify_table", Got: len(vf.Verifies), Want: 16},
		{What: "verdict_folds", Got: len(vf.Verdicts), Want: 4},
	}); msg != "" {
		t.Fatal(msg)
	}

	for _, l := range vf.Libraries {
		problem, readable := dylibProxyLibraryProblemFrom(dylibLibraryFacts{
			Library:        l.Library,
			HostBinary:     l.HostBinary,
			LibMachine:     l.LibMachine,
			LibCPUType:     l.LibCPUType,
			HostMachines:   l.HostMachines,
			Reexports:      l.Reexports,
			Payload:        l.Payload,
			PayloadInBytes: l.PayloadInBytes,
			Backup:         l.Backup,
		})
		if problem != l.Problem {
			t.Errorf("library_problems/%s:\n  got  %q\n  file %q\n  %s", l.Name, problem, l.Problem, l.Why)
		}
		if readable != l.Readable {
			t.Errorf("library_problems/%s readable: %v, the file says %v. %s",
				l.Name, readable, l.Readable, l.Why)
		}
	}
	for _, v := range vf.Verifies {
		p, a := proxySlotVerifyOutcome(proxySlotVerifyFacts{
			ProxyPresent:     v.ProxyPresent,
			BackupPresent:    v.BackupPresent,
			MatchesGenuine:   v.MatchesGenuine,
			ForwardsToBackup: v.ForwardsToBackup,
		})
		if p != v.SawPresent || a != v.SawAbsent {
			t.Errorf("slot_verify_table/%v%v%v%v: (%v,%v), the file says (%v,%v). %s",
				v.ProxyPresent, v.BackupPresent, v.MatchesGenuine, v.ForwardsToBackup,
				p, a, v.SawPresent, v.SawAbsent, v.Why)
		}
		if got := string(combineVerdicts(p, a)); got != v.Verdict {
			t.Errorf("slot_verify_table/%v%v%v%v verdict: %q, the file says %q",
				v.ProxyPresent, v.BackupPresent, v.MatchesGenuine, v.ForwardsToBackup,
				got, v.Verdict)
		}
	}
	for _, f := range vf.Verdicts {
		if got := string(combineVerdicts(f.SawPresent, f.SawAbsent)); got != f.Verdict {
			t.Errorf("verdict_folds/(%v,%v): %q, the file says %q. %s",
				f.SawPresent, f.SawAbsent, got, f.Verdict, f.Why)
		}
	}
}

// TestTheTwoKeysForwardingRulesAreOpposite states the asymmetry as its own
// claim, because a port that applied either rule to the other key would break a
// host in one of two opposite ways — and both breakages are at LOAD time, on
// the host, after the artefact is already on disk.
func TestTheTwoKeysForwardingRulesAreOpposite(t *testing.T) {
	base := dylibLibraryFacts{
		Library: "/tmp/libFoo.dylib", HostBinary: "/A/App",
		LibMachine: "arm64", LibCPUType: 0x0100000c, HostMachines: []string{"arm64"},
	}
	backup := "/A/Frameworks/libFoo.dylib.rd-00"
	fwd := persistwire.DarwinForwardPrefix + path.Base(backup)

	// Discrete: no forward is right, a forward is wrong.
	discreteBare := base
	if p, _ := dylibProxyLibraryProblemFrom(discreteBare); p != "" {
		t.Errorf("a discrete proxy with no re-export was refused: %s", p)
	}
	discreteFwd := base
	discreteFwd.Reexports = []string{fwd}
	p, readable := dylibProxyLibraryProblemFrom(discreteFwd)
	if p == "" {
		t.Error("a discrete proxy that FORWARDS was accepted; dyld would fail the load of a " +
			"library the host was previously tolerating as absent, turning a tolerated gap " +
			"into a crash")
	}
	if !readable {
		t.Error("that refusal must be readable=true: the library was read and found wrong")
	}

	// Slot: a forward to the right name is right, no forward is wrong.
	slotFwd := base
	slotFwd.Backup = backup
	slotFwd.Reexports = []string{fwd}
	if p, _ := dylibProxyLibraryProblemFrom(slotFwd); p != "" {
		t.Errorf("a slot proxy forwarding to the right name was refused: %s", p)
	}
	slotBare := base
	slotBare.Backup = backup
	if p, _ := dylibProxyLibraryProblemFrom(slotBare); p == "" {
		t.Error("a slot proxy that forwards NOTHING was accepted; every symbol the host " +
			"resolves through the genuine library would be gone the moment it is renamed aside")
	}
}

// TestTheCleanRevertIsNotTheCatchAll is the row the whole table exists for.
func TestTheCleanRevertIsNotTheCatchAll(t *testing.T) {
	p, a := proxySlotVerifyOutcome(proxySlotVerifyFacts{
		ProxyPresent: true, MatchesGenuine: true, BackupPresent: false,
	})
	if p || !a {
		t.Errorf("a clean revert folded to (present=%v, absent=%v); it must be absent only. "+
			"Two blind stats misread it as `locator occupied, backup absent` and fall into the "+
			"catch-all, so a ledger row already correctly closed by a revert could never close",
			p, a)
	}
	if v := combineVerdicts(p, a); v != persistwire.VerdictAbsent {
		t.Errorf("the verdict is %q, not Absent", v)
	}
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.
