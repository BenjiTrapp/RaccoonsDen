package bof

import (
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The Beacon API symbol table used to be keyed by name, so every name was a
// string literal in any binary linking this package. This test is the tripwire
// for the hash-keyed table that replaced it.
//
// WHAT IT CAN AND CANNOT ASSERT, measured rather than assumed:
//
// A windows/amd64 agent contains 68 substring occurrences of the 20 names when
// only this package's own objects are embedded, and 36 of those come from their
// symbol tables (`pkg/bof/*/objs/*.o`). With the 128 BusyBOF objects built as
// well (`pkg/bof/busybof/bofs/*/*.o`, embedded by busybof.go) both figures rise
// into the hundreds — see concatEmbeddedObjects, which missed that set once. Those are compiled artefacts whose symbol
// tables the loader needs in order to resolve them, so they cannot be removed
// by changing a Go map — removing them means storing the objects encoded at
// rest, which is a different technique in ten other packages.
//
// So this test asserts the only thing hashing the table can deliver: that the
// Go code contributes NOTHING, and every remaining occurrence is accounted for
// by an embedded object. An earlier draft asserted zero occurrences outright
// and could never have passed.
//
// It is deliberately not skipped under -short. A tripwire nothing runs is not
// a tripwire, and this project has already shipped a guard that reported PASS
// while the thing it forbade had happened.
func TestGoCodeContributesNoBeaconLiterals(t *testing.T) {
	root := repoRootForLiteralScan(t)
	objs := concatEmbeddedObjects(t, root)

	// Two builds, because the three loaders are reached by different build
	// configurations and each has its own set of bridge identifiers:
	//   - windows/amd64 CGO_ENABLED=0 compiles the COFF loader;
	//   - the host with CGO_ENABLED=1 compiles the ELF or Mach-O loader, whose
	//     cgo bridge functions are a separate family of names.
	// Scanning only one would leave the other family unguarded.
	for _, b := range []struct {
		label string
		env   []string
	}{
		{"windows/amd64 cgo=0", []string{"CGO_ENABLED=0", "GOOS=windows", "GOARCH=amd64"}},
		{"host cgo=1", []string{"CGO_ENABLED=1"}},
	} {
		t.Run(b.label, func(t *testing.T) {
			agent := buildAgent(t, root, b.env)

			var worse []string
			totalAgent, totalObjs := 0, 0
			for _, name := range beaconNamesForTest {
				inAgent := strings.Count(string(agent), name)
				inObjs := strings.Count(string(objs), name)
				totalAgent += inAgent
				totalObjs += inObjs
				if inAgent > inObjs {
					worse = append(worse, name)
				}
			}
			sort.Strings(worse)

			if len(worse) > 0 {
				t.Errorf("the agent carries more Beacon API name literals than its embedded objects explain "+
					"(%d in the binary vs %d in the objects); these names come from Go code: %v.\n"+
					"Either the symbol table is keyed by name again or a bridge function was named after "+
					"the API symbol it implements — both restore the scanner signature this change removed.",
					totalAgent, totalObjs, worse)
			}
		})
	}
}

func buildAgent(t *testing.T, root string, env []string) []byte {
	t.Helper()
	out := filepath.Join(t.TempDir(), "agent.bin")
	cmd := exec.Command("go", "build", "-ldflags", "-s -w", "-trimpath", "-o", out, "./rascal/")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), env...)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building the agent with %v failed: %v\n%s", env, err, b)
	}
	blob, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("reading the built agent: %v", err)
	}
	return blob
}

// concatEmbeddedObjects returns every object file this package embeds, joined.
// A name occurring here is explained by a compiled artefact rather than by Go
// source, which is the distinction the test turns on.
// concatEmbeddedObjects returns every object byte the agent embeds.
//
// IT MISSED THE LARGEST SET AND THE TEST PASSED BECAUSE OF IT. The first
// version globbed only pkg/bof/*/objs/*.o — 10 objects — and ignored
// pkg/bof/busybof/bofs/{x64,arm64}/*.o, which busybof.go embeds with
// `//go:embed all:bofs` and which number 128. Measured: BeaconPrintf occurs in
// 10 of the first set and 128 of the second, BeaconDataParse and
// BeaconDataExtract in 10 and 108. So on a tree where the BusyBOF objects are
// built, the agent legitimately carries hundreds of occurrences this function
// did not account for, and the test fired on its own incomplete denominator.
//
// It never fired during development because those objects are gitignored build
// artefacts and the worktree they were written in had none — the test was
// verified in a configuration nobody ships. That is the fourth guard in this
// repository to pass for the wrong reason, which is why the absence of the
// objects is now FATAL rather than tolerated: a fresh checkout gets a red test
// naming the command to run, instead of a green one proving nothing.
func concatEmbeddedObjects(t *testing.T, root string) []byte {
	t.Helper()
	patterns := []string{
		filepath.Join(root, "pkg", "bof", "*", "objs", "*.o"),
		filepath.Join(root, "pkg", "bof", "busybof", "bofs", "*", "*.o"),
	}
	var files []string
	for _, pattern := range patterns {
		m, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatalf("globbing embedded objects: %v", err)
		}
		if len(m) == 0 {
			t.Fatalf("no embedded objects found under %s.\n"+
				"The scan cannot tell a Go string literal from an object's symbol table without "+
				"them, and with this set missing it would pass for the wrong reason — which is "+
				"exactly how it passed while incomplete.\n"+
				"Build them: ./scripts/build/build-busybof.sh", pattern)
		}
		files = append(files, m...)
	}
	var all []byte
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("reading %s: %v", f, err)
		}
		all = append(all, b...)
	}
	return all
}

// repoRootForLiteralScan walks up to the directory holding go.mod, so the test
// does not care how deep the package sits.
func repoRootForLiteralScan(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("no go.mod above %s: cannot find the repo root to build from", dir)
		}
		dir = parent
	}
}
