package buildtag

// The pool is the risk in this feature: a name that does not resolve at load
// time makes the image UNSTARTABLE, not merely conspicuous. So these tests
// check the two properties that cannot be eyeballed — that every emitted symbol
// is drawn from the pool and that the draw actually varies — and the
// crossplatform test in pkg/mutate's sibling suite executes the result.

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The injection, credential and process-manipulation cluster must stay out: the
// published analysis is explicit that malware-typical imports move the score
// the WRONG way, so adding them would be an own goal. Asserted by name because
// a future edit to the pool is exactly how one would creep back in.
func TestPoolExcludesTheMalwareTypicalCluster(t *testing.T) {
	banned := []string{
		"OpenProcess", "VirtualAllocEx", "VirtualProtectEx", "WriteProcessMemory",
		"ReadProcessMemory", "CreateRemoteThread", "NtCreateThreadEx",
		"EnumProcesses", "EnumProcessModules", "SetWindowsHookEx",
		"GetAsyncKeyState", "CryptUnprotectData", "LsaOpenPolicy",
		"AdjustTokenPrivileges", "DuplicateTokenEx", "OpenSCManagerA",
		"CreateServiceA", "WinExec", "ShellExecuteA", "URLDownloadToFileA",
	}
	for dll, apis := range benignImports {
		for _, api := range apis {
			for _, b := range banned {
				if api == b {
					t.Errorf("%s!%s is in the pool; adding malware-typical imports raises "+
						"the score this feature exists to lower", dll, api)
				}
			}
		}
	}
	if n := poolSize(); n < 100 {
		t.Errorf("pool has %d names; a draw of up to 141 needs more than that to avoid "+
			"every build converging on the same set", n)
	}
}

// Every generated symbol must come from the pool, and the file must be
// windows-only — a generated file without the _windows suffix would break every
// Linux and macOS build of the tree.
func TestGeneratedImportsComeFromThePoolAndAreWindowsOnly(t *testing.T) {
	dir := t.TempDir()
	if err := InjectJunkCodeWith(dir, "windows", JunkOptions{Imports: 60}); err != nil {
		t.Fatalf("inject: %v", err)
	}
	files, err := filepath.Glob(filepath.Join(dir, "pkg", "buildtag", "zz_*_windows.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no generated import files: %v", err)
	}
	if len(files) < 2 {
		t.Errorf("only %d generated file(s); the draw is meant to be spread over "+
			"several so the camouflage does not have one fixed shape", len(files))
	}

	inPool := map[string]string{}
	for dll, apis := range benignImports {
		for _, a := range apis {
			inPool[a] = dll
		}
	}
	re := regexp.MustCompile(`//go:cgo_import_dynamic (\S+) (\S+) "([^"]+)"`)
	seen := map[string]bool{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		if !strings.Contains(src, `import _ "unsafe"`) {
			t.Errorf("%s omits the unsafe import that //go:linkname requires", f)
		}
		for _, m := range re.FindAllStringSubmatch(src, -1) {
			local, api, dll := m[1], m[2], m[3]
			if want, ok := inPool[api]; !ok {
				t.Errorf("%s imports %s, which is not in the pool — an unresolvable name "+
					"makes the image unstartable", f, api)
			} else if want != dll {
				t.Errorf("%s imports %s from %s, pool says %s", f, api, dll, want)
			}
			if seen[api] {
				t.Errorf("%s is imported twice; a duplicate adds no IAT entry", api)
			}
			seen[api] = true
			if !strings.Contains(src, "var "+local+" uintptr") {
				t.Errorf("%s declares no var for %s, so the directive has no symbol", f, local)
			}
			if !strings.Contains(src, "\t"+local+",") {
				t.Errorf("%s never references %s, so dead-code elimination will drop it "+
					"and the import will not appear", f, local)
			}
		}
	}
	if len(seen) != 60 {
		t.Errorf("drew %d distinct imports, asked for 60", len(seen))
	}
}

// A fixed list in every build is a signature — the thing this is meant to
// avoid. Two draws must differ, in content and in local symbol names.
func TestTheDrawVariesPerBuild(t *testing.T) {
	draw := func() (apis string, locals string) {
		dir := t.TempDir()
		if err := InjectJunkCodeWith(dir, "windows", JunkOptions{Imports: RandomImports}); err != nil {
			t.Fatal(err)
		}
		files, _ := filepath.Glob(filepath.Join(dir, "pkg", "buildtag", "zz_*_windows.go"))
		re := regexp.MustCompile(`//go:cgo_import_dynamic (\S+) (\S+) "`)
		var a, l []string
		for _, f := range files {
			b, _ := os.ReadFile(f)
			for _, m := range re.FindAllStringSubmatch(string(b), -1) {
				l = append(l, m[1])
				a = append(a, m[2])
			}
		}
		return strings.Join(a, ","), strings.Join(l, ",")
	}
	a1, l1 := draw()
	a2, l2 := draw()
	if a1 == "" || a2 == "" {
		t.Fatal("a random draw produced nothing")
	}
	if a1 == a2 {
		t.Error("two builds drew the identical import set; a constant list is exactly " +
			"the indicator this is meant to avoid")
	}
	if l1 == l2 {
		t.Error("two builds used identical local symbol names")
	}
}

// Non-Windows targets get no import camouflage, and must not get a broken
// attempt at one: a fabricated DT_NEEDED is a different technique with
// different costs and no measurement behind it.
func TestNonWindowsGetsNoImportFiles(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		dir := t.TempDir()
		if err := InjectJunkCodeWith(dir, goos, JunkOptions{Imports: 80}); err != nil {
			t.Fatalf("%s: %v", goos, err)
		}
		files, _ := filepath.Glob(filepath.Join(dir, "pkg", "buildtag", "zz_*"))
		if len(files) != 0 {
			t.Errorf("%s produced %v; there is no PE import table to add to", goos, files)
		}
		// The control-flow junk still happens — that part is portable.
		if _, err := os.Stat(filepath.Join(dir, "pkg", "buildtag", "junkcode.go")); err != nil {
			t.Errorf("%s: control-flow junk missing: %v", goos, err)
		}
	}
}

// The zero value must reproduce the old behaviour exactly, so every existing
// caller keeps its semantics without being changed.
func TestZeroOptionsAddsNoImports(t *testing.T) {
	dir := t.TempDir()
	if err := InjectJunkCode(dir, "windows"); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "pkg", "buildtag", "zz_*"))
	if len(files) != 0 {
		t.Errorf("the zero value added import camouflage: %v", files)
	}
	if _, err := os.Stat(filepath.Join(dir, "pkg", "buildtag", "junkcode.go")); err != nil {
		t.Errorf("control-flow junk missing: %v", err)
	}
}
