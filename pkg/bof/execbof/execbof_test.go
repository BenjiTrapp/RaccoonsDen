package execbof

import (
	"strings"
	"testing"

	"internal/sync-mesh/pkg/bof"
)

func TestObjectLinux(t *testing.T) {
	for _, arch := range []string{"x64", "amd64", "x86_64", "", "arm64", "aarch64"} {
		obj, err := Object("linux", arch)
		if err != nil {
			t.Fatalf("Object(linux,%q): %v", arch, err)
		}
		if len(obj) == 0 {
			t.Errorf("Object(linux,%q): empty object", arch)
		}
		// The embedded artifact must be a parseable ELF relocatable object with
		// the `go` entry the loader looks for.
		elf, perr := bof.ParseELF(obj)
		if perr != nil {
			t.Fatalf("Object(linux,%q) is not a valid ELF: %v", arch, perr)
		}
		if elf == nil {
			t.Fatalf("Object(linux,%q): nil ELF", arch)
		}
	}
}

func TestObjectWindowsIsRestGap(t *testing.T) {
	_, err := Object("windows", "x64")
	if err != ErrUnsupportedPlatform {
		t.Fatalf("Windows must be an honest rest-gap, got %v", err)
	}
}

func TestObjectUnknownArch(t *testing.T) {
	if _, err := Object("linux", "mips"); err == nil {
		t.Fatal("unknown arch should error")
	}
}

// TestPackArgvContract validates that PackArgv produces exactly what the C BOF
// parses (bof-src/execbof/execbof.c): argc as a decimal string, then each argv
// element, all length-prefixed+NUL — read back through the SAME parser the
// loader hands the BOF.
func TestPackArgvContract(t *testing.T) {
	argv := []string{"/usr/bin/id", "-u", "arg with spaces"}
	parser := bof.NewDataParser(PackArgv(argv))

	argcBytes, _ := parser.Extract()
	if got := strings.TrimRight(string(argcBytes), "\x00"); got != "3" {
		t.Fatalf("argc = %q, want \"3\"", got)
	}
	for i, want := range argv {
		b, _ := parser.Extract()
		if got := strings.TrimRight(string(b), "\x00"); got != want {
			t.Errorf("argv[%d] = %q, want %q", i, got, want)
		}
	}
}

func TestRunEmptyArgv(t *testing.T) {
	if _, err := Run("linux", "x64", nil); err == nil {
		t.Error("empty argv should error before touching the loader")
	}
	if _, err := Run("linux", "x64", []string{""}); err == nil {
		t.Error("empty program should error")
	}
}

func TestRunWindowsRestGap(t *testing.T) {
	if _, err := Run("windows", "x64", []string{"whoami"}); err != ErrUnsupportedPlatform {
		t.Fatalf("Windows Run must be an honest rest-gap, got %v", err)
	}
}
