package buildtag

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestRandomHex(t *testing.T) {
	h, err := RandomHex(16)
	if err != nil {
		t.Fatalf("RandomHex: %v", err)
	}
	if len(h) != 32 {
		t.Errorf("len = %d, want 32 hex chars for 16 bytes", len(h))
	}
}

func TestRandomHex_Unique(t *testing.T) {
	a, _ := RandomHex(16)
	b, _ := RandomHex(16)
	if a == b {
		t.Error("two calls returned identical values")
	}
}

func TestCryptoRandIntn(t *testing.T) {
	for i := 0; i < 100; i++ {
		v := CryptoRandIntn(10)
		if v < 0 || v >= 10 {
			t.Fatalf("value %d out of range [0, 10)", v)
		}
	}
}

func TestCryptoRandIntn_Zero(t *testing.T) {
	if v := CryptoRandIntn(0); v != 0 {
		t.Errorf("expected 0 for max=0, got %d", v)
	}
}

func TestInjectJunkGlobal(t *testing.T) {
	tmpDir := t.TempDir()

	if err := InjectJunkGlobal(tmpDir, "linux"); err != nil {
		t.Fatalf("InjectJunkGlobal: %v", err)
	}

	junkPath := filepath.Join(tmpDir, "pkg", "buildtag", "junk.go")
	data, err := os.ReadFile(junkPath)
	if err != nil {
		t.Fatalf("read junk.go: %v", err)
	}

	content := string(data)
	if !strings.HasPrefix(content, "package buildtag\n") {
		t.Error("junk.go missing package declaration")
	}

	varCount := strings.Count(content, "var _")
	if varCount < 4 || varCount > 8 {
		t.Errorf("expected 4-8 vars, got %d", varCount)
	}
}

func TestInjectJunkCode(t *testing.T) {
	tmpDir := t.TempDir()

	if err := InjectJunkCode(tmpDir, "linux"); err != nil {
		t.Fatalf("InjectJunkCode: %v", err)
	}

	junkPath := filepath.Join(tmpDir, "pkg", "buildtag", "junkcode.go")
	data, err := os.ReadFile(junkPath)
	if err != nil {
		t.Fatalf("read junkcode.go: %v", err)
	}
	content := string(data)

	// Must parse as valid Go — the whole point is that the generated control
	// flow always compiles.
	if _, err := parser.ParseFile(token.NewFileSet(), "junkcode.go", content, parser.AllErrors); err != nil {
		t.Fatalf("generated junkcode.go does not parse: %v\n---\n%s", err, content)
	}

	// 3-6 junk functions, a retention sink, the opaque predicate, and an init.
	fnCount := strings.Count(content, "func _j")
	if fnCount < 3 || fnCount > 6 {
		t.Errorf("expected 3-6 junk funcs, got %d", fnCount)
	}
	for _, want := range []string{"var _junkSink = []func() int{", "func _opaqueFalse() bool {", "func init() {"} {
		if !strings.Contains(content, want) {
			t.Errorf("junkcode.go missing %q", want)
		}
	}
}

func TestInjectJunkCode_Unique(t *testing.T) {
	dir1 := t.TempDir()
	dir2 := t.TempDir()
	if err := InjectJunkCode(dir1, "linux"); err != nil {
		t.Fatalf("InjectJunkCode dir1: %v", err)
	}
	if err := InjectJunkCode(dir2, "linux"); err != nil {
		t.Fatalf("InjectJunkCode dir2: %v", err)
	}

	d1, _ := os.ReadFile(filepath.Join(dir1, "pkg", "buildtag", "junkcode.go"))
	d2, _ := os.ReadFile(filepath.Join(dir2, "pkg", "buildtag", "junkcode.go"))
	if string(d1) == string(d2) {
		t.Error("two injections produced identical junkcode.go")
	}
}

func TestInjectJunkCode_OSFlavor(t *testing.T) {
	cases := []struct {
		goos   string
		loopOp string // distinctive loop-body op (with a parenthesised operand)
	}{
		{"linux", "^= ("},
		{"darwin", "+= ("},
		{"windows", "|= ("},
	}
	hexLit := regexp.MustCompile(`0x[0-9A-Fa-f]+`)

	for _, tc := range cases {
		t.Run(tc.goos, func(t *testing.T) {
			dir := t.TempDir()
			if err := InjectJunkCode(dir, tc.goos); err != nil {
				t.Fatalf("InjectJunkCode(%s): %v", tc.goos, err)
			}
			data, err := os.ReadFile(filepath.Join(dir, "pkg", "buildtag", "junkcode.go"))
			if err != nil {
				t.Fatal(err)
			}
			content := string(data)

			// Always compiles: the generated control flow must parse.
			if _, err := parser.ParseFile(token.NewFileSet(), "junkcode.go", content, parser.AllErrors); err != nil {
				t.Fatalf("%s junkcode.go does not parse: %v\n%s", tc.goos, err, content)
			}

			// The loop body uses an OS-specific compound-assign op against a
			// parenthesised operand — a token that appears only for that GOOS.
			if !strings.Contains(content, tc.loopOp) {
				t.Errorf("%s: missing OS-idiomatic loop op %q", tc.goos, tc.loopOp)
			}
			for _, other := range cases {
				if other.goos != tc.goos && strings.Contains(content, other.loopOp) {
					t.Errorf("%s: leaked %s-style op %q", tc.goos, other.goos, other.loopOp)
				}
			}

			// At least one idiomatic local identifier from the target pool appears.
			fl := flavorFor(tc.goos)
			found := false
			for _, name := range fl.locals {
				if strings.Contains(content, name) {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("%s: no idiomatic local from %v found", tc.goos, fl.locals)
			}

			// int32-safe: no hex constant may exceed 0x7FFFFFFF, or the junk would
			// fail to compile for 32-bit targets (386/arm) with "constant overflows int".
			for _, tok := range hexLit.FindAllString(content, -1) {
				if v, perr := strconv.ParseInt(tok, 0, 64); perr == nil && v > 0x7FFFFFFF {
					t.Errorf("%s: constant %s exceeds int32 range (breaks 32-bit builds)", tc.goos, tok)
				}
			}
		})
	}
}

func TestInjectJunkGlobal_Unique(t *testing.T) {
	dir1 := t.TempDir()
	dir2 := t.TempDir()
	InjectJunkGlobal(dir1, "linux")
	InjectJunkGlobal(dir2, "linux")

	d1, _ := os.ReadFile(filepath.Join(dir1, "pkg", "buildtag", "junk.go"))
	d2, _ := os.ReadFile(filepath.Join(dir2, "pkg", "buildtag", "junk.go"))

	if string(d1) == string(d2) {
		t.Error("two injections produced identical files")
	}
}

func TestPermute(t *testing.T) {
	tmpDir := t.TempDir()

	ldExtra, err := Permute(tmpDir, "linux")
	if err != nil {
		t.Fatalf("Permute: %v", err)
	}

	if !strings.Contains(ldExtra, "buildtag.Stamp=") {
		t.Error("ldExtra missing Stamp ldflag")
	}

	junkPath := filepath.Join(tmpDir, "pkg", "buildtag", "junk.go")
	if _, err := os.Stat(junkPath); err != nil {
		t.Error("junk.go not created")
	}
}

func TestPermute_UniqueStamps(t *testing.T) {
	dir1 := t.TempDir()
	dir2 := t.TempDir()

	ld1, _ := Permute(dir1, "linux")
	ld2, _ := Permute(dir2, "linux")

	if ld1 == ld2 {
		t.Error("two permutations produced identical ldflags")
	}
}
